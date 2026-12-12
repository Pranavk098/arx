/**
 * `arx hook <init|eval|sign|verify>` — Ring-3 native harness hook command (Claude Code `PreToolUse` /
 * OpenCode), backed by Amazon's official `@cedar-policy/cedar-wasm` engine, with Ed25519-signed /
 * digest-pinned policies and hook-settings tamper checks.
 */
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  cedarEngineVersion,
  DEFAULT_HOOK_CEDAR_POLICY,
  evaluatePreToolUseHook,
  generateClaudeCodeHookSettings,
  policyIntegrityDenyOutput,
  signCedarPolicy,
  verifyCedarPolicy,
  verifyHookSettingsIntegrity,
  verifyPolicyDigest,
  type PreToolUseInput,
  type SignedCedarPolicy,
} from '@arx-sec/cedar-proxy';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

async function readStdinText(): Promise<string> {
  if (process.stdin.isTTY) return '';
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk: string) => {
      data += chunk;
    });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', reject);
  });
}

const HOOK_USAGE = `Usage: arx hook <init|eval|sign|verify> [options]
  arx hook init [--harness claude] [--out .claude/settings.json] [--policy <file.cedar>] [--audit-log <file.ndjson>] [--json]
  arx hook eval [--input <event.json>] [--policy <file.cedar>] [--allow-host <host>]... [--audit-log <file.ndjson>] [--harness <name>]
                [--policy-sig <sig.json> --policy-pubkey <pub.pem>] [--policy-sha256 <hex>]
  arx hook sign --policy <file.cedar> (--key <private.pem> | --generate-key [--key-out <file>] [--pubkey-out <file>])
                [--out <sig.json>] [--key-id <id>] [--issuer <name>] [--json]
  arx hook verify [--settings .claude/settings.json] [--policy <file.cedar>] [--policy-sig <sig.json> --policy-pubkey <pub.pem>]
                  [--policy-sha256 <hex>] [--expect-command <substr>] [--json]   (exit 0 ok, 5 tamper/mismatch)
`;

/** A PEM given inline, or the path of a PEM file. */
function readPem(cwd: string, value: string): string {
  return value.includes('-----BEGIN') ? value : readFileSync(resolvePath(cwd, value), 'utf8');
}

/**
 * Checks the requested signature / pinned digest of the hook policy. Returns the verified policy
 * text, or the reason it must fail closed.
 */
function verifiedPolicyText(
  cwd: string,
  values: { policy?: string; 'policy-sig'?: string; 'policy-pubkey'?: string; 'policy-sha256'?: string },
): { text: string } | { error: string } {
  try {
    const text = values.policy ? readFileSync(resolvePath(cwd, values.policy), 'utf8') : DEFAULT_HOOK_CEDAR_POLICY;
    if (values['policy-sig'] !== undefined || values['policy-pubkey'] !== undefined) {
      if (values['policy-sig'] === undefined || values['policy-pubkey'] === undefined) {
        return { error: '--policy-sig and --policy-pubkey must be given together' };
      }
      const sig = JSON.parse(readFileSync(resolvePath(cwd, values['policy-sig']), 'utf8')) as SignedCedarPolicy;
      const result = verifyCedarPolicy(text, sig, readPem(cwd, values['policy-pubkey']));
      if (!result.ok) return { error: `signature: ${result.reason ?? 'invalid'}` };
    }
    if (values['policy-sha256'] !== undefined && !verifyPolicyDigest(text, values['policy-sha256'])) {
      return { error: 'policy SHA-256 does not match the pinned --policy-sha256 digest' };
    }
    return { text };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

export async function hookCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const sub = args[0];
  if (!sub || sub === '--help' || sub === '-h') {
    io.stdout.write(HOOK_USAGE);
    return 0;
  }

  if (sub === 'init') {
    const { values } = parseArgs({
      args: args.slice(1),
      options: {
        harness: { type: 'string' },
        out: { type: 'string' },
        policy: { type: 'string' },
        'audit-log': { type: 'string' },
        command: { type: 'string' },
        json: { type: 'boolean' },
      },
      allowPositionals: false,
    });
    const harness = (values.harness ?? 'claude').trim().toLowerCase();
    if (harness !== 'claude') {
      return fail(io, `unsupported --harness "${values.harness}" (currently supported: claude)`);
    }
    const settings = generateClaudeCodeHookSettings({
      ...(values.command ? { command: values.command } : {}),
      ...(values.policy ? { policyPath: values.policy } : {}),
      ...(values['audit-log'] ? { auditLogPath: values['audit-log'] } : {}),
    });
    const text = `${JSON.stringify(settings, null, 2)}\n`;
    if (values.out) {
      const dest = resolvePath(io.cwd, values.out);
      mkdirSync(path.dirname(dest), { recursive: true });
      writeFileSync(dest, text, 'utf8');
      if (values.json) {
        io.stdout.write(`${JSON.stringify({ ok: true, harness, out: dest, cedarVersion: cedarEngineVersion(), settings }, null, 2)}\n`);
      } else {
        io.stdout.write(`wrote Claude Code PreToolUse hook settings -> ${dest} (cedar-wasm ${cedarEngineVersion()})\n`);
      }
      return 0;
    }
    io.stdout.write(text);
    return 0;
  }

  if (sub === 'eval') {
    const { values } = parseArgs({
      args: args.slice(1),
      options: {
        input: { type: 'string' },
        policy: { type: 'string' },
        'allow-host': { type: 'string', multiple: true },
        'audit-log': { type: 'string' },
        harness: { type: 'string' },
        'policy-sig': { type: 'string' },
        'policy-pubkey': { type: 'string' },
        'policy-sha256': { type: 'string' },
      },
      allowPositionals: false,
    });

    const raw = values.input
      ? readFileSync(resolvePath(io.cwd, values.input), 'utf8')
      : await readStdinText();
    if (!raw.trim()) {
      return fail(io, 'hook eval requires PreToolUse JSON on stdin or via --input <file>');
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      return fail(io, `invalid JSON hook payload: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (!parsed || typeof parsed !== 'object' || typeof (parsed as { tool_name?: unknown }).tool_name !== 'string') {
      return fail(io, 'hook payload must be a JSON object with string field "tool_name"');
    }

    let cedarPolicyText: string | undefined;
    if (values['policy-sig'] !== undefined || values['policy-pubkey'] !== undefined || values['policy-sha256'] !== undefined) {
      // Fail closed with a hook `deny` on exit 0: Claude Code ignores the stdout of a hook that
      // exits non-zero (other than 2) and lets the tool call run, so an error exit would fail open.
      const verified = verifiedPolicyText(io.cwd, values);
      if ('error' in verified) {
        io.stderr.write(`arx hook eval: policy integrity check failed: ${verified.error}\n`);
        io.stdout.write(`${JSON.stringify(policyIntegrityDenyOutput(verified.error))}\n`);
        return 0;
      }
      cedarPolicyText = verified.text;
    } else {
      cedarPolicyText = values.policy ? readFileSync(resolvePath(io.cwd, values.policy), 'utf8') : undefined;
    }
    const auditLogPath = values['audit-log'] ? resolvePath(io.cwd, values['audit-log']) : undefined;
    const result = evaluatePreToolUseHook(parsed as PreToolUseInput, {
      ...(cedarPolicyText !== undefined ? { cedarPolicyText } : {}),
      ...(values['allow-host'] ? { allowHosts: values['allow-host'] } : {}),
      ...(auditLogPath !== undefined ? { auditLogPath } : {}),
      ...(values.harness ? { harness: values.harness } : {}),
    });
    io.stdout.write(`${JSON.stringify(result)}\n`);
    return 0;
  }

  if (sub === 'sign') {
    const { values } = parseArgs({
      args: args.slice(1),
      options: {
        policy: { type: 'string' },
        key: { type: 'string' },
        'generate-key': { type: 'boolean' },
        'key-out': { type: 'string' },
        'pubkey-out': { type: 'string' },
        out: { type: 'string' },
        'key-id': { type: 'string' },
        issuer: { type: 'string' },
        json: { type: 'boolean' },
      },
      allowPositionals: false,
    });
    if (!values.policy) return fail(io, 'hook sign requires --policy <file.cedar>');
    if (!values.key === !values['generate-key']) return fail(io, 'hook sign requires exactly one of --key <private.pem> or --generate-key');
    const policyPath = resolvePath(io.cwd, values.policy);
    const policyText = readFileSync(policyPath, 'utf8');
    let privateKeyPem: string;
    let keyOut: string | undefined;
    let pubkeyOut: string | undefined;
    if (values['generate-key']) {
      const pair = generateKeyPairSync('ed25519');
      privateKeyPem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
      keyOut = resolvePath(io.cwd, values['key-out'] ?? '.arx/policy-signing.key.pem');
      pubkeyOut = resolvePath(io.cwd, values['pubkey-out'] ?? '.arx/policy-signing.pub.pem');
      mkdirSync(path.dirname(keyOut), { recursive: true });
      mkdirSync(path.dirname(pubkeyOut), { recursive: true });
      writeFileSync(keyOut, privateKeyPem, { encoding: 'utf8', mode: 0o600 });
      writeFileSync(pubkeyOut, pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(), 'utf8');
    } else {
      privateKeyPem = readPem(io.cwd, values.key!);
    }
    let sig: SignedCedarPolicy;
    try {
      sig = signCedarPolicy(policyText, privateKeyPem, {
        ...(values['key-id'] ? { keyId: values['key-id'] } : {}),
        ...(values.issuer ? { issuer: values.issuer } : {}),
      });
    } catch (e) {
      return fail(io, `could not sign policy: ${e instanceof Error ? e.message : String(e)}`);
    }
    const out = resolvePath(io.cwd, values.out ?? `${values.policy}.sig.json`);
    mkdirSync(path.dirname(out), { recursive: true });
    writeFileSync(out, `${JSON.stringify(sig, null, 2)}\n`, 'utf8');
    if (values.json) {
      io.stdout.write(`${JSON.stringify({ ok: true, out, keyOut, pubkeyOut, signature: sig }, null, 2)}\n`);
    } else {
      io.stdout.write(`signed ${policyPath} (sha256 ${sig.policySha256}, key ${sig.keyId}) -> ${out}\n`);
      if (pubkeyOut !== undefined) io.stdout.write(`generated Ed25519 key pair: ${keyOut} (keep private), ${pubkeyOut}\n`);
    }
    return 0;
  }

  if (sub === 'verify') {
    const { values } = parseArgs({
      args: args.slice(1),
      options: {
        settings: { type: 'string' },
        policy: { type: 'string' },
        'policy-sig': { type: 'string' },
        'policy-pubkey': { type: 'string' },
        'policy-sha256': { type: 'string' },
        'expect-command': { type: 'string' },
        json: { type: 'boolean' },
      },
      allowPositionals: false,
    });
    if ((values['policy-sig'] !== undefined) !== (values['policy-pubkey'] !== undefined)) {
      return fail(io, '--policy-sig and --policy-pubkey must be given together');
    }
    if (values['policy-sig'] !== undefined && !values.policy) return fail(io, '--policy-sig requires --policy <file.cedar>');
    const settingsPath = resolvePath(io.cwd, values.settings ?? '.claude/settings.json');
    const policyPath = values.policy ? resolvePath(io.cwd, values.policy) : undefined;
    const report = verifyHookSettingsIntegrity(settingsPath, {
      ...(values['expect-command'] ? { expectedCommandSubstr: values['expect-command'] } : {}),
      ...(values['policy-sha256'] ? { expectedPolicySha256: values['policy-sha256'] } : {}),
      ...(policyPath !== undefined ? { policyPath } : {}),
    });
    const issues: Array<{ code: string; message: string }> = [...report.issues];
    if (values['policy-sha256'] !== undefined && !/^[0-9a-fA-F]{64}$/.test(values['policy-sha256'].trim())) {
      issues.push({ code: 'pinned-digest-invalid', message: '--policy-sha256 is not a 64-character hex SHA-256 digest' });
    }
    let signature: { ok: boolean; keyId?: string; reason?: string } | undefined;
    if (values['policy-sig'] !== undefined && policyPath !== undefined) {
      try {
        const sig = JSON.parse(readFileSync(resolvePath(io.cwd, values['policy-sig']), 'utf8')) as SignedCedarPolicy;
        const result = verifyCedarPolicy(readFileSync(policyPath, 'utf8'), sig, readPem(io.cwd, values['policy-pubkey']!));
        signature = { ok: result.ok, keyId: sig.keyId, ...(result.reason !== undefined ? { reason: result.reason } : {}) };
      } catch (e) {
        signature = { ok: false, reason: e instanceof Error ? e.message : String(e) };
      }
      if (!signature.ok) issues.push({ code: 'policy-signature-invalid', message: `policy signature: ${signature.reason ?? 'invalid'}` });
    }
    const ok = issues.length === 0;
    if (values.json) {
      io.stdout.write(`${JSON.stringify({ ...report, ok, issues, ...(signature !== undefined ? { signature } : {}) }, null, 2)}\n`);
    } else if (ok) {
      io.stdout.write(`ok: ARX PreToolUse hook registered in ${settingsPath}${report.policySha256 ? ` (policy sha256 ${report.policySha256})` : ''}\n`);
    } else {
      io.stdout.write(`TAMPER: hook integrity check failed for ${settingsPath}\n`);
      for (const i of issues) io.stdout.write(`  - [${i.code}] ${i.message}\n`);
    }
    return ok ? 0 : 5;
  }

  return fail(io, `unknown hook subcommand "${sub}" (expected init | eval | sign | verify)`);
}
