/**
 * Self-protection for the Ring-3 hook: Ed25519-signed Cedar policies, pinned policy digests and
 * a check that the harness settings still register the ARX `PreToolUse` hook. Node's native
 * `node:crypto` only, no external dependencies.
 *
 * The signature covers a canonical message binding the policy's SHA-256 to the signing
 * metadata (`keyId`, `issuer`, `issuedAt`), so neither the policy text nor its provenance can be
 * changed without invalidating it.
 */
import { createHash, createPrivateKey, createPublicKey, sign, timingSafeEqual, verify, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { cedarEngineVersion } from './policy.js';
import type { PreToolUseOutput } from './native-hook.js';

export const CEDAR_POLICY_SIG_SCHEMA = 'arx-cedar-policy-sig/v1';

export interface SignedCedarPolicy {
  schema: typeof CEDAR_POLICY_SIG_SCHEMA;
  algorithm: 'ed25519';
  policySha256: string;
  /** base64url Ed25519 signature over `signedPolicyMessage(...)`. */
  signature: string;
  keyId: string;
  issuer: string;
  issuedAt: string;
}

export interface PolicyVerification {
  ok: boolean;
  policySha256: string;
  reason?: string;
}

export function policySha256(policyText: string): string {
  return createHash('sha256').update(policyText, 'utf8').digest('hex');
}

/** The exact bytes that are signed: schema, digest and metadata, one per line. */
export function signedPolicyMessage(sig: Pick<SignedCedarPolicy, 'policySha256' | 'keyId' | 'issuer' | 'issuedAt'>): Buffer {
  return Buffer.from([CEDAR_POLICY_SIG_SCHEMA, sig.policySha256, sig.keyId, sig.issuer, sig.issuedAt].join('\n'), 'utf8');
}

/** First 16 hex chars of the SHA-256 of the public key's SPKI DER encoding. */
export function ed25519KeyId(key: KeyObject): string {
  const pub = key.type === 'private' ? createPublicKey(key) : key;
  return createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
}

export function signCedarPolicy(
  policyText: string,
  privateKeyPem: string,
  meta: { keyId?: string; issuer?: string; issuedAt?: string } = {},
): SignedCedarPolicy {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error(`policy signing key must be Ed25519 (got ${key.asymmetricKeyType ?? 'unknown'})`);
  }
  const body = {
    policySha256: policySha256(policyText),
    keyId: meta.keyId ?? ed25519KeyId(key),
    issuer: meta.issuer ?? 'arx',
    issuedAt: meta.issuedAt ?? new Date().toISOString(),
  };
  const signature = sign(null, signedPolicyMessage(body), key).toString('base64url');
  return { schema: CEDAR_POLICY_SIG_SCHEMA, algorithm: 'ed25519', ...body, signature };
}

export function verifyCedarPolicy(policyText: string, sig: SignedCedarPolicy, publicKeyPem: string): PolicyVerification {
  const digest = policySha256(policyText);
  const fail = (reason: string): PolicyVerification => ({ ok: false, policySha256: digest, reason });
  if (sig === null || typeof sig !== 'object') return fail('signature document is not an object');
  if (sig.schema !== CEDAR_POLICY_SIG_SCHEMA) return fail(`unsupported signature schema ${JSON.stringify(sig.schema)}`);
  if (sig.algorithm !== undefined && sig.algorithm !== 'ed25519') return fail(`unsupported algorithm ${JSON.stringify(sig.algorithm)}`);
  for (const field of ['policySha256', 'signature', 'keyId', 'issuer', 'issuedAt'] as const) {
    if (typeof sig[field] !== 'string') return fail(`signature field "${field}" is missing`);
  }
  if (!verifyPolicyDigest(policyText, sig.policySha256)) return fail('policy text does not match the signed SHA-256 digest (tampered)');
  let key: KeyObject;
  try {
    key = createPublicKey(publicKeyPem);
  } catch (err) {
    return fail(`public key could not be loaded: ${(err as Error).message}`);
  }
  if (key.asymmetricKeyType !== 'ed25519') return fail(`public key must be Ed25519 (got ${key.asymmetricKeyType ?? 'unknown'})`);
  let valid = false;
  try {
    valid = verify(null, signedPolicyMessage(sig), key, Buffer.from(sig.signature, 'base64url'));
  } catch {
    valid = false;
  }
  return valid ? { ok: true, policySha256: digest } : fail('Ed25519 signature is invalid for this policy and key');
}

/** Constant-time comparison of the policy's SHA-256 with a pinned hex digest (case-insensitive). */
export function verifyPolicyDigest(policyText: string, expectedSha256: string): boolean {
  const expected = expectedSha256.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expected)) return false;
  return timingSafeEqual(Buffer.from(policySha256(policyText), 'hex'), Buffer.from(expected, 'hex'));
}

export type HookIntegrityIssueCode =
  | 'settings-missing'
  | 'settings-unreadable'
  | 'settings-invalid-json'
  | 'hooks-disabled'
  | 'hook-missing'
  | 'hook-matcher-narrowed'
  | 'policy-missing'
  | 'policy-digest-mismatch'
  | 'pinned-digest-mismatch';

export interface HookIntegrityReport {
  ok: boolean;
  settingsPath: string;
  settingsSha256?: string;
  /** The registered ARX hook command, when one was found. */
  hookCommand?: string;
  policyPath?: string;
  policySha256?: string;
  issues: Array<{ code: HookIntegrityIssueCode; message: string }>;
}

interface HookEntry {
  matcher?: unknown;
  hooks?: unknown;
}

/**
 * Verifies that harness settings (`.claude/settings.json` or the managed enterprise settings
 * file) still register the ARX `PreToolUse` hook for every tool, that hooks are not disabled,
 * and, when given, that the policy file matches the pinned digest, including a
 * `--policy-sha256` pinned inside the hook command itself.
 */
export function verifyHookSettingsIntegrity(
  settingsPath: string,
  opts: { expectedCommandSubstr?: string; expectedPolicySha256?: string; policyPath?: string } = {},
): HookIntegrityReport {
  const report: HookIntegrityReport = { ok: false, settingsPath, issues: [] };
  const issue = (code: HookIntegrityIssueCode, message: string): void => {
    report.issues.push({ code, message });
  };
  const finish = (): HookIntegrityReport => {
    report.ok = report.issues.length === 0;
    return report;
  };

  if (!existsSync(settingsPath)) {
    issue('settings-missing', `settings file ${settingsPath} does not exist (hook removed?)`);
    return finish();
  }
  let raw: string;
  try {
    raw = readFileSync(settingsPath, 'utf8');
  } catch (err) {
    issue('settings-unreadable', `settings file could not be read: ${(err as Error).message}`);
    return finish();
  }
  report.settingsSha256 = policySha256(raw);
  let settings: unknown;
  try {
    settings = JSON.parse(raw);
  } catch (err) {
    issue('settings-invalid-json', `settings file is not valid JSON: ${(err as Error).message}`);
    return finish();
  }
  if (settings === null || typeof settings !== 'object' || Array.isArray(settings)) {
    issue('settings-invalid-json', 'settings file is not a JSON object');
    return finish();
  }
  const root = settings as { disableAllHooks?: unknown; hooks?: { PreToolUse?: unknown } };
  if (root.disableAllHooks === true) issue('hooks-disabled', 'settings set "disableAllHooks": true');

  const substr = opts.expectedCommandSubstr ?? 'arx hook eval';
  const entries: HookEntry[] = Array.isArray(root.hooks?.PreToolUse) ? (root.hooks!.PreToolUse as HookEntry[]) : [];
  let commandEverywhere: string | undefined;
  let commandNarrowed: string | undefined;
  for (const entry of entries) {
    if (entry === null || typeof entry !== 'object' || !Array.isArray(entry.hooks)) continue;
    const matchesAll = entry.matcher === undefined || entry.matcher === '' || entry.matcher === '*' || entry.matcher === '.*';
    for (const h of entry.hooks as Array<{ type?: unknown; command?: unknown }>) {
      if (h === null || typeof h !== 'object' || h.type !== 'command' || typeof h.command !== 'string') continue;
      if (!h.command.includes(substr)) continue;
      if (matchesAll) commandEverywhere ??= h.command;
      else commandNarrowed ??= h.command;
    }
  }
  if (commandEverywhere !== undefined) report.hookCommand = commandEverywhere;
  else if (commandNarrowed !== undefined) {
    report.hookCommand = commandNarrowed;
    issue('hook-matcher-narrowed', `the ARX PreToolUse hook no longer matches every tool ("*")`);
  } else issue('hook-missing', `no PreToolUse command hook containing "${substr}" is registered`);

  const expected = opts.expectedPolicySha256?.trim().toLowerCase();
  const pinned = report.hookCommand !== undefined ? /--policy-sha256(?:=|\s+)["']?([0-9a-fA-F]{64})/.exec(report.hookCommand)?.[1]?.toLowerCase() : undefined;
  if (expected !== undefined && pinned !== undefined && pinned !== expected) {
    issue('pinned-digest-mismatch', `hook command pins --policy-sha256 ${pinned}, expected ${expected}`);
  }
  if (opts.policyPath !== undefined) {
    report.policyPath = opts.policyPath;
    if (!existsSync(opts.policyPath)) issue('policy-missing', `policy file ${opts.policyPath} does not exist`);
    else {
      const text = readFileSync(opts.policyPath, 'utf8');
      report.policySha256 = policySha256(text);
      const want = expected ?? pinned;
      if (want !== undefined && !verifyPolicyDigest(text, want)) {
        issue('policy-digest-mismatch', `policy ${opts.policyPath} has SHA-256 ${report.policySha256}, expected ${want}`);
      }
    }
  }
  return finish();
}

export interface ManagedHookSettingsOptions {
  /** Base hook command. Default `arx hook eval`. */
  command?: string;
  policyPath: string;
  /** Pinned policy digest; computed from `policyText` when omitted and that is given. */
  policySha256?: string;
  policyText?: string;
  policySigPath?: string;
  policyPubkeyPath?: string;
  auditLogPath?: string;
}

/**
 * Enterprise managed (read-only) settings that register the ARX hook with a pinned policy
 * (`--policy` + `--policy-sha256` and/or `--policy-sig`/`--policy-pubkey`), allow only managed
 * hooks, and deny agent edits to settings, hooks and the policy files.
 */
export function generateManagedHookSettings(opts: ManagedHookSettingsOptions): {
  allowManagedHooksOnly: true;
  disableAllHooks: false;
  hooks: { PreToolUse: { matcher: string; hooks: { type: 'command'; command: string }[] }[] };
  permissions: { deny: string[] };
} {
  const digest = opts.policySha256 ?? (opts.policyText !== undefined ? policySha256(opts.policyText) : undefined);
  const parts = [opts.command ?? 'arx hook eval', '--policy', JSON.stringify(opts.policyPath)];
  if (digest !== undefined) parts.push('--policy-sha256', digest);
  if (opts.policySigPath !== undefined) parts.push('--policy-sig', JSON.stringify(opts.policySigPath));
  if (opts.policyPubkeyPath !== undefined) parts.push('--policy-pubkey', JSON.stringify(opts.policyPubkeyPath));
  if (opts.auditLogPath !== undefined) parts.push('--audit-log', JSON.stringify(opts.auditLogPath));
  const protectedFiles = ['.claude/settings.json', '.claude/settings.local.json', '.claude/hooks/**', opts.policyPath];
  if (opts.policySigPath !== undefined) protectedFiles.push(opts.policySigPath);
  if (opts.policyPubkeyPath !== undefined) protectedFiles.push(opts.policyPubkeyPath);
  return {
    allowManagedHooksOnly: true,
    disableAllHooks: false,
    hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: parts.join(' ') }] }] },
    permissions: { deny: protectedFiles.flatMap((f) => [`Edit(${f})`, `Write(${f})`]) },
  };
}

/** The fail-closed hook answer when the policy's signature or pinned digest does not verify. */
export function policyIntegrityDenyOutput(reason: string): PreToolUseOutput {
  const version = cedarEngineVersion();
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: `ARX Cedar ${version}: policy integrity check failed (fail-closed): ${reason} [arx-policy-integrity]`,
    },
    cedarVersion: version,
    matchedRule: 'arx-policy-integrity',
  };
}
