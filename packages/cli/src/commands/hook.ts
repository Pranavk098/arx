/**
 * `arx hook <init|eval>` — Ring-3 native harness hook command (Claude Code `PreToolUse` / OpenCode),
 * backed by Amazon's official `@cedar-policy/cedar-wasm` engine.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  cedarEngineVersion,
  evaluatePreToolUseHook,
  generateClaudeCodeHookSettings,
  type PreToolUseInput,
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

const HOOK_USAGE = `Usage: arx hook <init|eval> [options]
  arx hook init [--harness claude] [--out .claude/settings.json] [--policy <file.cedar>] [--audit-log <file.ndjson>] [--json]
  arx hook eval [--input <event.json>] [--policy <file.cedar>] [--allow-host <host>]... [--audit-log <file.ndjson>] [--harness <name>]
`;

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

    const cedarPolicyText = values.policy ? readFileSync(resolvePath(io.cwd, values.policy), 'utf8') : undefined;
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

  return fail(io, `unknown hook subcommand "${sub}" (expected init | eval)`);
}
