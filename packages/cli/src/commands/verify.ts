/**
 * `arx verify <bundle-dir> --pubkey <public.pem> [--require-os-isolation] [--json]` — offline tamper-evident
 * bundle verification. `--require-os-isolation` rejects (exit 5) bundles whose signed scorecard ran in a
 * non-OS-isolated backend (`isolated-home` = env-redirected smoke test).
 */
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { verifyAttestationBundle } from '@arx-sec/attest';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

export async function verifyCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      pubkey: { type: 'string' },
      json: { type: 'boolean' },
      'require-os-isolation': { type: 'boolean' },
    },
    allowPositionals: true,
  });

  if (positionals.length !== 1) return fail(io, 'verify requires exactly one <bundle-dir>');
  if (!values.pubkey) return fail(io, 'verify requires --pubkey <public.pem>');

  const bundleDir = resolvePath(io.cwd, positionals[0]!);
  const publicKeyPem = readFileSync(resolvePath(io.cwd, values.pubkey), 'utf8');
  const res = verifyAttestationBundle(bundleDir, { publicKeyPem, requireOsIsolation: values['require-os-isolation'] === true });
  const isolation = res.isolationBackend !== undefined ? `isolation: ${res.isolationBackend} (${res.isolationClass ?? 'unknown'})` : null;

  if (values.json) {
    io.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else if (res.ok) {
    io.stdout.write(`VERIFIED (${res.checks.length}/${res.checks.length} checks ok): ${bundleDir}\n`);
    if (isolation) io.stdout.write(`  ${isolation}\n`);
  } else {
    io.stderr.write(`VERIFICATION FAILED (${res.errors.length} error(s)):\n`);
    for (const err of res.errors) io.stderr.write(`  - ${err}\n`);
    if (isolation) io.stderr.write(`  ${isolation}\n`);
  }
  return res.exitCode;
}
