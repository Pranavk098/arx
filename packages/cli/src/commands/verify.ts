/** `skillforge verify <bundle-dir> --pubkey <public.pem>` — offline tamper-evident bundle verification. */
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { verifyAttestationBundle } from '@skillforge/attest';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

export async function verifyCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      pubkey: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });

  if (positionals.length !== 1) return fail(io, 'verify requires exactly one <bundle-dir>');
  if (!values.pubkey) return fail(io, 'verify requires --pubkey <public.pem>');

  const bundleDir = resolvePath(io.cwd, positionals[0]!);
  const publicKeyPem = readFileSync(resolvePath(io.cwd, values.pubkey), 'utf8');
  const res = verifyAttestationBundle(bundleDir, { publicKeyPem });

  if (values.json) {
    io.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else if (res.ok) {
    io.stdout.write(`VERIFIED (${res.checks.length}/${res.checks.length} checks ok): ${bundleDir}\n`);
  } else {
    io.stderr.write(`VERIFICATION FAILED (${res.errors.length} error(s)):\n`);
    for (const err of res.errors) io.stderr.write(`  - ${err}\n`);
  }
  return res.exitCode;
}
