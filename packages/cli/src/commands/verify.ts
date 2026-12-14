/**
 * `arx verify <bundle-dir> --pubkey <public.pem> [--require-os-isolation] [--verify-git-binding]
 *   [--expected-tree-sha <sha>] [--expected-diff-sha <sha>] [--verify-git-repo <dir>] [--base-ref <ref>] [--json]`
 * — offline tamper-evident bundle verification. Fails closed (exit 5) on signature, digest,
 * isolation, or Git tree/diff binding drift.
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
      'verify-git-binding': { type: 'boolean' },
      'expected-tree-sha': { type: 'string' },
      'expected-diff-sha': { type: 'string' },
      'verify-git-repo': { type: 'string' },
      'base-ref': { type: 'string' },
    },
    allowPositionals: true,
  });

  if (positionals.length !== 1) return fail(io, 'verify requires exactly one <bundle-dir>');
  if (!values.pubkey) return fail(io, 'verify requires --pubkey <public.pem>');
  if (values['base-ref'] !== undefined && !values['verify-git-repo']) {
    return fail(io, '--base-ref requires --verify-git-repo <dir>');
  }

  const bundleDir = resolvePath(io.cwd, positionals[0]!);
  const publicKeyPem = readFileSync(resolvePath(io.cwd, values.pubkey), 'utf8');
  const res = verifyAttestationBundle(bundleDir, {
    publicKeyPem,
    requireOsIsolation: values['require-os-isolation'] === true,
    requireGitBinding: values['verify-git-binding'] === true,
    ...(values['expected-tree-sha'] !== undefined ? { expectedTreeSha: values['expected-tree-sha'] } : {}),
    ...(values['expected-diff-sha'] !== undefined ? { expectedDiffSha: values['expected-diff-sha'] } : {}),
    ...(values['verify-git-repo'] !== undefined ? { verifyGitRepoDir: resolvePath(io.cwd, values['verify-git-repo']) } : {}),
    ...(values['base-ref'] !== undefined ? { verifyGitBaseRef: values['base-ref'] } : {}),
  });
  const isolation = res.isolationBackend !== undefined ? `isolation: ${res.isolationBackend} (${res.isolationClass ?? 'unknown'})` : null;
  const gitSummary = res.gitBinding
    ? `git tree: ${res.gitBinding.gitTreeSha}${res.gitBinding.unifiedDiffSha256 ? ` · diff: ${res.gitBinding.unifiedDiffSha256}` : ''}`
    : null;

  if (values.json) {
    io.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else if (res.ok) {
    io.stdout.write(`VERIFIED (${res.checks.length}/${res.checks.length} checks ok): ${bundleDir}\n`);
    if (isolation) io.stdout.write(`  ${isolation}\n`);
    if (gitSummary) io.stdout.write(`  ${gitSummary}\n`);
  } else {
    io.stderr.write(`VERIFICATION FAILED (${res.errors.length} error(s)):\n`);
    for (const err of res.errors) io.stderr.write(`  - ${err}\n`);
    if (isolation) io.stderr.write(`  ${isolation}\n`);
    if (gitSummary) io.stderr.write(`  ${gitSummary}\n`);
  }
  return res.exitCode;
}
