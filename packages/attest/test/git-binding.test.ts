import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { CapabilityIR } from '@arx-sec/ir';
import {
  ATTEST_FAILURE_EXIT_CODE,
  captureGitBinding,
  computeDeterministicTreeDigest,
  computeUnifiedDiffSha256,
  createAttestationBundle,
  generateInTotoScorecard,
  generateSigningKeyPair,
  GIT_BINDING_SCHEMA_VERSION,
  isolationClassOf,
  normalizeDiffForHash,
  OS_ISOLATED_BACKENDS,
  validateGitBinding,
  verifyAttestationBundle,
  verifyGitBinding,
  type GitBindingEvidence,
  type SigningKeyPair,
} from '../src/index.js';
import { fixtureDir, ingestFixture, makeScorecard, NOW } from './helpers.js';

const tempDirs: string[] = [];

function makeTmp(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function git(cwd: string, args: string[]): string {
  const res = spawnSync('git', ['-c', 'core.autocrlf=false', ...args], {
    cwd,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed (${res.status}): ${res.stderr}`);
  }
  return res.stdout.trim();
}

function initTempGitRepo(): { repoDir: string; baseCommit: string; headCommit: string; headTree: string } {
  const repoDir = makeTmp('arx-git-binding-');
  git(repoDir, ['init', '-b', 'main']);
  git(repoDir, ['config', 'user.email', 'arx-test@example.com']);
  git(repoDir, ['config', 'user.name', 'ARX Test']);

  writeFileSync(path.join(repoDir, 'agent.ts'), 'export const greet = () => "hello";\n', 'utf8');
  git(repoDir, ['add', 'agent.ts']);
  git(repoDir, ['commit', '-m', 'initial']);
  const baseCommit = git(repoDir, ['rev-parse', 'HEAD']);

  git(repoDir, ['checkout', '-b', 'feat/hardening']);
  writeFileSync(path.join(repoDir, 'agent.ts'), 'export const greet = () => "hello-hardened";\n', 'utf8');
  git(repoDir, ['add', 'agent.ts']);
  git(repoDir, ['commit', '-m', 'harden agent']);
  const headCommit = git(repoDir, ['rev-parse', 'HEAD']);
  const headTree = git(repoDir, ['rev-parse', 'HEAD^{tree}']);

  return { repoDir, baseCommit, headCommit, headTree };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('E4.3a cryptographic Git tree & diff binding', () => {
  let ir: CapabilityIR;
  let keys: SigningKeyPair;

  beforeAll(async () => {
    ir = await ingestFixture(fixtureDir('deploy-to-vercel'));
    keys = generateSigningKeyPair('ed25519');
  });

  it('normalizes CRLF, LF, UTF-8 BOM, and trailing newlines to identical unifiedDiffSha256', () => {
    const lf = 'diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-old\n+new\n';
    const crlf = '\uFEFFdiff --git a/a.ts b/a.ts\r\n--- a/a.ts\r\n+++ b/a.ts\r\n@@ -1 +1 @@\r\n-old\r\n+new\r\n\r\n';
    const noTrailingNewline = 'diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-old\n+new';

    expect(normalizeDiffForHash(crlf)).toBe(lf);
    expect(normalizeDiffForHash(noTrailingNewline)).toBe(lf);
    expect(normalizeDiffForHash('')).toBe('');
    expect(normalizeDiffForHash('\uFEFF')).toBe('');

    const hLf = computeUnifiedDiffSha256(lf);
    const hCrlf = computeUnifiedDiffSha256(crlf);
    const hNoNl = computeUnifiedDiffSha256(noTrailingNewline);
    expect(hCrlf).toBe(hLf);
    expect(hNoNl).toBe(hLf);

    // 1-byte difference in diff body MUST produce a different digest
    const hOneByte = computeUnifiedDiffSha256(lf.replace('+new', '+neX'));
    expect(hOneByte).not.toBe(hLf);
  });

  it('captures Git tree OID & unifiedDiffSha256 from a real local git repo and round-trips through DSSE', () => {
    const { repoDir, baseCommit, headCommit, headTree } = initTempGitRepo();
    const binding = captureGitBinding(repoDir, { baseRef: 'main' });

    expect(binding.schemaVersion).toBe(GIT_BINDING_SCHEMA_VERSION);
    expect(binding.treeDigestMode).toBe('git-tree-oid');
    expect(binding.gitTreeSha).toBe(headTree);
    expect(binding.headCommitSha).toBe(headCommit);
    expect(binding.baseCommitSha).toBe(baseCommit);
    expect(binding.baseRef).toBe('main');
    expect(binding.workingTreeDirty).toBe(false);
    expect(binding.unifiedDiffSha256).toMatch(/^[0-9a-f]{64}$/);

    const created = createAttestationBundle({
      irs: [ir],
      scorecard: makeScorecard(ir.id),
      signer: { privateKeyPem: keys.privateKeyPem },
      now: NOW,
      gitBinding: binding,
    });

    const verified = verifyAttestationBundle(created.files, {
      publicKeyPem: keys.publicKeyPem,
      requireGitBinding: true,
      expectedTreeSha: headTree,
      expectedDiffSha: binding.unifiedDiffSha256!,
      verifyGitRepoDir: repoDir,
      verifyGitBaseRef: 'main',
    });

    expect(verified.ok).toBe(true);
    expect(verified.exitCode).toBe(0);
    expect(verified.gitBinding).toEqual(binding);
  });

  it('fails closed (exit 5) on a 1-byte committed tree drift or 1-byte diff drift', () => {
    const { repoDir, headTree } = initTempGitRepo();
    const binding = captureGitBinding(repoDir, { baseRef: 'main' });

    const created = createAttestationBundle({
      irs: [ir],
      scorecard: makeScorecard(ir.id),
      signer: { privateKeyPem: keys.privateKeyPem },
      now: NOW,
      gitBinding: binding,
    });

    // 1-byte drift in expectedTreeSha (flip last hex char)
    const driftedTree = `${headTree.slice(0, -1)}${headTree.endsWith('0') ? '1' : '0'}`;
    const resTreeDrift = verifyAttestationBundle(created.files, {
      publicKeyPem: keys.publicKeyPem,
      expectedTreeSha: driftedTree,
    });
    expect(resTreeDrift.ok).toBe(false);
    expect(resTreeDrift.exitCode).toBe(ATTEST_FAILURE_EXIT_CODE);
    expect(resTreeDrift.checks.find((c) => c.name === 'git-tree-sha')?.ok).toBe(false);

    // 1-byte drift in expectedDiffSha
    const diffSha = binding.unifiedDiffSha256!;
    const driftedDiff = `${diffSha.slice(0, -1)}${diffSha.endsWith('a') ? 'b' : 'a'}`;
    const resDiffDrift = verifyAttestationBundle(created.files, {
      publicKeyPem: keys.publicKeyPem,
      expectedDiffSha: driftedDiff,
    });
    expect(resDiffDrift.ok).toBe(false);
    expect(resDiffDrift.exitCode).toBe(ATTEST_FAILURE_EXIT_CODE);
    expect(resDiffDrift.checks.find((c) => c.name === 'git-diff-sha256')?.ok).toBe(false);

    // 1-byte committed edit in live repo MUST fail --verify-git-repo
    writeFileSync(path.join(repoDir, 'agent.ts'), 'export const greet = () => "hello-hardeneD";\n', 'utf8');
    git(repoDir, ['add', 'agent.ts']);
    git(repoDir, ['commit', '-m', 'sneaky 1-byte drift']);

    const resRepoDrift = verifyAttestationBundle(created.files, {
      publicKeyPem: keys.publicKeyPem,
      verifyGitRepoDir: repoDir,
      verifyGitBaseRef: 'main',
    });
    expect(resRepoDrift.ok).toBe(false);
    expect(resRepoDrift.exitCode).toBe(ATTEST_FAILURE_EXIT_CODE);
    expect(resRepoDrift.checks.find((c) => c.name === 'git-tree-sha')?.ok).toBe(false);
    expect(resRepoDrift.checks.find((c) => c.name === 'git-diff-sha256')?.ok).toBe(false);
  });

  it('rejects dirty working trees unless allowDirty: true is explicitly passed, and verification fails closed on dirty bindings by default (A18)', () => {
    const { repoDir } = initTempGitRepo();
    writeFileSync(path.join(repoDir, 'agent.ts'), 'export const greet = () => "dirty";\n', 'utf8');

    expect(() => captureGitBinding(repoDir)).toThrow(/working tree is dirty/i);

    const allowed = captureGitBinding(repoDir, { allowDirty: true });
    expect(allowed.workingTreeDirty).toBe(true);
    expect(validateGitBinding(allowed)).toEqual([]);

    // A18: verifyGitBinding MUST fail closed on workingTreeDirty: true unless allowDirtyBinding: true
    const dirtyChecksDefault = verifyGitBinding(allowed, { requireGitBinding: true });
    expect(dirtyChecksDefault.find((c) => c.name === 'git-binding-clean')?.ok).toBe(false);

    const dirtyChecksNoFlags = verifyGitBinding(allowed, {});
    expect(dirtyChecksNoFlags.find((c) => c.name === 'git-binding-clean')?.ok).toBe(false);

    const dirtyChecksOptIn = verifyGitBinding(allowed, { requireGitBinding: true, allowDirtyBinding: true });
    expect(dirtyChecksOptIn.every((c) => c.ok)).toBe(true);

    // End-to-end DSSE bundle signed from dirty working tree fails closed (exit 5) on verifyAttestationBundle
    const dirtyBundle = createAttestationBundle({
      irs: [ir],
      scorecard: makeScorecard(ir.id),
      signer: { privateKeyPem: keys.privateKeyPem },
      now: NOW,
      gitBinding: allowed,
    });
    const verifyDefault = verifyAttestationBundle(dirtyBundle.files, {
      publicKeyPem: keys.publicKeyPem,
      requireGitBinding: true,
    });
    expect(verifyDefault.ok).toBe(false);
    expect(verifyDefault.exitCode).toBe(ATTEST_FAILURE_EXIT_CODE);
    expect(verifyDefault.checks.find((c) => c.name === 'git-binding-clean')?.ok).toBe(false);

    const verifyNoFlags = verifyAttestationBundle(dirtyBundle.files, { publicKeyPem: keys.publicKeyPem });
    expect(verifyNoFlags.ok).toBe(false);
    expect(verifyNoFlags.exitCode).toBe(ATTEST_FAILURE_EXIT_CODE);

    const verifyOptIn = verifyAttestationBundle(dirtyBundle.files, {
      publicKeyPem: keys.publicKeyPem,
      requireGitBinding: true,
      allowDirtyBinding: true,
    });
    expect(verifyOptIn.ok).toBe(true);
    expect(verifyOptIn.exitCode).toBe(0);
  });

  it('rejects forged, empty, short, uppercase, and all-zero SHAs and malicious refs', () => {
    const { repoDir } = initTempGitRepo();
    expect(() => captureGitBinding(repoDir, { baseRef: '--output=/tmp/pwn' })).toThrow(/invalid git ref/i);
    expect(() => captureGitBinding(repoDir, { baseRef: 'main..evil' })).toThrow(/invalid git ref/i);
    expect(() => captureGitBinding(repoDir, { baseRef: 'main@{0}' })).toThrow(/invalid git ref/i);
    expect(() => captureGitBinding(repoDir, { baseRef: 'main;rm -rf /' })).toThrow(/invalid git ref/i);

    const validBase: GitBindingEvidence = {
      schemaVersion: '1.0',
      treeDigestMode: 'git-tree-oid',
      gitTreeSha: 'a'.repeat(40),
      unifiedDiffSha256: 'b'.repeat(64),
      baseCommitSha: 'c'.repeat(40),
      headCommitSha: 'd'.repeat(40),
      baseRef: 'main',
      workingTreeDirty: false,
    };
    expect(validateGitBinding(validBase)).toEqual([]);
    expect(validateGitBinding({ ...validBase, gitTreeSha: '0'.repeat(40) }).length).toBeGreaterThan(0);
    expect(validateGitBinding({ ...validBase, gitTreeSha: 'deadbeef' }).length).toBeGreaterThan(0);
    expect(validateGitBinding({ ...validBase, gitTreeSha: 'A'.repeat(40) }).length).toBeGreaterThan(0);
    expect(validateGitBinding({ ...validBase, unifiedDiffSha256: '0'.repeat(64) }).length).toBeGreaterThan(0);
    expect(validateGitBinding({ ...validBase, unifiedDiffSha256: '' }).length).toBeGreaterThan(0);

    // generateInTotoScorecard fails closed on malformed gitBinding before signing
    expect(() =>
      generateInTotoScorecard({
        irId: ir.id,
        scorecard: makeScorecard(ir.id),
        gitBinding: { ...validBase, gitTreeSha: '0'.repeat(40) },
      }),
    ).toThrow(/invalid gitBinding/i);

    // Caller-supplied malformed / empty expected SHAs fail closed
    const emptyTreeChecks = verifyGitBinding(validBase, { expectedTreeSha: '' });
    expect(emptyTreeChecks.some((c) => c.name === 'git-tree-sha' && !c.ok)).toBe(true);

    const zeroDiffChecks = verifyGitBinding(validBase, { expectedDiffSha: '0'.repeat(64) });
    expect(zeroDiffChecks.some((c) => c.name === 'git-diff-sha256' && !c.ok)).toBe(true);
  });

  it('supports non-git deterministic SHA-256 tree digest only when allowNonGitFallback: true', () => {
    const dir = makeTmp('arx-nongit-');
    const outside = makeTmp('arx-outside-');
    writeFileSync(path.join(outside, 'secret.txt'), 'escape-attempt', 'utf8');
    mkdirSync(path.join(dir, 'src'), { recursive: true });
    mkdirSync(path.join(dir, 'node_modules', 'pkg'), { recursive: true });
    writeFileSync(path.join(dir, 'src', 'index.ts'), 'export const x = 1;\n', 'utf8');
    writeFileSync(path.join(dir, 'node_modules', 'pkg', 'ignored.js'), 'ignored', 'utf8');

    // Best-effort symlink escape test (Windows without symlink privilege skips creation cleanly)
    try {
      symlinkSync(path.join(outside, 'secret.txt'), path.join(dir, 'escape.txt'));
    } catch {
      // Symlink creation may require elevation on some Windows configs.
    }

    expect(() => captureGitBinding(dir)).toThrow(/not a Git repository/i);

    const d1 = computeDeterministicTreeDigest(dir);
    expect(d1).toMatch(/^[0-9a-f]{64}$/);
    const binding = captureGitBinding(dir, { allowNonGitFallback: true });
    expect(binding.treeDigestMode).toBe('deterministic-sha256-tree');
    expect(binding.gitTreeSha).toBe(d1);

    // Mutating ignored node_modules does NOT change tree digest
    writeFileSync(path.join(dir, 'node_modules', 'pkg', 'ignored.js'), 'changed', 'utf8');
    expect(computeDeterministicTreeDigest(dir)).toBe(d1);

    // 1-byte mutation in tracked file DOES change tree digest
    writeFileSync(path.join(dir, 'src', 'index.ts'), 'export const x = 2;\n', 'utf8');
    expect(computeDeterministicTreeDigest(dir)).not.toBe(d1);
  });

  it('preserves 100% backward compatibility with v1.2–v1.8 bundles lacking gitBinding', () => {
    const legacy = createAttestationBundle({
      irs: [ir],
      scorecard: makeScorecard(ir.id),
      signer: { privateKeyPem: keys.privateKeyPem },
      now: NOW,
    });

    // gitBinding key MUST be completely omitted from canonical JSON when not provided
    expect('gitBinding' in legacy.statement.predicate).toBe(false);
    expect(legacy.files['scorecard.intoto.json']).not.toContain('"gitBinding"');

    // Verifies cleanly without git-binding flags
    const okLegacy = verifyAttestationBundle(legacy.files, { publicKeyPem: keys.publicKeyPem });
    expect(okLegacy.ok).toBe(true);
    expect(okLegacy.exitCode).toBe(0);
    expect(okLegacy.gitBinding).toBeUndefined();

    // Fails closed (exit 5) when caller requests expectedTreeSha or requireGitBinding
    const failTree = verifyAttestationBundle(legacy.files, {
      publicKeyPem: keys.publicKeyPem,
      expectedTreeSha: 'a'.repeat(40),
    });
    expect(failTree.ok).toBe(false);
    expect(failTree.exitCode).toBe(ATTEST_FAILURE_EXIT_CODE);
    expect(failTree.checks.find((c) => c.name === 'git-binding-present')?.ok).toBe(false);

    const failRequired = verifyAttestationBundle(legacy.files, {
      publicKeyPem: keys.publicKeyPem,
      requireGitBinding: true,
    });
    expect(failRequired.ok).toBe(false);
    expect(failRequired.exitCode).toBe(ATTEST_FAILURE_EXIT_CODE);
  });

  it('classifies gvisor, kata, and firecracker as OS-isolated backends', () => {
    for (const backend of ['docker', 'container', 'microvm', 'userns', 'gvisor', 'kata', 'firecracker']) {
      expect(OS_ISOLATED_BACKENDS).toContain(backend);
      expect(isolationClassOf(backend)).toBe('os-isolated');
    }
    expect(isolationClassOf('isolated-home')).toBe('env-redirected-smoke');
    expect(isolationClassOf(undefined)).toBe('env-redirected-smoke');
  });
});
