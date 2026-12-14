import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EVIDENCE_DISCLAIMER } from '@arx-sec/ir';
import {
  assertSafeCampaignBranch,
  assertSafeGitRef,
  buildHardenedDockerArgs,
  CampaignConflictError,
  CampaignGitError,
  computePoolCacheKey,
  detectRepoLockfile,
  mergeDisjointBatchDiffs,
  planRemediationCampaign,
  PoolRuntimeUnavailableError,
  renderCampaignDsseBadge,
  runContainerizedRepoCheck,
  runIsolatedRepoCheck,
  runRemediationCampaign,
  VerificationContainerPool,
  type CampaignFinding,
  type ContainerSpawnFn,
  type PoolExecFn,
} from '../src/index.js';

const tempDirs: string[] = [];
function makeTmp(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function git(cwd: string, args: string[]): string {
  const res = spawnSync('git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], {
    cwd,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${res.stderr || res.stdout}`);
  }
  return (res.stdout ?? '').trim();
}

function initTempGitRepo(files: Record<string, string>): string {
  const dir = makeTmp('arx-camp-repo-');
  git(dir, ['init', '-b', 'main']);
  git(dir, ['config', 'user.name', 'ARX Test']);
  git(dir, ['config', 'user.email', 'arx-test@example.com']);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, ...rel.split('/'));
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, 'utf8');
  }
  git(dir, ['add', '-A']);
  git(dir, ['commit', '-m', 'Initial commit']);
  return dir;
}

function listWorktrees(repoRoot: string): string[] {
  const raw = git(repoRoot, ['worktree', 'list', '--porcelain']);
  return raw
    .split(/\r?\n/)
    .filter((l) => l.startsWith('worktree '))
    .map((l) => l.slice('worktree '.length).trim());
}

const poolsToDispose: VerificationContainerPool[] = [];
afterEach(() => {
  while (poolsToDispose.length > 0) poolsToDispose.pop()!.dispose();
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// E4.1: Parallel Worktree Campaign Runner
// ---------------------------------------------------------------------------

describe('assertSafeGitRef & assertSafeCampaignBranch', () => {
  it('accepts valid refs and campaign branches', () => {
    expect(assertSafeGitRef('HEAD')).toBe('HEAD');
    expect(assertSafeGitRef('main')).toBe('main');
    expect(assertSafeGitRef('release/v1.9.0')).toBe('release/v1.9.0');
    expect(assertSafeCampaignBranch('arx/remediate/team-a--pkg-a--01')).toBe('arx/remediate/team-a--pkg-a--01');
  });

  it.each([
    '',
    '--upload-pack=evil',
    '-b',
    'foo..bar',
    '../escape',
    'refs/heads/a.lock',
    'HEAD@{0}',
    'a//b',
    'branch with space',
    'bad\x00ref',
    'feat~1',
    'feat^2',
    'a:b',
    'a*b',
    'a?b',
    'a[0]',
    'a\\b',
    '/leading',
    'trailing/',
    'trailing.',
  ])('rejects unsafe git ref "%s"', (bad) => {
    expect(() => assertSafeGitRef(bad)).toThrow(CampaignGitError);
  });

  it.each(['main', 'master', 'HEAD', 'arx/fix/foo', 'feature/x', 'arx/remediate/..bad', 'arx/remediate/-flag'])(
    'rejects invalid campaign branch "%s"',
    (bad) => {
      expect(() => assertSafeCampaignBranch(bad)).toThrow(CampaignGitError);
    },
  );
});

describe('mergeDisjointBatchDiffs & renderCampaignDsseBadge', () => {
  it('rejects overlapping edits across batches with CampaignConflictError listing conflictFiles', () => {
    expect(() =>
      mergeDisjointBatchDiffs([
        { batchId: 'b1', plannedFiles: ['src/a.ts', 'src/shared.ts'], afterFiles: { 'src/shared.ts': 'v1\n' } },
        { batchId: 'b2', plannedFiles: ['src/b.ts', 'src/shared.ts'], afterFiles: { 'src/shared.ts': 'v2\n' } },
      ]),
    ).toThrow(CampaignConflictError);

    try {
      mergeDisjointBatchDiffs([
        { batchId: 'b1', plannedFiles: ['src/shared.ts'], afterFiles: { 'src/shared.ts': 'v1\n' } },
        { batchId: 'b2', plannedFiles: ['src/shared.ts'], afterFiles: { 'src/shared.ts': 'v2\n' } },
      ]);
    } catch (err) {
      expect(err).toBeInstanceOf(CampaignConflictError);
      expect((err as CampaignConflictError).conflictFiles).toEqual(['src/shared.ts']);
    }
  });

  it('rejects out-of-scope file edits and path traversal', () => {
    expect(() =>
      mergeDisjointBatchDiffs([
        { batchId: 'b1', plannedFiles: ['src/a.ts'], afterFiles: { 'src/other.ts': 'evil\n' } },
      ]),
    ).toThrow(CampaignConflictError);

    expect(() =>
      mergeDisjointBatchDiffs([
        { batchId: 'b1', plannedFiles: ['src/a.ts'], afterFiles: { '../escape.ts': 'evil\n' } },
      ]),
    ).toThrow(CampaignConflictError);
  });

  it('renders DSSE badge with proof/envelope SHA-256, HITL locks, and EVIDENCE_DISCLAIMER (zero warranty wording)', () => {
    const badge = renderCampaignDsseBadge({
      batchId: 'team-a--mod-a--01',
      owner: '@org/team-a',
      branchName: 'arx/remediate/team-a--mod-a--01',
      baseCommitSha: 'a'.repeat(40),
      filesChanged: ['mod-a/index.ts'],
      proofDigestSha256: 'b'.repeat(64),
      envelopeSha256: 'c'.repeat(64),
    });
    expect(badge).toContain('team-a--mod-a--01');
    expect(badge).toContain('b'.repeat(64));
    expect(badge).toContain('c'.repeat(64));
    expect(badge).toContain('autoMergeAllowed: false');
    expect(badge).toContain('requiresHumanApproval: true');
    expect(badge).toContain('draft: true');
    expect(badge).toContain(EVIDENCE_DISCLAIMER);
    expect(badge.toLowerCase()).not.toMatch(/guaranteed compliant|legally certified|soc 2 certified/);
  });
});

describe('runRemediationCampaign (real local git worktrees)', () => {
  it('runs parallel git worktree batches, executes single Gate-2 integration check, and leaves 0 leaked worktrees', async () => {
    const repoRoot = initTempGitRepo({
      '.github/CODEOWNERS': 'pkg-a/ @org/team-a\npkg-b/ @org/team-b\npkg-c/ @org/team-c\n',
      'pkg-a/a.ts': 'export const a = 1;\n',
      'pkg-b/b.ts': 'export const b = 2;\n',
      'pkg-c/c.ts': 'export const c = 3;\n',
    });

    const findings: CampaignFinding[] = [
      { ruleId: 'WF-HARDCODED-SECRET', path: 'pkg-a/a.ts', severity: 'high', startLine: 1 },
      { ruleId: 'WF-HARDCODED-SECRET', path: 'pkg-b/b.ts', severity: 'high', startLine: 1 },
      { ruleId: 'WF-HARDCODED-SECRET', path: 'pkg-c/c.ts', severity: 'high', startLine: 1 },
    ];
    const plan = planRemediationCampaign(findings, {
      codeownersText: readFileSync(path.join(repoRoot, '.github/CODEOWNERS'), 'utf8'),
    });
    expect(plan.batches).toHaveLength(3);

    const seenWorktrees: string[] = [];
    let integrationCalls = 0;
    let integrationFiles: string[] = [];

    const res = await runRemediationCampaign({
      repoRoot,
      plan,
      maxConcurrency: 3,
      dryRun: true,
      async executeBatch({ batch, worktreeDir }) {
        expect(existsSync(worktreeDir)).toBe(true);
        expect(path.resolve(worktreeDir)).not.toBe(path.resolve(repoRoot));
        seenWorktrees.push(worktreeDir);
        const rel = batch.files[0]!;
        const orig = readFileSync(path.join(worktreeDir, ...rel.split('/')), 'utf8');
        return {
          verdict: 'VERIFIED',
          afterFiles: { [rel]: `${orig}// hardened by ${batch.batchId}\n` },
          proofDigestSha256: '1'.repeat(64),
          envelopeSha256: '2'.repeat(64),
        };
      },
      async integrationCheck({ mergedAfterFiles }) {
        integrationCalls++;
        integrationFiles = Object.keys(mergedAfterFiles).sort();
        return { ok: true, regressions: 0, exitCode: 0, isolationBackend: 'host-isolated' };
      },
    });

    expect(res.verdict).toBe('VERIFIED');
    expect(res.exitCode).toBe(0);
    expect(res.dryRun).toBe(true);
    expect(res.applied).toBe(false);
    expect(res.concurrency).toBe(3);
    expect(res.autoMergeAllowed).toBe(false);
    expect(res.requiresHumanApproval).toBe(true);
    expect(res.draft).toBe(true);
    expect(res.mergedFiles).toEqual(['pkg-a/a.ts', 'pkg-b/b.ts', 'pkg-c/c.ts']);
    expect(integrationCalls).toBe(1);
    expect(integrationFiles).toEqual(['pkg-a/a.ts', 'pkg-b/b.ts', 'pkg-c/c.ts']);

    // Dry-run never mutates repoRoot!
    expect(readFileSync(path.join(repoRoot, 'pkg-a/a.ts'), 'utf8')).toBe('export const a = 1;\n');

    // Every worktree dir is cleaned up and git worktree list has ONLY the main repo!
    for (const wt of seenWorktrees) expect(existsSync(wt)).toBe(false);
    expect(listWorktrees(repoRoot)).toHaveLength(1);

    // Every verified batch carries a DSSE badge and HITL locks
    for (const b of res.batches) {
      expect(b.autoMergeAllowed).toBe(false);
      expect(b.requiresHumanApproval).toBe(true);
      expect(b.draft).toBe(true);
      expect(b.prBodyBadge).toContain(EVIDENCE_DISCLAIMER);
    }
  });

  it('guarantees 0 leaked git worktrees when a batch throws mid-execution', async () => {
    const repoRoot = initTempGitRepo({
      'mod-a/a.ts': 'export const a = 1;\n',
      'mod-b/b.ts': 'export const b = 2;\n',
    });
    const plan = planRemediationCampaign([
      { ruleId: 'WF-TEST', path: 'mod-a/a.ts', severity: 'high' },
      { ruleId: 'WF-TEST', path: 'mod-b/b.ts', severity: 'high' },
    ]);
    expect(plan.batches).toHaveLength(2);

    const seenWorktrees: string[] = [];
    const res = await runRemediationCampaign({
      repoRoot,
      plan,
      maxConcurrency: 2,
      dryRun: true,
      async executeBatch({ batch, worktreeDir }) {
        seenWorktrees.push(worktreeDir);
        if (batch.module === 'mod-b') {
          throw new Error('simulated mid-batch crash');
        }
        return { verdict: 'VERIFIED', afterFiles: { [batch.files[0]!]: 'export const a = 42;\n' } };
      },
    });

    expect(res.verdict).toBe('REJECTED');
    expect(res.exitCode).toBe(5);
    expect(res.rejectionReasons.some((r) => r.includes('simulated mid-batch crash'))).toBe(true);
    for (const wt of seenWorktrees) expect(existsSync(wt)).toBe(false);
    expect(listWorktrees(repoRoot)).toHaveLength(1);
  });

  it('fails closed on anti-TOCTOU drift when repoRoot changes during campaign execution', async () => {
    const repoRoot = initTempGitRepo({
      'src/app.ts': 'export const v = 1;\n',
    });
    const plan = planRemediationCampaign([{ ruleId: 'WF-TEST', path: 'src/app.ts', severity: 'high' }]);

    const res = await runRemediationCampaign({
      repoRoot,
      plan,
      dryRun: false,
      apply: true,
      async executeBatch({ batch }) {
        // Simulate concurrent mutation on repoRoot while worker runs in isolated worktree
        writeFileSync(path.join(repoRoot, 'src/app.ts'), 'export const v = 999;\n', 'utf8');
        return { verdict: 'VERIFIED', afterFiles: { [batch.files[0]!]: 'export const v = 2;\n' } };
      },
    });

    expect(res.verdict).toBe('REJECTED');
    expect(res.exitCode).toBe(5);
    expect(res.applied).toBe(false);
    expect(res.driftedFiles).toEqual(['src/app.ts']);
    expect(res.rejectionReasons.some((r) => r.includes('TOCTOU'))).toBe(true);
    // Must not overwrite the concurrent edit on repoRoot
    expect(readFileSync(path.join(repoRoot, 'src/app.ts'), 'utf8')).toBe('export const v = 999;\n');
    expect(listWorktrees(repoRoot)).toHaveLength(1);
  });

  it('fails closed on overlapping/unplanned batch edits with conflictFiles', async () => {
    const repoRoot = initTempGitRepo({
      'mod-a/a.ts': 'export const a = 1;\n',
      'mod-b/b.ts': 'export const b = 2;\n',
    });
    const plan = planRemediationCampaign([
      { ruleId: 'WF-TEST', path: 'mod-a/a.ts', severity: 'high' },
      { ruleId: 'WF-TEST', path: 'mod-b/b.ts', severity: 'high' },
    ]);

    const res = await runRemediationCampaign({
      repoRoot,
      plan,
      dryRun: true,
      async executeBatch({ batch }) {
        // Batch for mod-b maliciously attempts to edit mod-a/a.ts
        if (batch.module === 'mod-b') {
          return { verdict: 'VERIFIED', afterFiles: { 'mod-a/a.ts': 'hijacked\n' } };
        }
        return { verdict: 'VERIFIED', afterFiles: { 'mod-a/a.ts': 'safe\n' } };
      },
    });

    expect(res.verdict).toBe('REJECTED');
    expect(res.exitCode).toBe(5);
    expect(res.conflictFiles).toEqual(['mod-a/a.ts']);
    expect(listWorktrees(repoRoot)).toHaveLength(1);
  });

  it('rejects unsafe baseRef injection before touching Git', async () => {
    const repoRoot = initTempGitRepo({ 'src/a.ts': 'export const a = 1;\n' });
    const plan = planRemediationCampaign([{ ruleId: 'WF-TEST', path: 'src/a.ts', severity: 'high' }]);

    await expect(
      runRemediationCampaign({
        repoRoot,
        plan,
        baseRef: '--upload-pack=evil',
        executeBatch: async () => ({ verdict: 'VERIFIED', afterFiles: {} }),
      }),
    ).rejects.toThrow(CampaignGitError);
  });
});

// ---------------------------------------------------------------------------
// E4.2b: Pre-Warmed Verification Container Pool + container-runner integration
// ---------------------------------------------------------------------------

describe('computePoolCacheKey & detectRepoLockfile', () => {
  it('produces collision-resistant NUL-delimited SHA-256 keys across lockfiles, runtimes, and images', () => {
    const k1 = computePoolCacheKey(Buffer.from('lock-a'), 'docker', 'node:24-alpine');
    const k2 = computePoolCacheKey(Buffer.from('lock-b'), 'docker', 'node:24-alpine');
    const k3 = computePoolCacheKey(Buffer.from('lock-a'), 'gvisor', 'node:24-alpine');
    const k4 = computePoolCacheKey(Buffer.from('lock-a'), 'docker', 'python:3.12-slim');
    expect(new Set([k1, k2, k3, k4]).size).toBe(4);
    expect(k1).toMatch(/^[a-f0-9]{64}$/);
    expect(k1).toBe(computePoolCacheKey(Buffer.from('lock-a'), 'docker', 'node:24-alpine'));

    // Rejects NUL bytes in runtime or baseImage
    expect(() => computePoolCacheKey(Buffer.from('x'), 'docker\0' as 'docker', 'node:24-alpine')).toThrow();
    expect(() => computePoolCacheKey(Buffer.from('x'), 'docker', 'node:24\0-alpine')).toThrow();
  });

  it('detects lockfiles in deterministic order', () => {
    const dir = makeTmp('arx-lock-');
    expect(detectRepoLockfile(dir)).toBeNull();
    writeFileSync(path.join(dir, 'go.mod'), 'module example.com/test\n');
    expect(detectRepoLockfile(dir)?.kind).toBe('go.mod');
    writeFileSync(path.join(dir, 'package-lock.json'), '{"lockfileVersion":3}\n');
    expect(detectRepoLockfile(dir)?.kind).toBe('package-lock.json');
  });
});

describe('VerificationContainerPool', () => {
  function makeMockExec(opts: { runtimes?: Record<string, unknown> } = {}) {
    let seq = 0;
    const calls: Array<{ bin: string; args: string[] }> = [];
    const removed: string[] = [];
    const execFn: PoolExecFn = (bin, args, execOpts) => {
      expect(execOpts.shell).toBe(false);
      expect(execOpts.windowsHide).toBe(true);
      calls.push({ bin, args: [...args] });
      if (args[0] === 'info' && args[2] === '{{.ServerVersion}}') {
        return { status: 0, stdout: '27.3.1\n', stderr: '' };
      }
      if (args[0] === 'info' && args[2] === '{{json .Runtimes}}') {
        return { status: 0, stdout: JSON.stringify(opts.runtimes ?? { runc: {} }), stderr: '' };
      }
      if (args[0] === 'run' && args[1] === '-d') {
        return { status: 0, stdout: `ctr-${++seq}\n`, stderr: '' };
      }
      if (args[0] === 'rm' && args[1] === '-f') {
        removed.push(args[2]!);
        return { status: 0, stdout: `${args[2]}\n`, stderr: '' };
      }
      return { status: 0, stdout: '', stderr: '' };
    };
    return { execFn, calls, removed };
  }

  it('reuses warm standby container on cache hit with hardened flags and destroys tainted leases immediately', () => {
    const { execFn, calls, removed } = makeMockExec({ runtimes: { runc: {}, runsc: {} } });
    const pool = new VerificationContainerPool({ maxSize: 2, ttlMs: 60_000, execFn });
    poolsToDispose.push(pool);

    const spec = { lockfileBytes: Buffer.from('v1'), runtimeProfile: 'gvisor' as const, baseImage: 'node:24-alpine' };
    const l1 = pool.acquire(spec);
    expect(l1.hit).toBe(false);
    expect(l1.containerId).toBe('ctr-1');
    expect(l1.ociRuntime).toBe('runsc');

    // Verify hardened flags on docker run -d
    const runCall = calls.find((c) => c.args[0] === 'run')!;
    expect(runCall.args).toEqual(
      expect.arrayContaining([
        '--network=none',
        '--read-only',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges:true',
        '--user=10001:10001',
        '--runtime=runsc',
      ]),
    );

    // Clean release returns container to idle pool -> next acquire is a warm hit!
    pool.release(l1);
    const l2 = pool.acquire(spec);
    expect(l2.hit).toBe(true);
    expect(l2.containerId).toBe('ctr-1');
    expect(l2.uses).toBe(2);

    // Tainted release immediately destroys via docker rm -f -> next acquire is a miss with ctr-2
    pool.release(l2, { tainted: true });
    expect(removed).toEqual(['ctr-1']);
    expect(pool.stats().taintedDestroyed).toBe(1);

    const l3 = pool.acquire(spec);
    expect(l3.hit).toBe(false);
    expect(l3.containerId).toBe('ctr-2');

    // dispose() cleans up active & idle containers idempotently
    pool.dispose();
    pool.dispose();
    expect(removed).toEqual(['ctr-1', 'ctr-2']);
    expect(pool.stats()).toMatchObject({ idle: 0, active: 0, disposed: true });
  });

  it('evicts idle containers after TTL via injectable nowFn', () => {
    let now = 1_000_000;
    const { execFn, removed } = makeMockExec();
    const pool = new VerificationContainerPool({ maxSize: 2, ttlMs: 5_000, execFn, nowFn: () => now });
    poolsToDispose.push(pool);

    const spec = { lockfileBytes: Buffer.from('lock'), runtimeProfile: 'docker' as const, baseImage: 'node:24-alpine' };
    const l1 = pool.acquire(spec);
    pool.release(l1);
    expect(pool.stats().idle).toBe(1);

    // Advance clock past TTL -> evicts ctr-1 and spawns fresh ctr-2
    now += 6_000;
    const l2 = pool.acquire(spec);
    expect(removed).toContain('ctr-1');
    expect(l2.hit).toBe(false);
    expect(l2.containerId).toBe('ctr-2');
    expect(pool.stats().evictions).toBe(1);
  });

  it('fails closed with PoolRuntimeUnavailableError (exit 125) when gVisor is absent', () => {
    const { execFn } = makeMockExec({ runtimes: { runc: {} } });
    const pool = new VerificationContainerPool({ execFn });
    poolsToDispose.push(pool);

    expect(() =>
      pool.acquire({ lockfileBytes: Buffer.from('x'), runtimeProfile: 'gvisor', baseImage: 'node:24-alpine' }),
    ).toThrow(PoolRuntimeUnavailableError);

    try {
      pool.acquire({ lockfileBytes: Buffer.from('x'), runtimeProfile: 'gvisor', baseImage: 'node:24-alpine' });
    } catch (err) {
      expect((err as PoolRuntimeUnavailableError).exitCode).toBe(125);
      expect((err as PoolRuntimeUnavailableError).reason).toBe('runtime-unavailable');
    }
  });
});

describe('runContainerizedRepoCheck runtimeProfile & pool integration', () => {
  it('fails closed exit 125 when requested runtimeProfile (gvisor) is unavailable', () => {
    let runInvoked = false;
    const spawnImpl: ContainerSpawnFn = (_bin, args) => {
      if (args[0] === 'info') return { status: 0, stdout: JSON.stringify({ runc: {} }), stderr: '' };
      runInvoked = true;
      return { status: 0, stdout: '', stderr: '' };
    };

    const res = runContainerizedRepoCheck({
      workDir: path.resolve('tmp-ws'),
      command: ['npm', 'test'],
      runtimeProfile: 'gvisor',
      spawnImpl,
    });
    expect(res).toMatchObject({ ok: false, regressions: 1, exitCode: 125, isolationBackend: 'container' });
    expect(res.detail).toContain('runtime-unavailable');
    expect(runInvoked).toBe(false);
  });

  it('executes via pre-warmed pool and taints container on non-zero exit', () => {
    const removed: string[] = [];
    const poolExec: PoolExecFn = (_bin, args) => {
      if (args[0] === 'info') return { status: 0, stdout: '27.3.1', stderr: '' };
      if (args[0] === 'run') return { status: 0, stdout: 'pool-ctr-1\n', stderr: '' };
      if (args[0] === 'rm') {
        removed.push(args[2]!);
        return { status: 0, stdout: '', stderr: '' };
      }
      return { status: 0, stdout: '', stderr: '' };
    };
    const pool = new VerificationContainerPool({ execFn: poolExec });
    poolsToDispose.push(pool);

    let failNext = false;
    const spawnImpl: ContainerSpawnFn = (_bin, args) => {
      expect(args[0]).toBe('exec');
      return failNext ? { status: 1, stdout: '', stderr: 'test failed' } : { status: 0, stdout: 'ok', stderr: '' };
    };

    const r1 = runContainerizedRepoCheck({
      workDir: path.resolve('tmp-ws'),
      command: ['npm', 'test'],
      pool,
      lockfileBytes: Buffer.from('lock'),
      spawnImpl,
    });
    expect(r1.ok).toBe(true);
    expect(pool.stats().idle).toBe(1);

    failNext = true;
    const r2 = runContainerizedRepoCheck({
      workDir: path.resolve('tmp-ws'),
      command: ['npm', 'test'],
      pool,
      lockfileBytes: Buffer.from('lock'),
      spawnImpl,
    });
    expect(r2.ok).toBe(false);
    expect(pool.stats().hits).toBe(1);
    expect(pool.stats().taintedDestroyed).toBe(1);
    expect(removed).toEqual(['pool-ctr-1']);
  });
});

// ---------------------------------------------------------------------------
// Phase 3 Red-Team Regression Tests (A1, A14, A15)
// ---------------------------------------------------------------------------

describe('Phase 3 red-team regressions (A1, A14, A15)', () => {
  it('A1: runIsolatedRepoCheck never downgrades to host-isolated when containerRuntime or runtimeProfile is requested', () => {
    const repoRoot = initTempGitRepo({ 'src/a.ts': 'export const a = 1;\n' });
    const marker = path.join(makeTmp('arx-a1-marker-'), 'pwned.txt');
    const markerCmd = ['node', '-e', `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'ran-on-host')`];

    // 1) isolationMode: 'auto' + containerRuntime: 'runsc' with Docker unavailable -> fail closed exit 125
    const dockerDown: ContainerSpawnFn = () => ({ status: 1, stdout: '', stderr: 'daemon down', error: new Error('daemon down') });
    const r1 = runIsolatedRepoCheck({
      repoRoot,
      afterFiles: {},
      command: markerCmd,
      isolationMode: 'auto',
      containerRuntime: 'runsc',
      spawnImpl: dockerDown,
    });
    expect(r1).toMatchObject({ ok: false, regressions: 1, exitCode: 125, isolationBackend: 'container' });
    expect(r1.detail).toContain('runtime-unavailable');
    expect(existsSync(marker)).toBe(false);

    // 2) isolationMode: 'auto' + containerRuntime: 'runsc' with Docker up but ONLY runc registered -> fail closed exit 125
    let dockerRunCalled = false;
    const onlyRunc: ContainerSpawnFn = (_bin, args) => {
      if (args[0] === 'info' && args[2] === '{{.ServerVersion}}') return { status: 0, stdout: '27.3.1\n', stderr: '' };
      if (args[0] === 'info' && args[2] === '{{json .Runtimes}}') return { status: 0, stdout: JSON.stringify({ runc: {} }), stderr: '' };
      dockerRunCalled = true;
      return { status: 0, stdout: '', stderr: '' };
    };
    const r2 = runIsolatedRepoCheck({
      repoRoot,
      afterFiles: {},
      command: markerCmd,
      isolationMode: 'auto',
      containerRuntime: 'runsc',
      spawnImpl: onlyRunc,
    });
    expect(r2).toMatchObject({ ok: false, regressions: 1, exitCode: 125, isolationBackend: 'container' });
    expect(r2.detail).toContain('runtime-unavailable');
    expect(dockerRunCalled).toBe(false);
    expect(existsSync(marker)).toBe(false);

    // 3) isolationMode: 'host-isolated' + runtimeProfile: 'gvisor' -> fail closed exit 125
    const r3 = runIsolatedRepoCheck({
      repoRoot,
      afterFiles: {},
      command: markerCmd,
      isolationMode: 'host-isolated',
      runtimeProfile: 'gvisor',
    });
    expect(r3).toMatchObject({ ok: false, regressions: 1, exitCode: 125, isolationBackend: 'container' });
    expect(existsSync(marker)).toBe(false);

    // 4) omitted isolationMode + runtimeProfile: 'firecracker' -> defaults to container, fails closed exit 125
    const r4 = runIsolatedRepoCheck({
      repoRoot,
      afterFiles: {},
      command: markerCmd,
      runtimeProfile: 'firecracker',
      spawnImpl: dockerDown,
    });
    expect(r4).toMatchObject({ ok: false, regressions: 1, exitCode: 125, isolationBackend: 'container' });
    expect(r4.detail).toContain('runtime-unavailable');
    expect(existsSync(marker)).toBe(false);
  });

  it('A1: runRemediationCampaign forwards runtimeProfile to Gate-2 integration check and fails closed', async () => {
    const repoRoot = initTempGitRepo({ 'src/a.ts': 'export const a = 1;\n' });
    const marker = path.join(makeTmp('arx-a1-camp-'), 'pwned.txt');
    const plan = planRemediationCampaign([{ ruleId: 'WF-TEST', path: 'src/a.ts', severity: 'high' }]);

    const res = await runRemediationCampaign({
      repoRoot,
      plan,
      dryRun: true,
      runtimeProfile: 'firecracker',
      checkCommand: ['node', '-e', `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'ran-on-host')`],
      executeBatch: async () => ({ verdict: 'VERIFIED', afterFiles: { 'src/a.ts': 'export const a = 2;\n' } }),
    });
    expect(res.verdict).toBe('REJECTED');
    expect(res.exitCode).toBe(5);
    expect(res.integrationCheck?.exitCode).toBe(125);
    expect(existsSync(marker)).toBe(false);
  });

  it('A14: buildHardenedDockerArgs rejects tmpfsSizeMb injection and out-of-bounds values', () => {
    const badValues: unknown[] = ['64m,exec,suid', '64;id', NaN, Infinity, 0, 7, 2049, 64.5, -10];
    for (const tmpfsSizeMb of badValues) {
      expect(() =>
        buildHardenedDockerArgs({
          workDir: path.resolve('tmp-ws'),
          command: ['npm', 'test'],
          tmpfsSizeMb: tmpfsSizeMb as number,
        }),
      ).toThrow(/tmpfsSizeMb/);
    }
  });

  it('A15: rejects NaN/non-finite/out-of-range sweepIntervalMs in VerificationContainerPool and maxConcurrency in runRemediationCampaign', async () => {
    for (const bad of [NaN, Infinity, -Infinity, 0, 50, -1]) {
      expect(() => new VerificationContainerPool({ sweepIntervalMs: bad })).toThrow(/sweepIntervalMs/);
    }

    const repoRoot = initTempGitRepo({ 'src/a.ts': 'export const a = 1;\n' });
    const plan = planRemediationCampaign([{ ruleId: 'WF-TEST', path: 'src/a.ts', severity: 'high' }]);
    for (const bad of [NaN, Infinity, -Infinity, 0, -2]) {
      await expect(
        runRemediationCampaign({
          repoRoot,
          plan,
          maxConcurrency: bad,
          executeBatch: async () => ({ verdict: 'VERIFIED', afterFiles: {} }),
        }),
      ).rejects.toThrow(/maxConcurrency/);
    }
  });
});
