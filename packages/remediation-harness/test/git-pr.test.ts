import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { generateSigningKeyPair, type SigningKeyPair } from '@arx-sec/attest';
import {
  DriftBeforeApplyError,
  parseGitHubRemote,
  publishVerifiedPr,
  runRemediationHarness,
  UnverifiedPatchError,
  type FetchLike,
  type ProposerDriver,
  type RemediationHarnessResult,
} from '../src/index.js';
import { CRED_BLOCK, makeAwsFixture, makeScorecard, NOW, SAFE_BLOCK, signedRegistry, snapshotTree } from './helpers.js';

const registry = signedRegistry();
let keys: SigningKeyPair;

const SCOPE = { allowedFiles: ['SKILL.md'], maxLinesChanged: 20, allowNewDependencies: false, allowNewUrls: false };

beforeAll(() => {
  keys = generateSigningKeyPair('ed25519');
});

/** Shell-free git helper shared by the tests (real local repos only, never network). */
function git(dir: string, ...args: string[]): string {
  try {
    return execFileSync('git', args, { cwd: dir, shell: false, encoding: 'utf8' }).trim();
  } catch (e) {
    const stderr = (e as { stderr?: unknown })?.stderr;
    throw new Error(`git ${args.join(' ')} failed: ${stderr ? String(stderr) : (e as Error).message}`);
  }
}

function greenProposer(): ProposerDriver {
  return {
    identity: { role: 'proposer', modelId: 'claude-opus-5-5', vendor: 'anthropic' },
    async propose(ctx) {
      const r = ctx.tools.read_file_span({ path: 'SKILL.md', startLine: 1, endLine: 200 });
      if (!r.ok) throw new Error(r.error);
      const fixed = r.value.text.replace(CRED_BLOCK, SAFE_BLOCK);
      const op = ctx.tools.propose_patch_op({ filePath: 'SKILL.md', replacementText: fixed, declaredScope: SCOPE, rationale: 'remediate credential path' });
      if (!op.ok) throw new Error(op.error);
      return { declaredScope: SCOPE, declaredNewCommands: [] };
    },
  };
}

function awsInput(dir: string): Parameters<typeof runRemediationHarness>[0] {
  return {
    skillDir: dir,
    controlLookup: registry,
    proposer: greenProposer(),
    signer: { privateKeyPem: keys.privateKeyPem },
    scorecard: (afterIr) => makeScorecard(afterIr.id),
    now: NOW,
  };
}

async function verifiedResult(dir: string): Promise<RemediationHarnessResult> {
  return runRemediationHarness(awsInput(dir));
}

/** Disable background git maintenance/gc so snapshotTree never races transient `.git` lock files. */
function disableBackgroundGit(dir: string): void {
  git(dir, 'config', 'maintenance.auto', 'false');
  git(dir, 'config', 'gc.auto', '0');
}

/** git init + commit the fixture's current (before) files in place, on `main`. */
function initRepo(dir: string): void {
  git(dir, 'init', '-b', 'main');
  disableBackgroundGit(dir);
  git(dir, 'config', 'user.name', 'test');
  git(dir, 'config', 'user.email', 'test@example.com');
  git(dir, 'config', 'core.autocrlf', 'false');
  git(dir, 'add', '-A');
  git(dir, 'commit', '-m', 'initial');
}

/** Bare remote + clone seeded with the fixture files, plus an unrelated untracked file in the clone. */
function makeRemote(fixture: string): { base: string; bare: string; clone: string } {
  const base = mkdtempSync(path.join(tmpdir(), 'arx-pr-'));
  const bare = path.join(base, 'bare.git');
  git(base, 'init', '--bare', '-b', 'main', bare);
  disableBackgroundGit(bare);

  const seed = path.join(base, 'seed');
  cpSync(fixture, seed, { recursive: true });
  git(seed, 'init', '-b', 'main');
  disableBackgroundGit(seed);
  git(seed, 'config', 'user.name', 'test');
  git(seed, 'config', 'user.email', 'test@example.com');
  git(seed, 'config', 'core.autocrlf', 'false');
  git(seed, 'add', '-A');
  git(seed, 'commit', '-m', 'initial');
  git(seed, 'remote', 'add', 'origin', bare);
  git(seed, 'push', '-u', 'origin', 'main');

  const clone = path.join(base, 'clone');
  git(base, '-c', 'core.autocrlf=false', 'clone', bare, clone);
  disableBackgroundGit(clone);
  writeFileSync(path.join(clone, 'UNRELATED_SECRET.txt'), 'do not commit me\n');
  return { base, bare, clone };
}

describe('parseGitHubRemote', () => {
  it('parses HTTPS, SSH, scp-like and .git forms, and rejects non-GitHub remotes', () => {
    expect(parseGitHubRemote('https://github.com/owner/repo')).toEqual({ owner: 'owner', repo: 'repo' });
    expect(parseGitHubRemote('https://github.com/owner/repo.git')).toEqual({ owner: 'owner', repo: 'repo' });
    expect(parseGitHubRemote('https://github.com/owner/repo/')).toEqual({ owner: 'owner', repo: 'repo' });
    expect(parseGitHubRemote('git@github.com:owner/repo')).toEqual({ owner: 'owner', repo: 'repo' });
    expect(parseGitHubRemote('git@github.com:owner/repo.git')).toEqual({ owner: 'owner', repo: 'repo' });
    expect(parseGitHubRemote('ssh://git@github.com/owner/repo.git')).toEqual({ owner: 'owner', repo: 'repo' });

    expect(parseGitHubRemote('https://gitlab.com/owner/repo')).toBeNull();
    expect(parseGitHubRemote('https://github.com/owner')).toBeNull();
    expect(parseGitHubRemote('https://github.com/owner/repo/extra')).toBeNull();
    expect(parseGitHubRemote('not a url')).toBeNull();
  });
});

describe('snapshotTree', () => {
  it('ignores transient .git/**/*.lock files while still detecting real file and git changes', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'arx-snapshot-'));
    mkdirSync(path.join(dir, '.git', 'objects'), { recursive: true });
    mkdirSync(path.join(dir, '.git', 'refs', 'heads'), { recursive: true });
    writeFileSync(path.join(dir, 'SKILL.md'), 'one\n');
    writeFileSync(path.join(dir, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(path.join(dir, '.git', 'objects', 'maintenance.lock'), 'lock\n');
    writeFileSync(path.join(dir, '.git', 'refs', 'heads', 'main.lock'), 'lock\n');

    const before = snapshotTree(dir);
    expect(Object.keys(before).some((k) => /\.lock$/.test(k))).toBe(false);
    expect(before['SKILL.md']).toBeDefined();
    expect(before['.git/HEAD']).toBeDefined();

    // Lock files appearing, changing, or disappearing do not affect the snapshot.
    writeFileSync(path.join(dir, '.git', 'objects', 'maintenance.lock'), 'changed-lock\n');
    expect(snapshotTree(dir)).toEqual(before);
    writeFileSync(path.join(dir, '.git', 'objects', 'other.lock'), 'lock\n');
    expect(snapshotTree(dir)).toEqual(before);

    // Real working-tree and .git changes are still detected.
    writeFileSync(path.join(dir, 'SKILL.md'), 'two\n');
    expect(snapshotTree(dir)).not.toEqual(before);
    writeFileSync(path.join(dir, 'SKILL.md'), 'one\n');
    writeFileSync(path.join(dir, '.git', 'HEAD'), 'ref: refs/heads/other\n');
    expect(snapshotTree(dir)).not.toEqual(before);
  });
});

describe('publishVerifiedPr: fail-closed gates', () => {
  it('refuses an unverified result before any git write or file touch', async () => {
    const dir = makeAwsFixture();
    // No signer → Gate 4 cannot attest → REJECTED.
    const res = await runRemediationHarness({ skillDir: dir, controlLookup: registry, proposer: greenProposer(), now: NOW });
    expect(res.verdict).toBe('REJECTED');

    const before = snapshotTree(dir);
    await expect(publishVerifiedPr({ result: res, repoRoot: dir, owner: 'acme', repo: 'arx-test' })).rejects.toThrow(UnverifiedPatchError);
    expect(snapshotTree(dir)).toEqual(before);
  });

  it('refuses TOCTOU drift before creating any branch', async () => {
    const dir = makeAwsFixture();
    const res = await verifiedResult(dir);
    initRepo(dir); // becomes a git repo so we can observe branches
    writeFileSync(path.join(dir, 'SKILL.md'), 'concurrent mutation\n');

    await expect(publishVerifiedPr({ result: res, repoRoot: dir, owner: 'acme', repo: 'arx-test' })).rejects.toThrow(DriftBeforeApplyError);
    expect(git(dir, 'for-each-ref', '--format=%(refname:short)', 'refs/heads').split('\n').filter(Boolean)).toEqual(['main']);
  });

  it('dryRun validates everything and leaves the git tree + branches untouched', async () => {
    const dir = makeAwsFixture();
    const res = await verifiedResult(dir);
    initRepo(dir);

    const before = snapshotTree(dir);
    const branchesBefore = git(dir, 'branch', '--list');
    const out = await publishVerifiedPr({ result: res, repoRoot: dir, owner: 'acme', repo: 'arx-test', dryRun: true });

    expect(out.dryRun).toBe(true);
    expect(out.branchName).toMatch(/^arx\/remediate-aws-report-[0-9a-f]{12}$/);
    expect(out.appliedFiles).toEqual(['SKILL.md']);
    expect(out.autoMergeAllowed).toBe(false);
    expect(out.requiresHumanApproval).toBe(true);
    expect(out.commitSha).toBeNull();
    expect(out.prUrl).toBeNull();
    expect(out.prNumber).toBeNull();
    expect(out.payload.autoMergeAllowed).toBe(false);
    expect(out.payload.requiresHumanApproval).toBe(true);

    expect(snapshotTree(dir)).toEqual(before);
    expect(git(dir, 'branch', '--list')).toBe(branchesBefore);
  });
});

describe('publishVerifiedPr: end-to-end local bare + clone', () => {
  it('pushes an arx/remediate-* branch with ONLY the verified files and opens a draft PR', async () => {
    const fixture = makeAwsFixture();
    const res = await verifiedResult(fixture);
    expect(res.verdict).toBe('VERIFIED');

    const { bare, clone } = makeRemote(fixture);
    const mainBefore = git(bare, 'rev-parse', 'main');

    let captured: { url: string; headers: Record<string, string>; body: string } | undefined;
    const fetchImpl: FetchLike = async (url, init) => {
      captured = { url, headers: init?.headers ?? {}, body: init?.body ?? '' };
      const data = { html_url: 'https://github.com/acme/arx-test/pull/42', number: 42 };
      return { ok: true, status: 201, headers: { get: () => 'application/json' }, json: async () => data, text: async () => JSON.stringify(data) };
    };

    const out = await publishVerifiedPr({
      result: res,
      repoRoot: clone,
      remote: 'origin',
      owner: 'acme',
      repo: 'arx-test',
      githubToken: 'test-token',
      fetchImpl,
    });

    // Result shape.
    expect(out.dryRun).toBe(false);
    expect(out.branchName).toMatch(/^arx\/remediate-/);
    expect(out.baseBranch).toBe('main');
    expect(out.appliedFiles).toEqual(['SKILL.md']);
    expect(out.commitSha).toMatch(/^[0-9a-f]{40}$/);
    expect(out.prUrl).toBe('https://github.com/acme/arx-test/pull/42');
    expect(out.prNumber).toBe(42);
    expect(out.autoMergeAllowed).toBe(false);
    expect(out.requiresHumanApproval).toBe(true);

    // The branch was pushed to the bare remote; main was NOT touched.
    const refs = git(bare, 'for-each-ref', '--format=%(refname)', 'refs/heads').split('\n').filter(Boolean);
    expect(refs).toContain(`refs/heads/${out.branchName}`);
    expect(git(bare, 'rev-parse', out.branchName)).toBe(out.commitSha);
    expect(git(bare, 'rev-parse', 'main')).toBe(mainBefore);

    // The commit changed ONLY SKILL.md; UNRELATED_SECRET.txt was never staged/committed.
    const changed = git(clone, 'diff-tree', '--no-commit-id', '--name-only', '-r', out.commitSha!).split('\n').map((s) => s.trim()).filter(Boolean);
    expect(changed).toEqual(['SKILL.md']);
    expect(git(clone, 'ls-tree', '-r', '--name-only', out.commitSha!)).not.toContain('UNRELATED_SECRET.txt');
    expect(git(clone, 'show', `${out.commitSha}:SKILL.md`)).toContain(SAFE_BLOCK);
    expect(git(clone, 'show', `${out.commitSha}:SKILL.md`)).not.toContain(CRED_BLOCK);

    // The PR POST carried the proof (DSSE + HITL notice), the token, and never auto_merge.
    expect(captured).toBeDefined();
    expect(captured!.url).toBe('https://api.github.com/repos/acme/arx-test/pulls');
    expect(captured!.headers.Authorization).toBe('Bearer test-token');
    expect(captured!.headers.Accept).toBe('application/vnd.github+json');
    expect(captured!.headers['X-GitHub-Api-Version']).toBe('2022-11-28');
    expect(captured!.headers['User-Agent']).toBe('arx-remediation-harness');

    const posted = JSON.parse(captured!.body) as Record<string, unknown>;
    expect(posted.head).toBe(out.branchName);
    expect(posted.base).toBe('main');
    expect(posted.draft).toBe(true);
    expect(posted.maintainer_can_modify).toBe(true);
    expect(posted.title).toBe(out.payload.title);
    const md = String(posted.body);
    expect(md).toContain('DSSE envelope SHA-256');
    expect(md).toContain('human approval');
    expect(md).toContain(out.payload.proofDigestSha256);
    expect(captured!.body).not.toContain('auto_merge');
  });
});
