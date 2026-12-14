/**
 * Parallel Worktree Campaign Runner (E4.1).
 *
 * Executes CODEOWNERS-sharded remediation batches (`planRemediationCampaign`) in parallel inside
 * isolated detached Git worktrees pinned to a verified `baseCommitSha`, then:
 *   1. Validates file-disjointness across all VERIFIED batch diffs (`mergeDisjointBatchDiffs`).
 *   2. Runs a single deterministic full-repo Gate-2 integration check over the union of VERIFIED diffs.
 *   3. Re-verifies pre-campaign LF-normalized SHA-256 digests on `repoRoot` (anti-TOCTOU).
 *   4. Hard-locks `autoMergeAllowed: false`, `requiresHumanApproval: true`, `draft: true`, and
 *      attaches a DSSE/proof badge (`renderCampaignDsseBadge`) with `EVIDENCE_DISCLAIMER`.
 *
 * Every Git command uses `shell: false`, `windowsHide: true`, and `-c core.autocrlf=false`.
 * Per-batch and outer `finally` blocks guarantee zero leaked Git worktrees even on errors/timeouts,
 * with Windows EBUSY retry backoff using `.unref()`'d timers.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { canonicalJson, decodeBlob, EVIDENCE_DISCLAIMER, sha256Hex } from '@arx-sec/ir';
import type { IsolationRuntimeProfile } from '@arx-sec/sandbox';
import { normalizeLf, normalizeRelPath } from '@arx-sec/verifier-kernel';
import { DriftBeforeApplyError } from './apply-fix.js';
import type { CampaignBatch, CampaignFinding, RemediationCampaignPlan } from './campaign.js';
import type { IsolationMode } from './container-runner.js';
import type { RemediationHarnessResult } from './proposer.js';
import { runIsolatedRepoCheck, type IsolatedRepoCheckResult } from './repo-runner.js';
import { confineRelPath } from './tools.js';

export interface GitWorktreeExecResult {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: Error;
}

export type GitWorktreeExecFn = (
  args: readonly string[],
  opts: { cwd: string; timeoutMs?: number },
) => GitWorktreeExecResult;

export interface CampaignBatchContext<T extends CampaignFinding = CampaignFinding> {
  batch: CampaignBatch<T>;
  worktreeDir: string;
  repoRoot: string;
  baseCommitSha: string;
  dryRun: boolean;
}

export interface CampaignBatchExecutionResult {
  verdict: 'VERIFIED' | 'REJECTED';
  /** Repo-relative POSIX paths -> full after-file text for files changed in this batch. */
  afterFiles: Readonly<Record<string, string>>;
  /** Optional full harness result when the batch ran `runRemediationHarness` / `runBoundedRepairLoop`. */
  harnessResult?: RemediationHarnessResult;
  /** Optional proof SHA-256 override (derived from `harnessResult.proof` when present). */
  proofDigestSha256?: string | null;
  /** Optional DSSE envelope SHA-256 override (derived from `harnessResult.proof` when present). */
  envelopeSha256?: string | null;
  rejectionReasons?: string[];
}

export interface CampaignRunOptions<T extends CampaignFinding = CampaignFinding> {
  repoRoot: string;
  plan: RemediationCampaignPlan<T>;
  /** Base Git ref to pin (default `'HEAD'`). Validated strictly via `assertSafeGitRef`. */
  baseRef?: string;
  /** Bounded parallel worker count (default `4`, clamped to `1..4`). */
  maxConcurrency?: number;
  /**
   * When true, executes real isolated worktree batch runs + merge check + full-repo Gate-2
   * integration check without writing to `repoRoot` or pushing/calling GitHub.
   */
  dryRun?: boolean;
  /**
   * When true and `dryRun !== true` and campaign verdict is `VERIFIED`, applies merged verified
   * after-files to `repoRoot` after passing anti-TOCTOU verification. Default `false`.
   */
  apply?: boolean;
  /** Batch execution worker running inside each batch's isolated detached worktree. */
  executeBatch: (ctx: CampaignBatchContext<T>) => Promise<CampaignBatchExecutionResult>;
  /** Single deterministic full-repo Gate-2 integration check over the merged union of VERIFIED diffs. */
  integrationCheck?: (opts: {
    repoRoot: string;
    baseCommitSha: string;
    mergedAfterFiles: Readonly<Record<string, string>>;
    verifiedBatches: readonly CampaignBatchOutcome<T>[];
  }) => Promise<IsolatedRepoCheckResult> | IsolatedRepoCheckResult;
  /** Optional check command executed via `runIsolatedRepoCheck` when `integrationCheck` is omitted. */
  checkCommand?: string[];
  isolationMode?: IsolationMode;
  containerImage?: string;
  containerRuntime?: string;
  runtimeProfile?: IsolationRuntimeProfile;
  /** Parent temp directory for isolated worktrees (defaults to `os.tmpdir()`). */
  worktreeTmpRoot?: string;
  /** Injectable Git command runner for unit testing. */
  gitExec?: GitWorktreeExecFn;
}

export interface CampaignBatchOutcome<T extends CampaignFinding = CampaignFinding> {
  batchId: string;
  owner: string;
  owners: string[];
  module: string;
  branchName: string;
  plannedFiles: string[];
  changedFiles: string[];
  afterFiles: Readonly<Record<string, string>>;
  findingsCount: number;
  verdict: 'VERIFIED' | 'REJECTED';
  proofDigestSha256: string | null;
  envelopeSha256: string | null;
  prBodyBadge: string | null;
  rejectionReasons: string[];
  durationMs: number;
  autoMergeAllowed: false;
  requiresHumanApproval: true;
  draft: true;
  batch: CampaignBatch<T>;
}

export interface CampaignRunResult<T extends CampaignFinding = CampaignFinding> {
  verdict: 'VERIFIED' | 'REJECTED';
  exitCode: 0 | 5;
  dryRun: boolean;
  applied: boolean;
  baseRef: string;
  baseCommitSha: string;
  concurrency: number;
  batches: CampaignBatchOutcome<T>[];
  deferredBatches: CampaignBatch<T>[];
  mergedFiles: string[];
  conflictFiles: string[];
  driftedFiles: string[];
  integrationCheck: IsolatedRepoCheckResult | null;
  rejectionReasons: string[];
  autoMergeAllowed: false;
  requiresHumanApproval: true;
  draft: true;
}

export class CampaignConflictError extends Error {
  constructor(readonly conflictFiles: string[], message?: string) {
    super(message ?? `conflicting edits across parallel campaign batches: ${conflictFiles.join(', ')}`);
    this.name = 'CampaignConflictError';
  }
}

export class CampaignGitError extends Error {
  constructor(readonly args: readonly string[], message: string) {
    super(message);
    this.name = 'CampaignGitError';
  }
}

export interface BatchDiffSlice {
  batchId: string;
  plannedFiles: readonly string[];
  afterFiles: Readonly<Record<string, string>>;
}

export interface CampaignDsseBadgeOptions {
  batchId: string;
  owner: string;
  branchName: string;
  filesChanged: readonly string[];
  proofDigestSha256?: string | null;
  envelopeSha256?: string | null;
  baseCommitSha?: string;
}

const CTRL_OR_WHITESPACE_RE = /[\x00-\x1f\x7f\s]/;
const FORBIDDEN_GIT_REF_CHARS_RE = /[~^:?*[\\]/;
const CAMPAIGN_BRANCH_RE = /^arx\/remediate\/[a-z0-9][a-z0-9._/-]{0,120}$/;
const MAX_BUFFER = 16 * 1024 * 1024;

const defaultGitExec: GitWorktreeExecFn = (args, opts) => {
  const res = spawnSync('git', ['-c', 'core.autocrlf=false', ...args], {
    cwd: opts.cwd,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    timeout: opts.timeoutMs ?? 60_000,
    maxBuffer: MAX_BUFFER,
  });
  return {
    status: res.status,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    ...(res.error ? { error: res.error } : {}),
  };
};

/**
 * Validates a Git ref against git-check-ref-format rules and CLI flag-injection attacks.
 * Rejects empty strings, leading `-`, `..`, `@{`, `//`, `.lock`, whitespace, control characters,
 * `~`, `^`, `:`, `?`, `*`, `[`, `\`, and leading/trailing `/` or `.`.
 */
export function assertSafeGitRef(ref: string): string {
  if (typeof ref !== 'string' || ref.length === 0 || ref.length > 256) {
    throw new CampaignGitError([], `invalid git ref "${String(ref)}": must be a non-empty string (<= 256 chars)`);
  }
  if (ref.startsWith('-')) {
    throw new CampaignGitError([], `invalid git ref "${ref}": must not start with "-"`);
  }
  if (CTRL_OR_WHITESPACE_RE.test(ref)) {
    throw new CampaignGitError([], `invalid git ref "${ref}": contains control characters or whitespace`);
  }
  if (FORBIDDEN_GIT_REF_CHARS_RE.test(ref)) {
    throw new CampaignGitError([], `invalid git ref "${ref}": contains forbidden ref character (~, ^, :, ?, *, [, \\)`);
  }
  if (ref.includes('..') || ref.includes('@{') || ref.includes('//')) {
    throw new CampaignGitError([], `invalid git ref "${ref}": contains "..", "@{", or "//"`);
  }
  if (ref.startsWith('/') || ref.endsWith('/') || ref.startsWith('.') || ref.endsWith('.')) {
    throw new CampaignGitError([], `invalid git ref "${ref}": must not start or end with "/" or "."`);
  }
  const segments = ref.split('/');
  for (const seg of segments) {
    if (seg.length === 0 || seg.startsWith('.') || seg.endsWith('.') || seg.endsWith('.lock')) {
      throw new CampaignGitError([], `invalid git ref "${ref}": invalid path segment "${seg}"`);
    }
  }
  return ref;
}

/**
 * Validates that a campaign branch name satisfies `assertSafeGitRef` AND is strictly scoped under
 * `arx/remediate/<slug>` (never `main`, `master`, `HEAD`, or arbitrary refs).
 */
export function assertSafeCampaignBranch(branch: string): string {
  assertSafeGitRef(branch);
  if (branch === 'main' || branch === 'master' || branch === 'HEAD' || !CAMPAIGN_BRANCH_RE.test(branch)) {
    throw new CampaignGitError(
      [],
      `invalid campaign branch "${branch}": must match /^arx\\/remediate\\/[a-z0-9][a-z0-9._\\/-]{0,120}$/`,
    );
  }
  return branch;
}

/**
 * Verifies file-disjointness across parallel batch diffs:
 * - Confines every changed path with `confineRelPath` (no traversal, NUL, sensitive paths).
 * - Verifies each changed file belongs to that batch's planned `files`.
 * - Rejects any file edited by >1 batch with `CampaignConflictError` listing `conflictFiles`.
 */
export function mergeDisjointBatchDiffs(
  batches: readonly BatchDiffSlice[],
): { mergedAfterFiles: Record<string, string>; mergedFiles: string[] } {
  const ownersByFile = new Map<string, string[]>();
  const mergedAfterFiles: Record<string, string> = {};

  for (const batch of batches) {
    const plannedSet = new Set<string>();
    for (const planned of batch.plannedFiles) {
      const conf = confineRelPath(planned);
      if (!conf.ok) {
        throw new CampaignConflictError([planned], `batch "${batch.batchId}" has invalid planned file "${planned}": ${conf.error}`);
      }
      plannedSet.add(conf.value);
    }

    for (const [rawRel, content] of Object.entries(batch.afterFiles)) {
      const conf = confineRelPath(rawRel);
      if (!conf.ok) {
        throw new CampaignConflictError([rawRel], `batch "${batch.batchId}" emitted unsafe file path "${rawRel}": ${conf.error}`);
      }
      const rel = conf.value;
      if (!plannedSet.has(rel)) {
        throw new CampaignConflictError(
          [rel],
          `batch "${batch.batchId}" modified file "${rel}" outside its planned scope [${[...plannedSet].sort().join(', ')}]`,
        );
      }
      const list = ownersByFile.get(rel) ?? [];
      list.push(batch.batchId);
      ownersByFile.set(rel, list);
      mergedAfterFiles[rel] = content;
    }
  }

  const conflictFiles = [...ownersByFile.entries()]
    .filter(([, ids]) => ids.length > 1)
    .map(([file]) => file)
    .sort();
  if (conflictFiles.length > 0) {
    throw new CampaignConflictError(conflictFiles);
  }

  return {
    mergedAfterFiles,
    mergedFiles: Object.keys(mergedAfterFiles).sort(),
  };
}

function escapeCell(text: string): string {
  return text.replace(/[\r\n]+/g, ' ').replace(/[\\`*_<>|[\]]/g, (c) => `\\${c}`);
}

const inlineCode = (text: string) => `\`${text.replace(/`/g, '')}\``;

/**
 * Renders a concise, GFM-safe DSSE verification badge block for campaign PR bodies, carrying the
 * proof digest, DSSE envelope SHA-256, HITL approval lock, and `EVIDENCE_DISCLAIMER`.
 */
export function renderCampaignDsseBadge(opts: CampaignDsseBadgeOptions): string {
  const lines: string[] = [
    '### ARX Campaign Verification Evidence (DSSE)',
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| Batch | ${inlineCode(opts.batchId)} |`,
    `| Owner | ${escapeCell(opts.owner)} |`,
    `| Branch | ${inlineCode(opts.branchName)} |`,
  ];
  if (opts.baseCommitSha) {
    lines.push(`| Base Commit | ${inlineCode(opts.baseCommitSha)} |`);
  }
  lines.push(
    `| Remediation Proof SHA-256 | ${inlineCode(opts.proofDigestSha256 ?? 'n/a')} |`,
    `| DSSE Envelope SHA-256 | ${inlineCode(opts.envelopeSha256 ?? 'n/a')} |`,
    `| Files Changed | ${opts.filesChanged.length > 0 ? opts.filesChanged.map(inlineCode).join(', ') : '(none)'} |`,
    '| Merge Policy | `draft: true`, `autoMergeAllowed: false`, `requiresHumanApproval: true` |',
    '',
    `> ${EVIDENCE_DISCLAIMER}`,
    '',
  );
  return lines.join('\n');
}

const lfSha256 = (text: string): string => sha256Hex(Buffer.from(normalizeLf(text), 'utf8'));

function diskLfSha256(repoRoot: string, rel: string): string | null {
  const full = path.resolve(repoRoot, ...normalizeRelPath(rel).split('/'));
  if (!existsSync(full)) return null;
  const decoded = decodeBlob(readFileSync(full), rel);
  if (decoded.binary) return null;
  return lfSha256(decoded.text);
}

async function sleepUnref(ms: number): Promise<void> {
  await new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref();
  });
}

async function removeDirWithRetry(dir: string, attempts = 3): Promise<void> {
  if (!existsSync(dir)) return;
  for (let i = 0; i < attempts; i++) {
    try {
      rmSync(dir, { recursive: true, force: true });
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (i === attempts - 1 || (code !== 'EBUSY' && code !== 'EPERM' && code !== 'ENOTEMPTY')) {
        return;
      }
      await sleepUnref(50 * (i + 1));
    }
  }
}

function runGitOrThrow(gitExec: GitWorktreeExecFn, cwd: string, args: readonly string[]): string {
  const res = gitExec(args, { cwd });
  if (res.status !== 0 || res.error) {
    const detail = (res.stderr || res.error?.message || res.stdout || `exit ${res.status}`).trim();
    throw new CampaignGitError(args, `git ${args.join(' ')} failed${detail ? `: ${detail}` : ''}`);
  }
  return res.stdout.trim();
}

function safeSlug(input: string): string {
  return input.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'batch';
}

/**
 * Executes a CODEOWNERS-sharded remediation campaign across bounded parallel detached Git
 * worktrees, verifies disjointness and full-repo Gate-2 integration, and re-verifies on-disk
 * pre-campaign digests (anti-TOCTOU).
 */
export async function runRemediationCampaign<T extends CampaignFinding = CampaignFinding>(
  opts: CampaignRunOptions<T>,
): Promise<CampaignRunResult<T>> {
  const repoRoot = path.resolve(opts.repoRoot);
  const dryRun = opts.dryRun ?? false;
  const gitExec = opts.gitExec ?? defaultGitExec;

  // 1. Validate maxConcurrency, baseRef, and every batch branchName & planned file path BEFORE touching Git.
  if (opts.maxConcurrency !== undefined) {
    if (typeof opts.maxConcurrency !== 'number' || !Number.isFinite(opts.maxConcurrency) || opts.maxConcurrency < 1) {
      throw new Error(`invalid maxConcurrency "${String(opts.maxConcurrency)}": must be a finite number >= 1`);
    }
  }
  const baseRef = assertSafeGitRef(opts.baseRef ?? 'HEAD');
  const plannedFilesAll = new Set<string>();
  const ownerBatchCounts = new Map<string, number>();

  for (const batch of opts.plan.batches) {
    assertSafeCampaignBranch(batch.branchName);
    ownerBatchCounts.set(batch.owner, (ownerBatchCounts.get(batch.owner) ?? 0) + 1);
    for (const file of batch.files) {
      const conf = confineRelPath(file);
      if (!conf.ok) {
        throw new CampaignConflictError([file], `batch "${batch.batchId}" has invalid planned path "${file}": ${conf.error}`);
      }
      plannedFilesAll.add(conf.value);
    }
  }

  // Enforce per-owner PR rate limit from plan.limits.maxPrsPerOwnerPerWeek (fail closed if exceeded).
  const rateLimitViolations: string[] = [];
  for (const [owner, count] of ownerBatchCounts.entries()) {
    if (count > opts.plan.limits.maxPrsPerOwnerPerWeek) {
      rateLimitViolations.push(
        `owner "${owner}" has ${count} scheduled batches exceeding limit maxPrsPerOwnerPerWeek=${opts.plan.limits.maxPrsPerOwnerPerWeek}`,
      );
    }
  }

  // 2. Pin baseCommitSha via read-only rev-parse.
  const baseCommitSha = runGitOrThrow(gitExec, repoRoot, ['rev-parse', '--verify', `${baseRef}^{commit}`]);

  if (rateLimitViolations.length > 0) {
    return {
      verdict: 'REJECTED',
      exitCode: 5,
      dryRun,
      applied: false,
      baseRef,
      baseCommitSha,
      concurrency: 0,
      batches: [],
      deferredBatches: [...opts.plan.deferredBatches],
      mergedFiles: [],
      conflictFiles: [],
      driftedFiles: [],
      integrationCheck: null,
      rejectionReasons: rateLimitViolations,
      autoMergeAllowed: false,
      requiresHumanApproval: true,
      draft: true,
    };
  }

  if (opts.plan.batches.length === 0) {
    return {
      verdict: 'REJECTED',
      exitCode: 5,
      dryRun,
      applied: false,
      baseRef,
      baseCommitSha,
      concurrency: 0,
      batches: [],
      deferredBatches: [...opts.plan.deferredBatches],
      mergedFiles: [],
      conflictFiles: [],
      driftedFiles: [],
      integrationCheck: null,
      rejectionReasons: ['no scheduled batches in remediation campaign plan'],
      autoMergeAllowed: false,
      requiresHumanApproval: true,
      draft: true,
    };
  }

  // 3. Snapshot pre-campaign LF-normalized SHA-256 digests of all planned files on disk (anti-TOCTOU).
  const beforeDigests = new Map<string, string | null>();
  for (const rel of plannedFilesAll) {
    beforeDigests.set(rel, diskLfSha256(repoRoot, rel));
  }

  // 4. Execute batches with bounded concurrency inside isolated detached temp worktrees.
  const concurrency = Math.min(4, Math.max(1, Math.floor(opts.maxConcurrency ?? 4)), opts.plan.batches.length);
  const wtRoot = mkdtempSync(path.join(opts.worktreeTmpRoot ?? tmpdir(), 'arx-campaign-wt-'));
  const outcomes: Array<CampaignBatchOutcome<T> | undefined> = new Array(opts.plan.batches.length);

  // Serialize Git worktree metadata mutations (add/remove) while running batch workers in parallel
  // so concurrent `git worktree` calls never race on `.git/worktrees` locks (especially on Windows).
  let gitMetaChain: Promise<void> = Promise.resolve();
  const withGitMetaLock = async <R>(fn: () => R): Promise<R> => {
    const prev = gitMetaChain;
    let release!: () => void;
    gitMetaChain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return fn();
    } finally {
      release();
    }
  };

  try {
    let cursor = 0;

    const runWorker = async (): Promise<void> => {
      for (;;) {
        const idx = cursor++;
        if (idx >= opts.plan.batches.length) return;
        const batch = opts.plan.batches[idx]!;
        const started = Date.now();
        const wtDir = path.join(wtRoot, `batch-${String(idx).padStart(3, '0')}-${safeSlug(batch.batchId)}`);
        let worktreeCreated = false;

        try {
          await withGitMetaLock(() => {
            runGitOrThrow(gitExec, repoRoot, ['worktree', 'add', '--detach', wtDir, baseCommitSha]);
          });
          worktreeCreated = true;

          const execRes = await opts.executeBatch({
            batch,
            worktreeDir: wtDir,
            repoRoot,
            baseCommitSha,
            dryRun,
          });

          const normalizedAfter: Record<string, string> = {};
          const changedFiles: string[] = [];
          for (const [k, v] of Object.entries(execRes.afterFiles ?? {})) {
            const norm = normalizeRelPath(k);
            normalizedAfter[norm] = v;
            changedFiles.push(norm);
          }
          changedFiles.sort();

          const derivedProofDigest =
            execRes.proofDigestSha256 ??
            (execRes.harnessResult?.proof ? sha256Hex(canonicalJson(execRes.harnessResult.proof)) : null);
          const derivedEnvelopeDigest =
            execRes.envelopeSha256 ?? execRes.harnessResult?.proof?.gate4_attestation.envelopeSha256 ?? null;

          const rejectionReasons = [...(execRes.rejectionReasons ?? [])];
          if (execRes.verdict !== 'VERIFIED' && rejectionReasons.length === 0) {
            rejectionReasons.push(`batch "${batch.batchId}" did not achieve VERIFIED verdict`);
          }

          const prBodyBadge =
            execRes.verdict === 'VERIFIED'
              ? renderCampaignDsseBadge({
                  batchId: batch.batchId,
                  owner: batch.owner,
                  branchName: batch.branchName,
                  baseCommitSha,
                  filesChanged: changedFiles,
                  proofDigestSha256: derivedProofDigest,
                  envelopeSha256: derivedEnvelopeDigest,
                })
              : null;

          outcomes[idx] = {
            batchId: batch.batchId,
            owner: batch.owner,
            owners: [...batch.owners],
            module: batch.module,
            branchName: batch.branchName,
            plannedFiles: [...batch.files],
            changedFiles,
            afterFiles: normalizedAfter,
            findingsCount: batch.findingCount,
            verdict: execRes.verdict,
            proofDigestSha256: derivedProofDigest,
            envelopeSha256: derivedEnvelopeDigest,
            prBodyBadge,
            rejectionReasons,
            durationMs: Date.now() - started,
            autoMergeAllowed: false,
            requiresHumanApproval: true,
            draft: true,
            batch,
          };
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          outcomes[idx] = {
            batchId: batch.batchId,
            owner: batch.owner,
            owners: [...batch.owners],
            module: batch.module,
            branchName: batch.branchName,
            plannedFiles: [...batch.files],
            changedFiles: [],
            afterFiles: {},
            findingsCount: batch.findingCount,
            verdict: 'REJECTED',
            proofDigestSha256: null,
            envelopeSha256: null,
            prBodyBadge: null,
            rejectionReasons: [`batch "${batch.batchId}" failed: ${message}`],
            durationMs: Date.now() - started,
            autoMergeAllowed: false,
            requiresHumanApproval: true,
            draft: true,
            batch,
          };
        } finally {
          if (worktreeCreated) {
            try {
              await withGitMetaLock(() => {
                gitExec(['worktree', 'remove', '--force', wtDir], { cwd: repoRoot });
              });
            } catch {
              /* fall through to directory cleanup + outer git worktree prune */
            }
          }
          await removeDirWithRetry(wtDir);
        }
      }
    };

    await Promise.all(Array.from({ length: concurrency }, () => runWorker()));
  } finally {
    try {
      gitExec(['worktree', 'prune'], { cwd: repoRoot });
    } catch {
      /* best-effort prune; never mask primary error */
    }
    await removeDirWithRetry(wtRoot);
  }

  const finalOutcomes = outcomes.filter((o): o is CampaignBatchOutcome<T> => o !== undefined);
  const verifiedBatches = finalOutcomes.filter((o) => o.verdict === 'VERIFIED');
  const rejectionReasons: string[] = [];

  for (const outcome of finalOutcomes) {
    if (outcome.verdict !== 'VERIFIED') {
      rejectionReasons.push(...outcome.rejectionReasons);
    }
  }

  // 5. Merge disjoint VERIFIED batch diffs (rejects overlaps or out-of-scope file edits fail-closed).
  let mergedAfterFiles: Record<string, string> = {};
  let mergedFiles: string[] = [];
  let conflictFiles: string[] = [];

  if (verifiedBatches.length > 0) {
    try {
      const merged = mergeDisjointBatchDiffs(
        verifiedBatches.map((b) => ({
          batchId: b.batchId,
          plannedFiles: b.plannedFiles,
          afterFiles: b.afterFiles,
        })),
      );
      mergedAfterFiles = merged.mergedAfterFiles;
      mergedFiles = merged.mergedFiles;
    } catch (err) {
      if (err instanceof CampaignConflictError) {
        conflictFiles = [...err.conflictFiles];
        rejectionReasons.push(err.message);
      } else {
        rejectionReasons.push(err instanceof Error ? err.message : String(err));
      }
    }
  }

  // 6. Single deterministic full-repo Gate-2 integration check over the union of VERIFIED diffs.
  let integrationCheck: IsolatedRepoCheckResult | null = null;
  if (conflictFiles.length === 0 && verifiedBatches.length > 0) {
    if (opts.integrationCheck) {
      integrationCheck = await opts.integrationCheck({
        repoRoot,
        baseCommitSha,
        mergedAfterFiles,
        verifiedBatches,
      });
    } else if (opts.checkCommand && opts.checkCommand.length > 0) {
      integrationCheck = runIsolatedRepoCheck({
        repoRoot,
        afterFiles: mergedAfterFiles,
        command: opts.checkCommand,
        ...(opts.isolationMode ? { isolationMode: opts.isolationMode } : {}),
        ...(opts.containerImage ? { containerImage: opts.containerImage } : {}),
        ...(opts.containerRuntime ? { containerRuntime: opts.containerRuntime } : {}),
        ...(opts.runtimeProfile ? { runtimeProfile: opts.runtimeProfile } : {}),
      });
    }
    if (integrationCheck && !integrationCheck.ok) {
      rejectionReasons.push(
        `full-repo Gate-2 integration check failed (exit ${integrationCheck.exitCode}): ${integrationCheck.detail ?? 'regression detected'}`,
      );
    }
  }

  // 7. Anti-TOCTOU re-verification of pre-campaign digests on repoRoot.
  const driftedFiles: string[] = [];
  const filesToVerify = new Set<string>(mergedFiles);
  for (const b of verifiedBatches) {
    for (const f of b.plannedFiles) {
      const conf = confineRelPath(f);
      if (conf.ok) filesToVerify.add(conf.value);
    }
  }
  for (const rel of [...filesToVerify].sort()) {
    const expected = beforeDigests.get(rel);
    const actual = diskLfSha256(repoRoot, rel);
    if (actual !== expected) {
      driftedFiles.push(rel);
    }
  }
  if (driftedFiles.length > 0) {
    rejectionReasons.push(new DriftBeforeApplyError(driftedFiles).message);
  }

  const allBatchesVerified = finalOutcomes.length > 0 && verifiedBatches.length === finalOutcomes.length;
  const verdict: 'VERIFIED' | 'REJECTED' =
    allBatchesVerified &&
    conflictFiles.length === 0 &&
    driftedFiles.length === 0 &&
    (integrationCheck === null || integrationCheck.ok) &&
    rejectionReasons.length === 0
      ? 'VERIFIED'
      : 'REJECTED';

  let applied = false;
  if (verdict === 'VERIFIED' && !dryRun && opts.apply) {
    for (const rel of mergedFiles) {
      const full = path.resolve(repoRoot, ...rel.split('/'));
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, mergedAfterFiles[rel]!, 'utf8');
    }
    applied = true;
  }

  return {
    verdict,
    exitCode: verdict === 'VERIFIED' ? 0 : 5,
    dryRun,
    applied,
    baseRef,
    baseCommitSha,
    concurrency,
    batches: finalOutcomes,
    deferredBatches: [...opts.plan.deferredBatches],
    mergedFiles,
    conflictFiles,
    driftedFiles,
    integrationCheck,
    rejectionReasons,
    autoMergeAllowed: false,
    requiresHumanApproval: true,
    draft: true,
  };
}
