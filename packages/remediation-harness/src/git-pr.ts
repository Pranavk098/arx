/**
 * Proof-Carrying GitHub PR Publisher (A10, Track 2).
 *
 * Fail-closed, anti-TOCTOU, shell-free: it re-verifies the Kernel verdict, re-hashes every target
 * file on disk before any git write, commits ONLY the Kernel-VERIFIED files on an `arx/remediate-*`
 * branch, pushes that branch (never `main`/`master`, never `--force`), and opens a draft PR carrying
 * the DSSE/OSCAL proof. Auto-merge is structurally impossible: the payload schema hard-locks
 * `autoMergeAllowed: false` and the PR is opened with `draft` + `maintainer_can_modify`, never `/merge`.
 */
import { execFileSync } from 'node:child_process';
import { buildPrPayload, type ProofCarryingPrPayload } from './pr-generator.js';
import { applyVerifiedPatch } from './apply-fix.js';
import type { RemediationHarnessResult } from './proposer.js';
import type { FetchLike, FetchLikeResponse } from './live-agent.js';

export type PrPublishErrorCode =
  | 'UNVERIFIED_RESULT'
  | 'FORBIDDEN_BRANCH'
  | 'INVALID_REMOTE'
  | 'GIT_FAILED'
  | 'GITHUB_API_FAILED'
  | 'MISSING_TOKEN';

export class PrPublishError extends Error {
  constructor(readonly code: PrPublishErrorCode, message: string) {
    super(message);
    this.name = 'PrPublishError';
  }
}

export interface PublishVerifiedPrOptions {
  result: RemediationHarnessResult;
  repoRoot: string;
  /** Base branch the PR targets (default `'main'`). Never pushed to. */
  baseBranch?: string;
  /** Git remote to push the remediation branch to (default `'origin'`). */
  remote?: string;
  /** GitHub owner/repo overrides; inferred via `git remote get-url` + `parseGitHubRemote` when omitted. */
  owner?: string;
  repo?: string;
  /** Falls back to `GITHUB_TOKEN` / `GH_TOKEN` when not dry-run and `openPr !== false`. */
  githubToken?: string;
  /** GitHub API base (default `'https://api.github.com'`). */
  apiBaseUrl?: string;
  /** PR opens as draft when true (default true) — never auto-merged. */
  draft?: boolean;
  /** When false, only create branch + commit + push, skipping the GitHub API (default true). */
  openPr?: boolean;
  /** Validate every gate with zero git writes and zero HTTP calls (default false). */
  dryRun?: boolean;
  /** Injectable fetch for 100% offline tests (defaults to global fetch). */
  fetchImpl?: FetchLike;
}

export interface PublishVerifiedPrResult {
  dryRun: boolean;
  branchName: string;
  baseBranch: string;
  commitSha: string | null;
  appliedFiles: string[];
  prUrl: string | null;
  prNumber: number | null;
  autoMergeAllowed: false;
  requiresHumanApproval: true;
  payload: ProofCarryingPrPayload;
}

const REMEDIATE_PREFIX = 'arx/remediate-';
const DEFAULT_API_BASE = 'https://api.github.com';

const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e));

const defaultFetch: FetchLike = (url, init) =>
  globalThis.fetch(url, { method: init?.method, headers: init?.headers, body: init?.body, signal: init?.signal });

/**
 * Parses a GitHub remote URL into `{ owner, repo }`, or null for non-GitHub remotes.
 * Accepts `https://github.com/owner/repo(.git)`, `git@github.com:owner/repo(.git)` and
 * `ssh://git@github.com/owner/repo(.git)`.
 */
export function parseGitHubRemote(remoteUrl: string): { owner: string; repo: string } | null {
  if (typeof remoteUrl !== 'string') return null;
  const u = remoteUrl.trim();
  if (u.length === 0) return null;
  const https = /^https?:\/\/github\.com\/([^/\s]+)\/([^/\s]+?)(?:\.git)?\/?$/i.exec(u);
  if (https) return { owner: https[1]!, repo: https[2]! };
  const scp = /^git@github\.com:([^/\s]+)\/([^/\s]+?)(?:\.git)?$/i.exec(u);
  if (scp) return { owner: scp[1]!, repo: scp[2]! };
  const ssh = /^ssh:\/\/git@github\.com\/([^/\s]+)\/([^/\s]+?)(?:\.git)?$/i.exec(u);
  if (ssh) return { owner: ssh[1]!, repo: ssh[2]! };
  return null;
}

/** Shell-free git: `execFileSync('git', args, { shell: false })`, wrapping any failure as GIT_FAILED. */
function git(repoRoot: string, args: string[]): string {
  try {
    return execFileSync('git', args, { cwd: repoRoot, shell: false, encoding: 'utf8' }).trim();
  } catch (e) {
    const stderr = (e as { stderr?: unknown })?.stderr;
    const detail = stderr ? String(stderr).trim() : errMsg(e);
    throw new PrPublishError('GIT_FAILED', `git ${args.join(' ')} failed${detail ? `: ${detail}` : ''}`);
  }
}

function gitConfigGet(repoRoot: string, key: string): string {
  try {
    return execFileSync('git', ['config', '--get', key], { cwd: repoRoot, shell: false, encoding: 'utf8' }).trim();
  } catch {
    return '';
  }
}

/** `-c` identity flags for commits, used ONLY when the repo has no user.name/user.email configured. */
function gitUserIdentity(repoRoot: string): string[] {
  const out: string[] = [];
  if (!gitConfigGet(repoRoot, 'user.name')) out.push('-c', 'user.name=ARX Remediation Harness');
  if (!gitConfigGet(repoRoot, 'user.email')) out.push('-c', 'user.email=arx-remediation-harness@users.noreply.github.com');
  return out;
}

/** Publisher branch name: reuses the payload's slug + digest suffix under the `arx/remediate-*` prefix. */
function remediationBranchName(payload: ProofCarryingPrPayload): string {
  const suffix = payload.branchName.startsWith('arx/fix/') ? payload.branchName.slice('arx/fix/'.length) : payload.branchName;
  return `${REMEDIATE_PREFIX}${suffix}`;
}

function assertSafeBranchName(name: string): void {
  let reason: string | null = null;
  if (name === 'main' || name === 'master' || name === 'HEAD') reason = 'reserved branch name';
  else if (!name.startsWith(REMEDIATE_PREFIX)) reason = `must start with "${REMEDIATE_PREFIX}"`;
  else if (name.includes('..') || /[\u0000-\u001f\u007f\s]/.test(name)) reason = 'contains "..", control characters or whitespace';
  if (reason) throw new PrPublishError('FORBIDDEN_BRANCH', `refusing branch "${name}": ${reason}`);
}

function resolveOwnerRepo(repoRoot: string, remote: string, owner?: string, repo?: string): { owner: string; repo: string } {
  if (owner && repo) return { owner, repo };
  const url = git(repoRoot, ['remote', 'get-url', remote]);
  const parsed = parseGitHubRemote(url);
  if (!parsed) throw new PrPublishError('INVALID_REMOTE', `remote "${remote}" ("${url}") is not a GitHub remote`);
  return { owner: owner ?? parsed.owner, repo: repo ?? parsed.repo };
}

export async function publishVerifiedPr(opts: PublishVerifiedPrOptions): Promise<PublishVerifiedPrResult> {
  const { result, repoRoot } = opts;
  const baseBranch = opts.baseBranch ?? 'main';
  const remote = opts.remote ?? 'origin';
  const draft = opts.draft ?? true;
  const openPr = opts.openPr ?? true;
  const dryRun = opts.dryRun ?? false;

  // 1. Proof-carrying payload first — throws UnverifiedPatchError unless VERIFIED + Gate-4 self-verified.
  const payload = buildPrPayload(result);

  // 2. Fail-closed re-assertion of the human-approval lock.
  if (payload.autoMergeAllowed !== false || payload.requiresHumanApproval !== true) {
    throw new PrPublishError('UNVERIFIED_RESULT', 'refusing to publish: payload must lock autoMergeAllowed=false and requiresHumanApproval=true');
  }

  // 3. Remediation branch name (never main/master/HEAD; must start with `arx/remediate-`).
  const branchName = remediationBranchName(payload);
  assertSafeBranchName(branchName);

  // 4. Anti-TOCTOU re-hash of every target file BEFORE any git write.
  const applied = applyVerifiedPatch(result, repoRoot, { dryRun });

  // 5. Resolve GitHub owner/repo (read-only `git remote get-url` when not overridden).
  const { owner, repo } = resolveOwnerRepo(repoRoot, remote, opts.owner, opts.repo);

  if (dryRun) {
    return {
      dryRun: true,
      branchName,
      baseBranch,
      commitSha: null,
      appliedFiles: [...applied.appliedFiles],
      prUrl: null,
      prNumber: null,
      autoMergeAllowed: false,
      requiresHumanApproval: true,
      payload,
    };
  }

  // 6. Create the branch, stage ONLY the verified files, commit, and push (never --force).
  git(repoRoot, ['checkout', '-b', branchName]);
  git(repoRoot, ['add', '--', ...applied.appliedFiles]);

  const patchDigest = result.proof?.patchDigestSha256 ?? payload.proofDigestSha256;
  const subject = `arx: remediate ${result.slug} (patch ${patchDigest.slice(0, 12)})`;
  const commitBody = `Verified by the LLM-free Kernel (4/4 gates). Proof SHA-256: ${payload.proofDigestSha256}. Human approval required; auto-merge disabled.`;
  git(repoRoot, [...gitUserIdentity(repoRoot), 'commit', '-m', subject, '-m', commitBody]);

  const commitSha = git(repoRoot, ['rev-parse', 'HEAD']);
  git(repoRoot, ['push', remote, `HEAD:refs/heads/${branchName}`]);

  // 7. Open the (draft) PR — never `/merge`, never sends `auto_merge`.
  let prUrl: string | null = null;
  let prNumber: number | null = null;
  if (openPr !== false) {
    const token = opts.githubToken ?? process.env.GITHUB_TOKEN ?? process.env.GH_TOKEN;
    if (!token) throw new PrPublishError('MISSING_TOKEN', 'no GitHub token: set githubToken, GITHUB_TOKEN or GH_TOKEN');

    const apiBaseUrl = (opts.apiBaseUrl ?? DEFAULT_API_BASE).replace(/\/+$/, '');
    const url = `${apiBaseUrl}/repos/${owner}/${repo}/pulls`;
    const body = {
      title: payload.title,
      head: branchName,
      base: baseBranch,
      body: payload.bodyMarkdown,
      draft,
      maintainer_can_modify: true,
    };

    let res: FetchLikeResponse;
    try {
      res = await (opts.fetchImpl ?? defaultFetch)(url, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'arx-remediation-harness',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      });
    } catch (e) {
      throw new PrPublishError('GITHUB_API_FAILED', `GitHub API request failed: ${errMsg(e)}`);
    }

    if (!res.ok) {
      let detail = '';
      try {
        const text = (await res.text()).replace(/\s+/g, ' ').trim().slice(0, 300);
        detail = text.split(token).join('[REDACTED]');
      } catch {
        /* ignore body read failures */
      }
      throw new PrPublishError('GITHUB_API_FAILED', `GitHub API ${url} returned HTTP ${res.status}${detail ? `: ${detail}` : ''}`);
    }

    const data = (await res.json()) as { html_url?: unknown; number?: unknown };
    prUrl = typeof data?.html_url === 'string' ? data.html_url : null;
    prNumber = typeof data?.number === 'number' ? data.number : null;
  }

  return {
    dryRun: false,
    branchName,
    baseBranch,
    commitSha,
    appliedFiles: [...applied.appliedFiles],
    prUrl,
    prNumber,
    autoMergeAllowed: false,
    requiresHumanApproval: true,
    payload,
  };
}
