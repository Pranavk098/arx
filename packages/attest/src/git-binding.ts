/**
 * Cryptographic Git tree & unified diff binding for DSSE attestation bundles (E4.3a).
 *
 * Binds an in-toto/DSSE attestation statement to the exact Git tree OID (`HEAD^{tree}`)
 * and optional LF-normalized unified diff SHA-256 (`git diff --binary <base> HEAD`).
 * Verification fails closed on any 1-byte drift, missing binding when requested,
 * dirty working tree, malformed SHA, or invalid ref.
 *
 * Zero external dependencies — Node 24 built-ins only (`node:child_process`, `node:crypto`,
 * `node:fs`, `node:path`). Every Git invocation uses `shell: false`, `windowsHide: true`,
 * and `-c core.autocrlf=false` so Windows CRLF and Linux LF yield identical digests.
 */
import { spawnSync } from 'node:child_process';
import { createHash, timingSafeEqual } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';

export const GIT_BINDING_SCHEMA_VERSION = '1.0' as const;

export type GitBindingTreeDigestMode = 'git-tree-oid' | 'deterministic-sha256-tree';

export interface GitBindingExecResult {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: Error;
}

export type GitBindingExecFn = (args: readonly string[], cwd: string) => GitBindingExecResult;

export interface GitBindingEvidence {
  schemaVersion: typeof GIT_BINDING_SCHEMA_VERSION;
  treeDigestMode: GitBindingTreeDigestMode;
  /** Lowercase 40-char (SHA-1) or 64-char (SHA-256) Git tree OID, or 64-char deterministic tree digest. */
  gitTreeSha: string;
  /** Lowercase 64-char SHA-256 of the LF-normalized unified diff, or null if no diff was bound. */
  unifiedDiffSha256: string | null;
  /** Base commit SHA (40/64-char lowercase hex) when diff was computed against a base ref, else null. */
  baseCommitSha: string | null;
  /** HEAD commit SHA (40/64-char lowercase hex) when captured from a Git repository, else null. */
  headCommitSha: string | null;
  /** Base ref string when provided, else null. */
  baseRef: string | null;
  /** Whether the working tree had uncommitted changes when captured. */
  workingTreeDirty: boolean;
}

export interface CaptureGitBindingOptions {
  /** Optional base ref (branch, tag, or commit SHA) for computing `unifiedDiffSha256` against `HEAD`. */
  baseRef?: string;
  /** Optional explicit unified diff text (normalized and hashed instead of running `git diff`). */
  diffText?: string;
  /** Allow capturing from a dirty working tree (default: `false` — fail closed). */
  allowDirty?: boolean;
  /** Allow fallback to deterministic SHA-256 tree digest when `repoDir` is not a Git repository (default: `false`). */
  allowNonGitFallback?: boolean;
  /** Injectable git command executor for offline unit tests. */
  gitExec?: GitBindingExecFn;
}

export interface VerifyGitBindingOptions {
  /** Fail closed unless the signed statement carries a valid `gitBinding`. */
  requireGitBinding?: boolean;
  /** Fail closed unless `gitBinding.gitTreeSha` matches this lowercase 40- or 64-char hex SHA. */
  expectedTreeSha?: string;
  /** Fail closed unless `gitBinding.unifiedDiffSha256` matches this lowercase 64-char hex SHA-256. */
  expectedDiffSha?: string;
  /** Local repository directory to capture and verify against the signed `gitBinding`. */
  verifyGitRepoDir?: string;
  /** Optional base ref used when capturing `verifyGitRepoDir`. */
  baseRef?: string;
  /** Allow verifying a signed `gitBinding` that was captured from a dirty working tree (default: `false` — fail closed). */
  allowDirtyBinding?: boolean;
  /** Injectable git command executor for offline unit tests. */
  gitExec?: GitBindingExecFn;
}

export interface GitBindingVerifyCheck {
  name: string;
  ok: boolean;
  detail?: string;
}

const MAX_REF_LENGTH = 256;
const MAX_GIT_BUFFER_BYTES = 64 * 1024 * 1024;
const IGNORED_TREE_DIRS = new Set(['.git', 'node_modules']);

/** Strict lowercase hex check for Git OIDs (40-char SHA-1 or 64-char SHA-256), rejecting all-zero OIDs. */
function isValidGitOid(value: unknown): value is string {
  return typeof value === 'string' && (/^[0-9a-f]{40}$/.test(value) || /^[0-9a-f]{64}$/.test(value)) && !/^0+$/.test(value);
}

/** Strict lowercase 64-char hex SHA-256 check, rejecting all-zero digests. */
function isValidSha256(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value) && !/^0+$/.test(value);
}

/**
 * Validates a Git revision reference against flag injection, path traversal, and ref-format
 * characters disallowed by `git check-ref-format`.
 */
function isValidGitRef(ref: unknown): boolean {
  if (typeof ref !== 'string') return false;
  if (ref.length === 0 || ref.length > MAX_REF_LENGTH) return false;
  if (ref.startsWith('-') || ref.startsWith('/') || ref.endsWith('/') || ref.endsWith('.') || ref.endsWith('.lock')) {
    return false;
  }
  if (ref.includes('..') || ref.includes('@{') || ref.includes('//')) return false;
  if (/[\x00-\x1f\x7f\s~^:?*[\]\\]/.test(ref)) return false;
  return true;
}

function assertValidGitRef(ref: string): void {
  if (!isValidGitRef(ref)) {
    throw new Error(`git-binding: invalid git ref "${ref.replace(/[\x00-\x1f\x7f]/g, '?')}"`);
  }
}

function timingSafeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function defaultGitExec(args: readonly string[], cwd: string): GitBindingExecResult {
  const res = spawnSync('git', [...args], {
    cwd,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    maxBuffer: MAX_GIT_BUFFER_BYTES,
  });
  return {
    status: res.status,
    stdout: typeof res.stdout === 'string' ? res.stdout : '',
    stderr: typeof res.stderr === 'string' ? res.stderr : '',
    ...(res.error ? { error: res.error } : {}),
  };
}

/**
 * Normalizes unified diff text so Windows CRLF and Linux LF inputs hash identically:
 * strips a leading UTF-8 BOM, converts `\r\n` and `\r` to `\n`, and canonicalizes
 * a single trailing `\n` (empty input remains `''`).
 */
export function normalizeDiffForHash(diffText: string): string {
  const withoutBom = diffText.startsWith('\uFEFF') ? diffText.slice(1) : diffText;
  if (withoutBom.length === 0) return '';
  const lf = withoutBom.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const trimmed = lf.replace(/\n+$/, '');
  return trimmed.length === 0 ? '' : `${trimmed}\n`;
}

/** Computes the lowercase 64-character SHA-256 hex digest of an LF-normalized unified diff. */
export function computeUnifiedDiffSha256(diffText: string): string {
  return createHash('sha256').update(normalizeDiffForHash(diffText), 'utf8').digest('hex');
}

/**
 * Computes a deterministic SHA-256 tree digest across all regular files in `repoDir`
 * (excluding `.git` and `node_modules`, and skipping any symlink that escapes `repoDir`).
 * Files are sorted by POSIX relative path using binary code-point order and hashed as
 * `posixPath + '\0' + sha256(fileBytes) + '\n'`.
 */
export function computeDeterministicTreeDigest(repoDir: string): string {
  const resolved = path.resolve(repoDir);
  if (!existsSync(resolved) || !statSync(resolved).isDirectory()) {
    throw new Error(`computeDeterministicTreeDigest: "${resolved}" is not an existing directory`);
  }
  const rootReal = realpathSync(resolved);
  const visitedDirs = new Set<string>([rootReal]);
  const files: { relPosix: string; absPath: string }[] = [];

  const isInsideRoot = (candidateReal: string): boolean =>
    candidateReal === rootReal || candidateReal.startsWith(rootReal + path.sep);

  const walk = (dir: string, relPrefix: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (IGNORED_TREE_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const lst = lstatSync(fullPath);

      if (lst.isSymbolicLink()) {
        let targetReal: string;
        try {
          targetReal = realpathSync(fullPath);
        } catch {
          // Skip dangling symlinks.
          continue;
        }
        if (!isInsideRoot(targetReal)) continue;
        const targetStat = statSync(targetReal);
        if (targetStat.isDirectory()) {
          if (!visitedDirs.has(targetReal)) {
            visitedDirs.add(targetReal);
            walk(targetReal, relPosix);
          }
        } else if (targetStat.isFile()) {
          files.push({ relPosix, absPath: targetReal });
        }
        continue;
      }

      if (lst.isDirectory()) {
        const dirReal = realpathSync(fullPath);
        if (isInsideRoot(dirReal) && !visitedDirs.has(dirReal)) {
          visitedDirs.add(dirReal);
          walk(fullPath, relPosix);
        }
      } else if (lst.isFile()) {
        files.push({ relPosix, absPath: fullPath });
      }
    }
  };

  walk(rootReal, '');
  files.sort((a, b) => (a.relPosix < b.relPosix ? -1 : a.relPosix > b.relPosix ? 1 : 0));

  const treeHash = createHash('sha256');
  for (const f of files) {
    const fileDigest = createHash('sha256').update(readFileSync(f.absPath)).digest('hex');
    treeHash.update(`${f.relPosix}\0${fileDigest}\n`, 'utf8');
  }
  return treeHash.digest('hex');
}

/**
 * Captures cryptographic Git tree & optional unified diff evidence from `repoDir`.
 * Fails closed when `repoDir` is not a Git repository (unless `allowNonGitFallback: true`),
 * when the working tree is dirty (unless `allowDirty: true`), or when `baseRef` is invalid.
 */
export function captureGitBinding(repoDir: string, opts: CaptureGitBindingOptions = {}): GitBindingEvidence {
  const absDir = path.resolve(repoDir);
  if (!existsSync(absDir) || !statSync(absDir).isDirectory()) {
    throw new Error(`captureGitBinding: "${absDir}" is not an existing directory`);
  }
  if (opts.baseRef !== undefined) assertValidGitRef(opts.baseRef);

  const exec = opts.gitExec ?? defaultGitExec;
  const runGit = (subArgs: readonly string[]): GitBindingExecResult =>
    exec(['-c', 'core.autocrlf=false', ...subArgs], absDir);

  const insideRes = runGit(['rev-parse', '--is-inside-work-tree']);
  const insideGit = !insideRes.error && insideRes.status === 0 && insideRes.stdout.trim() === 'true';

  if (!insideGit) {
    if (opts.allowNonGitFallback === true) {
      if (opts.baseRef !== undefined && opts.diffText === undefined) {
        throw new Error('captureGitBinding: baseRef requires a Git repository when diffText is not supplied');
      }
      const evidence: GitBindingEvidence = {
        schemaVersion: GIT_BINDING_SCHEMA_VERSION,
        treeDigestMode: 'deterministic-sha256-tree',
        gitTreeSha: computeDeterministicTreeDigest(absDir),
        unifiedDiffSha256: opts.diffText !== undefined ? computeUnifiedDiffSha256(opts.diffText) : null,
        baseCommitSha: null,
        headCommitSha: null,
        baseRef: opts.baseRef ?? null,
        workingTreeDirty: false,
      };
      const errs = validateGitBinding(evidence);
      if (errs.length > 0) throw new Error(`captureGitBinding: invalid binding produced: ${errs.join('; ')}`);
      return evidence;
    }
    const detail = insideRes.error?.message || insideRes.stderr.trim() || 'not a Git repository';
    throw new Error(`captureGitBinding: "${absDir}" is not a Git repository (${detail})`);
  }

  const statusRes = runGit(['status', '--porcelain']);
  if (statusRes.error || statusRes.status !== 0) {
    throw new Error(`captureGitBinding: git status failed: ${statusRes.error?.message || statusRes.stderr.trim()}`);
  }
  const workingTreeDirty = statusRes.stdout.trim().length > 0;
  if (workingTreeDirty && opts.allowDirty !== true) {
    throw new Error('captureGitBinding: working tree is dirty (uncommitted changes present); commit changes or pass allowDirty: true');
  }

  const treeRes = runGit(['rev-parse', '--verify', 'HEAD^{tree}']);
  if (treeRes.error || treeRes.status !== 0) {
    throw new Error(`captureGitBinding: failed to resolve HEAD^{tree}: ${treeRes.error?.message || treeRes.stderr.trim()}`);
  }
  const gitTreeSha = treeRes.stdout.trim().toLowerCase();

  const headRes = runGit(['rev-parse', '--verify', 'HEAD^{commit}']);
  if (headRes.error || headRes.status !== 0) {
    throw new Error(`captureGitBinding: failed to resolve HEAD^{commit}: ${headRes.error?.message || headRes.stderr.trim()}`);
  }
  const headCommitSha = headRes.stdout.trim().toLowerCase();

  let baseCommitSha: string | null = null;
  let unifiedDiffSha256: string | null = null;
  const baseRef = opts.baseRef ?? null;

  if (baseRef !== null) {
    const baseRes = runGit(['rev-parse', '--verify', `${baseRef}^{commit}`]);
    if (baseRes.error || baseRes.status !== 0) {
      throw new Error(`captureGitBinding: failed to resolve baseRef "${baseRef}": ${baseRes.error?.message || baseRes.stderr.trim()}`);
    }
    baseCommitSha = baseRes.stdout.trim().toLowerCase();
  }

  if (opts.diffText !== undefined) {
    unifiedDiffSha256 = computeUnifiedDiffSha256(opts.diffText);
  } else if (baseCommitSha !== null) {
    const diffRes = runGit(['diff', '--binary', baseCommitSha, headCommitSha]);
    if (diffRes.error || diffRes.status !== 0) {
      throw new Error(`captureGitBinding: git diff failed: ${diffRes.error?.message || diffRes.stderr.trim()}`);
    }
    unifiedDiffSha256 = computeUnifiedDiffSha256(diffRes.stdout);
  }

  const evidence: GitBindingEvidence = {
    schemaVersion: GIT_BINDING_SCHEMA_VERSION,
    treeDigestMode: 'git-tree-oid',
    gitTreeSha,
    unifiedDiffSha256,
    baseCommitSha,
    headCommitSha,
    baseRef,
    workingTreeDirty,
  };
  const errs = validateGitBinding(evidence);
  if (errs.length > 0) {
    throw new Error(`captureGitBinding: invalid git binding evidence: ${errs.join('; ')}`);
  }
  return evidence;
}

/**
 * Strict fail-closed structural validator for untrusted `GitBindingEvidence` JSON.
 * Rejects malformed, short, uppercase, non-hex, or all-zero OIDs / SHA-256 digests.
 */
export function validateGitBinding(binding: unknown): string[] {
  if (!binding || typeof binding !== 'object' || Array.isArray(binding)) {
    return ['gitBinding must be a plain object'];
  }
  const b = binding as Record<string, unknown>;
  const errors: string[] = [];

  if (b.schemaVersion !== GIT_BINDING_SCHEMA_VERSION) {
    errors.push(`schemaVersion must be "${GIT_BINDING_SCHEMA_VERSION}"`);
  }
  const validMode = b.treeDigestMode === 'git-tree-oid' || b.treeDigestMode === 'deterministic-sha256-tree';
  if (!validMode) {
    errors.push(`treeDigestMode must be "git-tree-oid" or "deterministic-sha256-tree"`);
  }
  if (b.treeDigestMode === 'deterministic-sha256-tree') {
    if (!isValidSha256(b.gitTreeSha)) {
      errors.push('gitTreeSha must be a non-zero 64-character lowercase hex SHA-256 digest');
    }
  } else if (!isValidGitOid(b.gitTreeSha)) {
    errors.push('gitTreeSha must be a non-zero 40- or 64-character lowercase hex Git tree OID');
  }
  if (b.unifiedDiffSha256 !== null && !isValidSha256(b.unifiedDiffSha256)) {
    errors.push('unifiedDiffSha256 must be null or a non-zero 64-character lowercase hex SHA-256 digest');
  }
  if (b.baseCommitSha !== null && !isValidGitOid(b.baseCommitSha)) {
    errors.push('baseCommitSha must be null or a non-zero 40- or 64-character lowercase hex commit SHA');
  }
  if (b.headCommitSha !== null && !isValidGitOid(b.headCommitSha)) {
    errors.push('headCommitSha must be null or a non-zero 40- or 64-character lowercase hex commit SHA');
  }
  if (b.baseRef !== null && !isValidGitRef(b.baseRef)) {
    errors.push('baseRef must be null or a valid git ref');
  }
  if (typeof b.workingTreeDirty !== 'boolean') {
    errors.push('workingTreeDirty must be a boolean');
  }

  return errors;
}

/**
 * Verifies a signed `GitBindingEvidence` record against caller expectations and/or a live
 * repository checkout using constant-time (`crypto.timingSafeEqual`) digest comparison.
 *
 * Backward compatibility: when no expectation options are set and `binding` is `undefined`,
 * returns `[]` so v1.2–v1.8 bundles continue to verify cleanly.
 */
export function verifyGitBinding(
  binding: GitBindingEvidence | undefined,
  opts: VerifyGitBindingOptions = {},
): GitBindingVerifyCheck[] {
  const checks: GitBindingVerifyCheck[] = [];
  const hasExpectation = Boolean(
    opts.requireGitBinding ||
      opts.expectedTreeSha !== undefined ||
      opts.expectedDiffSha !== undefined ||
      opts.verifyGitRepoDir !== undefined,
  );

  if (!hasExpectation) {
    if (binding !== undefined) {
      const errs = validateGitBinding(binding);
      checks.push({
        name: 'git-binding-valid',
        ok: errs.length === 0,
        ...(errs.length > 0 ? { detail: errs.join('; ') } : {}),
      });
      if (errs.length === 0 && binding.workingTreeDirty === true && opts.allowDirtyBinding !== true) {
        checks.push({
          name: 'git-binding-clean',
          ok: false,
          detail: 'signed gitBinding was captured from a dirty working tree (workingTreeDirty: true)',
        });
      }
    }
    return checks;
  }

  if (binding === undefined) {
    checks.push({
      name: 'git-binding-present',
      ok: false,
      detail: 'signed statement does not carry gitBinding evidence',
    });
    return checks;
  }
  checks.push({ name: 'git-binding-present', ok: true });

  const validationErrors = validateGitBinding(binding);
  checks.push({
    name: 'git-binding-valid',
    ok: validationErrors.length === 0,
    ...(validationErrors.length > 0 ? { detail: validationErrors.join('; ') } : {}),
  });
  if (validationErrors.length > 0) return checks;

  const cleanOk = binding.workingTreeDirty === false || opts.allowDirtyBinding === true;
  checks.push({
    name: 'git-binding-clean',
    ok: cleanOk,
    ...(cleanOk
      ? {}
      : { detail: 'signed gitBinding was captured from a dirty working tree (workingTreeDirty: true)' }),
  });

  if (opts.expectedTreeSha !== undefined) {
    const expectedOk =
      binding.treeDigestMode === 'deterministic-sha256-tree'
        ? isValidSha256(opts.expectedTreeSha)
        : isValidGitOid(opts.expectedTreeSha);
    if (!expectedOk) {
      checks.push({
        name: 'git-tree-sha',
        ok: false,
        detail: 'expectedTreeSha must be a non-zero 40- or 64-character lowercase hex SHA',
      });
    } else {
      const match = timingSafeEqualHex(binding.gitTreeSha, opts.expectedTreeSha);
      checks.push({
        name: 'git-tree-sha',
        ok: match,
        detail: match
          ? binding.gitTreeSha
          : `tree SHA drift: expected ${opts.expectedTreeSha}, signed ${binding.gitTreeSha}`,
      });
    }
  }

  if (opts.expectedDiffSha !== undefined) {
    if (!isValidSha256(opts.expectedDiffSha)) {
      checks.push({
        name: 'git-diff-sha256',
        ok: false,
        detail: 'expectedDiffSha must be a non-zero 64-character lowercase hex SHA-256 digest',
      });
    } else if (binding.unifiedDiffSha256 === null) {
      checks.push({
        name: 'git-diff-sha256',
        ok: false,
        detail: 'signed gitBinding does not carry a unifiedDiffSha256 digest',
      });
    } else {
      const match = timingSafeEqualHex(binding.unifiedDiffSha256, opts.expectedDiffSha);
      checks.push({
        name: 'git-diff-sha256',
        ok: match,
        detail: match
          ? binding.unifiedDiffSha256
          : `diff SHA-256 drift: expected ${opts.expectedDiffSha}, signed ${binding.unifiedDiffSha256}`,
      });
    }
  }

  if (opts.verifyGitRepoDir !== undefined) {
    let live: GitBindingEvidence;
    try {
      const effectiveBaseRef = opts.baseRef ?? binding.baseRef ?? undefined;
      live = captureGitBinding(opts.verifyGitRepoDir, {
        ...(effectiveBaseRef !== undefined ? { baseRef: effectiveBaseRef } : {}),
        allowDirty: false,
        allowNonGitFallback: binding.treeDigestMode === 'deterministic-sha256-tree',
        gitExec: opts.gitExec,
      });
    } catch (e) {
      checks.push({
        name: 'git-repo-capture',
        ok: false,
        detail: e instanceof Error ? e.message : String(e),
      });
      return checks;
    }

    const treeCheckName = opts.expectedTreeSha !== undefined ? 'git-repo-tree-sha' : 'git-tree-sha';
    const treeMatch =
      binding.treeDigestMode === live.treeDigestMode && timingSafeEqualHex(binding.gitTreeSha, live.gitTreeSha);
    checks.push({
      name: treeCheckName,
      ok: treeMatch,
      detail: treeMatch
        ? live.gitTreeSha
        : `repository tree SHA drift: checkout ${live.gitTreeSha} (${live.treeDigestMode}), signed ${binding.gitTreeSha} (${binding.treeDigestMode})`,
    });

    const diffCheckName = opts.expectedDiffSha !== undefined ? 'git-repo-diff-sha256' : 'git-diff-sha256';
    if (binding.unifiedDiffSha256 !== null) {
      if (live.unifiedDiffSha256 === null) {
        checks.push({
          name: diffCheckName,
          ok: false,
          detail: 'signed gitBinding carries unifiedDiffSha256, but repository capture had no baseRef to recompute the diff',
        });
      } else {
        const diffMatch = timingSafeEqualHex(binding.unifiedDiffSha256, live.unifiedDiffSha256);
        checks.push({
          name: diffCheckName,
          ok: diffMatch,
          detail: diffMatch
            ? live.unifiedDiffSha256
            : `repository diff SHA-256 drift: checkout ${live.unifiedDiffSha256}, signed ${binding.unifiedDiffSha256}`,
        });
      }
    } else if (opts.baseRef !== undefined && live.unifiedDiffSha256 !== null) {
      checks.push({
        name: diffCheckName,
        ok: false,
        detail: 'baseRef requested unified diff verification, but signed gitBinding carries no unifiedDiffSha256',
      });
    }
  }

  return checks;
}
