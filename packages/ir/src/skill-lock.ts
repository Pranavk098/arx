/**
 * Skill lockfile pinning & rug-pull drift detection (parallel to the MCP TOFU lock).
 *
 * Every regular file of an installed skill directory is pinned by raw-byte SHA-256 in
 * `arx.skills.lock.json`; any later silent change, addition or removal — of a whole skill
 * or of a single file — is reported as typed drift so CI can re-gate only changed skills.
 */
import { lstatSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { canonicalJson, sha256Hex } from './canonical.js';
import { ENTRYPOINT, splitFrontmatter } from './ingest.js';
import { decodeBlob } from './text.js';
import { IGNORED_DIRS } from './walk.js';

export const SKILL_LOCK_VERSION = '1' as const;

export interface SkillLockFileEntry {
  /** POSIX relative path inside the skill directory (e.g. 'SKILL.md', 'scripts/setup.sh'). */
  path: string;
  bytes: number;
  sha256: string;
}

export interface PinnedSkillEntry {
  slug: string;
  /** POSIX path relative to workspaceRoot (or normalized dir name). */
  dir: string;
  /** Canonical SHA-256 of the sorted `{ path, sha256 }[]` file tree (matches directory state bit-for-bit). */
  treeSha256: string;
  fileCount: number;
  files: SkillLockFileEntry[];
}

export interface SkillPinLock {
  lockVersion: '1';
  generatedAt: string;
  skills: PinnedSkillEntry[];
}

export interface SkillDriftItem {
  slug: string;
  dir: string;
  kind: 'added-skill' | 'removed-skill' | 'modified-file' | 'added-file' | 'removed-file';
  filePath?: string;
  expectedSha256?: string;
  actualSha256?: string;
}

export interface SkillDriftReport {
  ok: boolean;
  /** Slugs that drifted or were newly added (for CI `--changed-only` re-gating!). */
  changedSkills: string[];
  drifts: SkillDriftItem[];
}

const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const toPosix = (p: string): string => p.split(path.sep).join('/');

function treeDigest(files: readonly SkillLockFileEntry[]): string {
  return sha256Hex(canonicalJson(files.map((f) => ({ path: f.path, sha256: f.sha256 }))));
}

/** Frontmatter `name` when SKILL.md declares one, else the directory basename. */
function slugOf(root: string, files: readonly SkillLockFileEntry[]): string {
  const fallback = path.basename(root);
  if (!files.some((f) => f.path === ENTRYPOINT)) return fallback;
  const decoded = decodeBlob(readFileSync(path.join(root, ENTRYPOINT)), ENTRYPOINT);
  if (decoded.binary) return fallback;
  const name = splitFrontmatter(decoded.text).data['name'];
  return typeof name === 'string' && name.trim() !== '' ? name.trim() : fallback;
}

/**
 * Hashes every regular file under `skillDir` (raw bytes; `.git`, `node_modules` and symlinks
 * are skipped) into a deterministic pin entry. `baseDir` makes `dir` a workspace-relative
 * POSIX path; without it `dir` is the normalized directory name.
 */
export function hashSkillDirectory(skillDir: string, baseDir?: string): PinnedSkillEntry {
  const root = path.resolve(skillDir);
  if (!lstatSync(root).isDirectory()) throw new Error(`not a directory: ${root}`);
  const files: SkillLockFileEntry[] = [];
  const walk = (rel: string): void => {
    for (const e of readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) continue; // a link could point outside the skill root
      if (e.isDirectory()) {
        if (!IGNORED_DIRS.has(e.name)) walk(childRel);
      } else if (e.isFile()) {
        const buf = readFileSync(path.join(root, ...childRel.split('/')));
        files.push({ path: childRel, bytes: buf.length, sha256: sha256Hex(buf) });
      }
    }
  };
  walk('');
  files.sort((a, b) => byString(a.path, b.path));
  const dir = baseDir === undefined ? path.basename(root) : toPosix(path.relative(path.resolve(baseDir), root));
  return { slug: slugOf(root, files), dir, treeSha256: treeDigest(files), fileCount: files.length, files };
}

export function createSkillPinLock(skillDirs: readonly string[], opts: { baseDir?: string; now?: Date } = {}): SkillPinLock {
  const skills = skillDirs.map((d) => hashSkillDirectory(d, opts.baseDir));
  const seen = new Set<string>();
  for (const s of skills) {
    if (seen.has(s.slug)) throw new Error(`duplicate skill slug '${s.slug}' (${s.dir}): slugs must be unique to pin`);
    seen.add(s.slug);
  }
  skills.sort((a, b) => byString(a.slug, b.slug) || byString(a.dir, b.dir));
  return { lockVersion: SKILL_LOCK_VERSION, generatedAt: (opts.now ?? new Date()).toISOString(), skills };
}

export function writeSkillPinLock(filePath: string, lock: SkillPinLock): void {
  writeFileSync(filePath, `${canonicalJson(lock)}\n`, 'utf8');
}

export function readSkillPinLock(filePath: string): SkillPinLock {
  function invalid(message: string): never {
    throw new Error(`${filePath}: ${message}`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(filePath, 'utf8'));
  } catch (e) {
    invalid(`cannot read skill pin lock: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) invalid('not a skill pin lock object');
  const obj = raw as Record<string, unknown>;
  if (obj.lockVersion !== SKILL_LOCK_VERSION) invalid(`not a skill pin lock v${SKILL_LOCK_VERSION}`);
  if (typeof obj.generatedAt !== 'string') invalid('generatedAt must be a string');
  if (!Array.isArray(obj.skills)) invalid('skills must be an array');
  for (const s of obj.skills) {
    if (s === null || typeof s !== 'object' || Array.isArray(s)) invalid('each skill entry must be an object');
    const entry = s as Record<string, unknown>;
    if (typeof entry.slug !== 'string' || typeof entry.dir !== 'string' || typeof entry.treeSha256 !== 'string') {
      invalid('skill entry slug/dir/treeSha256 must be strings');
    }
    if (!Array.isArray(entry.files)) invalid(`skill '${entry.slug}': files must be an array`);
    const files = entry.files as Record<string, unknown>[];
    if (entry.fileCount !== files.length) invalid(`skill '${entry.slug}': fileCount does not match files.length`);
    for (const f of files) {
      if (f === null || typeof f !== 'object' || typeof f.path !== 'string' || typeof f.sha256 !== 'string' || typeof f.bytes !== 'number' || !Number.isInteger(f.bytes) || f.bytes < 0) {
        invalid(`skill '${entry.slug}': each file needs a string path/sha256 and a non-negative integer bytes`);
      }
    }
    const tree = treeDigest(files.map((f) => ({ path: f.path as string, bytes: f.bytes as number, sha256: f.sha256 as string })));
    if (tree !== entry.treeSha256) invalid(`skill '${entry.slug}': treeSha256 does not match its files`);
  }
  return raw as SkillPinLock;
}

/**
 * Compares the current on-disk state of `skillDirs` against the lock: whole skills added or
 * removed, and per-file modified/added/removed drifts with expected vs actual SHA-256 digests.
 */
export function verifySkillPinLock(skillDirs: readonly string[], lock: SkillPinLock, opts: { baseDir?: string } = {}): SkillDriftReport {
  const current = new Map<string, PinnedSkillEntry>();
  for (const d of skillDirs) {
    const entry = hashSkillDirectory(d, opts.baseDir);
    current.set(entry.slug, entry);
  }
  const pinned = new Map(lock.skills.map((s) => [s.slug, s]));
  const drifts: SkillDriftItem[] = [];
  const changed = new Set<string>();
  for (const slug of [...new Set([...current.keys(), ...pinned.keys()])].sort(byString)) {
    const now = current.get(slug);
    const was = pinned.get(slug);
    if (!was) {
      drifts.push({ slug, dir: now!.dir, kind: 'added-skill' });
      changed.add(slug);
      continue;
    }
    if (!now) {
      drifts.push({ slug, dir: was.dir, kind: 'removed-skill' });
      changed.add(slug);
      continue;
    }
    const wasFiles = new Map(was.files.map((f) => [f.path, f]));
    const nowFiles = new Map(now.files.map((f) => [f.path, f]));
    let drifted = false;
    for (const p of [...new Set([...wasFiles.keys(), ...nowFiles.keys()])].sort(byString)) {
      const w = wasFiles.get(p);
      const n = nowFiles.get(p);
      if (!w) {
        drifts.push({ slug, dir: now.dir, kind: 'added-file', filePath: p, actualSha256: n!.sha256 });
      } else if (!n) {
        drifts.push({ slug, dir: now.dir, kind: 'removed-file', filePath: p, expectedSha256: w.sha256 });
      } else if (w.sha256 !== n.sha256) {
        drifts.push({ slug, dir: now.dir, kind: 'modified-file', filePath: p, expectedSha256: w.sha256, actualSha256: n.sha256 });
      } else {
        continue;
      }
      drifted = true;
    }
    if (drifted) changed.add(slug);
  }
  return { ok: drifts.length === 0, changedSkills: [...changed].sort(byString), drifts };
}
