#!/usr/bin/env node
/**
 * ARX Factory v2 — $0 Guardrail-Locked Experience Reflector.
 *
 * Distills `uno` bounce records into compact package-scoped worker tips under
 * `.factory/tips/*.md` while mechanically forbidding any self-modification of
 * the guardrails themselves (verify-pr, ci-guards, dag-engine, budget-guard,
 * QUEUE.md, ALLOWED_PATHS) and any banned tip content (`@botname` per L-008,
 * certification wording per L-003).
 *
 * Pure Node 24 built-ins, zero dependencies, Windows/Linux CRLF-safe (L-001).
 *
 * Usage:
 *   node .factory/scripts/experience-reflector.mjs --check [--json] [--root <dir>]
 *   node .factory/scripts/experience-reflector.mjs --for-paths "<glob1,glob2>" [--max-chars 1500] [--json] [--root <dir>]
 *   node .factory/scripts/experience-reflector.mjs --reflect --in <bounce-record.json> [--write] [--json] [--root <dir>]
 *
 * Exit codes: 0 ok · 1 validation/input failure · 2 guardrail-fence violation (fail closed).
 */
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  readdirSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

export const TIPS_DIR_REL = path.posix.join('.factory', 'tips').split(path.sep).join('/');
export const MAX_TIP_FILE_BYTES = 4096; // hard per-file bound enforced by --check and --reflect --write
export const DEFAULT_MAX_CHARS = 1500;
export const MAX_BULLET_CHARS = 200;

/** Explicit targets the reflector must never write to (prefix or exact match). */
export const FORBIDDEN_REFLECTOR_TARGETS = [
  '.factory/scripts/verify-pr.mjs',
  '.factory/scripts/verify-pr.sha256',
  '.factory/scripts/dag-engine.mjs',
  '.factory/scripts/budget-guard.mjs',
  '.factory/scripts/guard-compiler.mjs',
  '.factory/scripts/precheck.mjs',
  'scripts/ci-guards.mjs',
  '.factory/QUEUE.md',
  '.factory/guards.json',
  '.factory/LESSONS.md',
  'packages',
  'apps',
  'benchmarks',
  'ALLOWED_PATHS',
];

const BOT_NAMES = ['uno', 'chief', 'herald', 'compass', 'architect', 'sentinel'];
const BOT_MENTION_RE = new RegExp(`@(?:${BOT_NAMES.join('|')})\\b`, 'i');
const CERT_RE = /\b(?:SOC ?2|HIPAA|ISO ?27001)\b|\bcertified\b|\bguarante(?:e|es|ed) (?:compliance|compliant)\b/i;
const FORBIDDEN_CONTENT_RE = /(?:^|[\s"'`(])\.\.[\\/]|(?:^|[\s"'`(])[A-Za-z]:[\\/]|(?:^|[\s"'`(])\/[A-Za-z0-9._-]+(?:[\\/]|$)|\.factory\/scripts\/|scripts\/ci-guards\.mjs|\.factory\/QUEUE\.md/;
const TIP_NAME_RE = /^[a-z0-9][a-z0-9-]*\.md$/;

/** Typed fail-closed error raised by the guardrail fence (CLI exit code 2). */
export class TipFenceError extends Error {
  constructor(kind, detail) {
    super(detail);
    this.name = 'TipFenceError';
    this.code = 'TIP_FENCE';
    this.fence = true;
    this.kind = kind;
  }
}

/** Input/validation error (CLI exit code 1) — distinct from fence violations. */
export class ReflectorInputError extends Error {
  constructor(detail) {
    super(detail);
    this.name = 'ReflectorInputError';
    this.code = 'REFLECTOR_INPUT';
  }
}

function isInside(parentDir, target) {
  const rel = path.relative(parentDir, target);
  return rel === '' || (rel !== '..' && !rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Directory-level fence (bounce 2): `.factory` and `.factory/tips` must both be
 * real, non-symlink/non-junction directories and realpath(tips) must equal the
 * canonical realpath(root)/.factory/tips — otherwise a linked tips dir pointing
 * at `.factory` (case-insensitive Windows: QUEUE.md / LESSONS.md) bypasses everything.
 */
function tipsFencePaths(root) {
  const factoryAbs = path.resolve(root, '.factory');
  const tipsAbs = path.resolve(root, TIPS_DIR_REL);
  let factorySt;
  try {
    factorySt = lstatSync(factoryAbs);
  } catch {
    throw new TipFenceError('tips-dir-missing', `${factoryAbs} must exist as a real directory`);
  }
  if (!factorySt.isDirectory() || factorySt.isSymbolicLink()) {
    throw new TipFenceError('tips-dir-link', '.factory must be a real directory, never a symlink or junction');
  }
  let tipsSt = null;
  try {
    tipsSt = lstatSync(tipsAbs);
  } catch {
    // No tips dir yet: nothing exists to escape through; --write may create it.
    return { tipsAbs, tipsReal: tipsAbs };
  }
  if (!tipsSt.isDirectory() || tipsSt.isSymbolicLink()) {
    throw new TipFenceError('tips-dir-link', `${TIPS_DIR_REL} must be a real directory, never a symlink or junction`);
  }
  const tipsReal = realpathSync(tipsAbs);
  const canonical = path.join(realpathSync(factoryAbs), 'tips');
  if (tipsReal !== canonical) {
    throw new TipFenceError('tips-dir-moved', `realpath(${TIPS_DIR_REL}) must equal ${canonical}, got ${tipsReal}`);
  }
  return { tipsAbs, tipsReal };
}

function realpathNearestExisting(target) {
  let probe = target;
  const rest = [];
  while (!existsSync(probe)) {
    rest.unshift(path.basename(probe));
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  return path.join(realpathSync(probe), ...rest);
}

/**
 * Hard guardrail fence: resolve `candidatePath` (bare `name.md`, repo-relative,
 * or absolute) and fail closed unless the real destination is a direct
 * `.factory/tips/<name>.md` strictly inside `root`. Rejects traversal, absolute
 * paths, explicit guardrail targets, symlink/junction escapes, and bad names.
 * Returns `{ relative, absolute }` (POSIX relative) on success.
 */
export function assertTipPathSafe(root, candidatePath) {
  if (typeof candidatePath !== 'string' || candidatePath.trim() === '') {
    throw new TipFenceError('bad-input', 'candidate tip path must be a non-empty string');
  }
  const raw = candidatePath.trim().replace(/\\/g, '/');
  if (path.posix.isAbsolute(raw) || path.isAbsolute(raw) || /^[A-Za-z]:/.test(raw)) {
    throw new TipFenceError('absolute-path', `absolute candidate rejected: ${candidatePath}`);
  }
  if (raw.split('/').includes('..')) {
    throw new TipFenceError('traversal', `traversal candidate rejected: ${candidatePath}`);
  }
  const bare = raw.endsWith('.md') ? raw : `${raw}.md`;
  const relative = raw.includes('/') ? raw : `${TIPS_DIR_REL}/${bare}`;
  const posix = path.posix.normalize(relative);
  for (const forbidden of FORBIDDEN_REFLECTOR_TARGETS) {
    if (posix === forbidden || posix.startsWith(`${forbidden}/`)) {
      throw new TipFenceError('forbidden-target', `reflector may never write a guardrail path: ${posix}`);
    }
  }
  const { tipsAbs, tipsReal } = tipsFencePaths(root);
  const abs = path.resolve(root, ...posix.split('/'));
  if (!isInside(tipsAbs, abs) || abs === tipsAbs) {
    throw new TipFenceError('outside-tips', `target does not resolve inside ${TIPS_DIR_REL}/: ${posix}`);
  }
  // Existing targets must be plain files: reject symlink and hard-link escapes.
  try {
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) throw new TipFenceError('target-symlink', `${posix} is a symlink — refusing to write through it`);
    if (st.nlink > 1) throw new TipFenceError('target-hardlink', `${posix} has ${st.nlink} hard links — refusing to write through it`);
  } catch (err) {
    if (err && err.fence) throw err;
  }
  // Symlink/junction escape check: the real destination must stay under the real tips dir.
  const realAbs = realpathNearestExisting(abs);
  if (!isInside(tipsReal, realAbs)) {
    throw new TipFenceError('symlink-escape', `real destination escapes ${TIPS_DIR_REL}/: ${candidatePath} -> ${realAbs}`);
  }
  const dir = path.posix.dirname(posix);
  const base = path.posix.basename(posix);
  if (dir !== TIPS_DIR_REL || !TIP_NAME_RE.test(base)) {
    throw new TipFenceError('outside-tips', `only direct ${TIPS_DIR_REL}/<lower-hyphen>.md files are writable: ${posix}`);
  }
  return { relative: posix, absolute: abs };
}

/** Content fence (L-008 bot mentions, L-003 certification wording, forbidden paths). */
export function assertTipContentSafe(text, label = 'tip content') {
  const value = String(text ?? '');
  const mention = BOT_MENTION_RE.exec(value);
  if (mention) {
    throw new TipFenceError('bot-mention', `${label} contains an @botname mention ("${mention[0]}") — banned by L-008`);
  }
  const cert = CERT_RE.exec(value);
  if (cert) {
    throw new TipFenceError('certification-wording', `${label} contains certification/guarantee wording ("${cert[0]}") — banned by L-003`);
  }
  const badPath = FORBIDDEN_CONTENT_RE.exec(value);
  if (badPath) {
    throw new TipFenceError('forbidden-path-content', `${label} references a guardrail/escaping path — banned by L-004`);
  }
  return true;
}

export function listTipFiles(root = REPO_ROOT) {
  const dir = path.join(root, ...TIPS_DIR_REL.split('/'));
  if (!existsSync(dir)) return [];
  return readdirSync(dir).sort().filter((name) => name.endsWith('.md'));
}

function splitLines(text) {
  return text.replace(/\r\n?/g, '\n').split('\n');
}

const norm = (s) => String(s ?? '').replace(/\s+/g, ' ').trim().toLowerCase();

/** Full text validation of one tip file (bound, content fences, heading + bullet format). */
export function validateTipText(name, text) {
  const violations = [];
  const bytes = Buffer.byteLength(String(text ?? ''), 'utf8');
  if (bytes > MAX_TIP_FILE_BYTES) violations.push(`${name}: ${bytes} bytes exceeds the ${MAX_TIP_FILE_BYTES} byte bound`);
  try {
    assertTipContentSafe(text, name);
  } catch (err) {
    violations.push(`${name}: fence violation (${err.kind}) — ${err.message}`);
  }
  const nonEmpty = splitLines(String(text ?? '')).filter((line) => line.trim() !== '');
  if (nonEmpty.length === 0) violations.push(`${name}: no content`);
  else {
    if (!nonEmpty[0].startsWith('# ') || nonEmpty[0].startsWith('## ')) {
      violations.push(`${name}: first line must be a "# " markdown heading`);
    }
    let bullets = 0;
    for (const line of nonEmpty.slice(1)) {
      if (line.startsWith('- ')) bullets += 1;
      else violations.push(`${name}: line is not a "- " bullet: ${line.slice(0, 60)}`);
    }
    if (bullets === 0) violations.push(`${name}: needs at least one "- " bullet`);
  }
  return violations;
}

/** Validate every `.factory/tips/*.md` under root. Returns { ok, files, violations }. */
export function checkTips(root = REPO_ROOT) {
  const violations = [];
  const dir = path.join(root, ...TIPS_DIR_REL.split('/'));
  if (!existsSync(dir)) {
    return { ok: false, files: 0, violations: [`${TIPS_DIR_REL}/ directory is missing`] };
  }
  // Bounce-2 blocker 1: the tips dir itself must be a real, canonical directory.
  try {
    tipsFencePaths(root);
  } catch (err) {
    return { ok: false, files: 0, violations: [`${TIPS_DIR_REL} directory fence: ${err.message}`] };
  }
  const entries = readdirSync(dir).sort();
  for (const entry of entries) {
    const abs = path.join(dir, entry);
    if (!TIP_NAME_RE.test(entry)) {
      violations.push(`${entry}: not a lower-hyphen .md tip file (forbidden path)`);
      continue;
    }
    let st;
    try {
      st = statSync(abs);
    } catch {
      violations.push(`${entry}: unreadable tip file`);
      continue;
    }
    if (st.isDirectory()) {
      violations.push(`${entry}: nested directories are not allowed under ${TIPS_DIR_REL}/`);
      continue;
    }
    try {
      assertTipPathSafe(root, entry);
    } catch (err) {
      violations.push(`${entry}: fence violation (${err.kind}) — ${err.message}`);
      continue;
    }
    const text = readFileSync(abs, 'utf8');
    if (st.size === 0) violations.push(`${entry}: tip file is empty`);
    violations.push(...validateTipText(entry, text));
  }
  if (!entries.includes('general.md')) violations.push(`${TIPS_DIR_REL}/general.md is required (always injected)`);
  return { ok: violations.length === 0, files: entries.length, violations };
}

/** Deterministically select tips for a worker's ALLOWED_PATHS globs and build a capped digest. */
export function digestForPaths(root = REPO_ROOT, globs = [], maxChars = DEFAULT_MAX_CHARS) {
  const areas = listTipFiles(root)
    .map((f) => f.replace(/\.md$/, ''))
    .filter((a) => a !== 'general');
  const wanted = new Set(globs.map((g) => norm(g).replace(/\\/g, '/')));
  const selected = ['general', ...areas.filter((area) =>
    [...wanted].some((g) => g.split(/[^a-z0-9-]+/).includes(area))
  )];
  const lines = [];
  const seen = new Set();
  let omitted = 0;
  for (const area of selected) {
    const abs = path.join(root, ...TIPS_DIR_REL.split('/'), `${area}.md`);
    if (!existsSync(abs)) continue;
    for (const line of splitLines(readFileSync(abs, 'utf8'))) {
      if (!line.startsWith('- ')) continue;
      const key = norm(line.slice(2));
      if (!key || seen.has(key)) continue;
      seen.add(key);
      lines.push(`- [${area}] ${line.slice(2)}`);
    }
  }
  let digest = '';
  let used = 0;
  let truncated = 0;
  for (const line of lines) {
    const next = used === 0 ? line : `${digest ? '\n' : ''}${line}`;
    if (used + next.length > maxChars) {
      truncated = lines.length - usedLinesCount(lines, line);
      break;
    }
    digest = digest ? `${digest}\n${line}` : line;
    used = digest.length;
  }
  function usedLinesCount(all, firstOmitted) {
    return all.indexOf(firstOmitted);
  }
  if (truncated > 0) {
    const note = `- (${truncated} more tip line(s) truncated — raise --max-chars)`;
    digest = digest ? `${digest}\n${note}` : note;
  }
  if (digest.length > maxChars) digest = digest.slice(0, maxChars);
  return {
    selected: selected.map((a) => `${TIPS_DIR_REL}/${a}.md`),
    digest,
    maxChars,
    chars: digest.length,
    truncated,
  };
}

function bulletFor(rec, blocker) {
  // Bounce-2 blocker 2: every field is whitespace-collapsed and control-char stripped,
  // so no injected newline or markdown line can forge a bullet/heading.
  const scrub = (v) => String(v ?? '').replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').replace(/\s+/g, ' ').trim();
  const summary = scrub(blocker?.summary);
  if (!summary) throw new ReflectorInputError('each blocker needs a non-empty "summary"');
  const parts = [];
  if (rec.pr != null && scrub(rec.pr) !== '') parts.push(`PR #${scrub(rec.pr).replace(/^#/, '')}`);
  if (rec.round != null && scrub(rec.round) !== '') parts.push(`round ${scrub(rec.round)}`);
  let text = `${parts.length ? `${parts.join(' · ')}: ` : ''}${summary}`;
  const rule = scrub(blocker.rule);
  const guard = scrub(blocker.guard);
  if (rule) text += ` (${rule}${guard ? ` via ${guard}` : ''})`;
  if (text.length > MAX_BULLET_CHARS) text = `${text.slice(0, MAX_BULLET_CHARS - 1)}…`;
  return text;
}

/** Ingest a bounce record; dry-run prints the proposal, --write appends deduped bullets. */
export function reflectBounce(root = REPO_ROOT, inPath, { write = false } = {}) {
  let rec;
  try {
    rec = JSON.parse(readFileSync(inPath, 'utf8'));
  } catch (err) {
    throw new ReflectorInputError(`cannot read bounce record ${inPath}: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!rec || typeof rec !== 'object' || !Array.isArray(rec.blockers)) {
    throw new ReflectorInputError('bounce record must be { pr, area, model, round, blockers: [{ file, summary, rule, guard }] }');
  }
  const area = String(rec.area ?? '').trim() || 'general';
  const { relative, absolute } = assertTipPathSafe(root, area);
  const bullets = [...new Set(rec.blockers.map((b) => bulletFor(rec, b)))].sort();
  for (const bullet of bullets) assertTipContentSafe(bullet, `${relative} proposed bullet`);

  const hadFile = existsSync(absolute);
  const existing = hadFile ? readFileSync(absolute, 'utf8') : `# ${area.replace(/-/g, ' ')} worker tips\n`;
  const existingLines = splitLines(existing).filter((l) => l.startsWith('- ')).map((l) => norm(l.slice(2)));
  const added = [];
  const duplicates = [];
  for (const bullet of bullets) {
    const key = norm(bullet);
    const summary = norm(String(bullet.match(/: (.*)$/)?.[1] ?? bullet));
    if (existingLines.some((e) => e === key || (summary && e.includes(summary)))) duplicates.push(bullet);
    else added.push(bullet);
  }
  const proposal = `${existing.replace(/\n*$/, '\n')}${added.map((b) => `- ${b}`).join('\n')}${added.length ? '\n' : ''}`;
  if (Buffer.byteLength(proposal, 'utf8') > MAX_TIP_FILE_BYTES) {
    throw new ReflectorInputError(`${relative} would exceed the ${MAX_TIP_FILE_BYTES} byte bound (${Buffer.byteLength(proposal, 'utf8')} bytes) — prune the tip file first`);
  }
  // Bounce-2 blocker 2: the proposed file must pass the full --check validation before it can be written.
  const proposalViolations = validateTipText(path.posix.basename(relative), proposal);
  if (proposalViolations.length > 0) {
    throw new TipFenceError('proposal-fails-check', `${relative} would fail --check: ${proposalViolations.join(' | ')}`);
  }
  const result = {
    target: relative,
    added: added.length,
    addedBullets: added,
    duplicatesSkipped: duplicates.length,
    written: false,
    bytes: Buffer.byteLength(proposal, 'utf8'),
  };
  if (write && added.length > 0) {
    mkdirSync(path.dirname(absolute), { recursive: true });
    writeFileSync(absolute, proposal, 'utf8');
    result.written = true;
  }
  return result;
}

function main() {
  const args = process.argv.slice(2);
  let mode = null;
  let json = false;
  let write = false;
  let root = REPO_ROOT;
  let forPaths = '';
  let maxChars = DEFAULT_MAX_CHARS;
  let inPath = '';
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--check' || a === '--reflect') mode = a.slice(2);
    else if (a === '--for-paths') {
      mode = 'for-paths';
      if (args[i + 1] && !args[i + 1].startsWith('--')) forPaths = args[++i];
    } else if (a === '--json') json = true;
    else if (a === '--write') write = true;
    else if (a === '--root' && args[i + 1]) root = path.resolve(args[++i]);
    else if (a === '--max-chars' && args[i + 1]) maxChars = Number(args[++i]);
    else if (a === '--in' && args[i + 1]) inPath = path.resolve(args[++i]);
    else if (a === '--help' || a === '-h') mode = 'help';
  }
  if (mode === 'help' || !mode) {
    console.log('Usage: experience-reflector --check | --for-paths "<g1,g2>" [--max-chars N] | --reflect --in <record.json> [--write] [--json] [--root <dir>]');
    return;
  }
  if (!Number.isInteger(maxChars) || maxChars < 40) {
    console.error('experience-reflector: --max-chars must be an integer >= 40');
    process.exit(1);
  }

  try {
    if (mode === 'check') {
      const res = checkTips(root);
      if (json) console.log(JSON.stringify(res, null, 2));
      else if (res.ok) console.log(`ok   experience-reflector --check (${res.files} tip file(s) under ${TIPS_DIR_REL}/)`);
      else {
        console.error(`FAIL experience-reflector --check (${res.violations.length} violation(s))`);
        for (const v of res.violations) console.error(`  - ${v}`);
      }
      process.exit(res.ok ? 0 : 1);
    }
    if (mode === 'for-paths') {
      const globs = forPaths.split(',').map((g) => g.trim()).filter(Boolean);
      const res = digestForPaths(root, globs, maxChars);
      if (json) console.log(JSON.stringify(res, null, 2));
      else console.log(res.digest);
      process.exit(res.digest ? 0 : 1);
    }
    if (mode === 'reflect') {
      if (!inPath) {
        console.error('experience-reflector: --reflect needs --in <bounce-record.json>');
        process.exit(1);
      }
      const res = reflectBounce(root, inPath, { write });
      if (json) console.log(JSON.stringify(res, null, 2));
      else {
        console.log(`${res.written ? 'wrote' : 'dry-run'} ${res.target}: +${res.added} bullet(s), ${res.duplicatesSkipped} duplicate(s) skipped`);
        for (const b of res.addedBullets) console.log(`  - ${b}`);
      }
      return;
    }
  } catch (err) {
    if (err && err.fence) {
      console.error(`experience-reflector: GUARDRAIL FENCE (${err.kind}): ${err.message}`);
      process.exit(2);
    }
    console.error(`experience-reflector: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) main();
