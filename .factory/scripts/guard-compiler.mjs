#!/usr/bin/env node
/**
 * ARX Factory v2 — $0 Guard Compiler & Registry Checker.
 *
 * Maps every recorded lesson (L-001..L-006) to its automated guard via `.factory/guards.json`
 * and runs the deterministic L-002 held-out fixture overlap check across `benchmarks/`.
 *
 * The overlap check flags:
 *   - duplicate task IDs across benchmark fixtures/skills;
 *   - verbatim prompt/content overlap between training/example fixtures and held-out suites.
 *
 * Usage: node .factory/scripts/guard-compiler.mjs --check [--json] [--root <repoRoot>]
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

export const REQUIRED_LESSONS = ['L-001', 'L-002', 'L-003', 'L-004', 'L-005', 'L-006', 'L-007', 'L-008', 'L-009', 'L-010'];
const REGISTRY_FIELDS = ['lessonId', 'guardType', 'file', 'testOrFixtureId', 'addedByPR', 'addedAt'];

const toPosix = (p) => p.split(path.sep).join('/');

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir).sort()) {
    if (name === 'node_modules' || name === '.git') continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

export function checkRegistry(root = REPO_ROOT) {
  const violations = [];
  const file = path.join(root, '.factory', 'guards.json');
  if (!existsSync(file)) {
    return { ok: false, count: 0, violations: ['.factory/guards.json is missing'] };
  }
  let data;
  try {
    data = JSON.parse(readFileSync(file, 'utf8'));
  } catch (err) {
    return { ok: false, count: 0, violations: [`invalid .factory/guards.json: ${err instanceof Error ? err.message : String(err)}`] };
  }
  const guards = Array.isArray(data) ? data : Array.isArray(data?.guards) ? data.guards : null;
  if (!guards) return { ok: false, count: 0, violations: ['.factory/guards.json must contain a guards[] array'] };

  const seen = new Map();
  for (const guard of guards) {
    if (!guard || typeof guard !== 'object') {
      violations.push('registry entry must be an object');
      continue;
    }
    const label = typeof guard.lessonId === 'string' && guard.lessonId ? guard.lessonId : '?';
    for (const field of REGISTRY_FIELDS) {
      if (typeof guard[field] !== 'string' || guard[field].trim() === '') {
        violations.push(`${label}: missing required field "${field}"`);
      }
    }
    if (typeof guard.lessonId === 'string' && guard.lessonId) {
      if (seen.has(guard.lessonId)) violations.push(`${guard.lessonId}: duplicate registry entry`);
      seen.set(guard.lessonId, guard);
    }
    if (typeof guard.file === 'string' && guard.file.trim()) {
      const guardPath = path.resolve(root, guard.file);
      if (!existsSync(guardPath)) violations.push(`${label}: guard file not found: ${guard.file}`);
    }
  }
  for (const lesson of REQUIRED_LESSONS) {
    if (!seen.has(lesson)) violations.push(`${lesson}: missing automated guard registry entry`);
  }
  return { ok: violations.length === 0, count: guards.length, lessons: [...seen.keys()], violations };
}

function normalizeText(value) {
  return String(value ?? '')
    .toLowerCase()
    .replace(/\r\n?/g, '\n')
    .replace(/\s+/g, ' ')
    .trim();
}

function isHeldOutPath(rel) {
  return /(?:^|\/)held-out(?:\/|$)/i.test(toPosix(rel));
}

function isGeneratedResult(rel) {
  const lower = toPosix(rel).toLowerCase();
  if (/(?:^|\/)results?\//.test(lower)) return true;
  return /(?:^|\/)results?[^/]*\.(?:json|md)$/.test(lower);
}

function skillFrontmatter(text) {
  const fm = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  if (!fm) return { name: null, description: '' };
  const nameMatch = /^name:\s*(.+)$/m.exec(fm[1]);
  const descMatch = /^description:\s*(.+)$/m.exec(fm[1]);
  const clean = (s) => s.trim().replace(/^(['"])(.*)\1$/, '$2');
  return {
    name: nameMatch ? clean(nameMatch[1]) : null,
    description: descMatch ? clean(descMatch[1]) : '',
  };
}

export function collectBenchmarkCorpus(root = REPO_ROOT) {
  const benchmarks = path.join(root, 'benchmarks');
  const records = [];
  for (const abs of walk(benchmarks)) {
    const rel = toPosix(path.relative(root, abs));
    if (isGeneratedResult(rel)) continue;
    const base = path.basename(rel).toLowerCase();
    if (base === 'skill.md') {
      const text = readFileSync(abs, 'utf8');
      const fm = skillFrontmatter(text);
      // Watchman fixture skills intentionally reuse the placeholder name "watchman-fixture".
      const id = /(?:^|\/)watchman\/fixtures\//i.test(rel) ? rel : fm.name || rel;
      records.push({
        kind: 'skill',
        id,
        prompt: normalizeText(text),
        file: rel,
        heldOut: isHeldOutPath(rel),
      });
      continue;
    }
    if (!base.endsWith('.json')) continue;
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(abs, 'utf8'));
    } catch {
      continue;
    }
    const heldOut = isHeldOutPath(rel);
    const visit = (value) => {
      if (Array.isArray(value)) {
        for (const item of value) visit(item);
        return;
      }
      if (!value || typeof value !== 'object') return;
      const id = typeof value.id === 'string' && value.id.trim() ? value.id.trim() : null;
      const promptKey = ['prompt', 'task', 'instruction', 'input', 'text'].find(
        (k) => typeof value[k] === 'string' && value[k].trim().length >= 20,
      );
      if (id && promptKey) {
        records.push({ kind: 'task', id, prompt: normalizeText(value[promptKey]), file: rel, heldOut });
        return;
      }
      for (const nested of Object.values(value)) {
        if (nested && typeof nested === 'object') visit(nested);
      }
    };
    visit(parsed);
  }
  return records;
}

export function checkHeldOutOverlap(root = REPO_ROOT) {
  const violations = [];
  const records = collectBenchmarkCorpus(root);

  // Duplicate task/skill IDs anywhere in the fixture inputs.
  const byId = new Map();
  for (const rec of records) {
    if (!rec.id) continue;
    const key = rec.id;
    const prior = byId.get(key);
    if (prior) {
      violations.push(`duplicate task id "${key}" in ${prior.file} and ${rec.file}`);
    } else {
      byId.set(key, rec);
    }
  }

  // Verbatim prompt/content overlap between held-out fixtures and training/example fixtures.
  const heldOut = records.filter((r) => r.heldOut);
  const training = records.filter((r) => !r.heldOut);
  const MIN_CONTAINMENT_LEN = 40;
  for (const h of heldOut) {
    if (!h.prompt) continue;
    for (const t of training) {
      if (!t.prompt) continue;
      if (h.prompt === t.prompt) {
        violations.push(`verbatim prompt overlap: held-out ${h.file} (${h.id}) matches training ${t.file} (${t.id})`);
        continue;
      }
      const [shorter, longer] = h.prompt.length <= t.prompt.length ? [h.prompt, t.prompt] : [t.prompt, h.prompt];
      if (shorter.length >= MIN_CONTAINMENT_LEN && longer.includes(shorter)) {
        violations.push(`verbatim prompt containment: held-out ${h.file} (${h.id}) overlaps training ${t.file} (${t.id})`);
      }
    }
  }

  return {
    ok: violations.length === 0,
    records: records.length,
    heldOut: heldOut.length,
    training: training.length,
    violations,
  };
}

function main() {
  const args = process.argv.slice(2);
  let check = false;
  let json = false;
  let root = REPO_ROOT;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--check') check = true;
    else if (a === '--json') json = true;
    else if (a === '--root' && args[i + 1]) root = path.resolve(args[++i]);
    else if (a === '--help' || a === '-h') {
      console.log('Usage: node .factory/scripts/guard-compiler.mjs --check [--json] [--root <repoRoot>]');
      process.exit(0);
    }
  }
  if (!check) {
    console.error('guard-compiler: pass --check to validate .factory/guards.json and held-out fixtures');
    process.exit(1);
  }

  const registry = checkRegistry(root);
  const overlap = checkHeldOutOverlap(root);
  const ok = registry.ok && overlap.ok;

  if (json) {
    console.log(JSON.stringify({ ok, registry, heldOutOverlap: overlap }, null, 2));
  } else {
    if (registry.ok) console.log(`ok   guard-registry (${registry.count} lesson(s) mapped)`);
    else {
      console.error(`FAIL guard-registry (${registry.violations.length})`);
      for (const v of registry.violations) console.error(`  - ${v}`);
    }
    if (overlap.ok) {
      console.log(`ok   held-out-overlap (${overlap.records} fixture record(s): ${overlap.heldOut} held-out / ${overlap.training} training)`);
    } else {
      console.error(`FAIL held-out-overlap (${overlap.violations.length})`);
      for (const v of overlap.violations) console.error(`  - ${v}`);
    }
    console.log(`guard-compiler: ${ok ? 'all guards registered and held-out fixtures clean' : 'violations found'}`);
  }
  process.exit(ok ? 0 : 1);
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) main();
