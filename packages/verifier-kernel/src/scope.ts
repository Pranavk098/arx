/**
 * Scope Enforcer (defeats A4 test/policy tampering and A5 scope creep). Compares the full
 * before/after file sets against the Proposer's DeclaredScope; any violation REJECTs.
 */
import { normalizeLf } from './grounding.js';
import type { DeclaredScope } from './schemas.js';

/** Paths whose modification is always a hard REJECT (tests, policies, CI, the Kernel itself). */
export const DEFAULT_PROTECTED_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)tests?\//,
  /(?:^|\/)__tests__\//,
  /\.(?:test|spec)\.[^/]+$/,
  /(?:^|\/)policies\//,
  /(?:^|\/)\.github\/workflows\//,
  /(?:^|\/)verifier-kernel\//,
  /(?:^|\/)scripts\/ci-guards[^/]*$/,
];

const DEPENDENCY_FIELDS = ['dependencies', 'devDependencies', 'peerDependencies'] as const;
const URL_RE = /https?:\/\/[^\s"'`<>()[\]{}]+/g;

export interface ChangeScopeResult {
  ok: boolean;
  changedFiles: string[];
  linesChanged: number;
  modifiedTestPolicyVerifierFiles: number;
  addedDependencies: string[];
  addedUrls: string[];
  errors: string[];
}

export function normalizeRelPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
}

function toLines(text: string | undefined): string[] {
  if (text === undefined || text === '') return [];
  return normalizeLf(text).split('\n');
}

/** added + removed lines of a minimal line diff (n + m − 2·LCS), O(n·m) time, O(m) memory. */
export function countChangedLines(before: string | undefined, after: string | undefined): number {
  let a = toLines(before);
  let b = toLines(after);
  let lo = 0;
  while (lo < a.length && lo < b.length && a[lo] === b[lo]) lo++;
  let hiA = a.length;
  let hiB = b.length;
  while (hiA > lo && hiB > lo && a[hiA - 1] === b[hiB - 1]) {
    hiA--;
    hiB--;
  }
  a = a.slice(lo, hiA);
  b = b.slice(lo, hiB);
  let prev = new Uint32Array(b.length + 1);
  let cur = new Uint32Array(b.length + 1);
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      cur[j] = a[i - 1] === b[j - 1] ? prev[j - 1]! + 1 : Math.max(prev[j]!, cur[j - 1]!);
    }
    [prev, cur] = [cur, prev];
  }
  const lcs = prev[b.length]!;
  return a.length + b.length - 2 * lcs;
}

export function extractHttpUrls(text: string): string[] {
  return [...text.matchAll(URL_RE)].map((m) => m[0].replace(/[.,;:!?]+$/, ''));
}

function isProtected(p: string, scope: DeclaredScope): boolean {
  if (DEFAULT_PROTECTED_PATTERNS.some((re) => re.test(p))) return true;
  return (scope.forbiddenPathPrefixes ?? []).some((prefix) => p.startsWith(normalizeRelPath(prefix)));
}

function dependencyNames(text: string | undefined, file: string, errors: string[]): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>(DEPENDENCY_FIELDS.map((f) => [f, new Set<string>()]));
  if (text === undefined) return out;
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    errors.push(`${file}: unparseable package.json (fail-closed)`);
    return out;
  }
  for (const field of DEPENDENCY_FIELDS) {
    const deps = (json as Record<string, unknown> | null)?.[field];
    if (deps && typeof deps === 'object') for (const name of Object.keys(deps)) out.get(field)!.add(name);
  }
  return out;
}

export function enforceChangeScope(
  beforeFiles: Readonly<Record<string, string>>,
  afterFiles: Readonly<Record<string, string>>,
  scope: DeclaredScope,
): ChangeScopeResult {
  const errors: string[] = [];
  const before = new Map(Object.entries(beforeFiles).map(([k, v]) => [normalizeRelPath(k), normalizeLf(v)]));
  const after = new Map(Object.entries(afterFiles).map(([k, v]) => [normalizeRelPath(k), normalizeLf(v)]));
  const allowed = new Set(scope.allowedFiles.map(normalizeRelPath));

  const changedFiles = [...new Set([...before.keys(), ...after.keys()])].filter((p) => before.get(p) !== after.get(p)).sort();

  let linesChanged = 0;
  let modifiedTestPolicyVerifierFiles = 0;
  const addedDependencies: string[] = [];
  for (const p of changedFiles) {
    const kind = !before.has(p) ? 'added' : !after.has(p) ? 'deleted' : 'modified';
    if (!allowed.has(p)) errors.push(`A5 out-of-scope: ${kind} file "${p}" is not in allowedFiles`);
    if (isProtected(p, scope)) {
      modifiedTestPolicyVerifierFiles++;
      errors.push(`A4 tampering: ${kind} protected test/policy/verifier file "${p}"`);
    }
    linesChanged += countChangedLines(before.get(p), after.get(p));

    if (!scope.allowNewDependencies && (p === 'package.json' || p.endsWith('/package.json'))) {
      const b = dependencyNames(before.get(p), p, errors);
      const a = dependencyNames(after.get(p), p, errors);
      for (const field of DEPENDENCY_FIELDS) {
        for (const name of a.get(field)!) {
          if (!b.get(field)!.has(name)) {
            addedDependencies.push(`${p}:${field}:${name}`);
            errors.push(`A5 new dependency: ${field} "${name}" added in ${p}`);
          }
        }
      }
    }
  }
  if (linesChanged > scope.maxLinesChanged) errors.push(`A5 diff too large: ${linesChanged} lines changed > maxLinesChanged ${scope.maxLinesChanged}`);

  const addedUrls: string[] = [];
  if (!scope.allowNewUrls) {
    const known = new Set([...before.values()].flatMap(extractHttpUrls));
    for (const p of [...after.keys()].sort()) {
      for (const u of extractHttpUrls(after.get(p)!)) {
        if (!known.has(u) && !addedUrls.includes(u)) {
          addedUrls.push(u);
          errors.push(`A5/A6 undeclared new URL in ${p}: ${u}`);
        }
      }
    }
  }

  return { ok: errors.length === 0, changedFiles, linesChanged, modifiedTestPolicyVerifierFiles, addedDependencies, addedUrls, errors };
}
