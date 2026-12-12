/**
 * Lane 1 — diff-aware incremental PR gate. Scopes a workflow scan to the files changed since a
 * git ref plus their 1-hop reverse callers, serves unchanged files from a content-addressed disk
 * cache, and (optionally) grandfathers legacy findings recorded in a baseline file so a PR is
 * blocked only by findings it newly introduces.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { decodeBlob, sha256Hex } from '@arx-sec/ir';
import { normalizeLf } from '@arx-sec/verifier-kernel';
import { buildWorkflowGraph } from './graph/builder.js';
import type { WorkflowGraphIR } from './graph/types.js';
import { compileIgnoreMatcher } from './ignore.js';
import { loadTrustedBaseBranchPolicy, validateGitRef, type TrustedBaseBranchPolicy } from './policy-trust.js';
import { isTestPath, WF_RULES } from './rules.js';
import { buildRulesV2 } from './rules-v2.js';
import {
  fileKindOf,
  listWorkflowFiles,
  scanWorkflowFiles,
  type DroppedProof,
  type WorkflowFinding,
  type WorkflowScanOptions,
} from './scanner.js';

const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;
const CACHE_SCHEMA = 'arx-scan-cache/v1';
const BASELINE_SCHEMA = 'arx-scan-baseline/v1';
const MAX_CACHE_ENTRIES = 50_000;
const TSCONFIG_RE = /(?:^|\/)[tj]sconfig(?:\.[^/]+)?\.json$/i;

// ---------------------------------------------------------------------------------------------
// Changed-file discovery
// ---------------------------------------------------------------------------------------------
function gitLines(repoRoot: string, args: readonly string[]): string[] {
  const out = execFileSync('git', args, {
    cwd: repoRoot,
    shell: false,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  });
  return out.split('\0').filter((p) => p.length > 0);
}

/**
 * Repo-relative POSIX paths added/copied/modified/renamed since `ref` (committed or not), plus
 * untracked, non-ignored working-tree files. `ref` must be a plain git ref (no flags/ranges).
 */
export function listChangedFilesSince(repoRoot: string, ref: string): string[] {
  validateGitRef(ref);
  const root = path.resolve(repoRoot);
  // `--relative` keeps paths relative to repoRoot even when it is a subdirectory of the git
  // toplevel; `--` stops git from ever reading the ref as a pathspec.
  const changed = gitLines(root, ['diff', '--name-only', '--diff-filter=ACMR', '--relative', '-z', ref, '--']);
  // Untracked files (cwd-relative, honoring .gitignore) — the same set `git status --porcelain` lists as `??`.
  const untracked = gitLines(root, ['ls-files', '--others', '--exclude-standard', '-z']);
  return [...new Set([...changed, ...untracked].map((p) => p.replace(/\\/g, '/')))].sort();
}

// ---------------------------------------------------------------------------------------------
// Impact expansion
// ---------------------------------------------------------------------------------------------
/**
 * The changed files plus every file that imports from, or calls a symbol defined in, a changed
 * file (1 hop), so a caller whose cross-file taint path now reaches a new sink is rescanned.
 */
export function expandOneHopImpact(changedFiles: readonly string[], graph: WorkflowGraphIR): Set<string> {
  const changed = new Set(changedFiles.map((p) => p.replace(/\\/g, '/')));
  const out = new Set(changed);
  for (const e of graph.imports) if (changed.has(e.toFile)) out.add(e.fromFile);
  const fileOf = new Map(graph.nodes.map((n) => [n.id, n.filePath]));
  for (const c of graph.calls) {
    const to = fileOf.get(c.toNodeId);
    const from = fileOf.get(c.fromNodeId);
    if (to !== undefined && from !== undefined && changed.has(to)) out.add(from);
  }
  return out;
}

/** Forward (callee-side) dependency map: file -> files it imports from or calls into. */
function forwardDeps(graph: WorkflowGraphIR): Map<string, Set<string>> {
  const deps = new Map<string, Set<string>>();
  const add = (from: string, to: string) => {
    if (from === to) return;
    const s = deps.get(from) ?? new Set<string>();
    s.add(to);
    deps.set(from, s);
  };
  for (const e of graph.imports) add(e.fromFile, e.toFile);
  const fileOf = new Map(graph.nodes.map((n) => [n.id, n.filePath]));
  for (const c of graph.calls) {
    const from = fileOf.get(c.fromNodeId);
    const to = fileOf.get(c.toNodeId);
    if (from !== undefined && to !== undefined) add(from, to);
  }
  return deps;
}

function transitiveDeps(file: string, deps: Map<string, Set<string>>): Set<string> {
  const out = new Set<string>();
  const stack = [...(deps.get(file) ?? [])];
  while (stack.length > 0) {
    const f = stack.pop()!;
    if (f === file || out.has(f)) continue;
    out.add(f);
    for (const n of deps.get(f) ?? []) stack.push(n);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Content-addressed disk cache
// ---------------------------------------------------------------------------------------------
interface CacheEntry {
  path: string;
  findings: WorkflowFinding[];
}

interface CacheIndexFile {
  schema: typeof CACHE_SCHEMA;
  entries: Record<string, CacheEntry>;
}

/**
 * Content-addressed findings cache persisted as `<cacheDir>/index.json`. Keys come from
 * {@link ScanCache.keyFor}: `sha256(fileBytes + ':' + rulepackDigest)`, additionally bound to
 * the file's path and the digest of its in-repo dependencies so cross-file taint stays exact.
 */
export class ScanCache {
  cacheHits = 0;
  cacheMisses = 0;
  private readonly entries: Map<string, CacheEntry>;
  private dirty = false;

  private constructor(
    readonly cacheDir: string,
    entries: Map<string, CacheEntry>,
  ) {
    this.entries = entries;
  }

  static open(cacheDir: string): ScanCache {
    const dir = path.resolve(cacheDir);
    const entries = new Map<string, CacheEntry>();
    const indexPath = path.join(dir, 'index.json');
    if (existsSync(indexPath)) {
      try {
        const parsed = JSON.parse(readFileSync(indexPath, 'utf8')) as Partial<CacheIndexFile>;
        if (parsed.schema === CACHE_SCHEMA && parsed.entries && typeof parsed.entries === 'object') {
          for (const [k, v] of Object.entries(parsed.entries)) {
            if (/^[0-9a-f]{64}$/.test(k) && v && typeof v.path === 'string' && Array.isArray(v.findings)) entries.set(k, v);
          }
        }
      } catch {
        // A corrupt or foreign index is discarded: the run degrades to a full (cache-miss) scan.
      }
    }
    return new ScanCache(dir, entries);
  }

  static keyFor(fileBytes: Uint8Array | string, rulepackDigest: string, binding = ''): string {
    const bytes = typeof fileBytes === 'string' ? Buffer.from(fileBytes, 'utf8') : Buffer.from(fileBytes);
    return sha256Hex(Buffer.concat([bytes, Buffer.from(`:${rulepackDigest}${binding ? `:${binding}` : ''}`, 'utf8')]));
  }

  /** Cached findings for `key` (counted as a hit), or undefined (counted as a miss). */
  get(key: string, relPath: string): WorkflowFinding[] | undefined {
    const e = this.entries.get(key);
    if (e && e.path === relPath) {
      this.cacheHits++;
      return e.findings.map((f) => ({ ...f, controlIds: [...f.controlIds] }));
    }
    this.cacheMisses++;
    return undefined;
  }

  set(key: string, relPath: string, findings: readonly WorkflowFinding[]): void {
    this.entries.delete(key); // re-insert so the entry counts as most recently used
    this.entries.set(key, { path: relPath, findings: findings.map((f) => ({ ...f, controlIds: [...f.controlIds] })) });
    this.dirty = true;
  }

  get size(): number {
    return this.entries.size;
  }

  /** Atomically persists the index (oldest entries evicted beyond the size cap). */
  save(): void {
    if (!this.dirty) return;
    mkdirSync(this.cacheDir, { recursive: true });
    const all = [...this.entries.entries()];
    const kept = all.slice(Math.max(0, all.length - MAX_CACHE_ENTRIES));
    const file: CacheIndexFile = { schema: CACHE_SCHEMA, entries: Object.fromEntries(kept) };
    const indexPath = path.join(this.cacheDir, 'index.json');
    const tmp = `${indexPath}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(file));
    renameSync(tmp, indexPath);
    this.dirty = false;
  }
}

function readIfExists(abs: string): string | null {
  return existsSync(abs) && statSync(abs).isFile() ? readFileSync(abs, 'utf8') : null;
}

/**
 * Digest of everything besides a file's own bytes that determines its findings: the rule set
 * (including detector source), resolved policy/ignore inputs and scan flags. Any change
 * invalidates every cache entry.
 */
export function computeRulepackDigest(
  repoRoot: string,
  opts: WorkflowScanOptions = {},
  trusted?: TrustedBaseBranchPolicy | null,
): string {
  const root = path.resolve(repoRoot);
  const resolve = (p: string) => (path.isAbsolute(p) ? p : path.resolve(root, p));
  const rules = opts.rules ?? [...WF_RULES, ...buildRulesV2(null)];
  const trustRepo = opts.trustRepoConfig ?? true;
  const material = {
    schema: CACHE_SCHEMA,
    rules: rules.map((r) => [r.id, r.severity, r.riskClass, r.productionRisk, [...r.controlIds], r.check, String(r.detect)]),
    includeTests: Boolean(opts.includeTests),
    crossFileTaint: opts.crossFileTaint !== false,
    maxFileBytes: opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES,
    ignorePatterns: [...(opts.ignorePatterns ?? [])],
    respectArxignore: opts.respectArxignore ?? true,
    trustRepoConfig: trustRepo,
    noEnterpriseRules: Boolean(opts.noEnterpriseRules),
    enterpriseRules: opts.enterpriseRules === undefined ? undefined : JSON.stringify(opts.enterpriseRules),
    enterpriseRulesFile: opts.enterpriseRulesPath ? readIfExists(resolve(opts.enterpriseRulesPath)) : undefined,
    arxIgnoreFile: opts.arxIgnorePath ? readIfExists(resolve(opts.arxIgnorePath)) : undefined,
    repoPolicy: trustRepo && !trusted
      ? ['arx.rules.yaml', 'arx.rules.json', '.arxignore'].map((n) => readIfExists(path.join(root, n)))
      : undefined,
    basePolicy: trusted ? { ref: trusted.baseRef, files: trusted.baseFiles } : undefined,
    policySignature: opts.policySignaturePath ? readIfExists(resolve(opts.policySignaturePath)) : undefined,
    policyPublicKeyPem: opts.policyPublicKeyPem,
  };
  return sha256Hex(JSON.stringify(material));
}

// ---------------------------------------------------------------------------------------------
// Legacy baseline grandfathering
// ---------------------------------------------------------------------------------------------
export interface BaselineFingerprint {
  ruleId: string;
  path: string;
  evidenceSha256: string;
}

export interface ScanBaseline {
  schema: typeof BASELINE_SCHEMA;
  createdAt: string;
  fingerprints: BaselineFingerprint[];
}

/** Line-number-independent identity of a finding: `(ruleId, path, sha256(evidence))`. */
export function fingerprintFinding(f: Pick<WorkflowFinding, 'ruleId' | 'path' | 'evidence'>): BaselineFingerprint {
  return { ruleId: f.ruleId, path: f.path, evidenceSha256: sha256Hex(f.evidence) };
}

const fpKey = (fp: BaselineFingerprint) => `${fp.ruleId}\0${fp.path}\0${fp.evidenceSha256}`;

export function loadBaseline(file: string): ScanBaseline {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    throw new Error(`cannot read baseline ${file}: ${(e as Error).message}`);
  }
  const b = parsed as Partial<ScanBaseline>;
  if (!b || b.schema !== BASELINE_SCHEMA || !Array.isArray(b.fingerprints)) {
    throw new Error(`invalid baseline ${file}: expected schema "${BASELINE_SCHEMA}" with a fingerprints array`);
  }
  for (const fp of b.fingerprints) {
    if (
      !fp ||
      typeof fp.ruleId !== 'string' ||
      typeof fp.path !== 'string' ||
      typeof fp.evidenceSha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(fp.evidenceSha256)
    ) {
      throw new Error(`invalid baseline ${file}: malformed fingerprint ${JSON.stringify(fp)}`);
    }
  }
  return { schema: BASELINE_SCHEMA, createdAt: typeof b.createdAt === 'string' ? b.createdAt : '', fingerprints: b.fingerprints };
}

export function buildBaseline(findings: readonly WorkflowFinding[], now: Date = new Date()): ScanBaseline {
  const fingerprints = findings.map(fingerprintFinding).sort((a, b) => (fpKey(a) < fpKey(b) ? -1 : fpKey(a) > fpKey(b) ? 1 : 0));
  return { schema: BASELINE_SCHEMA, createdAt: now.toISOString(), fingerprints };
}

export function writeBaseline(file: string, findings: readonly WorkflowFinding[], now: Date = new Date()): ScanBaseline {
  const baseline = buildBaseline(findings, now);
  mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  writeFileSync(file, `${JSON.stringify(baseline, null, 2)}\n`);
  return baseline;
}

/**
 * Splits findings into newly introduced vs grandfathered. Matching is multiset-based: a
 * baseline fingerprint absorbs at most one finding, so a second copy of a legacy pattern is new.
 */
export function filterNewFindings<T extends Pick<WorkflowFinding, 'ruleId' | 'path' | 'evidence'>>(
  findings: readonly T[],
  baseline: Pick<ScanBaseline, 'fingerprints'>,
): { newFindings: T[]; grandfathered: T[]; grandfatheredCount: number } {
  const budget = new Map<string, number>();
  for (const fp of baseline.fingerprints) budget.set(fpKey(fp), (budget.get(fpKey(fp)) ?? 0) + 1);
  const newFindings: T[] = [];
  const grandfathered: T[] = [];
  for (const f of findings) {
    const k = fpKey(fingerprintFinding(f));
    const left = budget.get(k) ?? 0;
    if (left > 0) {
      budget.set(k, left - 1);
      grandfathered.push(f);
    } else {
      newFindings.push(f);
    }
  }
  return { newFindings, grandfathered, grandfatheredCount: grandfathered.length };
}

// ---------------------------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------------------------
export interface IncrementalScanOptions extends WorkflowScanOptions {
  /** Scope the scan to files changed since this git ref (+ 1-hop reverse callers). */
  changedSince?: string;
  /** Directory for the content-addressed findings cache (`index.json`). */
  cacheDir?: string;
  /** Baseline file path or pre-loaded baseline; matching findings are grandfathered. */
  baseline?: string | ScanBaseline;
}

export interface IncrementalScanResult {
  repoRoot: string;
  mode: 'incremental' | 'full';
  /** Files reported by git as changed since `changedSince` (empty in full mode). */
  changedFiles: string[];
  /** Files whose findings are reported: changed + 1-hop callers (all files in full mode). */
  impactedFiles: string[];
  filesScanned: number;
  cacheHits: number;
  cacheMisses: number;
  grandfatheredCount: number;
  /** Reported findings: newly introduced ones when a baseline is supplied. */
  findings: WorkflowFinding[];
  /** Every finding in the impacted files, before baseline filtering. */
  allFindings: WorkflowFinding[];
  droppedProofs: DroppedProof[];
  verdict: 'PASS' | 'FAIL_L1';
  exitCode: 0 | 2;
  elapsedMs: number;
  graph: WorkflowGraphIR;
  warnings: string[];
}

const SEVERITY_BLOCKS = new Set(['critical', 'high']);

function isInside(parent: string, child: string): boolean {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function byLocation(a: WorkflowFinding, b: WorkflowFinding): number {
  if (a.path !== b.path) return a.path < b.path ? -1 : 1;
  if (a.startLine !== b.startLine) return a.startLine - b.startLine;
  return a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0;
}

/**
 * Incremental workflow scan: impact scoping (`changedSince`), content-addressed caching
 * (`cacheDir`) and baseline grandfathering (`baseline`). Without `changedSince` every scannable
 * file is impacted; without `cacheDir` every impacted file is a miss and is scanned.
 */
export function scanWorkflowIncremental(repoRoot: string, opts: IncrementalScanOptions = {}): IncrementalScanResult {
  const started = performance.now();
  const root = path.resolve(repoRoot);
  const warnings: string[] = [];
  const maxBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const trusted = opts.baseRef ? loadTrustedBaseBranchPolicy(root, opts.baseRef) : null;

  // Universe of scannable files (tests filtered below, after the graph is known).
  let universe = listWorkflowFiles(root, { ...opts, includeTests: true });
  if (trusted && !opts.arxIgnorePath && opts.respectArxignore !== false) {
    const isIgnored = compileIgnoreMatcher(opts.ignorePatterns ?? [], trusted.arxIgnore);
    universe = universe.filter((p) => !isIgnored(p));
  }

  const bytesOf = new Map<string, Buffer>();
  const readBytes = (rel: string): Buffer | null => {
    if (bytesOf.has(rel)) return bytesOf.get(rel)!;
    const abs = path.join(root, rel);
    if (!existsSync(abs) || statSync(abs).size > maxBytes) return null;
    const buf = readFileSync(abs);
    bytesOf.set(rel, buf);
    return buf;
  };

  const codeTexts: Record<string, string> = {};
  for (const rel of universe) {
    const kind = fileKindOf(rel);
    if (kind !== 'js' && kind !== 'py' && !TSCONFIG_RE.test(rel)) continue;
    const buf = readBytes(rel);
    if (!buf) continue;
    const decoded = decodeBlob(buf, rel);
    if (!decoded.binary) codeTexts[rel] = normalizeLf(decoded.text);
  }
  const graph = buildWorkflowGraph(codeTexts);

  if (!opts.includeTests) {
    const importedTests = new Set(graph.imports.filter((e) => !isTestPath(e.fromFile) && isTestPath(e.toFile)).map((e) => e.toFile));
    universe = universe.filter((p) => !isTestPath(p) || importedTests.has(p));
  }
  const inUniverse = new Set(universe);

  let changedFiles: string[] = [];
  let impacted: string[];
  if (opts.changedSince !== undefined) {
    changedFiles = listChangedFilesSince(root, opts.changedSince);
    const scoped = changedFiles.filter((p) => inUniverse.has(p));
    impacted = [...expandOneHopImpact(scoped, graph)].filter((p) => inUniverse.has(p)).sort();
  } else {
    impacted = [...universe].sort();
  }

  // Cache: bypassed when findings depend on inputs the key cannot bind.
  let cache: ScanCache | null = null;
  if (opts.cacheDir) {
    const cacheAbs = path.resolve(opts.cacheDir);
    if ((opts.trustRepoConfig === false || opts.baseRef) && isInside(root, cacheAbs)) {
      throw new Error(`cacheDir ${opts.cacheDir} is inside the scanned repository; an untrusted repo could plant cache entries — use a directory outside the repo`);
    }
    if (opts.controlLookup || opts.requireDefinedSanitizers) {
      warnings.push('scan cache bypassed: custom controlLookup / requireDefinedSanitizers results are not content-addressable');
    } else {
      cache = ScanCache.open(cacheAbs);
    }
  }

  const deps = forwardDeps(graph);
  const digest = cache ? computeRulepackDigest(root, opts, trusted) : '';
  const keyOf = (rel: string): string | null => {
    const buf = readBytes(rel);
    if (!buf) return null;
    const closure = [...transitiveDeps(rel, deps)].sort();
    const binding = sha256Hex(
      JSON.stringify([rel, closure.map((d) => [d, sha256Hex(readBytes(d) ?? Buffer.alloc(0))])]),
    );
    return ScanCache.keyFor(buf, digest, binding);
  };

  const cached: WorkflowFinding[] = [];
  const misses: { rel: string; key: string | null }[] = [];
  for (const rel of impacted) {
    const key = cache ? keyOf(rel) : null;
    const hit = cache && key ? cache.get(key, rel) : undefined;
    if (cache && !key) cache.cacheMisses++;
    if (hit) cached.push(...hit);
    else misses.push({ rel, key });
  }

  const impactedSet = new Set(impacted);
  const fresh: WorkflowFinding[] = [];
  let droppedProofs: DroppedProof[] = [];
  let filesScanned = 0;
  const needsPolicyChecks = Boolean(trusted || opts.policySignaturePath !== undefined || opts.policyPublicKeyPem !== undefined);
  if (misses.length > 0 || needsPolicyChecks) {
    // Scan misses together with their forward dependency closure so cross-file taint resolves.
    const scanSet = new Set(misses.map((m) => m.rel));
    for (const m of misses) for (const d of transitiveDeps(m.rel, deps)) if (inUniverse.has(d)) scanSet.add(d);
    const res = scanWorkflowFiles(root, [...scanSet].sort(), opts, trusted);
    filesScanned = res.filesScanned;
    warnings.push(...res.warnings);
    const missPaths = new Set(misses.map((m) => m.rel));
    droppedProofs = res.droppedProofs;
    const byPath = new Map<string, WorkflowFinding[]>();
    for (const f of res.findings) {
      if (f.ruleId === 'WF-POLICY-TAMPER') {
        fresh.push(f); // policy-trust findings depend on git state: always reported, never cached
        continue;
      }
      if (!missPaths.has(f.path) || !impactedSet.has(f.path)) continue;
      fresh.push(f);
      const list = byPath.get(f.path) ?? [];
      list.push(f);
      byPath.set(f.path, list);
    }
    if (cache) for (const m of misses) if (m.key) cache.set(m.key, m.rel, byPath.get(m.rel) ?? []);
  }
  cache?.save();

  const allFindings = [...cached, ...fresh].sort(byLocation);
  let findings = allFindings;
  let grandfatheredCount = 0;
  if (opts.baseline !== undefined) {
    const baseline = typeof opts.baseline === 'string' ? loadBaseline(opts.baseline) : opts.baseline;
    const filtered = filterNewFindings(allFindings, baseline);
    findings = filtered.newFindings;
    grandfatheredCount = filtered.grandfatheredCount;
  }

  const blocking = findings.some((f) => SEVERITY_BLOCKS.has(f.severity));
  return {
    repoRoot: root,
    mode: opts.changedSince !== undefined ? 'incremental' : 'full',
    changedFiles,
    impactedFiles: impacted,
    filesScanned,
    cacheHits: cache?.cacheHits ?? 0,
    cacheMisses: cache ? cache.cacheMisses : misses.length,
    grandfatheredCount,
    findings,
    allFindings,
    droppedProofs,
    verdict: blocking ? 'FAIL_L1' : 'PASS',
    exitCode: blocking ? 2 : 0,
    elapsedMs: Math.round(performance.now() - started),
    graph,
    warnings,
  };
}
