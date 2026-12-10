/**
 * Deterministic repository walker for the `WF-*` rules. Every emitted FindingProof is
 * self-verified with the Verifier Kernel's byte-span grounding check before it leaves this
 * module; a proof that does not ground is dropped (and reported), never repaired.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import {
  CapabilityIRSchema,
  classifyLicense,
  computeIrId,
  decodeBlob,
  estimateTokens,
  sha256Hex,
  type Artifact,
  type CapabilityIR,
} from '@arx-sec/ir';
import { loadDraftReferenceCatalog } from '@arx-sec/control-registry';
import {
  FindingProofSchema,
  normalizeLf,
  verifyFindingGrounding,
  type ControlCitation,
  type ControlLookup,
  type FindingProof,
  type ProductionRisk,
} from '@arx-sec/verifier-kernel';
import {
  DEFAULT_DENY_CONTROL_IDS,
  loadEnterpriseRules,
  runCustomDenyPatterns,
  type ApprovedSanitizersConfig,
  type EnterpriseRulesConfig,
} from './enterprise-rules.js';
import { buildWorkflowGraph } from './graph/builder.js';
import { traceCrossFileTaint } from './graph/taint-cross-file.js';
import type { CrossFileTaintMatch, WorkflowGraphIR } from './graph/types.js';
import { compileIgnoreMatcher, loadArxIgnore } from './ignore.js';
import {
  isCommentLine,
  isTestPath,
  WF_RULES,
  type FileKind,
  type RuleMatch,
  type ScanFile,
  type WfRiskClass,
  type WfSeverity,
  type WorkflowRule,
} from './rules.js';
import { buildRulesV2, type WorkflowRuleV2 } from './rules-v2.js';

export interface WorkflowScanOptions {
  /** Scan `test/`, `tests/`, `*.test.*`, `*.spec.*` files too (default false). */
  includeTests?: boolean;
  /** Citation source. Defaults to the bundled draft reference catalog. */
  controlLookup?: ControlLookup;
  /** Files larger than this are skipped (default 2 MiB). */
  maxFileBytes?: number;
  /** Rule subset (default: all `WF_RULES` + `buildRulesV2(enterpriseConfig)`). */
  rules?: readonly (WorkflowRule | WorkflowRuleV2)[];
  /** Extra gitignore-style patterns (CLI `--ignore`); applied after `.arxignore`, last match wins. */
  ignorePatterns?: readonly string[];
  /** Honor `<repoRoot>/.arxignore` (default true). */
  respectArxignore?: boolean;
  /** Explicit path to arx.rules.yaml / arx.rules.json, or pre-loaded config. Auto-loads <repoRoot>/arx.rules.{yaml,json} if omitted. */
  enterpriseRulesPath?: string;
  enterpriseRules?: EnterpriseRulesConfig | null;
  /** Disable auto-loading arx.rules.yaml (default false). */
  noEnterpriseRules?: boolean;
  /** Enable cross-file WorkflowGraphIR taint tracing (default true). */
  crossFileTaint?: boolean;
}

export interface WorkflowFinding {
  findingId: string;
  ruleId: string;
  title: string;
  severity: WfSeverity;
  riskClass: WfRiskClass;
  productionRisk: ProductionRisk;
  path: string;
  startLine: number;
  endLine: number;
  /** Redacted, human-readable evidence. */
  evidence: string;
  controlIds: string[];
}

export interface DroppedProof {
  findingId: string;
  errors: string[];
}

export interface WorkflowScanResult {
  repoRoot: string;
  filesScanned: number;
  findings: WorkflowFinding[];
  findingProofs: FindingProof[];
  /** Matches that could not be grounded or cited; excluded from findings and verdict. */
  droppedProofs: DroppedProof[];
  verdict: 'PASS' | 'FAIL_L1';
  exitCode: 0 | 2;
  elapsedMs: number;
  /** Cross-file workflow graph of the scanned JS/TS/Python files. */
  graph?: WorkflowGraphIR;
}

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'coverage', '.arx']);
const SKIP_FILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock']);
const KIND_BY_EXT: Record<string, FileKind> = {
  '.ts': 'js',
  '.tsx': 'js',
  '.mts': 'js',
  '.cts': 'js',
  '.js': 'js',
  '.jsx': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.py': 'py',
  '.yml': 'yaml',
  '.yaml': 'yaml',
  '.json': 'json',
};
const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;

export function fileKindOf(relPath: string): FileKind | undefined {
  return KIND_BY_EXT[path.extname(relPath).toLowerCase()];
}

/** Draft reference catalog as a `ControlLookup` (memoized). */
let draftLookup: ControlLookup | undefined;
export function draftCatalogLookup(): ControlLookup {
  if (!draftLookup) {
    const byId = new Map(loadDraftReferenceCatalog().controls.map((c) => [c.controlId, c]));
    draftLookup = { getControl: (id) => byId.get(id) ?? null };
  }
  return draftLookup;
}

function toCitation(c: ControlCitation): ControlCitation {
  return { controlId: c.controlId, framework: c.framework, version: c.version, agency: c.agency, clauseRef: c.clauseRef, sourceUrl: c.sourceUrl };
}

/** Rule shape shared by `WF_RULES`, `WF-*-V2` rules and custom enterprise deny patterns. */
type ScanRule = Omit<WorkflowRule, 'id'> & { id: string };

/** A single detection: rule metadata + grounded span in `file`. */
interface RawHit {
  rule: ScanRule;
  file: ScanFile;
  match: RuleMatch;
}

const ENTERPRISE_RULES_FILES = new Set(['arx.rules.yaml', 'arx.rules.json']);

/** v1 rules an enterprise-approved sanitizer can satisfy, keyed by rule id. */
const V1_SANITIZER_KEYS: Readonly<Record<string, keyof ApprovedSanitizersConfig>> = {
  'WF-SSRF-UNVALIDATED': 'ssrf',
  'WF-MISSING-HITL': 'hitl',
  'WF-MISSING-AUDIT-LOG': 'audit',
};

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** True when any approved sanitizer for `ruleId` is called on a non-comment line of `file`. */
function sanitizedByEnterprise(ruleId: string, file: ScanFile, cfg: EnterpriseRulesConfig | null): boolean {
  const key = V1_SANITIZER_KEYS[ruleId];
  const names = (key && cfg?.approvedSanitizers[key]?.filter((n) => n.trim() !== '')) || [];
  if (names.length === 0) return false;
  const call = new RegExp(`(?<![\\w$])(?:${names.map((n) => escapeRe(n.trim())).join('|')})\\s*\\(`);
  return file.lines.some((l) => !isCommentLine(l, file.kind) && call.test(l));
}

function customDenyRules(cfg: EnterpriseRulesConfig | null): ScanRule[] {
  return (cfg?.customDenyPatterns ?? []).map((p) => ({
    id: p.id,
    title: p.title,
    severity: p.severity,
    riskClass: 'privilege-escalation',
    productionRisk: 'destructive-agency',
    controlIds: p.controlIds ?? DEFAULT_DENY_CONTROL_IDS,
    check: `enterprise customDenyPattern ${p.id}: /${p.pattern}/`,
    detect: (f: ScanFile) => (ENTERPRISE_RULES_FILES.has(f.path) ? [] : runCustomDenyPatterns(f, [p])),
  }));
}

function resolveEnterpriseRules(
  root: string,
  opts: Pick<WorkflowScanOptions, 'enterpriseRules' | 'enterpriseRulesPath' | 'noEnterpriseRules'>,
): EnterpriseRulesConfig | null {
  if (opts.enterpriseRules !== undefined) return opts.enterpriseRules;
  if (opts.enterpriseRulesPath) return loadEnterpriseRules(root, opts.enterpriseRulesPath);
  if (opts.noEnterpriseRules) return null;
  return loadEnterpriseRules(root);
}

function crossFileRule(m: CrossFileTaintMatch): ScanRule {
  const rce = m.ruleId === 'WF-CROSS-FILE-TAINT-RCE';
  return {
    id: m.ruleId,
    title: rce
      ? 'Tool/agent entrypoint reaches a shell-execution sink in another file'
      : 'Tool/agent entrypoint reaches an unguarded outbound HTTP sink in another file',
    severity: m.severity,
    riskClass: rce ? 'rce' : 'ssrf',
    productionRisk: rce ? 'rce' : 'ssrf',
    controlIds: m.controlIds,
    check: `cross-file call chain (<= 4 hops) ${m.callChain.join(' -> ')} reaches ${rce ? 'shell-rce' : 'http-ssrf'} sink at ${m.sinkFile}:${m.sinkLine}`,
    detect: () => [],
  };
}

/**
 * Runs every per-file rule (+ custom deny patterns) and, unless disabled, the cross-file
 * WorkflowGraphIR taint trace. Pure: grounding/citation is left to the caller.
 */
function collectHits(
  files: readonly ScanFile[],
  cfg: EnterpriseRulesConfig | null,
  opts: Pick<WorkflowScanOptions, 'rules' | 'crossFileTaint'>,
): { hits: RawHit[]; graph: WorkflowGraphIR } {
  const rules: readonly ScanRule[] = [...(opts.rules ?? [...WF_RULES, ...buildRulesV2(cfg)]), ...customDenyRules(cfg)];
  const hits: RawHit[] = [];
  const byPath = new Map<string, ScanFile>();
  const codeTexts: Record<string, string> = {};
  for (const file of files) {
    byPath.set(file.path, file);
    if (file.kind === 'js' || file.kind === 'py') codeTexts[file.path] = file.text;
    for (const rule of rules) {
      if (sanitizedByEnterprise(rule.id, file, cfg)) continue;
      for (const match of rule.detect(file)) hits.push({ rule, file, match });
    }
  }

  const graph = buildWorkflowGraph(codeTexts, cfg ? { approvedSanitizers: cfg.approvedSanitizers } : {});
  if (opts.crossFileTaint !== false) {
    for (const m of traceCrossFileTaint(graph, codeTexts)) {
      const file = byPath.get(m.entryFile);
      if (!file) continue;
      hits.push({
        rule: crossFileRule(m),
        file,
        match: { startLine: m.entryLine, endLine: m.entryLine, byteOffset: m.entryByteOffset, evidence: m.evidence },
      });
    }
  }
  return { hits, graph };
}

function ignoreMatcherFor(repoRoot: string, opts: Pick<WorkflowScanOptions, 'ignorePatterns' | 'respectArxignore'>): (relPath: string) => boolean {
  return compileIgnoreMatcher(opts.ignorePatterns ?? [], opts.respectArxignore === false ? [] : loadArxIgnore(repoRoot));
}

/** Lists scannable files (POSIX, relative to repoRoot), sorted, never following symlinks. */
export function listWorkflowFiles(
  repoRoot: string,
  opts: Pick<WorkflowScanOptions, 'includeTests' | 'ignorePatterns' | 'respectArxignore'> = {},
): string[] {
  const isIgnored = ignoreMatcherFor(repoRoot, opts);
  const out: string[] = [];
  const walk = (dir: string, rel: string) => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      const relPath = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name), relPath);
      } else if (e.isFile() && fileKindOf(e.name) && !SKIP_FILES.has(e.name)) {
        // File-level filter (not directory pruning) so `!` negation can re-include nested files.
        if (isIgnored(relPath)) continue;
        if (opts.includeTests || !isTestPath(relPath)) out.push(relPath);
      }
    }
  };
  walk(path.resolve(repoRoot), '');
  return out;
}

export function scanWorkflowRepo(repoRoot: string, opts: WorkflowScanOptions = {}): WorkflowScanResult {
  return scanWorkflowFiles(repoRoot, listWorkflowFiles(repoRoot, opts), opts);
}

/** Scans the given repo-relative files under repoRoot. */
export function scanWorkflowFiles(repoRoot: string, relPaths: readonly string[], opts: WorkflowScanOptions = {}): WorkflowScanResult {
  const started = performance.now();
  const root = path.resolve(repoRoot);
  const isIgnored = ignoreMatcherFor(root, opts);
  const lookup = opts.controlLookup ?? draftCatalogLookup();
  const maxBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const enterpriseConfig = resolveEnterpriseRules(root, opts);

  const findings: WorkflowFinding[] = [];
  const findingProofs: FindingProof[] = [];
  const droppedProofs: DroppedProof[] = [];
  const seen = new Set<string>();
  const scanFiles: ScanFile[] = [];
  const shaByPath = new Map<string, string>();

  for (const raw of relPaths) {
    const relPath = raw.split(path.sep).join('/');
    if (isIgnored(relPath)) continue;
    const kind = fileKindOf(relPath);
    const abs = path.join(root, relPath);
    if (!kind || statSync(abs).size > maxBytes) continue;
    const decoded = decodeBlob(readFileSync(abs), relPath);
    if (decoded.binary) continue;
    const text = normalizeLf(decoded.text);
    scanFiles.push({ path: relPath, text, lines: text.split('\n'), kind });
    shaByPath.set(relPath, sha256Hex(Buffer.from(text, 'utf8')));
  }

  const { hits, graph } = collectHits(scanFiles, enterpriseConfig, opts);
  for (const { rule, file, match: m } of hits) {
    const relPath = file.path;
    const findingId = `${rule.id}:${relPath}:${m.startLine}`;
    if (seen.has(findingId)) continue;
    seen.add(findingId);

    const controlCitations = rule.controlIds.flatMap((id) => {
      const c = lookup.getControl(id);
      return c ? [toCitation(c)] : [];
    });
    if (controlCitations.length === 0) {
      droppedProofs.push({ findingId, errors: [`citation: none of ${rule.controlIds.join(', ')} resolve in the control lookup`] });
      continue;
    }

    const proof = FindingProofSchema.parse({
      findingId,
      ruleId: rule.id,
      witnessType: 'byte-span',
      artifact: {
        path: relPath,
        sha256: shaByPath.get(relPath),
        startLine: m.startLine,
        endLine: m.endLine,
        byteOffset: m.byteOffset,
        verbatimExcerpt: file.lines.slice(m.startLine - 1, m.endLine).join('\n'),
      },
      reproducer: {
        kind: 'deterministic-check',
        commandOrCheck: `${rule.id}: ${rule.check} @ ${relPath}:${m.startLine}`,
        observedOutput: m.evidence,
      },
      productionRisk: rule.productionRisk,
      controlCitations,
    });
    const grounding = verifyFindingGrounding(proof, { repoRoot: root, controlLookup: lookup });
    if (!grounding.grounded) {
      droppedProofs.push({ findingId, errors: grounding.errors });
      continue;
    }

    findingProofs.push(proof);
    findings.push({
      findingId,
      ruleId: rule.id,
      title: rule.title,
      severity: rule.severity,
      riskClass: rule.riskClass,
      productionRisk: rule.productionRisk,
      path: relPath,
      startLine: m.startLine,
      endLine: m.endLine,
      evidence: m.evidence,
      controlIds: controlCitations.map((c) => c.controlId),
    });
  }

  const blocking = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  return {
    repoRoot: root,
    filesScanned: scanFiles.length,
    findings,
    findingProofs,
    droppedProofs,
    verdict: blocking ? 'FAIL_L1' : 'PASS',
    exitCode: blocking ? 2 : 0,
    elapsedMs: Math.round(performance.now() - started),
    graph,
  };
}

/**
 * In-memory counterfactual scan of proposed after-files (`relPath -> text`) through the exact
 * same rules as `scanWorkflowFiles` (used by the Verifier Kernel's Gate 3 `afterFindingsCheck`).
 */
export function scanWorkflowContent(
  files: Readonly<Record<string, string>>,
  opts: Pick<WorkflowScanOptions, 'includeTests' | 'controlLookup' | 'rules' | 'ignorePatterns' | 'enterpriseRules' | 'crossFileTaint'> = {},
): Omit<WorkflowScanResult, 'repoRoot' | 'findingProofs' | 'droppedProofs'> {
  const started = performance.now();
  const lookup = opts.controlLookup ?? draftCatalogLookup();
  // In-memory scan has no repo root, so only explicit `ignorePatterns` apply (no `.arxignore`).
  const isIgnored = compileIgnoreMatcher(opts.ignorePatterns ?? []);
  const findings: WorkflowFinding[] = [];
  const seen = new Set<string>();
  const scanFiles: ScanFile[] = [];

  for (const relRaw of Object.keys(files).sort()) {
    const relPath = relRaw.split(path.sep).join('/');
    const kind = fileKindOf(relPath);
    if (!kind || isIgnored(relPath)) continue;
    if (!opts.includeTests && isTestPath(relPath)) continue;
    const text = normalizeLf(files[relRaw]!);
    scanFiles.push({ path: relPath, text, lines: text.split('\n'), kind });
  }

  // In-memory scan has no repo root, so only an explicit `enterpriseRules` config applies.
  const { hits, graph } = collectHits(scanFiles, opts.enterpriseRules ?? null, opts);
  for (const { rule, file, match: m } of hits) {
    const relPath = file.path;
    const findingId = `${rule.id}:${relPath}:${m.startLine}`;
    if (seen.has(findingId)) continue;
    seen.add(findingId);
    const controlIds = rule.controlIds.filter((id) => lookup.getControl(id) !== null);
    if (controlIds.length === 0) continue;
    findings.push({
      findingId,
      ruleId: rule.id,
      title: rule.title,
      severity: rule.severity,
      riskClass: rule.riskClass,
      productionRisk: rule.productionRisk,
      path: relPath,
      startLine: m.startLine,
      endLine: m.endLine,
      evidence: m.evidence,
      controlIds,
    });
  }

  const blocking = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  return {
    filesScanned: scanFiles.length,
    findings,
    verdict: blocking ? 'FAIL_L1' : 'PASS',
    exitCode: blocking ? 2 : 0,
    elapsedMs: Math.round(performance.now() - started),
    graph,
  };
}

/**
 * Builds a deterministic, schema-validated `CapabilityIR` (`kind: 'mcp-server' | 'tool'`) for a
 * code/MCP/workflow repository so the 4-gate Verifier Kernel and DSSE/OSCAL exporters treat it
 * identically to a `SKILL.md` capability.
 */
export function buildWorkflowRepoIr(
  repoRoot: string,
  opts: {
    includeTests?: boolean;
    licenseSpdx?: string | null;
    now?: Date;
    ignorePatterns?: readonly string[];
    respectArxignore?: boolean;
  } = {},
): CapabilityIR {
  const root = path.resolve(repoRoot);
  const now = opts.now ?? new Date();
  const relFiles = listWorkflowFiles(root, {
    includeTests: opts.includeTests ?? false,
    ignorePatterns: opts.ignorePatterns,
    respectArxignore: opts.respectArxignore,
  });
  if (relFiles.length === 0) {
    throw new Error(`no scannable code/workflow files found in ${root}`);
  }

  const rawSlug = path.basename(root).toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
  const slug = rawSlug || 'workflow-repo';
  const entryRel =
    relFiles.find((p) => p === 'mcp.json') ??
    relFiles.find((p) => p === 'package.json') ??
    relFiles[0]!;
  const isMcp = existsSync(path.join(root, 'mcp.json'));

  const readNorm = (rel: string): { text: string; bytes: number; sha256: string } => {
    const decoded = decodeBlob(readFileSync(path.join(root, ...rel.split('/'))), rel);
    const text = decoded.binary ? '' : normalizeLf(decoded.text);
    const buf = Buffer.from(text, 'utf8');
    return { text, bytes: buf.byteLength, sha256: sha256Hex(buf) };
  };

  const entry = readNorm(entryRel);
  const artifacts: Artifact[] = [];
  let textRefTokens = 0;
  let hasExec = false;

  for (const rel of relFiles) {
    if (rel === entryRel) continue;
    const f = readNorm(rel);
    const k = fileKindOf(rel);
    const isExec = k === 'js' || k === 'py';
    if (isExec) hasExec = true;
    const tokens = estimateTokens(f.text);
    textRefTokens += tokens;
    artifacts.push({
      path: rel,
      bytes: f.bytes,
      sha256: f.sha256,
      kind: isExec ? 'executable-script' : 'reference-text',
      encoding: 'utf8',
      estimatedTokens: tokens,
      executableReason: isExec ? 'extension' : null,
    });
  }

  const body: Omit<CapabilityIR, 'id' | 'provenance'> = {
    irVersion: '0.1.0',
    kind: isMcp ? 'mcp-server' : 'tool',
    identity: { slug, displayName: slug, nameMismatch: false },
    source: {
      repo: null,
      commitSha: null,
      subpath: null,
      entrypoint: { path: entryRel, bytes: entry.bytes, sha256: entry.sha256, encoding: 'utf8' },
    },
    license: classifyLicense(opts.licenseSpdx ?? null),
    frontmatter: { present: false, name: null, description: null, allowedTools: null, data: {} },
    triggers: { description: null, quotedPhrases: [], slashCommands: [] },
    outline: [],
    directives: [],
    workedExamples: [],
    capabilities: {
      declaredAllowedTools: null,
      hasExecutableScripts: hasExec || fileKindOf(entryRel) === 'js' || fileKindOf(entryRel) === 'py',
      hasExternalUrls: false,
      hasMutableRemoteFetch: false,
    },
    artifacts,
    externalUrls: [],
    tokenFootprint: {
      skillTokens: estimateTokens(entry.text),
      textReferenceTokens: textRefTokens,
      binaryAssetCount: 0,
      binaryAssetBytes: 0,
      moduleCount: 1 + artifacts.length,
    },
  };

  return CapabilityIRSchema.parse({
    ...body,
    id: computeIrId(body),
    provenance: { ingestedAt: now.toISOString(), ingestor: '@arx-sec/workflow-scanner' },
  });
}
