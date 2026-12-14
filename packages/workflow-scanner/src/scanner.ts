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
  validateApprovedSanitizers,
  type ApprovedSanitizersConfig,
  type EnterpriseRulesConfig,
} from './enterprise-rules.js';
import { buildWorkflowGraph } from './graph/builder.js';
import { traceCrossToolTaint } from './graph/cross-tool-taint.js';
import {
  extractAnthropicAgentSdk,
  extractCloudAgentFrameworks,
  extractOpenApiManifest,
  extractTemporalWorkflows,
} from './graph/framework-extractors.js';
import { analyzeGoFile } from './graph/go-ast.js';
import { extractIacFindings } from './graph/iac-extractor.js';
import { traceCrossFileTaint } from './graph/taint-cross-file.js';
import type { CrossFileTaintMatch, CrossToolTaintMatch, ExtractedFinding, WorkflowGraphIR } from './graph/types.js';
import { compileIgnoreMatcher, loadArxIgnore, parseIgnoreText, type IgnoreRule } from './ignore.js';
import {
  extractTrustedExternalSanitizers,
  loadTrustedBaseBranchPolicy,
  validateSanitizersAgainstRepo,
  verifyEnterprisePolicyPack,
  type PolicyTrustRules,
  type TrustedBaseBranchPolicy,
} from './policy-trust.js';
import {
  isCommentLine,
  isTestPath,
  maskBare,
  skipsForTest,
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
  /**
   * Trust repo-local `arx.rules.yaml` / `.arxignore` (default `true` for local CLI backward
   * compatibility). Set `false` in CI/PR on untrusted repos: repo-local config is ignored and
   * its presence is surfaced in `warnings`; use `enterpriseRulesPath` / `arxIgnorePath` instead.
   */
  trustRepoConfig?: boolean;
  /** Explicit trusted `.arxignore` path (outside the repo); overrides repo-local `.arxignore`. */
  arxIgnorePath?: string;
  /**
   * Trusted base-branch git ref (e.g. `main`). When set, `arx.rules.yaml` / `arx.rules.json` /
   * `.arxignore` are loaded strictly from this ref via `git show` — never the PR working tree —
   * and any policy file the PR added/modified/deleted emits a critical `WF-POLICY-TAMPER`
   * finding requiring security/CODEOWNERS review.
   */
  baseRef?: string;
  /** Org signature file (`arx-policy-pack-sig/v1` JSON) verified before the policy pack is trusted. */
  policySignaturePath?: string;
  /** SPKI PEM Ed25519 public key used to verify `policySignaturePath`. Fails closed without it. */
  policyPublicKeyPem?: string;
  /** Semantically validate `approvedSanitizers` against repo symbols; undefined names are rejected. */
  requireDefinedSanitizers?: boolean;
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
  /** Non-blocking warnings (e.g. ignored repo-local config under `trustRepoConfig: false`). */
  warnings: string[];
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
  '.go': 'go',
  '.tf': 'tf',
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

/** An approved sanitizer only neutralises a finding when it is called within this many lines of the sink. */
const ENTERPRISE_SANITIZER_WINDOW = 15;

/**
 * Approve sanitizers only when actually CALLED (`name(`) in real code (comments and string
 * contents masked out — a `'isAllowedHost('` string mention is not a call) within ±WINDOW lines
 * of the sink, not merely mentioned anywhere in the file (A3).
 */
function sanitizedByEnterprise(ruleId: string, file: ScanFile, cfg: EnterpriseRulesConfig | null): (match: RuleMatch) => boolean {
  const key = V1_SANITIZER_KEYS[ruleId];
  const names = (key && cfg?.approvedSanitizers[key]?.filter((n) => n.trim() !== '')) || [];
  if (names.length === 0) return () => false;
  const call = new RegExp(`(?<![\\w$])(?:${names.map((n) => escapeRe(n.trim())).join('|')})\\s*\\(`);
  const callLines = new Set<number>();
  maskBare(file.text, file.kind)
    .split('\n')
    .forEach((line, i) => {
      if (call.test(line)) callLines.add(i);
    });
  if (callLines.size === 0) return () => false;
  return (match) => {
    const idx = match.startLine - 1;
    for (let i = Math.max(0, idx - ENTERPRISE_SANITIZER_WINDOW); i <= Math.min(file.lines.length - 1, idx + ENTERPRISE_SANITIZER_WINDOW); i++) {
      if (callLines.has(i)) return true;
    }
    return false;
  };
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
  opts: Pick<WorkflowScanOptions, 'enterpriseRules' | 'enterpriseRulesPath' | 'noEnterpriseRules' | 'trustRepoConfig'>,
  trusted?: TrustedBaseBranchPolicy | null,
): EnterpriseRulesConfig | null {
  if (opts.enterpriseRules !== undefined) {
    if (opts.enterpriseRules) validateApprovedSanitizers(opts.enterpriseRules.approvedSanitizers, 'enterpriseRules');
    return opts.enterpriseRules;
  }
  if (opts.enterpriseRulesPath) return loadEnterpriseRules(root, opts.enterpriseRulesPath);
  if (opts.noEnterpriseRules) return null;
  // baseRef mode: policy comes strictly from the trusted base branch, never the PR working tree.
  if (trusted) return trusted.enterpriseRules;
  // Never auto-load policy packs supplied by the scanned repo when the repo is untrusted (A3).
  if (opts.trustRepoConfig === false) return null;
  return loadEnterpriseRules(root);
}

/** The raw policy file bytes the resolved config came from (null for pre-loaded configs). */
function policySourceFor(
  root: string,
  opts: Pick<WorkflowScanOptions, 'enterpriseRules' | 'enterpriseRulesPath' | 'noEnterpriseRules' | 'trustRepoConfig'>,
  trusted?: TrustedBaseBranchPolicy | null,
): { path: string; text: string } | null {
  if (opts.enterpriseRules !== undefined) return null;
  if (opts.enterpriseRulesPath) {
    const abs = path.isAbsolute(opts.enterpriseRulesPath) ? opts.enterpriseRulesPath : path.resolve(root, opts.enterpriseRulesPath);
    return existsSync(abs) ? { path: opts.enterpriseRulesPath, text: readFileSync(abs, 'utf8') } : null;
  }
  if (trusted) return trusted.policySource;
  if (opts.noEnterpriseRules || opts.trustRepoConfig === false) return null;
  for (const name of ['arx.rules.yaml', 'arx.rules.json'] as const) {
    const abs = path.join(root, name);
    if (existsSync(abs)) return { path: name, text: readFileSync(abs, 'utf8') };
  }
  return null;
}

/** Verifies the org signature over the policy pack bytes actually in use. Fails closed. */
function verifyPolicySignature(
  root: string,
  opts: Pick<WorkflowScanOptions, 'policySignaturePath' | 'policyPublicKeyPem' | 'enterpriseRules' | 'enterpriseRulesPath' | 'noEnterpriseRules' | 'trustRepoConfig'>,
  trusted?: TrustedBaseBranchPolicy | null,
): { ok: true } | { ok: false; error: string; policyPath: string } {
  const fallback = trusted?.policySource?.path ?? 'arx.rules.yaml';
  if (!opts.policySignaturePath || !opts.policyPublicKeyPem) {
    return { ok: false, error: 'policy signature verification requires both policySignaturePath and policyPublicKeyPem', policyPath: fallback };
  }
  const src = policySourceFor(root, opts, trusted);
  if (!src) return { ok: false, error: 'no enterprise policy pack bytes available to verify against the signature', policyPath: fallback };
  const sigAbs = path.isAbsolute(opts.policySignaturePath) ? opts.policySignaturePath : path.resolve(root, opts.policySignaturePath);
  let sig: unknown;
  try {
    sig = JSON.parse(readFileSync(sigAbs, 'utf8'));
  } catch (e) {
    return { ok: false, error: `cannot read policy signature ${opts.policySignaturePath}: ${(e as Error).message}`, policyPath: src.path };
  }
  const res = verifyEnterprisePolicyPack(src.text, sig, { publicKeyPem: opts.policyPublicKeyPem });
  return res.ok ? { ok: true } : { ok: false, error: res.error, policyPath: src.path };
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

function crossToolRule(m: CrossToolTaintMatch): ScanRule {
  return {
    id: m.ruleId,
    title:
      m.sinkKind === 'llm-prompt'
        ? 'Untrusted tool output flows unsanitized into an LLM prompt'
        : 'Untrusted tool output flows unsanitized into a privileged tool call',
    severity: m.severity,
    riskClass: 'prompt-injection',
    productionRisk: 'sampling-hijack',
    controlIds: m.controlIds,
    check: `cross-tool taint (${m.sourceTool} -> ${m.sinkSymbol}) via ${m.callChain.join(' -> ')}`,
    detect: () => [],
  };
}

function extractedHit(
  f: ExtractedFinding,
  file: ScanFile,
  catalog: ReadonlyMap<string, ScanRule>,
): RawHit | null {
  const base = catalog.get(f.ruleId);
  if (!base) return null;
  const rule: ScanRule = {
    ...base,
    check: f.checkDetail || base.check,
    detect: () => [],
  };
  return {
    rule,
    file,
    match: {
      startLine: f.startLine,
      endLine: f.endLine,
      byteOffset: f.byteOffset,
      evidence: f.evidence,
    },
  };
}

/**
 * Runs every per-file rule (+ custom deny patterns), E3.1 Go/IaC extractors, E3.2 enterprise
 * framework/OpenAPI extractors, and, unless disabled, the cross-file WorkflowGraphIR taint trace
 * and E3.3 cross-tool indirect prompt-injection taint analyzer. Pure: grounding/citation is left
 * to the caller.
 */
function collectHits(
  files: readonly ScanFile[],
  cfg: EnterpriseRulesConfig | null,
  opts: Pick<WorkflowScanOptions, 'rules' | 'crossFileTaint'>,
  extraGraphTexts?: Readonly<Record<string, string>>,
): { hits: RawHit[]; graph: WorkflowGraphIR } {
  const defaultCatalogRules: readonly ScanRule[] = [...WF_RULES, ...buildRulesV2(cfg)];
  const ruleCatalog = new Map<string, ScanRule>(defaultCatalogRules.map((r) => [r.id, r]));
  const allowedRuleIds: ReadonlySet<string> | null = opts.rules ? new Set<string>(opts.rules.map((r) => r.id)) : null;
  const rules: readonly ScanRule[] = [...(opts.rules ?? defaultCatalogRules), ...customDenyRules(cfg)];

  const hits: RawHit[] = [];
  const byPath = new Map<string, ScanFile>();
  const codeTexts: Record<string, string> = { ...(extraGraphTexts ?? {}) };

  const pushExtracted = (file: ScanFile, extracted: readonly ExtractedFinding[]): void => {
    for (const ef of extracted) {
      if (allowedRuleIds && !allowedRuleIds.has(ef.ruleId)) continue;
      const hit = extractedHit(ef, file, ruleCatalog);
      if (!hit) continue;
      const isSanitized = sanitizedByEnterprise(hit.rule.id, file, cfg);
      if (isSanitized(hit.match)) continue;
      hits.push(hit);
    }
  };

  for (const file of files) {
    byPath.set(file.path, file);
    if (
      file.kind === 'js' ||
      file.kind === 'py' ||
      file.kind === 'go' ||
      file.kind === 'tf' ||
      file.kind === 'yaml' ||
      file.kind === 'json'
    ) {
      codeTexts[file.path] = file.text;
    }

    for (const rule of rules) {
      // Terraform IAM analysis is owned by the HCL-aware extractor (which exempts Deny & aws_kms_key).
      if (file.kind === 'tf' && rule.id === 'WF-CONFUSED-DEPUTY-IAM') continue;
      const isSanitized = sanitizedByEnterprise(rule.id, file, cfg);
      for (const match of rule.detect(file)) {
        if (isSanitized(match)) continue;
        hits.push({ rule, file, match });
      }
    }

    // E3.1: Go AST security findings
    if (file.kind === 'go' && !skipsForTest(file)) {
      const goFacts = analyzeGoFile(file.path, file.text, cfg?.approvedSanitizers);
      pushExtracted(file, goFacts.findings);
    }

    // E3.1: Terraform HCL & Kubernetes multi-doc YAML extractors
    if (file.kind === 'tf') {
      pushExtracted(file, extractIacFindings(file, 'tf').findings);
    } else if (file.kind === 'yaml' && !ENTERPRISE_RULES_FILES.has(file.path)) {
      pushExtracted(file, extractIacFindings(file, 'yaml').findings);
      pushExtracted(file, extractOpenApiManifest(file, 'yaml').findings);
    } else if (
      file.kind === 'json' &&
      !ENTERPRISE_RULES_FILES.has(file.path) &&
      !/(?:^|\/)(?:package|[tj]sconfig(?:\.[^/]+)?)\.json$/i.test(file.path)
    ) {
      pushExtracted(file, extractOpenApiManifest(file, 'json').findings);
    }

    // E3.2: Enterprise agentic framework extractors (Anthropic Agent SDK, Temporal, Bedrock, Vertex AI)
    if ((file.kind === 'js' || file.kind === 'py') && !skipsForTest(file)) {
      pushExtracted(file, extractAnthropicAgentSdk(file, file.kind).findings);
      pushExtracted(file, extractTemporalWorkflows(file, file.kind).findings);
      pushExtracted(file, extractCloudAgentFrameworks(file, file.kind).findings);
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

    // E3.3: AST & Graph Cross-Tool Indirect Prompt Injection Taint (`WF-CROSS-TOOL-INJECTION`)
    if (!allowedRuleIds || allowedRuleIds.has('WF-CROSS-TOOL-INJECTION')) {
      const crossToolMatches = traceCrossToolTaint(
        graph,
        codeTexts,
        cfg ? { approvedSanitizers: cfg.approvedSanitizers } : {},
      );
      if (crossToolMatches.length > 0) {
        // Prefer richer AST/cross-tool call-chain evidence over single-file regex fallback on the same file/line.
        const astCovered = new Set<string>();
        const astHits: RawHit[] = [];
        for (const m of crossToolMatches) {
          const file = byPath.get(m.sinkFile);
          if (!file || skipsForTest(file)) continue;
          for (let delta = -2; delta <= 2; delta++) {
            astCovered.add(`${m.sinkFile}:${m.sinkLine + delta}`);
          }
          astHits.push({
            rule: crossToolRule(m),
            file,
            match: {
              startLine: m.sinkLine,
              endLine: m.sinkLine,
              byteOffset: m.sinkByteOffset,
              evidence: m.evidence,
            },
          });
        }
        const filtered = hits.filter(
          (h) => !(h.rule.id === 'WF-CROSS-TOOL-INJECTION' && astCovered.has(`${h.file.path}:${h.match.startLine}`)),
        );
        hits.length = 0;
        hits.push(...astHits, ...filtered);
      }
    }
  }
  return { hits, graph };
}

function loadArxIgnoreFromPath(repoRoot: string, p: string): ReturnType<typeof loadArxIgnore> {
  const abs = path.isAbsolute(p) ? p : path.resolve(repoRoot, p);
  if (!existsSync(abs)) throw new Error(`arxignore file not found: ${p}`);
  return parseIgnoreText(readFileSync(abs, 'utf8'));
}

function ignoreMatcherFor(
  repoRoot: string,
  opts: Pick<WorkflowScanOptions, 'ignorePatterns' | 'respectArxignore' | 'trustRepoConfig' | 'arxIgnorePath'>,
  baseIgnore?: readonly IgnoreRule[],
): (relPath: string) => boolean {
  if (opts.arxIgnorePath) return compileIgnoreMatcher(opts.ignorePatterns ?? [], loadArxIgnoreFromPath(repoRoot, opts.arxIgnorePath));
  if (opts.respectArxignore === false) return compileIgnoreMatcher(opts.ignorePatterns ?? []);
  // baseRef mode: only the trusted base-branch `.arxignore` applies, never the PR working tree.
  if (baseIgnore) return compileIgnoreMatcher(opts.ignorePatterns ?? [], baseIgnore);
  // Repo-local `.arxignore` is an attacker-controlled suppression in an untrusted repo (A3).
  if (opts.trustRepoConfig === false) return compileIgnoreMatcher(opts.ignorePatterns ?? []);
  return compileIgnoreMatcher(opts.ignorePatterns ?? [], loadArxIgnore(repoRoot));
}

/** Walks all scannable files (POSIX, relative to repoRoot), sorted, never following symlinks. */
function walkWorkflowFiles(
  repoRoot: string,
  opts: Pick<WorkflowScanOptions, 'ignorePatterns' | 'respectArxignore' | 'trustRepoConfig' | 'arxIgnorePath'>,
  baseIgnore?: readonly IgnoreRule[],
): string[] {
  const isIgnored = ignoreMatcherFor(repoRoot, opts, baseIgnore);
  const out: string[] = [];
  const walk = (dir: string, rel: string) => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      const relPath = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name), relPath);
      } else if (e.isFile() && fileKindOf(e.name) && !SKIP_FILES.has(e.name)) {
        // File-level filter (not directory pruning) so `!` negation can re-include nested files.
        if (!isIgnored(relPath)) out.push(relPath);
      }
    }
  };
  walk(path.resolve(repoRoot), '');
  return out;
}

/** Lists scannable files (POSIX, relative to repoRoot), excluding test files unless `includeTests`. */
export function listWorkflowFiles(
  repoRoot: string,
  opts: Pick<WorkflowScanOptions, 'includeTests' | 'ignorePatterns' | 'respectArxignore' | 'trustRepoConfig' | 'arxIgnorePath'> = {},
): string[] {
  const all = walkWorkflowFiles(repoRoot, opts);
  return opts.includeTests ? all : all.filter((p) => !isTestPath(p));
}

/** Test-shaped paths imported by non-test code (import references checked across the repo). */
function importedTestPaths(codeTexts: Record<string, string>): Set<string> {
  const out = new Set<string>();
  if (Object.keys(codeTexts).length === 0) return out;
  for (const e of buildWorkflowGraph(codeTexts).imports) {
    if (!isTestPath(e.fromFile) && isTestPath(e.toFile)) out.add(e.toFile);
  }
  return out;
}

/** Drops test files that no non-test code imports; keeps test files reachable from production code (A9). */
function excludeUnimportedTests(root: string, relPaths: string[]): string[] {
  const testPaths = relPaths.filter((p) => isTestPath(p));
  if (testPaths.length === 0) return relPaths.filter((p) => !isTestPath(p));
  const nonTest = relPaths.filter((p) => !isTestPath(p));
  const codeTexts: Record<string, string> = {};
  for (const rel of relPaths) {
    const kind = fileKindOf(rel);
    if (kind !== 'js' && kind !== 'py' && kind !== 'go') continue;
    const abs = path.join(root, rel);
    if (statSync(abs).size > DEFAULT_MAX_FILE_BYTES) continue;
    const decoded = decodeBlob(readFileSync(abs), rel);
    if (decoded.binary) continue;
    codeTexts[rel] = normalizeLf(decoded.text);
  }
  const goModAbs = path.join(root, 'go.mod');
  if (existsSync(goModAbs) && statSync(goModAbs).isFile()) {
    codeTexts['go.mod'] = normalizeLf(readFileSync(goModAbs, 'utf8'));
  }
  const imported = importedTestPaths(codeTexts);
  return [...nonTest, ...testPaths.filter((p) => imported.has(p))].sort();
}

export function scanWorkflowRepo(repoRoot: string, opts: WorkflowScanOptions = {}): WorkflowScanResult {
  const root = path.resolve(repoRoot);
  const trusted = opts.baseRef ? loadTrustedBaseBranchPolicy(root, opts.baseRef) : null;
  const all = walkWorkflowFiles(root, opts, trusted?.arxIgnore);
  const relPaths = opts.includeTests ? all : excludeUnimportedTests(root, all);
  return scanWorkflowFiles(root, relPaths, opts, trusted);
}

/** Scans the given repo-relative files under repoRoot. */
export function scanWorkflowFiles(
  repoRoot: string,
  relPaths: readonly string[],
  opts: WorkflowScanOptions = {},
  trusted?: TrustedBaseBranchPolicy | null,
): WorkflowScanResult {
  const started = performance.now();
  const root = path.resolve(repoRoot);
  const trust = trusted ?? (opts.baseRef ? loadTrustedBaseBranchPolicy(root, opts.baseRef) : null);
  const isIgnored = ignoreMatcherFor(root, opts, trust?.arxIgnore);
  const lookup = opts.controlLookup ?? draftCatalogLookup();
  const maxBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  let enterpriseConfig = resolveEnterpriseRules(root, opts, trust);

  const warnings: string[] = [];
  if ((opts.trustRepoConfig ?? true) === false) {
    if (opts.enterpriseRules === undefined && !opts.enterpriseRulesPath) {
      for (const name of ['arx.rules.yaml', 'arx.rules.json'] as const) {
        if (existsSync(path.join(root, name))) warnings.push(`repo-local ${name} ignored (trustRepoConfig=false)`);
      }
    }
    if (!opts.arxIgnorePath && existsSync(path.join(root, '.arxignore'))) {
      warnings.push('repo-local .arxignore ignored (trustRepoConfig=false)');
    }
  }

  const findings: WorkflowFinding[] = [];
  const findingProofs: FindingProof[] = [];
  const droppedProofs: DroppedProof[] = [];
  const seen = new Set<string>();
  const scanFiles: ScanFile[] = [];
  const shaByPath = new Map<string, string>();

  // Critical policy-trust-boundary finding. Grounded to a byte-span proof when the artifact
  // exists in the working tree; a deleted policy file has no on-disk artifact, so its finding
  // stands on the deterministic git comparison alone (noted in warnings).
  const pushTamperFinding = (relPath: string, evidence: string): void => {
    const findingId = `WF-POLICY-TAMPER:${relPath}`;
    if (seen.has(findingId)) return;
    seen.add(findingId);
    const controlCitations = ['OWASP-ASI04', 'SOC2-CC6.1', 'NIST-SP-800-218A-PW.4'].flatMap((id) => {
      const c = lookup.getControl(id);
      return c ? [toCitation(c)] : [];
    });
    const abs = path.join(root, relPath);
    let grounded = false;
    if (!path.isAbsolute(relPath) && controlCitations.length > 0 && existsSync(abs) && statSync(abs).isFile()) {
      const decoded = decodeBlob(readFileSync(abs), relPath);
      if (!decoded.binary) {
        const text = normalizeLf(decoded.text);
        const proof = FindingProofSchema.parse({
          findingId,
          ruleId: 'WF-POLICY-TAMPER',
          witnessType: 'byte-span',
          artifact: {
            path: relPath,
            sha256: sha256Hex(Buffer.from(text, 'utf8')),
            startLine: 1,
            endLine: 1,
            byteOffset: 0,
            verbatimExcerpt: text.split('\n')[0] ?? '',
          },
          reproducer: {
            kind: 'deterministic-check',
            commandOrCheck: `WF-POLICY-TAMPER: policy trust boundary check @ ${relPath}`,
            observedOutput: evidence,
          },
          productionRisk: 'silent-suppression',
          controlCitations,
        });
        const grounding = verifyFindingGrounding(proof, { repoRoot: root, controlLookup: lookup });
        if (grounding.grounded) {
          findingProofs.push(proof);
          grounded = true;
        } else {
          warnings.push(`WF-POLICY-TAMPER ${relPath}: proof not grounded (${grounding.errors.join('; ')})`);
        }
      }
    }
    if (!grounded) {
      warnings.push(`WF-POLICY-TAMPER ${relPath}: no byte-span proof (artifact absent from the working tree); evidence is the deterministic policy trust boundary check`);
    }
    findings.push({
      findingId,
      ruleId: 'WF-POLICY-TAMPER',
      title: 'Policy trust boundary violation — security/CODEOWNERS review required',
      severity: 'critical',
      riskClass: 'supply-chain-tamper',
      productionRisk: 'silent-suppression',
      path: relPath,
      startLine: 1,
      endLine: 1,
      evidence,
      controlIds: controlCitations.map((c) => c.controlId),
    });
  };

  if (trust) {
    for (const t of trust.tamperedFiles) {
      pushTamperFinding(t.path, `policy file ${t.path} was ${t.kind} relative to base ref ${trust.baseRef}; security/CODEOWNERS review required`);
    }
  }

  // Org-signed policy packs: verify before trusting; a failed verification discards the pack.
  if (opts.policySignaturePath !== undefined || opts.policyPublicKeyPem !== undefined) {
    const verdict = verifyPolicySignature(root, opts, trust);
    if (!verdict.ok) {
      enterpriseConfig = null;
      pushTamperFinding(verdict.policyPath, `enterprise policy pack rejected: ${verdict.error}`);
    }
  }

  for (const raw of relPaths) {
    const relPath = raw.split(path.sep).join('/');
    if (isIgnored(relPath)) continue;
    const kind = fileKindOf(relPath);
    const abs = path.join(root, relPath);
    if (!kind || statSync(abs).size > maxBytes) continue;
    const decoded = decodeBlob(readFileSync(abs), relPath);
    if (decoded.binary) continue;
    const text = normalizeLf(decoded.text);
    scanFiles.push({ path: relPath, text, lines: text.split('\n'), kind, forceScan: isTestPath(relPath) });
    shaByPath.set(relPath, sha256Hex(Buffer.from(text, 'utf8')));
  }

  // Semantic sanitizer validation: a name defined nowhere in the repo must not suppress findings.
  if (opts.requireDefinedSanitizers && enterpriseConfig) {
    const repoTexts: Record<string, string> = {};
    for (const f of scanFiles) if (f.kind === 'js' || f.kind === 'py' || f.kind === 'go') repoTexts[f.path] = f.text;
    const src = policySourceFor(root, opts, trust);
    const trustedExternalSanitizers =
      (enterpriseConfig as PolicyTrustRules).trustedExternalSanitizers ?? (src ? extractTrustedExternalSanitizers(src.text, src.path) : []);
    const issues = validateSanitizersAgainstRepo({ ...enterpriseConfig, trustedExternalSanitizers }, repoTexts);
    if (issues.length > 0) {
      const rejected = new Set(issues.map((i) => `${i.category}:${i.name}`));
      const approvedSanitizers = Object.fromEntries(
        Object.entries(enterpriseConfig.approvedSanitizers).map(([k, v]) => [k, ((v ?? []) as string[]).filter((n) => !rejected.has(`${k}:${n.trim()}`))]),
      );
      enterpriseConfig = { ...enterpriseConfig, approvedSanitizers };
      for (const i of issues) warnings.push(`approvedSanitizers.${i.category}: ${i.message}`);
    }
  }

  // Load any `go.mod` needed to resolve intra-repo Go module imports (not counted in filesScanned).
  const extraGraphTexts: Record<string, string> = {};
  if (scanFiles.some((f) => f.kind === 'go')) {
    const goModDirs = new Set<string>(['']);
    for (const f of scanFiles) {
      if (f.kind !== 'go') continue;
      const parts = f.path.split('/');
      for (let k = 1; k < parts.length; k++) goModDirs.add(parts.slice(0, k).join('/'));
    }
    for (const dir of goModDirs) {
      const relMod = dir ? `${dir}/go.mod` : 'go.mod';
      const absMod = path.join(root, ...relMod.split('/'));
      if (existsSync(absMod) && statSync(absMod).isFile()) {
        extraGraphTexts[relMod] = normalizeLf(readFileSync(absMod, 'utf8'));
      }
    }
  }

  const { hits, graph } = collectHits(scanFiles, enterpriseConfig, opts, extraGraphTexts);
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
    warnings,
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

  // Import-aware test exclusion (A9): keep test-shaped files that non-test code imports.
  const codeTexts: Record<string, string> = {};
  const extraGraphTexts: Record<string, string> = {};
  for (const relRaw of Object.keys(files)) {
    const relPath = relRaw.split(path.sep).join('/');
    if (relPath === 'go.mod' || relPath.endsWith('/go.mod')) {
      const normMod = normalizeLf(files[relRaw] ?? '');
      codeTexts[relPath] = normMod;
      extraGraphTexts[relPath] = normMod;
      continue;
    }
    const kind = fileKindOf(relPath);
    if (kind === 'js' || kind === 'py' || kind === 'go') codeTexts[relPath] = normalizeLf(files[relRaw] ?? '');
  }
  const importedTests = opts.includeTests ? null : importedTestPaths(codeTexts);

  for (const relRaw of Object.keys(files).sort()) {
    const relPath = relRaw.split(path.sep).join('/');
    const kind = fileKindOf(relPath);
    if (!kind || isIgnored(relPath)) continue;
    if (!opts.includeTests && isTestPath(relPath) && !importedTests?.has(relPath)) continue;
    const text = normalizeLf(files[relRaw]!);
    scanFiles.push({ path: relPath, text, lines: text.split('\n'), kind, forceScan: isTestPath(relPath) });
  }

  // In-memory scan has no repo root, so only an explicit `enterpriseRules` config applies.
  if (opts.enterpriseRules) validateApprovedSanitizers(opts.enterpriseRules.approvedSanitizers, 'enterpriseRules');
  const { hits, graph } = collectHits(scanFiles, opts.enterpriseRules ?? null, opts, extraGraphTexts);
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
    warnings: [],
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
    const isExec = k === 'js' || k === 'py' || k === 'go';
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
