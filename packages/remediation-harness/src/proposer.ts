/**
 * Dual-Kernel Proposer side + Deterministic-First Escalation Ladder (Document 3 §2, §5).
 *
 *   Discovery & grounding → Tier 0 (`@arx-sec/hardener`, LLM-free) → Tier 1 (confined Proposer)
 *   → optional Tier 2 (cross-family critic) → mandatory 4-gate Verifier Kernel → OSCAL.
 *
 * Models only ever *propose* `(afterFiles, declaredScope)` through the
 * ConfinedToolSurface, or *object* (critic). Every verdict comes from the LLM-free Kernel.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import { ingestSkillDir, type CapabilityIR, type DeltaScorecard } from '@arx-sec/ir';
import { runStaticGate, type RunStaticGateResult } from '@arx-sec/static-gate';
import { hardenSkill, readSkillFiles } from '@arx-sec/hardener';
import type { BundleSigner, CreateAttestationBundleResult } from '@arx-sec/attest';
import {
  exportOscalAssessmentResults,
  validateOscalAssessmentResults,
  type OscalAssessmentResultsDocument,
  type OscalControlRef,
  type OscalValidationResult,
} from '@arx-sec/oscal-export';
import {
  crossFamilyViolations,
  DeclaredScopeSchema,
  DUAL_ORACLE_RULE_IDS,
  extractExportedSymbols,
  ModelIdentitySchema,
  normalizeLf,
  normalizeRelPath,
  runDualOracleVerification,
  runFourGateVerification,
  verifyFindingBatch,
  type ControlCitation,
  type CounterfactualCheckResult,
  type DeclaredScope,
  type DualOracleFinding,
  type DualOracleResult,
  type FindingProof,
  type FourGateResult,
  type ModelIdentity,
  type RegressionCheckResult,
  type RemediationProof,
  type SignedCommandAllowlist,
} from '@arx-sec/verifier-kernel';
import type { WorkflowGraphIR } from '@arx-sec/workflow-scanner';
import { extractGroundedFindings, type RuleControlLookup, type SkippedFinding } from './discover-findings.js';
import { isVerifiedPlaybookBundle, verifyPlaybookBundle, type PlaybookBundlePayload, type SignedPlaybookBundle } from './playbooks.js';
import { ConfinedToolSurface, verifiedCitation } from './tools.js';

// ------------------------------------------------------------------------------------------ drivers

export interface ProposerContext {
  /** Grounded findings only (already re-verified against disk + registry). */
  findings: readonly FindingProof[];
  /** The ONLY capability the Proposer gets: read-only repo + in-memory scratchpad. */
  tools: ConfinedToolSurface;
  /** Operator-defined ChangeScope ceiling; the Kernel enforces its intersection with the proposal's. */
  changeScope: DeclaredScope;
  tier0: Tier0Summary;
  /** Deterministic Kernel rejection reasons from a prior attempt (self-correction feedback only). */
  repairFeedback?: string[];
  /** Cryptographically verified (or built-in) remediation playbooks for trusted system prompt injection. */
  playbooks?: PlaybookBundlePayload;
}

/** What a Proposer may emit. There is deliberately no verdict or command-declaration field; unknown keys are discarded. */
export const CandidateProposalSchema = z.object({
  /** Optional full-file proposals; each is routed through `propose_patch_op` confinement. */
  afterFiles: z.record(z.string(), z.string()).optional(),
  declaredScope: DeclaredScopeSchema,
  rationale: z.string().optional(),
});
export type CandidateProposal = z.input<typeof CandidateProposalSchema>;

export interface ProposerDriver {
  identity: ModelIdentity & { role: 'proposer' };
  propose(ctx: ProposerContext): Promise<CandidateProposal>;
}

export interface AstSymbolDiff {
  filePath: string;
  added: string[];
  removed: string[];
  preserved: string[];
}

export interface DualOracleSummary {
  ran: boolean;
  ok: boolean;
  passedCount: number;
  failedCount: number;
  skippedCount: number;
  oracles: DualOracleResult[];
  errors: string[];
}

export interface CriticContext {
  findings: readonly FindingProof[];
  proposerIdentity: ModelIdentity;
  changedFiles: string[];
  /** Sanitized unified diffs (comments stripped, non-code docs omitted). Always populated by proposer.ts. */
  unifiedDiffs?: Readonly<Record<string, string>>;
  /** AST-extracted exported symbol diffs per changed file. Always populated by proposer.ts. */
  astSymbolDiffs?: readonly AstSymbolDiff[];
  /** Deterministic dual-oracle summary over applicable findings. Always populated by proposer.ts. */
  dualOracleSummary?: DualOracleSummary;
  /** @deprecated Legacy optional field for backward-compatible unit-test mocks only; NEVER populated by proposer.ts and NEVER read by live critic. */
  beforeFiles?: Readonly<Record<string, string>>;
  /** @deprecated Legacy optional field for backward-compatible unit-test mocks only; NEVER populated by proposer.ts and NEVER read by live critic. */
  afterFiles?: Readonly<Record<string, string>>;
}

/** A critic raises logic/business-intent objections only; it cannot approve a patch into VERIFIED. */
export const CriticReviewSchema = z.object({
  approve: z.boolean(),
  objections: z.array(z.string()).default([]),
});
export type CriticReview = z.infer<typeof CriticReviewSchema>;

export interface CriticDriver {
  identity: ModelIdentity & { role: 'critic' };
  critique(ctx: CriticContext): Promise<CriticReview>;
}

/** Pluggable driver pair; the dispatcher routes each run to the lowest tier that resolves it. */
export interface TieredDispatcher {
  proposer?: ProposerDriver;
  critic?: CriticDriver;
}

/** Args the harness hands an isolated scratchpad test/check runner (actual before/after sets). */
export interface IsolatedRepoCheckOptions {
  repoRoot: string;
  beforeFiles: Readonly<Record<string, string>>;
  afterFiles: Readonly<Record<string, string>>;
}

// ------------------------------------------------------------------------------------------ harness

export interface Tier0Options {
  /** Default true. */
  enabled?: boolean;
  operators?: ('OP-3' | 'OP-4')[];
  /** Pre-fetched OP-3 snapshots (URL → content). */
  snapshots?: Record<string, string>;
}

export interface RemediationHarnessInput extends TieredDispatcher {
  /** Capability root (read-only; never written). */
  skillDir: string;
  ir?: CapabilityIR;
  controlLookup: RuleControlLookup;
  /** FindingProofs to remediate; discovered deterministically when omitted. */
  findings?: readonly unknown[];
  /** Operator ChangeScope ceiling. Default: the grounded findings' files, ≤200 lines, no deps, no URLs. */
  changeScope?: DeclaredScope;
  tier0?: Tier0Options;
  signer?: BundleSigner;
  scorecard?: DeltaScorecard | ((afterIr: CapabilityIR) => DeltaScorecard);
  regressionCheck?: () => Promise<RegressionCheckResult>;
  counterfactualCheck?: () => Promise<CounterfactualCheckResult>;
  /** Isolated scratchpad test/check runner: receives the actual before/after file sets (Gate 2). */
  isolatedRepoCheck?: (opts: IsolatedRepoCheckOptions) => Promise<RegressionCheckResult>;
  /** Gate 3 counterfactual re-scan of the proposed after-files. */
  afterFindingsCheck?: (afterFiles: Readonly<Record<string, string>>) => Promise<CounterfactualCheckResult>;
  /** Mechanical per-finding BEFORE=FAIL check for non-L1 findings not covered by the dual oracle. */
  beforeFindingCheck?: (beforeFiles: Readonly<Record<string, string>>, finding: FindingProof) => Promise<boolean>;
  /** Operator-signed Ed25519 command allowlist (verified fail-closed by the Kernel before M6). */
  signedCommandAllowlist?: SignedCommandAllowlist;
  /** SPKI PEM Ed25519 public key used to verify signedCommandAllowlist. */
  commandAllowlistPubKeyPem?: string;
  /** Deterministic Kernel rejection reasons fed back to a live proposer on a retry attempt. */
  repairFeedback?: string[];
  /** Prebuilt cross-file workflow graph passed into ConfinedToolSurface for get_callers. */
  workflowGraph?: WorkflowGraphIR;
  /** Signed custom playbook bundle (Ed25519 verified fail-closed before any LLM call). */
  signedPlaybookBundle?: SignedPlaybookBundle;
  /** SPKI PEM Ed25519 public key used to verify signedPlaybookBundle. */
  playbookPublicKeyPem?: string;
  /** Pre-verified playbook bundle payload. */
  playbooks?: PlaybookBundlePayload;
  attestationOutDir?: string;
  policyPack?: string;
  now?: Date;
}

export type Tier = 0 | 1 | 2;

export interface Tier0Summary {
  attempted: boolean;
  applicable: boolean;
  operators: string[];
  verdict?: 'VERIFIED' | 'REJECTED';
  reason?: string;
}

export interface TierAttempt {
  tier: Tier;
  verdict: 'VERIFIED' | 'REJECTED';
  rejectionReasons: string[];
}

export interface OscalAttachment {
  document: OscalAssessmentResultsDocument;
  validation: OscalValidationResult;
}

export interface RemediationHarnessResult {
  slug: string;
  verdict: 'VERIFIED' | 'REJECTED';
  /** The tier whose candidate the final proof covers (null: nothing reached the Kernel). */
  tierUsed: Tier | null;
  llmParticipants: ModelIdentity[];
  llmCalls: number;
  findings: { grounded: FindingProof[]; dropped: { findingId: string; errors: string[] }[]; skipped: SkippedFinding[] };
  tier0: Tier0Summary;
  attempts: TierAttempt[];
  critic?: { identity: ModelIdentity; review: CriticReview };
  /** Reasons the harness itself refused (A8 pre-check, confinement, critic objection, ...). */
  harnessRejectionReasons: string[];
  /** Keys a Proposer returned outside its grammar (e.g. a self-asserted `verdict`) — discarded. */
  ignoredProposalFields: string[];
  declaredScope?: DeclaredScope;
  beforeFiles: Record<string, string>;
  afterFiles?: Record<string, string>;
  proof?: RemediationProof;
  attestation?: CreateAttestationBundleResult;
  afterIr?: CapabilityIR;
  oscal?: OscalAttachment;
}

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

// ------------------------------------------------------------------ diff-only critic helpers (E1.3a)

const NON_CODE_DOC_RE = /(?:\.(?:md|markdown|txt|rst|adoc)$|(?:^|\/)(?:README|CHANGELOG|CONTRIBUTING|LICENSE|NOTICE|HISTORY)(?:\.[^/]*)?$)/i;
const JS_DIFF_EXT_RE = /\.(?:js|mjs|cjs|ts|mts|cts|tsx|jsx)$/i;
const C_STYLE_DIFF_EXT_RE = /\.(?:go|rs|java|c|h|cpp|hpp|cs|jsonc|css|swift|kt)$/i;
const HTML_XML_DIFF_EXT_RE = /\.(?:html?|xml|svg)$/i;
const PY_DIFF_EXT_RE = /\.pyw?$/i;
const HASH_COMMENT_EXT_RE = /(?:\.(?:ya?ml|toml|sh|bash|zsh)$|(?:^|\/)Dockerfile(?:\.[^/]*)?$)/i;
const CRITIC_DOC_OMITTED = '[non-code documentation diff omitted for critic isolation]';

const JS_REGEX_BEFORE_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'in',
  'instanceof',
  'typeof',
  'void',
  'delete',
  'new',
  'await',
  'yield',
  'of',
  'do',
  'else',
]);
const JS_REGEX_BEFORE_PUNCT = new Set(['(', '[', '{', ',', ';', ':', '?', '=', '!', '&', '|', '^', '~', '+', '-', '*', '%', '<', '>']);

/**
 * Lexical JS/TS comment stripper that properly handles regex literals containing quotes/backticks
 * (e.g. `/'/`, ``/`/``) and nested `${ ... }` template-literal expressions so attacker comments
 * inside or after them can never smuggle past Critic sanitization.
 */
function stripJsComments(text: string): string {
  const src = normalizeLf(text);
  const n = src.length;
  const out: string[] = [];
  const templateStack: number[] = [];
  let canStartRegex = true;
  let i = 0;

  const scanTemplateText = (startIdx: number): number => {
    let idx = startIdx;
    while (idx < n) {
      const c = src[idx]!;
      if (c === '\\' && idx + 1 < n) {
        out.push(c, src[idx + 1]!);
        idx += 2;
        continue;
      }
      if (c === '`') {
        out.push(c);
        canStartRegex = false;
        return idx + 1;
      }
      if (c === '$' && src[idx + 1] === '{') {
        out.push('${');
        templateStack.push(0);
        canStartRegex = true;
        return idx + 2;
      }
      out.push(c);
      idx++;
    }
    return idx;
  };

  while (i < n) {
    const ch = src[i]!;
    const next = src[i + 1];

    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      out.push(ch);
      i++;
      continue;
    }

    if (ch === '/' && next === '/') {
      const nl = src.indexOf('\n', i + 2);
      i = nl < 0 ? n : nl;
      continue;
    }
    if (ch === '/' && next === '*') {
      let j = i + 2;
      while (j < n && !(src[j] === '*' && src[j + 1] === '/')) {
        if (src[j] === '\n') out.push('\n');
        j++;
      }
      i = j < n ? j + 2 : n;
      continue;
    }

    if (ch === '"' || ch === "'") {
      out.push(ch);
      i++;
      while (i < n) {
        const c = src[i]!;
        out.push(c);
        if (c === '\\' && i + 1 < n) {
          i++;
          out.push(src[i]!);
          i++;
          continue;
        }
        i++;
        if (c === ch || c === '\n') break;
      }
      canStartRegex = false;
      continue;
    }

    if (ch === '`') {
      out.push(ch);
      i = scanTemplateText(i + 1);
      continue;
    }

    if (ch === '{') {
      if (templateStack.length > 0) templateStack[templateStack.length - 1] = templateStack[templateStack.length - 1]! + 1;
      out.push(ch);
      canStartRegex = true;
      i++;
      continue;
    }

    if (ch === '}') {
      if (templateStack.length > 0) {
        const depth = templateStack[templateStack.length - 1]!;
        if (depth === 0) {
          templateStack.pop();
          out.push(ch);
          i = scanTemplateText(i + 1);
          continue;
        }
        templateStack[templateStack.length - 1] = depth - 1;
      }
      out.push(ch);
      canStartRegex = true;
      i++;
      continue;
    }

    if (ch === '/') {
      if (canStartRegex) {
        out.push(ch);
        i++;
        let inClass = false;
        while (i < n) {
          const c = src[i]!;
          if (c === '\\' && i + 1 < n) {
            out.push(c, src[i + 1]!);
            i += 2;
            continue;
          }
          if (c === '\n') break;
          out.push(c);
          i++;
          if (c === '[') inClass = true;
          else if (c === ']') inClass = false;
          else if (c === '/' && !inClass) {
            while (i < n && /[A-Za-z]/.test(src[i]!)) {
              out.push(src[i]!);
              i++;
            }
            break;
          }
        }
        canStartRegex = false;
        continue;
      }
      out.push(ch);
      canStartRegex = true;
      i++;
      continue;
    }

    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[\w$]/.test(src[j]!)) j++;
      const word = src.slice(i, j);
      out.push(word);
      canStartRegex = JS_REGEX_BEFORE_KEYWORDS.has(word);
      i = j;
      continue;
    }

    if (/[0-9]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[0-9a-zA-Z_.]/.test(src[j]!)) j++;
      out.push(src.slice(i, j));
      canStartRegex = false;
      i = j;
      continue;
    }

    if (ch === ')' || ch === ']') {
      out.push(ch);
      canStartRegex = false;
      i++;
      continue;
    }

    if ((ch === '+' && next === '+') || (ch === '-' && next === '-')) {
      out.push(ch, next);
      i += 2;
      continue;
    }

    out.push(ch);
    canStartRegex = JS_REGEX_BEFORE_PUNCT.has(ch);
    i++;
  }

  return out
    .join('')
    .split('\n')
    .map((line) => line.trimEnd())
    .join('\n');
}

/** Strips `//` and `/* ... *\/` comments from C-style languages while preserving string/raw literals. */
function stripCStyleComments(text: string, isRust: boolean): string {
  const src = normalizeLf(text);
  const n = src.length;
  const out: string[] = [];
  let i = 0;

  while (i < n) {
    const ch = src[i]!;
    const next = src[i + 1];
    if (ch === '/' && next === '/') {
      const nl = src.indexOf('\n', i + 2);
      i = nl < 0 ? n : nl;
      continue;
    }
    if (ch === '/' && next === '*') {
      let j = i + 2;
      while (j < n && !(src[j] === '*' && src[j + 1] === '/')) {
        if (src[j] === '\n') out.push('\n');
        j++;
      }
      i = j < n ? j + 2 : n;
      continue;
    }
    if (ch === '"' || ch === '`') {
      out.push(ch);
      i++;
      while (i < n) {
        const c = src[i]!;
        out.push(c);
        if (ch === '"' && c === '\\' && i + 1 < n) {
          i++;
          out.push(src[i]!);
          i++;
          continue;
        }
        i++;
        if (c === ch) break;
        if (ch === '"' && c === '\n') break;
      }
      continue;
    }
    if (ch === "'") {
      // In Rust, `'a` is a lifetime, not a char literal; only treat as char literal if closed shortly on the same line.
      if (isRust) {
        const isEscapedChar = next === '\\' && src.slice(i + 2, i + 10).includes("'");
        const isSimpleChar = next !== undefined && next !== '\n' && src[i + 2] === "'";
        if (!isEscapedChar && !isSimpleChar) {
          out.push(ch);
          i++;
          continue;
        }
      }
      out.push(ch);
      i++;
      while (i < n) {
        const c = src[i]!;
        out.push(c);
        if (c === '\\' && i + 1 < n) {
          i++;
          out.push(src[i]!);
          i++;
          continue;
        }
        i++;
        if (c === "'" || c === '\n') break;
      }
      continue;
    }
    out.push(ch);
    i++;
  }

  return out
    .join('')
    .split('\n')
    .map((line) => line.trimEnd())
    .join('\n');
}

/** Strips `#` comments AND standalone triple-quoted docstring expression statements in Python. */
function stripPythonComments(text: string): string {
  const src = normalizeLf(text);
  const n = src.length;
  const out: string[] = [];
  let lineHasCode = false;
  let i = 0;

  while (i < n) {
    const ch = src[i]!;

    if (ch === '\n') {
      out.push(ch);
      lineHasCode = false;
      i++;
      continue;
    }

    if (ch === ' ' || ch === '\t') {
      out.push(ch);
      i++;
      continue;
    }

    if (ch === '#') {
      const nl = src.indexOf('\n', i + 1);
      i = nl < 0 ? n : nl;
      continue;
    }

    // Check for optional Python string prefix (`r`, `u`, `b`, `f`, `rb`, `rf`, ...) before a triple-quoted string.
    let prefixLen = 0;
    if (!lineHasCode && /[rRuUbBfF]/.test(ch)) {
      if ((src[i + 1] === '"' && src.startsWith('"""', i + 1)) || (src[i + 1] === "'" && src.startsWith("'''", i + 1))) {
        prefixLen = 1;
      } else if (
        src[i + 1] !== undefined &&
        /[rRuUbBfF]/.test(src[i + 1]!) &&
        ((src[i + 2] === '"' && src.startsWith('"""', i + 2)) || (src[i + 2] === "'" && src.startsWith("'''", i + 2)))
      ) {
        prefixLen = 2;
      }
    }

    const qIdx = i + prefixLen;
    const qCh = src[qIdx];
    if (qCh === '"' || qCh === "'") {
      const triple = src.startsWith(qCh.repeat(3), qIdx);
      const close = triple ? qCh.repeat(3) : qCh;
      let j = qIdx + close.length;
      let closed = false;
      while (j < n) {
        if (src.startsWith(close, j)) {
          j += close.length;
          closed = true;
          break;
        }
        if (src[j] === '\\' && j + 1 < n) {
          j += 2;
          continue;
        }
        if (!triple && src[j] === '\n') break;
        j++;
      }

      if (triple && !lineHasCode && closed) {
        // Standalone docstring expression statement if rest of closing line is only whitespace / `;` / `# comment`.
        let k = j;
        while (k < n && (src[k] === ' ' || src[k] === '\t' || src[k] === ';')) k++;
        if (k >= n || src[k] === '\n' || src[k] === '#') {
          for (let p = qIdx; p < j; p++) {
            if (src[p] === '\n') out.push('\n');
          }
          if (src[k] === '#') {
            const nl = src.indexOf('\n', k + 1);
            i = nl < 0 ? n : nl;
          } else {
            i = k;
          }
          continue;
        }
      }

      out.push(src.slice(i, j));
      lineHasCode = true;
      i = j;
      continue;
    }

    out.push(ch);
    lineHasCode = true;
    i++;
  }

  return out
    .join('')
    .split('\n')
    .map((line) => line.trimEnd())
    .join('\n');
}

function stripHashComments(text: string): string {
  const src = normalizeLf(text);
  const n = src.length;
  const out: string[] = [];
  let i = 0;

  while (i < n) {
    const ch = src[i]!;
    if (ch === '#') {
      const nl = src.indexOf('\n', i + 1);
      i = nl < 0 ? n : nl;
      continue;
    }
    if (ch === '"' || ch === "'") {
      out.push(ch);
      i++;
      while (i < n) {
        const c = src[i]!;
        out.push(c);
        if (c === '\\' && i + 1 < n) {
          i++;
          out.push(src[i]!);
          i++;
          continue;
        }
        i++;
        if (c === ch || c === '\n') break;
      }
      continue;
    }
    out.push(ch);
    i++;
  }

  return out
    .join('')
    .split('\n')
    .map((line) => line.trimEnd())
    .join('\n');
}

function stripHtmlXmlComments(text: string): string {
  return normalizeLf(text)
    .replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ''))
    .split('\n')
    .map((line) => line.trimEnd())
    .join('\n');
}

/**
 * Strips comments (and Python standalone docstrings) for the target file type while preserving
 * code tokens, string literals, and line count so attacker-controlled comments cannot reach
 * the cross-family Critic.
 */
export function stripCommentsForCritic(filePath: string, text: string): string {
  const normPath = normalizeRelPath(filePath);
  if (NON_CODE_DOC_RE.test(normPath)) return CRITIC_DOC_OMITTED;
  if (JS_DIFF_EXT_RE.test(normPath)) return stripJsComments(text);
  if (C_STYLE_DIFF_EXT_RE.test(normPath)) return stripCStyleComments(text, /\.rs$/i.test(normPath));
  if (HTML_XML_DIFF_EXT_RE.test(normPath)) return stripHtmlXmlComments(text);
  if (PY_DIFF_EXT_RE.test(normPath)) return stripPythonComments(text);
  if (HASH_COMMENT_EXT_RE.test(normPath)) return stripHashComments(text);
  return normalizeLf(text);
}

function sanitizeSourceForDiff(normPath: string, text: string): string {
  return stripCommentsForCritic(normPath, text);
}

type DiffOp = { kind: ' ' | '-' | '+'; line: string; oldLine: number; newLine: number };

function computeLineOps(beforeLines: readonly string[], afterLines: readonly string[]): DiffOp[] {
  const m = beforeLines.length;
  const n = afterLines.length;
  // Trim common prefix and suffix first for speed and minimal DP table size.
  let prefix = 0;
  while (prefix < m && prefix < n && beforeLines[prefix] === afterLines[prefix]) prefix++;
  let suffix = 0;
  while (suffix < m - prefix && suffix < n - prefix && beforeLines[m - 1 - suffix] === afterLines[n - 1 - suffix]) suffix++;

  const ops: DiffOp[] = [];
  for (let i = 0; i < prefix; i++) {
    ops.push({ kind: ' ', line: beforeLines[i]!, oldLine: i + 1, newLine: i + 1 });
  }

  const midM = m - prefix - suffix;
  const midN = n - prefix - suffix;
  if (midM > 0 && midN > 0 && midM * midN <= 250_000) {
    const dp: Int32Array[] = Array.from({ length: midM + 1 }, () => new Int32Array(midN + 1));
    for (let i = midM - 1; i >= 0; i--) {
      const row = dp[i]!;
      const nextRow = dp[i + 1]!;
      for (let j = midN - 1; j >= 0; j--) {
        row[j] = beforeLines[prefix + i] === afterLines[prefix + j] ? nextRow[j + 1]! + 1 : Math.max(nextRow[j]!, row[j + 1]!);
      }
    }
    let i = 0;
    let j = 0;
    while (i < midM && j < midN) {
      if (beforeLines[prefix + i] === afterLines[prefix + j]) {
        ops.push({ kind: ' ', line: beforeLines[prefix + i]!, oldLine: prefix + i + 1, newLine: prefix + j + 1 });
        i++;
        j++;
      } else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
        ops.push({ kind: '-', line: beforeLines[prefix + i]!, oldLine: prefix + i + 1, newLine: prefix + j + 1 });
        i++;
      } else {
        ops.push({ kind: '+', line: afterLines[prefix + j]!, oldLine: prefix + i + 1, newLine: prefix + j + 1 });
        j++;
      }
    }
    while (i < midM) {
      ops.push({ kind: '-', line: beforeLines[prefix + i]!, oldLine: prefix + i + 1, newLine: prefix + j + 1 });
      i++;
    }
    while (j < midN) {
      ops.push({ kind: '+', line: afterLines[prefix + j]!, oldLine: prefix + i + 1, newLine: prefix + j + 1 });
      j++;
    }
  } else {
    for (let i = 0; i < midM; i++) {
      ops.push({ kind: '-', line: beforeLines[prefix + i]!, oldLine: prefix + i + 1, newLine: prefix + 1 });
    }
    for (let j = 0; j < midN; j++) {
      ops.push({ kind: '+', line: afterLines[prefix + j]!, oldLine: prefix + midM + 1, newLine: prefix + j + 1 });
    }
  }

  for (let k = 0; k < suffix; k++) {
    const oi = m - suffix + k;
    const ni = n - suffix + k;
    ops.push({ kind: ' ', line: beforeLines[oi]!, oldLine: oi + 1, newLine: ni + 1 });
  }
  return ops;
}

/**
 * Builds a minimal, comment-stripped unified diff for the cross-family Critic.
 * Non-code documentation / README prose files (.md, .txt, README*, etc.) are omitted.
 */
export function buildSanitizedUnifiedDiff(filePath: string, beforeText: string, afterText: string, contextLines = 3): string {
  const normPath = normalizeRelPath(filePath);
  if (NON_CODE_DOC_RE.test(normPath)) {
    return `--- a/${normPath}\n+++ b/${normPath}\n${CRITIC_DOC_OMITTED}`;
  }

  const cleanBefore = sanitizeSourceForDiff(normPath, beforeText);
  const cleanAfter = sanitizeSourceForDiff(normPath, afterText);
  if (cleanBefore === cleanAfter) {
    return `--- a/${normPath}\n+++ b/${normPath}\n[comment-only diff omitted]`;
  }

  const beforeLines = cleanBefore === '' ? [] : cleanBefore.split('\n');
  const afterLines = cleanAfter === '' ? [] : cleanAfter.split('\n');
  const ops = computeLineOps(beforeLines, afterLines);

  const changeIndices: number[] = [];
  for (let i = 0; i < ops.length; i++) {
    if (ops[i]!.kind !== ' ') changeIndices.push(i);
  }
  if (changeIndices.length === 0) {
    return `--- a/${normPath}\n+++ b/${normPath}\n[comment-only diff omitted]`;
  }

  const hunks: [number, number][] = [];
  for (const idx of changeIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(ops.length - 1, idx + contextLines);
    const prev = hunks[hunks.length - 1];
    if (prev && start <= prev[1] + 1) prev[1] = Math.max(prev[1], end);
    else hunks.push([start, end]);
  }

  const out: string[] = [`--- a/${normPath}`, `+++ b/${normPath}`];
  for (const [start, end] of hunks) {
    const slice = ops.slice(start, end + 1);
    const oldStart = slice[0]?.oldLine ?? 1;
    const newStart = slice[0]?.newLine ?? 1;
    const oldCount = slice.filter((o) => o.kind !== '+').length;
    const newCount = slice.filter((o) => o.kind !== '-').length;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const op of slice) out.push(`${op.kind}${op.line}`);
  }
  return out.join('\n');
}

/** Extracts AST exported-symbol additions, removals, and preservations for each changed file. */
export function buildAstSymbolDiffs(
  beforeFiles: Readonly<Record<string, string>>,
  afterFiles: Readonly<Record<string, string>>,
  changedFiles: readonly string[],
): AstSymbolDiff[] {
  return [...changedFiles].sort().map((filePath) => {
    const beforeSet = new Set(extractExportedSymbols(filePath, beforeFiles[filePath] ?? ''));
    const afterSet = new Set(extractExportedSymbols(filePath, afterFiles[filePath] ?? ''));
    const added = [...afterSet].filter((s) => !beforeSet.has(s)).sort();
    const removed = [...beforeSet].filter((s) => !afterSet.has(s)).sort();
    const preserved = [...beforeSet].filter((s) => afterSet.has(s)).sort();
    return { filePath, added, removed, preserved };
  });
}

const DUAL_ORACLE_RULE_SET = new Set<string>(DUAL_ORACLE_RULE_IDS);

function buildDualOracleSummary(
  beforeFiles: Readonly<Record<string, string>>,
  afterFiles: Readonly<Record<string, string>>,
  findings: readonly FindingProof[],
): DualOracleSummary {
  const applicable: DualOracleFinding[] = [];
  for (const f of findings) {
    const canonicalRule = f.ruleId === 'WF-UNRESTRICTED-FILESYSTEM-TOOL' ? 'WF-UNSAFE-FS-ACCESS' : f.ruleId;
    if (DUAL_ORACLE_RULE_SET.has(canonicalRule)) {
      applicable.push({ ruleId: canonicalRule, path: f.artifact.path, line: f.artifact.startLine });
    }
  }
  const skippedCount = findings.length - applicable.length;
  if (applicable.length === 0) {
    return { ran: false, ok: true, passedCount: 0, failedCount: 0, skippedCount, oracles: [], errors: [] };
  }
  const report = runDualOracleVerification({ ...beforeFiles }, { ...afterFiles }, applicable);
  const passedCount = report.oracles.filter((o) => o.passed).length;
  const failedCount = report.oracles.length - passedCount;
  return {
    ran: true,
    ok: report.ok,
    passedCount,
    failedCount,
    skippedCount,
    oracles: report.oracles,
    errors: report.errors,
  };
}

/** Intersection of a proposer's self-declared scope with the operator ceiling (never wider than either). */
export function intersectScope(proposed: DeclaredScope, ceiling: DeclaredScope): DeclaredScope {
  const ceil = new Set(ceiling.allowedFiles.map(normalizeRelPath));
  const forbidden = [...new Set([...(proposed.forbiddenPathPrefixes ?? []), ...(ceiling.forbiddenPathPrefixes ?? [])])];
  return {
    allowedFiles: [...new Set(proposed.allowedFiles.map(normalizeRelPath))].filter((f) => ceil.has(f)).sort(),
    maxLinesChanged: Math.min(proposed.maxLinesChanged, ceiling.maxLinesChanged),
    allowNewDependencies: proposed.allowNewDependencies && ceiling.allowNewDependencies,
    allowNewUrls: proposed.allowNewUrls && ceiling.allowNewUrls,
    ...(forbidden.length > 0 ? { forbiddenPathPrefixes: forbidden } : {}),
  };
}

function defaultScope(findings: readonly FindingProof[]): DeclaredScope {
  return {
    allowedFiles: [...new Set(findings.map((f) => normalizeRelPath(f.artifact.path)))].sort(),
    maxLinesChanged: 200,
    allowNewDependencies: false,
    allowNewUrls: false,
  };
}

/** Grounding lookup that only resolves reviewed registry controls (A3). */
function reviewedOnly(lookup: RuleControlLookup): RuleControlLookup {
  return { getControl: (id) => verifiedCitation(lookup, id) };
}

async function l1OnFiles(ir: CapabilityIR, files: Readonly<Record<string, string>>, policyPack?: string): Promise<RunStaticGateResult> {
  const slug = ir.identity.slug;
  const base = mkdtempSync(path.join(tmpdir(), 'arx-rh-'));
  const dir = path.join(base, slug);
  try {
    for (const [rel, text] of Object.entries(files)) {
      const full = path.join(dir, ...normalizeRelPath(rel).split('/'));
      if (!full.startsWith(dir + path.sep)) throw new Error(`path "${rel}" escapes the capability root`);
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, text, 'utf8');
    }
    return runStaticGate([ir], { roots: { [slug]: dir }, ...(policyPack ? { policyPack } : {}) });
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

function citationRefs(findings: readonly FindingProof[], lookup: RuleControlLookup): Map<string, OscalControlRef> {
  const refs = new Map<string, OscalControlRef>();
  for (const f of findings) {
    for (const c of f.controlCitations) {
      const rec = lookup.getControl(c.controlId) as (ControlCitation & { evidenceLimitations?: string }) | null;
      refs.set(c.controlId, { ...c, ...(rec?.evidenceLimitations ? { evidenceLimitations: rec.evidenceLimitations } : {}) });
    }
  }
  return refs;
}

async function attachOscal(
  input: RemediationHarnessInput,
  ir: CapabilityIR,
  findings: readonly FindingProof[],
  run: FourGateResult,
  afterFiles: Readonly<Record<string, string>>,
  now: Date,
): Promise<OscalAttachment> {
  const refs = citationRefs(findings, input.controlLookup);
  const byRule = new Map<string, OscalControlRef[]>();
  for (const f of findings) byRule.set(f.ruleId, f.controlCitations.map((c) => refs.get(c.controlId)!));
  const subject = run.afterIr ?? ir;
  const l1 = run.afterIr ? await l1OnFiles(run.afterIr, afterFiles, input.policyPack) : runStaticGate([ir], { roots: { [ir.identity.slug]: input.skillDir } });
  const scorecard = run.afterIr && input.scorecard ? (typeof input.scorecard === 'function' ? input.scorecard(run.afterIr) : input.scorecard) : undefined;
  const document = exportOscalAssessmentResults({
    irs: [subject],
    l1,
    ...(scorecard ? { scorecard } : {}),
    ...(run.attestation ? { bundle: run.attestation.bundle } : {}),
    controls: [...refs.values()],
    ruleToControls: (ruleId) => byRule.get(ruleId) ?? [],
    assessmentTitle: `ARX proof-carrying remediation — ${ir.identity.slug} (${run.proof.verdict})`,
    now,
  });
  return { document, validation: validateOscalAssessmentResults(document) };
}

/**
 * Runs the full Deterministic-First escalation ladder. Never writes to `skillDir`; the only
 * filesystem writes are the Kernel's throwaway rescan copies and (optionally) the signed bundle.
 */
export async function runRemediationHarness(input: RemediationHarnessInput): Promise<RemediationHarnessResult> {
  const now = input.now ?? new Date();
  const skillDir = path.resolve(input.skillDir);
  const ir = input.ir ?? (await ingestSkillDir(skillDir, { repoSpdx: null, now }));
  const slug = ir.identity.slug;
  const beforeFiles = readSkillFiles(skillDir, ir);
  const groundingLookup = reviewedOnly(input.controlLookup);

  // ------------------------------------------------------------ 1. discovery & grounding (A2/A3)
  let skipped: SkippedFinding[] = [];
  let raw: readonly unknown[];
  if (input.findings) {
    raw = input.findings;
  } else {
    const d = extractGroundedFindings({ ir, skillDir, controlLookup: input.controlLookup, ...(input.policyPack ? { policyPack: input.policyPack } : {}) });
    raw = d.findings;
    skipped = d.skipped;
  }
  const batch = verifyFindingBatch(raw, { repoRoot: skillDir, controlLookup: groundingLookup });
  const grounded = batch.grounded.map((g) => g.finding);
  const dropped = batch.dropped.map(({ finding, errors }) => ({
    findingId: String((finding as { findingId?: unknown } | null)?.findingId ?? '<unparseable>'),
    errors,
  }));

  const result: RemediationHarnessResult = {
    slug,
    verdict: 'REJECTED',
    tierUsed: null,
    llmParticipants: [],
    llmCalls: 0,
    findings: { grounded, dropped, skipped },
    tier0: { attempted: false, applicable: false, operators: [] },
    attempts: [],
    harnessRejectionReasons: [],
    ignoredProposalFields: [],
    beforeFiles,
  };

  // Fail-closed playbook signature verification BEFORE any LLM call.
  let resolvedPlaybooks: PlaybookBundlePayload | undefined = input.playbooks;
  if (input.signedPlaybookBundle !== undefined) {
    if (!input.playbookPublicKeyPem) {
      result.harnessRejectionReasons.push('playbooks: signedPlaybookBundle provided without playbookPublicKeyPem (fail-closed)');
      return result;
    }
    const verified = verifyPlaybookBundle(input.signedPlaybookBundle, input.playbookPublicKeyPem);
    if (!verified.ok || !verified.bundle) {
      result.harnessRejectionReasons.push(`playbooks: signature verification failed: ${verified.reason ?? 'invalid playbook bundle'}`);
      return result;
    }
    resolvedPlaybooks = verified.bundle;
  } else if (input.playbooks !== undefined && !isVerifiedPlaybookBundle(input.playbooks)) {
    result.harnessRejectionReasons.push(
      'playbooks: unverified playbook bundle rejected (must come from BUILTIN_PLAYBOOK_BUNDLE or verifyPlaybookBundle)',
    );
    return result;
  }

  if (grounded.length === 0) {
    result.harnessRejectionReasons.push('gate1: no grounded findings survived byte-span + registry verification; nothing to remediate');
    return result;
  }

  const ceiling = input.changeScope ? DeclaredScopeSchema.parse(input.changeScope) : defaultScope(grounded);
  const beforeFindingConfirms = (r: CounterfactualCheckResult, finding: FindingProof): boolean => {
    const findingPath = normalizeRelPath(finding.artifact.path);
    if (r.findings !== undefined) {
      return r.findings.some((f) => f.ruleId === finding.ruleId && normalizeRelPath(f.path) === findingPath);
    }
    const detail = r.detail;
    if (!detail) return true;
    const tokens = [...detail.matchAll(/([A-Za-z][A-Za-z0-9_-]*)@([^\s,:;()]+)(?::\d+)?/g)].map((m) => ({ ruleId: m[1]!, path: m[2]! }));
    if (tokens.some((t) => t.ruleId === finding.ruleId && normalizeRelPath(t.path) === findingPath)) return true;
    if (tokens.length === 0) return true;
    // Detail summaries may list only blocking findings; only reject when the summary covers every targeted finding.
    const counts = /^(\d+)\s+targeted\s*\+\s*(\d+)\s+blocking/i.exec(detail);
    if (counts && Number(counts[1]) === Number(counts[2])) return false;
    return true;
  };
  const kernel = (over: {
    afterFiles: Record<string, string>;
    beforeFiles: Record<string, string>;
    declaredScope: DeclaredScope;
    declaredNewCommands?: string[];
    llmParticipants: ModelIdentity[];
    sign: boolean;
  }) =>
    runFourGateVerification({
      repoRoot: skillDir,
      beforeIr: ir,
      beforeFiles: over.beforeFiles,
      afterFiles: over.afterFiles,
      findings: grounded,
      declaredScope: over.declaredScope,
      controlLookup: groundingLookup,
      llmParticipants: over.llmParticipants,
      declaredNewCommands: over.declaredNewCommands ?? [],
      ...(input.signedCommandAllowlist !== undefined ? { signedCommandAllowlist: input.signedCommandAllowlist } : {}),
      ...(input.commandAllowlistPubKeyPem !== undefined ? { commandAllowlistPubKeyPem: input.commandAllowlistPubKeyPem } : {}),
      ...(input.policyPack ? { policyPack: input.policyPack } : {}),
      ...(input.regressionCheck
        ? { regressionCheck: input.regressionCheck }
        : input.isolatedRepoCheck
          ? { regressionCheck: () => input.isolatedRepoCheck!({ repoRoot: skillDir, beforeFiles: over.beforeFiles, afterFiles: over.afterFiles }) }
          : {}),
      ...(input.beforeFindingCheck || input.afterFindingsCheck
        ? (() => {
            let cachedBefore: Promise<CounterfactualCheckResult> | null = null;
            return {
              beforeCheck: async (finding: FindingProof) => {
                if (input.beforeFindingCheck) return input.beforeFindingCheck(over.beforeFiles, finding);
                if (!cachedBefore) cachedBefore = input.afterFindingsCheck!(over.beforeFiles);
                const r = await cachedBefore;
                if (!(r.afterVerdict === 'FAIL' || !r.ok)) return false;
                return beforeFindingConfirms(r, finding);
              },
            };
          })()
        : {}),
      ...(input.counterfactualCheck
        ? { counterfactualCheck: input.counterfactualCheck }
        : input.afterFindingsCheck
          ? { counterfactualCheck: () => input.afterFindingsCheck!(over.afterFiles) }
          : {}),
      ...(over.sign && input.signer ? { signer: input.signer } : {}),
      ...(input.scorecard ? { scorecard: input.scorecard } : {}),
      ...(over.sign && input.attestationOutDir ? { attestationOutDir: input.attestationOutDir } : {}),
      now,
    });

  const finish = async (tier: Tier, run: FourGateResult, afterFiles: Record<string, string>, scope: DeclaredScope, participants: ModelIdentity[]) => {
    result.tierUsed = tier;
    result.llmParticipants = participants;
    result.proof = run.proof;
    result.declaredScope = scope;
    result.afterFiles = afterFiles;
    if (run.attestation) result.attestation = run.attestation;
    if (run.afterIr) result.afterIr = run.afterIr;
    result.verdict = run.proof.verdict === 'VERIFIED' && result.harnessRejectionReasons.length === 0 ? 'VERIFIED' : 'REJECTED';
    result.oscal = await attachOscal(input, ir, grounded, run, afterFiles, now);
    return result;
  };

  // ------------------------------------------------------------ 2. Tier 0: deterministic, LLM-free
  let tier0Run: { run: FourGateResult; afterFiles: Record<string, string> } | undefined;
  if (input.tier0?.enabled !== false) {
    result.tier0.attempted = true;
    try {
      const h = await hardenSkill({
        ir,
        skillDir,
        now,
        ...(input.tier0?.operators ? { operators: input.tier0.operators } : {}),
        ...(input.tier0?.snapshots ? { snapshots: input.tier0.snapshots } : {}),
      });
      result.tier0.applicable = true;
      result.tier0.operators = [...h.clientPatch.operators];
      const afterFiles = { ...h.hardenedFiles };
      const run = await kernel({ afterFiles, beforeFiles, declaredScope: ceiling, declaredNewCommands: [...h.clientPatch.declaredNewCommands], llmParticipants: [], sign: true });
      tier0Run = { run, afterFiles };
      result.tier0.verdict = run.proof.verdict;
      result.attempts.push({ tier: 0, verdict: run.proof.verdict, rejectionReasons: run.proof.rejectionReasons });
      const p = run.proof;
      const covered = p.gate1_grounding.passed && p.gate2_scopeAndSecurity.passed && p.gate3_counterfactualProof.passed;
      if (covered) return finish(0, run, afterFiles, ceiling, []);
      result.tier0.reason = `Tier 0 candidate did not clear every targeted finding: ${p.rejectionReasons.join('; ')}`;
    } catch (e) {
      result.tier0.reason = `no deterministic transform applies: ${errMsg(e)}`;
    }
  } else {
    result.tier0.reason = 'Tier 0 disabled by caller';
  }

  // ------------------------------------------------------------ 3. Tier 1: confined Proposer
  if (!input.proposer) {
    result.harnessRejectionReasons.push('escalation: Tier 0 did not resolve every finding and no Tier-1 Proposer is configured');
    if (tier0Run) return finish(0, tier0Run.run, tier0Run.afterFiles, ceiling, []);
    return result;
  }
  const proposerId = ModelIdentitySchema.parse(input.proposer.identity);
  if (proposerId.role !== 'proposer') throw new Error(`proposer driver identity must have role "proposer", got "${proposerId.role}"`);
  const participants: ModelIdentity[] = [proposerId];
  let criticId: ModelIdentity | undefined;
  if (input.critic) {
    criticId = ModelIdentitySchema.parse(input.critic.identity);
    if (criticId.role !== 'critic') throw new Error(`critic driver identity must have role "critic", got "${criticId.role}"`);
    participants.push(criticId);
    // A8: enforced before ANY model is invoked. Same vendor (case-insensitive) ⇒ fail closed.
    if (criticId.vendor.trim().toLowerCase() === proposerId.vendor.trim().toLowerCase()) {
      result.llmParticipants = participants;
      result.harnessRejectionReasons.push(...crossFamilyViolations(participants));
      return result;
    }
  }

  const tools = new ConfinedToolSurface({
    repoRoot: skillDir,
    controlLookup: input.controlLookup,
    ...(input.workflowGraph ? { workflowGraph: input.workflowGraph } : {}),
  });
  result.llmCalls++;
  const rawProposal: unknown = await input.proposer.propose({
    findings: grounded,
    tools,
    changeScope: ceiling,
    tier0: { ...result.tier0 },
    ...(input.repairFeedback && input.repairFeedback.length > 0 ? { repairFeedback: input.repairFeedback } : {}),
    ...(resolvedPlaybooks ? { playbooks: resolvedPlaybooks } : {}),
  });
  const parsed = CandidateProposalSchema.safeParse(rawProposal);
  if (rawProposal && typeof rawProposal === 'object') {
    const known = new Set(Object.keys(CandidateProposalSchema.shape));
    result.ignoredProposalFields = Object.keys(rawProposal).filter((k) => !known.has(k)).sort();
  }
  if (!parsed.success) {
    result.llmParticipants = participants;
    result.harnessRejectionReasons.push(`tier1: malformed proposal: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`);
    return result;
  }
  const proposal = parsed.data;
  for (const [filePath, replacementText] of Object.entries(proposal.afterFiles ?? {})) {
    const r = tools.propose_patch_op({ filePath, replacementText, declaredScope: proposal.declaredScope, rationale: proposal.rationale ?? 'full-file proposal' });
    if (!r.ok) result.harnessRejectionReasons.push(`tier1: confinement refused write: ${r.error}`);
  }
  const scratch = tools.scratchpadFiles();
  if (Object.keys(scratch).length === 0) result.harnessRejectionReasons.push('tier1: proposal contains no scratchpad changes');

  // Before-set = capability files + the pristine on-disk text of every other file the proposal touches.
  const tierBefore: Record<string, string> = { ...beforeFiles };
  for (const p of Object.keys(scratch)) {
    if (tierBefore[p] === undefined) {
      const orig = tools.readOriginal(p);
      if (orig !== undefined) tierBefore[p] = orig;
    }
  }
  const afterFiles = { ...tierBefore, ...scratch };
  const declaredScope = intersectScope(proposal.declaredScope, ceiling);

  // ------------------------------------------------------------ 4. Tier 2: diff-only cross-family critic (VETO-ONLY)
  let tier: Tier = 1;
  if (input.critic && criticId) {
    tier = 2;
    const changedFiles = Object.keys(afterFiles).filter((p) => tierBefore[p] !== afterFiles[p]).sort();
    const unifiedDiffs: Record<string, string> = {};
    for (const rel of changedFiles) {
      unifiedDiffs[rel] = buildSanitizedUnifiedDiff(rel, tierBefore[rel] ?? '', afterFiles[rel] ?? '');
    }
    const astSymbolDiffs = buildAstSymbolDiffs(tierBefore, afterFiles, changedFiles);
    const dualOracleSummary = buildDualOracleSummary(tierBefore, afterFiles, grounded);
    result.llmCalls++;
    const review = CriticReviewSchema.parse(
      await input.critic.critique({
        findings: grounded,
        proposerIdentity: proposerId,
        changedFiles,
        unifiedDiffs,
        astSymbolDiffs,
        dualOracleSummary,
      }),
    );
    result.critic = { identity: criticId, review };
    if (!review.approve) {
      result.harnessRejectionReasons.push(`tier2: cross-family critic ${criticId.modelId} (${criticId.vendor}) objected: ${review.objections.join('; ') || 'logic/business-intent regression'}`);
    }
  }

  // ------------------------------------------------------------ 5. mandatory 4-gate Kernel
  // A candidate the harness already refused is still verified (for the record) but never signed.
  // Model proposals can never declare new commands: only Tier-0 OP-4 templates or a signed operator allowlist do.
  const run = await kernel({
    afterFiles,
    beforeFiles: tierBefore,
    declaredScope,
    declaredNewCommands: [],
    llmParticipants: participants,
    sign: result.harnessRejectionReasons.length === 0,
  });
  result.attempts.push({ tier, verdict: run.proof.verdict, rejectionReasons: [...run.proof.rejectionReasons, ...result.harnessRejectionReasons] });
  return finish(tier, run, afterFiles, declaredScope, participants);
}
