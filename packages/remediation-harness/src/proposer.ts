/**
 * Dual-Kernel Proposer side + Deterministic-First Escalation Ladder (Document 3 §2, §5).
 *
 *   Discovery & grounding → Tier 0 (`@arx-sec/hardener`, LLM-free) → Tier 1 (confined Proposer)
 *   → optional Tier 2 (cross-family critic) → mandatory 4-gate Verifier Kernel → OSCAL.
 *
 * Models only ever *propose* `(afterFiles, declaredScope, declaredNewCommands)` through the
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
  ModelIdentitySchema,
  normalizeRelPath,
  runFourGateVerification,
  verifyFindingBatch,
  type ControlCitation,
  type CounterfactualCheckResult,
  type DeclaredScope,
  type FindingProof,
  type FourGateResult,
  type ModelIdentity,
  type RegressionCheckResult,
  type RemediationProof,
} from '@arx-sec/verifier-kernel';
import { extractGroundedFindings, type RuleControlLookup, type SkippedFinding } from './discover-findings.js';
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
}

/** What a Proposer may emit. There is deliberately no verdict field; unknown keys are discarded. */
export const CandidateProposalSchema = z.object({
  /** Optional full-file proposals; each is routed through `propose_patch_op` confinement. */
  afterFiles: z.record(z.string(), z.string()).optional(),
  declaredScope: DeclaredScopeSchema,
  declaredNewCommands: z.array(z.string()).default([]),
  rationale: z.string().optional(),
});
export type CandidateProposal = z.input<typeof CandidateProposalSchema>;

export interface ProposerDriver {
  identity: ModelIdentity & { role: 'proposer' };
  propose(ctx: ProposerContext): Promise<CandidateProposal>;
}

export interface CriticContext {
  findings: readonly FindingProof[];
  proposerIdentity: ModelIdentity;
  changedFiles: string[];
  beforeFiles: Readonly<Record<string, string>>;
  afterFiles: Readonly<Record<string, string>>;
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
  /** Deterministic Kernel rejection reasons fed back to a live proposer on a retry attempt. */
  repairFeedback?: string[];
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
  if (grounded.length === 0) {
    result.harnessRejectionReasons.push('gate1: no grounded findings survived byte-span + registry verification; nothing to remediate');
    return result;
  }

  const ceiling = input.changeScope ? DeclaredScopeSchema.parse(input.changeScope) : defaultScope(grounded);
  const kernel = (over: {
    afterFiles: Record<string, string>;
    beforeFiles: Record<string, string>;
    declaredScope: DeclaredScope;
    declaredNewCommands: string[];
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
      declaredNewCommands: over.declaredNewCommands,
      ...(input.policyPack ? { policyPack: input.policyPack } : {}),
      ...(input.regressionCheck
        ? { regressionCheck: input.regressionCheck }
        : input.isolatedRepoCheck
          ? { regressionCheck: () => input.isolatedRepoCheck!({ repoRoot: skillDir, beforeFiles: over.beforeFiles, afterFiles: over.afterFiles }) }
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

  const tools = new ConfinedToolSurface({ repoRoot: skillDir, controlLookup: input.controlLookup });
  result.llmCalls++;
  const rawProposal: unknown = await input.proposer.propose({ findings: grounded, tools, changeScope: ceiling, tier0: { ...result.tier0 }, ...(input.repairFeedback && input.repairFeedback.length > 0 ? { repairFeedback: input.repairFeedback } : {}) });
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

  // ------------------------------------------------------------ 4. Tier 2: cross-family critic
  let tier: Tier = 1;
  if (input.critic && criticId) {
    tier = 2;
    const changedFiles = Object.keys(afterFiles).filter((p) => tierBefore[p] !== afterFiles[p]).sort();
    result.llmCalls++;
    const review = CriticReviewSchema.parse(
      await input.critic.critique({ findings: grounded, proposerIdentity: proposerId, changedFiles, beforeFiles: { ...tierBefore }, afterFiles: { ...afterFiles } }),
    );
    result.critic = { identity: criticId, review };
    if (!review.approve) {
      result.harnessRejectionReasons.push(`tier2: cross-family critic ${criticId.modelId} (${criticId.vendor}) objected: ${review.objections.join('; ') || 'logic/business-intent regression'}`);
    }
  }

  // ------------------------------------------------------------ 5. mandatory 4-gate Kernel
  // A candidate the harness already refused is still verified (for the record) but never signed.
  const run = await kernel({
    afterFiles,
    beforeFiles: tierBefore,
    declaredScope,
    declaredNewCommands: proposal.declaredNewCommands,
    llmParticipants: participants,
    sign: result.harnessRejectionReasons.length === 0,
  });
  result.attempts.push({ tier, verdict: run.proof.verdict, rejectionReasons: [...run.proof.rejectionReasons, ...result.harnessRejectionReasons] });
  return finish(tier, run, afterFiles, declaredScope, participants);
}
