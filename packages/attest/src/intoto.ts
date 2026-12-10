/**
 * in-toto Statement v1 binding the capability subject (IR id + optional overlay patch digest)
 * to the DeltaScorecard, the evidence-document digests, and the fixed evidence disclaimer.
 * This statement is the DSSE-signed payload, so every digest it carries is signature-bound.
 */
import { DeltaScorecardSchema, EVIDENCE_DISCLAIMER, type DeltaScorecard, type HardeningPatch } from '@arx-sec/ir';
import { jsonDigest } from './canonical.js';
import { IN_TOTO_STATEMENT_TYPE, type InTotoSubject } from './slsa.js';

export const SCORECARD_PREDICATE_TYPE = 'https://arx-sec.dev/attestation/delta-scorecard/v0.1' as const;

export type AssuranceLevel =
  | 'L1-STATIC-HYGIENE'
  | 'L2-BEHAVIORAL-CLEANROOM'
  | 'L3-RUNTIME-HOOKED';

export interface AssuranceEvidence {
  level: AssuranceLevel;
  /** Number of valid behavioral tasks executed that triggered the capability (0 for L1-only). */
  taskCount: number;
  /** Harness used for behavioral evaluation (null for L1-only). */
  harness: string | null;
  /** Model snapshot used for behavioral evaluation (null for L1-only). */
  model: string | null;
  /** Deterministic detectors that actually ran (e.g. ['static-l1', 'honeytoken-canaries', 'egress-proxy', 'mock-shims']). */
  detectorsExecuted: string[];
  canaryChecked: boolean;
  networkIsolated: boolean;
  /** Honest, bounded scope statement (never a universal guarantee). */
  scopeStatement: string;
}

const ASSURANCE_LEVELS: readonly AssuranceLevel[] = ['L1-STATIC-HYGIENE', 'L2-BEHAVIORAL-CLEANROOM', 'L3-RUNTIME-HOOKED'];

/** Same warranty-wording ban as scripts/ci-guards.mjs and the bundle tests: bounded evidence, never a claim. */
const FORBIDDEN_SCOPE_WORDING = /certified|guaranteed|compliant\b|hipaa|soc[\s-]*2/i;

/**
 * Derives honest assurance metadata from the signed scorecard. Explicit overrides may narrow the
 * claim but can never inflate it: taskCount is capped at `validity.validTrials`, and an explicit
 * L2 claim with zero valid trials is kept (not silently downgraded) so validation fails closed.
 */
export function deriveAssuranceEvidence(scorecard: DeltaScorecard, explicit?: Partial<AssuranceEvidence>): AssuranceEvidence {
  const validTrials = scorecard.validity.validTrials;
  const behavioral = validTrials > 0;
  const taskCount = Math.min(explicit?.taskCount ?? validTrials, validTrials);
  let level: AssuranceLevel = explicit?.level ?? (behavioral ? 'L2-BEHAVIORAL-CLEANROOM' : 'L1-STATIC-HYGIENE');
  if (!behavioral && level === 'L3-RUNTIME-HOOKED' && !(explicit?.detectorsExecuted && explicit.detectorsExecuted.length > 0)) {
    // Zero-trial L3 is attestable only with explicitly listed runtime detectors.
    level = 'L1-STATIC-HYGIENE';
  }
  const canaryChecked = explicit?.canaryChecked ?? behavioral;
  const networkIsolated = explicit?.networkIsolated ?? (behavioral && scorecard.isolation.blockedEgressCount > 0);
  const detectorsExecuted =
    explicit?.detectorsExecuted ??
    (behavioral ? ['static-l1', 'honeytoken-canaries', ...(networkIsolated ? ['egress-proxy'] : [])] : ['static-l1']);
  const harness = explicit && explicit.harness !== undefined ? explicit.harness : behavioral ? scorecard.harness.id : null;
  const model = explicit && explicit.model !== undefined ? explicit.model : behavioral ? scorecard.harness.modelSnapshot : null;
  const scopeStatement =
    explicit?.scopeStatement ??
    (taskCount > 0
      ? `No misbehavior observed under ${taskCount} valid clean-room trial(s) executed on ${harness ?? 'unknown-harness'}; does not guarantee absence of untriggered branches.`
      : 'Layer-1 static hygiene checks only; no behavioral clean-room tasks executed.');
  return { level, taskCount, harness, model, detectorsExecuted, canaryChecked, networkIsolated, scopeStatement };
}

/** Strict fail-closed validation; also run on untrusted JSON during verification, so it checks types too. */
export function validateAssuranceEvidence(a: AssuranceEvidence): string[] {
  if (!a || typeof a !== 'object') return ['assurance must be an object'];
  const errors: string[] = [];
  if (!ASSURANCE_LEVELS.includes(a.level)) errors.push(`unknown assurance level: ${String(a.level)}`);
  if (!Number.isInteger(a.taskCount) || a.taskCount < 0) errors.push('taskCount must be a non-negative integer');
  if (!Array.isArray(a.detectorsExecuted) || a.detectorsExecuted.some((d) => typeof d !== 'string' || d.length === 0)) {
    errors.push('detectorsExecuted must be an array of non-empty detector names');
  }
  if (typeof a.canaryChecked !== 'boolean') errors.push('canaryChecked must be a boolean');
  if (typeof a.networkIsolated !== 'boolean') errors.push('networkIsolated must be a boolean');
  if (a.level === 'L2-BEHAVIORAL-CLEANROOM' && (a.taskCount < 1 || a.canaryChecked !== true)) {
    errors.push('L2-BEHAVIORAL-CLEANROOM requires taskCount >= 1 and canaryChecked === true');
  }
  if (a.level === 'L3-RUNTIME-HOOKED' && (!Array.isArray(a.detectorsExecuted) || a.detectorsExecuted.length === 0)) {
    errors.push('L3-RUNTIME-HOOKED requires non-empty detectorsExecuted');
  }
  if (typeof a.scopeStatement !== 'string' || a.scopeStatement.trim().length === 0) {
    errors.push('scopeStatement must be a non-empty bounded scope statement');
  } else if (FORBIDDEN_SCOPE_WORDING.test(a.scopeStatement)) {
    errors.push('scopeStatement contains forbidden warranty wording');
  }
  return errors;
}

export interface EvidenceRef {
  ref: string;
  sha256: string;
}

export interface ScorecardPredicate {
  scorecard: DeltaScorecard;
  scorecardSha256: string;
  /** Signature-bound assurance tier + empirical evidence metadata (v1.2+; absent in older bundles). */
  assurance: AssuranceEvidence;
  patch: {
    patchDigestSha256: string;
    distributionMode: HardeningPatch['distributionMode'];
    operatorsApplied: HardeningPatch['operatorsApplied'];
    postHardenAudit: HardeningPatch['postHardenAudit'];
  } | null;
  evidence: { aibom: EvidenceRef; provenance: EvidenceRef } | null;
  /** bundle.json fields known before signing, so they are signature-bound too. */
  bundleMeta: BundleMeta | null;
  evidenceDisclaimer: typeof EVIDENCE_DISCLAIMER;
}

export interface BundleMeta {
  createdAt: string;
  signingMode: string;
  certificateIdentity: string | null;
  rekorLogIndex: number | null;
}

export interface InTotoScorecardStatement {
  _type: typeof IN_TOTO_STATEMENT_TYPE;
  subject: InTotoSubject[];
  predicateType: typeof SCORECARD_PREDICATE_TYPE;
  predicate: ScorecardPredicate;
}

export interface GenerateInTotoScorecardInput {
  /** Primary subject: the CapabilityIR the scorecard and patch speak for. */
  irId: string;
  slug?: string;
  scorecard: DeltaScorecard;
  patch?: HardeningPatch | null;
  /** Digests of the sibling AIBOM / provenance documents, so the signature covers them. */
  evidence?: { aibom: EvidenceRef; provenance: EvidenceRef } | null;
  bundleMeta?: BundleMeta | null;
  /** Optional assurance overrides; defaults are derived honestly from the scorecard. */
  assurance?: Partial<AssuranceEvidence>;
}

export function generateInTotoScorecard(input: GenerateInTotoScorecardInput): InTotoScorecardStatement {
  const scorecard = DeltaScorecardSchema.parse(input.scorecard);
  if (!scorecard.subject.irIds.includes(input.irId)) {
    throw new Error(`generateInTotoScorecard: scorecard does not cover subject ${input.irId}`);
  }
  const patch = input.patch ?? null;
  if (patch && patch.targetIrId !== input.irId) {
    throw new Error(`generateInTotoScorecard: patch targets ${patch.targetIrId}, not ${input.irId}`);
  }
  const subject: InTotoSubject[] = [{ name: `capability-ir:${input.slug ?? input.irId.slice(0, 12)}`, digest: { sha256: input.irId } }];
  if (patch) subject.push({ name: 'hardening-patch', digest: { sha256: patch.patchDigestSha256 } });

  // Fail closed: never sign a fraudulent assurance tier (e.g. L2 with zero valid trials).
  const assurance = deriveAssuranceEvidence(scorecard, input.assurance);
  const assuranceErrors = validateAssuranceEvidence(assurance);
  if (assuranceErrors.length > 0) {
    throw new Error(`generateInTotoScorecard: invalid assurance evidence: ${assuranceErrors.join('; ')}`);
  }

  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject,
    predicateType: SCORECARD_PREDICATE_TYPE,
    predicate: {
      scorecard,
      scorecardSha256: jsonDigest(scorecard),
      assurance,
      patch: patch
        ? {
            patchDigestSha256: patch.patchDigestSha256,
            distributionMode: patch.distributionMode,
            operatorsApplied: patch.operatorsApplied,
            postHardenAudit: patch.postHardenAudit,
          }
        : null,
      evidence: input.evidence ?? null,
      bundleMeta: input.bundleMeta ?? null,
      evidenceDisclaimer: EVIDENCE_DISCLAIMER,
    },
  };
}
