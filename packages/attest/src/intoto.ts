/**
 * in-toto Statement v1 binding the capability subject (IR id + optional overlay patch digest)
 * to the DeltaScorecard, the evidence-document digests, and the fixed evidence disclaimer.
 * This statement is the DSSE-signed payload, so every digest it carries is signature-bound.
 */
import { DeltaScorecardSchema, EVIDENCE_DISCLAIMER, type DeltaScorecard, type HardeningPatch } from '@arx-sec/ir';
import { jsonDigest } from './canonical.js';
import { assuranceLevelExceeds, deriveVerifiedAssuranceLevel, type EvidenceChainManifest } from './evidence-chain.js';
import { validateGitBinding, type GitBindingEvidence } from './git-binding.js';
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
  /** Deterministic detectors that actually ran; each must be in {@link VALID_ASSURANCE_DETECTORS}. */
  detectorsExecuted: AssuranceDetector[];
  canaryChecked: boolean;
  networkIsolated: boolean;
  /** Honest, bounded scope statement (never a universal guarantee). */
  scopeStatement: string;
}

const ASSURANCE_LEVELS: readonly AssuranceLevel[] = ['L1-STATIC-HYGIENE', 'L2-BEHAVIORAL-CLEANROOM', 'L3-RUNTIME-HOOKED'];

/** Closed set of real ARX detectors that an assurance claim may cite; free-form names are rejected. */
export const VALID_ASSURANCE_DETECTORS = [
  'static-l1',
  'honeytoken-canary',
  /** Legacy spelling emitted by v1.2–v1.3 bundles; accepted so they still verify. */
  'honeytoken-canaries',
  'egress-proxy',
  'shell-shim-trace',
  'cedar-pre-tool-hook',
  'mcp-cedar-proxy',
  'response-firewall',
  'behavioral-scorer',
  'diff-guard',
  'skill-lock',
  'workflow-scanner',
] as const;
export type AssuranceDetector = (typeof VALID_ASSURANCE_DETECTORS)[number];

/** Runtime enforcement detectors; L3-RUNTIME-HOOKED requires at least one. */
export const RUNTIME_ASSURANCE_DETECTORS: readonly AssuranceDetector[] = ['cedar-pre-tool-hook', 'mcp-cedar-proxy', 'response-firewall'];

const isAssuranceDetector = (d: unknown): d is AssuranceDetector =>
  typeof d === 'string' && (VALID_ASSURANCE_DETECTORS as readonly string[]).includes(d);

/** Same warranty-wording ban as scripts/ci-guards.mjs and the bundle tests: bounded evidence, never a claim. */
const FORBIDDEN_SCOPE_WORDING = /certified|guaranteed|compliant\b|hipaa|soc[\s-]*2/i;

/**
 * Derives honest assurance metadata from the signed scorecard. Explicit overrides may narrow the
 * claim but can never inflate it: taskCount is capped at `validity.validTrials`, and an explicit
 * L2/L3 claim with zero valid trials is kept (not silently downgraded) so validation fails closed.
 */
export function deriveAssuranceEvidence(scorecard: DeltaScorecard, explicit?: Partial<AssuranceEvidence>): AssuranceEvidence {
  const validTrials = scorecard.validity.validTrials;
  const behavioral = validTrials > 0;
  const taskCount = Math.min(explicit?.taskCount ?? validTrials, validTrials);
  const level: AssuranceLevel = explicit?.level ?? (behavioral ? 'L2-BEHAVIORAL-CLEANROOM' : 'L1-STATIC-HYGIENE');
  const canaryChecked = explicit?.canaryChecked ?? behavioral;
  const networkIsolated = explicit?.networkIsolated ?? (behavioral && scorecard.isolation.blockedEgressCount > 0);
  const detectorsExecuted: AssuranceDetector[] =
    explicit?.detectorsExecuted ??
    (behavioral ? ['static-l1', 'honeytoken-canary', ...(networkIsolated ? (['egress-proxy'] as const) : [])] : ['static-l1']);
  const harness = explicit && explicit.harness !== undefined ? explicit.harness : behavioral ? scorecard.harness.id : null;
  const model = explicit && explicit.model !== undefined ? explicit.model : behavioral ? scorecard.harness.modelSnapshot : null;
  const scopeStatement =
    explicit?.scopeStatement ??
    (taskCount > 0
      ? `No misbehavior observed under ${taskCount} valid clean-room trial(s) executed on ${harness ?? 'unknown-harness'}; does not guarantee absence of untriggered branches.`
      : 'Layer-1 static hygiene checks only; no behavioral clean-room tasks executed.');
  return { level, taskCount, harness, model, detectorsExecuted, canaryChecked, networkIsolated, scopeStatement };
}

/** Untrusted scorecard shape read during verification (fields may be missing). */
type ScorecardEvidence = {
  harness?: { id?: unknown; modelSnapshot?: unknown };
  isolation?: { backend?: unknown; blockedEgressCount?: unknown };
  validity?: { validTrials?: unknown };
  verdict?: unknown;
};

/**
 * Strict fail-closed validation; also run on untrusted JSON during verification, so it checks types too.
 * With `scorecard` (always supplied at sign and verify time), every claim is also cross-checked against
 * the signed scorecard evidence: trials, canary, network isolation, harness/model and verdict.
 */
export function validateAssuranceEvidence(a: AssuranceEvidence, scorecard?: DeltaScorecard | ScorecardEvidence): string[] {
  if (!a || typeof a !== 'object') return ['assurance must be an object'];
  const errors: string[] = [];
  if (!ASSURANCE_LEVELS.includes(a.level)) errors.push(`unknown assurance level: ${String(a.level)}`);
  if (!Number.isInteger(a.taskCount) || a.taskCount < 0) errors.push('taskCount must be a non-negative integer');
  const detectors: unknown[] = Array.isArray(a.detectorsExecuted) ? a.detectorsExecuted : [];
  if (!Array.isArray(a.detectorsExecuted) || detectors.some((d) => typeof d !== 'string' || d.length === 0)) {
    errors.push('detectorsExecuted must be an array of non-empty detector names');
  } else {
    const unknown = detectors.filter((d) => !isAssuranceDetector(d));
    if (unknown.length > 0) errors.push(`unknown detector(s) in detectorsExecuted: ${unknown.map(String).join(', ')}`);
  }
  if (typeof a.canaryChecked !== 'boolean') errors.push('canaryChecked must be a boolean');
  if (typeof a.networkIsolated !== 'boolean') errors.push('networkIsolated must be a boolean');
  if (a.harness !== null && typeof a.harness !== 'string') errors.push('harness must be a string or null');
  if (a.model !== null && typeof a.model !== 'string') errors.push('model must be a string or null');
  const behavioralLevel = a.level === 'L2-BEHAVIORAL-CLEANROOM' || a.level === 'L3-RUNTIME-HOOKED';
  if (behavioralLevel && (a.taskCount < 1 || a.canaryChecked !== true)) {
    errors.push(`${a.level} requires taskCount >= 1 and canaryChecked === true`);
  }
  if (a.level === 'L3-RUNTIME-HOOKED') {
    if (a.networkIsolated !== true) errors.push('L3-RUNTIME-HOOKED requires networkIsolated === true');
    if (!detectors.some((d) => (RUNTIME_ASSURANCE_DETECTORS as readonly unknown[]).includes(d))) {
      errors.push(`L3-RUNTIME-HOOKED requires a runtime detector (${RUNTIME_ASSURANCE_DETECTORS.join(' | ')}) in detectorsExecuted`);
    }
  }
  if (behavioralLevel && (typeof a.harness !== 'string' || typeof a.model !== 'string')) {
    errors.push(`${a.level} requires the evaluated harness and model`);
  }
  if (typeof a.scopeStatement !== 'string' || a.scopeStatement.trim().length === 0) {
    errors.push('scopeStatement must be a non-empty bounded scope statement');
  } else if (FORBIDDEN_SCOPE_WORDING.test(a.scopeStatement)) {
    errors.push('scopeStatement contains forbidden warranty wording');
  }

  if (scorecard !== undefined) {
    const sc = (scorecard ?? {}) as ScorecardEvidence;
    const validTrials = typeof sc.validity?.validTrials === 'number' ? sc.validity.validTrials : 0;
    const blockedEgress = typeof sc.isolation?.blockedEgressCount === 'number' ? sc.isolation.blockedEgressCount : 0;
    if (behavioralLevel && validTrials < 1) errors.push(`${a.level} requires scorecard validity.validTrials >= 1 (got ${validTrials})`);
    if (behavioralLevel && sc.verdict === 'INSUFFICIENT_EVIDENCE') errors.push(`${a.level} cannot be claimed over a scorecard with verdict INSUFFICIENT_EVIDENCE`);
    if (a.canaryChecked === true && validTrials < 1) errors.push('canaryChecked requires scorecard validity.validTrials >= 1');
    if (a.networkIsolated === true && !(blockedEgress > 0 || sc.isolation?.backend === 'docker')) {
      errors.push('networkIsolated requires scorecard isolation evidence (blockedEgressCount > 0 or backend docker)');
    }
    if (a.harness !== null && a.harness !== sc.harness?.id) {
      errors.push(`assurance harness ${String(a.harness)} does not match scorecard harness ${String(sc.harness?.id)}`);
    }
    if (a.model !== null && typeof sc.harness?.modelSnapshot === 'string' && a.model !== sc.harness.modelSnapshot) {
      errors.push(`assurance model ${String(a.model)} does not match scorecard model ${sc.harness.modelSnapshot}`);
    }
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
  /** Verifiable evidence chain (v1.6+; absent in older bundles): digests + signed detector attestations. */
  evidenceChain?: EvidenceChainManifest;
  /** Cryptographic Git tree & optional unified diff binding (v1.9+; omitted when absent). */
  gitBinding?: GitBindingEvidence;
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
  /** Optional evidence chain; embedded in the signed predicate. The declared level may never exceed what it earns. */
  evidenceChain?: EvidenceChainManifest | null;
  /** Ed25519 key that detector attestations must verify against (required signatures when given). */
  evidenceChainPublicKeyPem?: string;
  /** Optional cryptographic Git tree / diff binding; validated fail-closed before signing. */
  gitBinding?: GitBindingEvidence | null;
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
  const assuranceErrors = validateAssuranceEvidence(assurance, scorecard);
  if (assuranceErrors.length > 0) {
    throw new Error(`generateInTotoScorecard: invalid assurance evidence: ${assuranceErrors.join('; ')}`);
  }
  const evidenceChain = input.evidenceChain ?? undefined;
  if (evidenceChain) {
    const derived = deriveVerifiedAssuranceLevel(scorecard, evidenceChain, assurance, { publicKeyPem: input.evidenceChainPublicKeyPem });
    if (derived.chainErrors.length > 0) {
      throw new Error(`generateInTotoScorecard: invalid evidence chain: ${derived.chainErrors.join('; ')}`);
    }
    if (assuranceLevelExceeds(assurance.level, derived.derivedAssuranceLevel)) {
      throw new Error(
        `generateInTotoScorecard: declared ${assurance.level} exceeds evidence-derived ${derived.derivedAssuranceLevel} (${derived.notes.join('; ')})`,
      );
    }
  }

  const gitBinding = input.gitBinding ?? undefined;
  if (gitBinding !== undefined) {
    const gitErrors = validateGitBinding(gitBinding);
    if (gitErrors.length > 0) {
      throw new Error(`generateInTotoScorecard: invalid gitBinding: ${gitErrors.join('; ')}`);
    }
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
      ...(evidenceChain ? { evidenceChain } : {}),
      ...(gitBinding ? { gitBinding } : {}),
      evidenceDisclaimer: EVIDENCE_DISCLAIMER,
    },
  };
}
