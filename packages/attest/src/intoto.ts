/**
 * in-toto Statement v1 binding the capability subject (IR id + optional overlay patch digest)
 * to the DeltaScorecard, the evidence-document digests, and the fixed evidence disclaimer.
 * This statement is the DSSE-signed payload, so every digest it carries is signature-bound.
 */
import { DeltaScorecardSchema, EVIDENCE_DISCLAIMER, type DeltaScorecard, type HardeningPatch } from '@skillforge/ir';
import { jsonDigest } from './canonical.js';
import { IN_TOTO_STATEMENT_TYPE, type InTotoSubject } from './slsa.js';

export const SCORECARD_PREDICATE_TYPE = 'https://skillforge.dev/attestation/delta-scorecard/v0.1' as const;

export interface EvidenceRef {
  ref: string;
  sha256: string;
}

export interface ScorecardPredicate {
  scorecard: DeltaScorecard;
  scorecardSha256: string;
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

  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject,
    predicateType: SCORECARD_PREDICATE_TYPE,
    predicate: {
      scorecard,
      scorecardSha256: jsonDigest(scorecard),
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
