/**
 * Contract 10/10 — ObservationRecord v0.1 (ADR-0007, I-4).
 * Immutable empirical observation linked to a frozen scope decision. `UNKNOWN`
 * applicability can never collapse to `PASS`; exceptions are additive records that
 * supersede prior observations instead of rewriting them; external validators must
 * declare third-party provenance.
 */
import { z } from 'zod';
import { IsoDateTimeSchema, Sha256HexSchema, SemverSchema } from './common.js';
import {
  AssetContentIdSchema,
  AssetNativeIdHashSchema,
  NativeAssetIdSchema,
} from './asset-snapshot.js';
import { Ed25519SignatureSchema } from './scope-decision.js';
import { scopeDigest } from '../scope-digest.js';

export const ObservationValueSchema = z.enum([
  'PASS',
  'FAIL',
  'NOT_TESTED',
  'INSUFFICIENT_EVIDENCE',
  'EXCEPTION',
  'STALE',
]);

export const ObservationApplicabilitySchema = z.enum(['APPLICABLE', 'NOT_APPLICABLE', 'UNKNOWN']);

export const ObservationEvidenceRefSchema = z
  .object({
    kind: z.string().min(1),
    digest: Sha256HexSchema,
    uri: z.string().min(1),
  })
  .strict();

export const ObservationProvenanceSchema = z
  .object({
    kind: z.enum(['arx-static', 'arx-behavioral', 'arx-runtime', 'external-validator']),
    tool: z.string().min(1),
    version: z.string().min(1),
    snapshotDigest: Sha256HexSchema,
    manifestDigest: Sha256HexSchema,
    claim: z.enum(['arx-observation', 'third-party-observation']),
    coverageUnknown: z.boolean(),
  })
  .strict();

export const ObservationExceptionSchema = z
  .object({
    exceptionId: z.string().min(1),
    owner: z.string().min(1),
    rationale: z.string().min(20),
    compensatingEvidenceDigest: Sha256HexSchema,
    issuedAt: IsoDateTimeSchema,
    expiresAt: IsoDateTimeSchema,
    signature: Ed25519SignatureSchema.extend({
      action: z.literal('arx.scope.waiver.v1'),
    }).strict(),
  })
  .strict()
  .superRefine((e, ctx) => {
    if (!(Date.parse(e.expiresAt) > Date.parse(e.issuedAt))) {
      ctx.addIssue({ code: 'custom', path: ['expiresAt'], message: 'expiresAt must be strictly after issuedAt' });
    }
  });

export const ObservationRecordSchema = z
  .object({
    contractVersion: z.literal('0.1.0'),
    observationId: Sha256HexSchema,
    assetId: AssetNativeIdHashSchema,
    nativeKey: NativeAssetIdSchema,
    contentId: AssetContentIdSchema,
    requirementId: z.string().min(1).nullable(),
    checkId: z.string().min(1),
    checkVersion: SemverSchema,
    applicability: ObservationApplicabilitySchema,
    value: ObservationValueSchema,
    observedAt: IsoDateTimeSchema,
    validFrom: IsoDateTimeSchema,
    validUntil: IsoDateTimeSchema.nullable(),
    scopeDecisionId: Sha256HexSchema.nullable(),
    evidenceRefs: z.array(ObservationEvidenceRefSchema),
    provenance: ObservationProvenanceSchema,
    exception: ObservationExceptionSchema.nullable(),
    supersedesObservationId: Sha256HexSchema.nullable(),
    invalidatedByDigest: Sha256HexSchema.nullable(),
    limitations: z.array(z.string().min(1)),
  })
  .strict()
  .superRefine((o, ctx) => {
    const issue = (path: (string | number)[], message: string) => ctx.addIssue({ code: 'custom', path, message });

    if (o.assetId !== `aid1_${scopeDigest('nativeId', o.nativeKey)}`) {
      issue(['assetId'], 'assetId must equal aid1_<scopeDigest(nativeId, nativeKey)>');
    }
    const { observationId: _observationId, ...withoutId } = o;
    if (o.observationId !== scopeDigest('observation', withoutId)) {
      issue(['observationId'], 'observationId does not match canonical observation content');
    }
    if (o.provenance.kind === 'external-validator' && o.provenance.claim !== 'third-party-observation') {
      issue(['provenance', 'claim'], 'external-validator provenance must declare third-party-observation');
    }
    if (o.provenance.kind !== 'external-validator' && o.provenance.claim === 'third-party-observation') {
      issue(['provenance', 'claim'], 'arx-generated provenance kinds cannot claim third-party-observation');
    }
    if (o.value === 'EXCEPTION' && (o.exception === null || o.supersedesObservationId === null)) {
      issue(
        ['exception'],
        'EXCEPTION observations require a signed exception and supersedesObservationId (immutable superseding)',
      );
    }
    if (o.value === 'PASS' && o.applicability === 'UNKNOWN') {
      issue(['value'], 'UNKNOWN applicability can never collapse to PASS');
    }
  });

export type ObservationValue = z.infer<typeof ObservationValueSchema>;
export type ObservationApplicability = z.infer<typeof ObservationApplicabilitySchema>;
export type ObservationEvidenceRef = z.infer<typeof ObservationEvidenceRefSchema>;
export type ObservationProvenance = z.infer<typeof ObservationProvenanceSchema>;
export type ObservationException = z.infer<typeof ObservationExceptionSchema>;
export type ObservationRecord = z.infer<typeof ObservationRecordSchema>;
