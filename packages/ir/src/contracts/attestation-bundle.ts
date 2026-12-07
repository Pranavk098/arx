/**
 * Contract 6/6 — AttestationBundle v0.1 (ADR-004, I-5).
 * Offline-verifiable evidence references: CycloneDX AIBOM, SLSA v1.0 provenance,
 * in-toto v1 scorecard statement, Sigstore DSSE envelope. The disclaimer is fixed text:
 * the bundle is evidence, never a compliance claim (wording enforced by scripts/ci-guards.mjs).
 */
import { z } from 'zod';
import { IsoDateTimeSchema, Sha256HexSchema } from './common.js';

export const EVIDENCE_DISCLAIMER =
  'This bundle is verifiable empirical test evidence of the behaviors measured under the recorded ' +
  'protocol, harness version and model snapshot. It makes no warranty of regulatory compliance, and ' +
  'dynamic runs do not prove the absence of time-bombed or sandbox-evading malware.';

const DigestRefSchema = z.object({
  /** Path or URI of the referenced document inside the bundle. */
  ref: z.string().min(1),
  sha256: Sha256HexSchema,
});

export const AttestationBundleSchema = z.object({
  bundleVersion: z.literal('0.1.0'),
  createdAt: IsoDateTimeSchema,
  subject: z.object({
    irId: Sha256HexSchema,
    patchDigestSha256: Sha256HexSchema.nullable(),
    scorecardSha256: Sha256HexSchema,
  }),
  aibom: DigestRefSchema.extend({
    format: z.literal('CycloneDX'),
    specVersion: z.string().regex(/^1\.(?:[6-9]|\d{2,})$/, 'CycloneDX 1.6+'),
  }),
  provenance: DigestRefSchema.extend({
    predicateType: z.literal('https://slsa.dev/provenance/v1'),
  }),
  scorecardStatement: DigestRefSchema.extend({
    statementType: z.literal('https://in-toto.io/Statement/v1'),
    predicateType: z.string().min(1),
  }),
  dsse: z.object({
    payloadType: z.literal('application/vnd.in-toto+json'),
    envelopeSha256: Sha256HexSchema,
    signingMode: z.enum(['keyless-oidc', 'customer-ca', 'offline-key']),
    certificateIdentity: z.string().min(1).nullable(),
    rekorLogIndex: z.number().int().nonnegative().nullable(),
  }),
  evidenceDisclaimer: z.literal(EVIDENCE_DISCLAIMER),
});

export type AttestationBundle = z.infer<typeof AttestationBundleSchema>;
