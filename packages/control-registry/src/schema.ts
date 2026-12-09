import { EVIDENCE_DISCLAIMER, Sha256HexSchema } from '@arx-sec/ir';
import { z } from 'zod';

export const ControlReviewStatusSchema = z.enum(['reviewed', 'deprecated', 'draft']);

const IsoDateSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}$/).refine((value) => {
  const date = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(date.valueOf()) && date.toISOString().slice(0, 10) === value;
}, 'expected an ISO calendar date');

const HttpsUrlSchema = z.string().url().refine((value) => new URL(value).protocol === 'https:', 'expected an HTTPS URL');

export const ControlRecordSchema = z.object({
  controlId: z.string().min(1),
  framework: z.string().min(1),
  version: z.string().min(1),
  agency: z.string().min(1),
  clauseRef: z.string().min(1),
  exactRequirementSummary: z.string().min(1),
  verifiableChecks: z.array(z.string()),
  evidenceLimitations: z.string().min(1),
  lastReviewedDate: IsoDateSchema,
  reviewer: z.object({ id: z.string().min(1), role: z.string().min(1) }).strict(),
  reviewStatus: ControlReviewStatusSchema,
  sourceUrl: HttpsUrlSchema,
}).strict();

export const ControlCatalogSchema = z.object({
  catalogVersion: z.literal('1.0.0'),
  catalogId: z.string().min(1),
  publishedAt: z.string().datetime(),
  evidenceDisclaimer: z.literal(EVIDENCE_DISCLAIMER),
  controls: z.array(ControlRecordSchema).superRefine((controls, ctx) => {
    const seen = new Set<string>();
    controls.forEach((control, index) => {
      if (seen.has(control.controlId)) {
        ctx.addIssue({ code: 'custom', path: [index, 'controlId'], message: 'controlId must be unique' });
      }
      seen.add(control.controlId);
    });
  }),
}).strict();

export const SignedControlCatalogSchema = z.object({
  catalog: ControlCatalogSchema,
  canonicalSha256: Sha256HexSchema,
  signature: z.object({
    algorithm: z.literal('ed25519'),
    keyId: z.string().min(1),
    signatureBase64: z.string().min(1),
    signedAt: z.string().datetime(),
  }).strict(),
}).strict();

export type ControlRecord = z.infer<typeof ControlRecordSchema>;
export type ControlCatalog = z.infer<typeof ControlCatalogSchema>;
export type SignedControlCatalog = z.infer<typeof SignedControlCatalogSchema>;
