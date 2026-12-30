/**
 * Contract 8/10 — ScopeDecision v0.1 (ADR-0007, I-4).
 * Signed 3-valued applicability decisions (`IN_SCOPE` / `OUT_OF_SCOPE` / `UNKNOWN`).
 * No unsigned exclusions: OUT_OF_SCOPE requires a verified exclusion signature plus a
 * valid signed waiver or human confirmation.
 */
import { z } from 'zod';
import {
  IsoDateTimeSchema,
  Sha256HexSchema,
  SemverSchema,
  SlugSchema,
} from './common.js';
import {
  AssetNativeIdHashSchema,
  FactMapSchema,
  NativeAssetIdSchema,
} from './asset-snapshot.js';
import { scopeDigest } from '../scope-digest.js';

export const ScopeOutcomeSchema = z.enum(['IN_SCOPE', 'OUT_OF_SCOPE', 'UNKNOWN']);

export const ScopeReasonCodeSchema = z.enum([
  'MATCHED_APPLICABLE',
  'MATCHED_NOT_APPLICABLE',
  'APPROVED_EXCLUSION_WAIVER',
  'MISSING_FACTS',
  'CONFLICTING_RULES',
  'NO_MATCHING_RULE',
  'UNCONFIRMED_EXCLUSION',
  'INVALID_EXCLUSION_SIGNATURE',
  'WAIVER_EXPIRED',
  'WAIVER_INVALID',
  'WAIVER_REVOKED',
  'TABLE_INVALID',
  'TABLE_EXPIRED',
  'FACT_CONFLICT',
  'ASSET_MISSING',
]);

const CANONICAL_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export const Ed25519SignatureSchema = z
  .object({
    algorithm: z.literal('ed25519'),
    keyId: Sha256HexSchema,
    signatureBase64: z.string().min(1).regex(CANONICAL_BASE64_RE, 'expected canonical base64'),
    signedAt: IsoDateTimeSchema,
  })
  .strict();

const MAX_WAIVER_TTL_MS = 366 * 24 * 60 * 60 * 1000;

export const SignedWaiverSchema = z
  .object({
    schemaVersion: z.literal('arx.scope.waiver/1'),
    waiverId: SlugSchema,
    profileId: SlugSchema,
    assetIds: z.array(AssetNativeIdHashSchema).min(1),
    requirementIds: z.array(z.string().min(1)).min(1),
    ruleTableDigest: Sha256HexSchema,
    owner: z.string().min(1),
    justification: z.string().min(20),
    issuedAt: IsoDateTimeSchema,
    expiresAt: IsoDateTimeSchema,
    signature: Ed25519SignatureSchema.extend({ action: z.literal('arx.scope.waiver.v1') }).strict(),
  })
  .strict()
  .superRefine((w, ctx) => {
    const issue = (path: (string | number)[], message: string) => ctx.addIssue({ code: 'custom', path, message });
    const issued = Date.parse(w.issuedAt);
    const expires = Date.parse(w.expiresAt);
    if (!(expires > issued)) {
      issue(['expiresAt'], 'expiresAt must be strictly after issuedAt');
    }
    if (expires - issued > MAX_WAIVER_TTL_MS) {
      issue(['expiresAt'], 'waiver TTL must not exceed 366 days');
    }
  });

export const ScopeDecisionWaiverSchema = z
  .object({
    waiverId: SlugSchema,
    status: z.enum(['valid', 'expired', 'unsigned', 'invalid', 'revoked']),
    record: SignedWaiverSchema.optional(),
  })
  .strict();

export const ScopeDecisionSchema = z
  .object({
    contractVersion: z.literal('0.1.0'),
    decisionId: Sha256HexSchema,
    assetId: AssetNativeIdHashSchema,
    nativeKey: NativeAssetIdSchema,
    framework: z.string().min(1),
    requirementId: z.string().min(1),
    ruleTable: z
      .object({
        tableId: z.string().min(1),
        version: SemverSchema,
        digest: Sha256HexSchema,
      })
      .strict(),
    snapshotDigest: Sha256HexSchema,
    value: ScopeOutcomeSchema,
    reasonCode: ScopeReasonCodeSchema,
    explanation: z
      .object({
        matchedRuleIds: z.array(z.string()),
        missingFacts: z.array(z.string()),
        evaluatedFacts: FactMapSchema,
        trace: z
          .array(
            z
              .object({
                ruleId: z.string().min(1),
                outcome: z.enum(['TRUE', 'FALSE', 'UNKNOWN']),
                detail: z.string().nullable(),
              })
              .strict(),
          )
          .min(1),
      })
      .strict(),
    decidedAt: IsoDateTimeSchema,
    evaluatedAt: IsoDateTimeSchema.optional(),
    waiver: ScopeDecisionWaiverSchema.nullable(),
    exclusionSignature: Ed25519SignatureSchema.extend({
      action: z.literal('arx.scope.exclusion.v1'),
    })
      .strict()
      .nullable(),
    humanConfirmation: z
      .object({
        confirmedBy: z.string().min(1),
        confirmedAt: IsoDateTimeSchema,
        signature: Ed25519SignatureSchema.extend({
          action: z.literal('arx.scope.human-confirmation.v1'),
        }).strict(),
      })
      .strict()
      .nullable(),
  })
  .strict()
  .superRefine((d, ctx) => {
    const issue = (path: (string | number)[], message: string) => ctx.addIssue({ code: 'custom', path, message });

    if (d.assetId !== `aid1_${scopeDigest('nativeId', d.nativeKey)}`) {
      issue(['assetId'], 'assetId must equal aid1_<scopeDigest(nativeId, nativeKey)>');
    }

    const { decisionId: _decisionId, ...withoutId } = d;
    if (d.decisionId !== scopeDigest('decision', withoutId)) {
      issue(['decisionId'], 'decisionId does not match canonical decision content');
    }

    const validWaiver = d.waiver?.status === 'valid';
    if (d.value === 'OUT_OF_SCOPE') {
      if (d.exclusionSignature === null) {
        issue(['exclusionSignature'], 'OUT_OF_SCOPE requires a signed exclusion signature (zero unsigned exclusions)');
      }
      if (!validWaiver && d.humanConfirmation === null) {
        issue(['waiver'], 'OUT_OF_SCOPE requires a valid signed waiver or human confirmation');
      }
    } else if (d.exclusionSignature !== null) {
      issue(['exclusionSignature'], 'exclusionSignature is permitted only for OUT_OF_SCOPE decisions');
    }

    if (validWaiver) {
      if (d.waiver?.record === undefined) {
        issue(['waiver', 'record'], 'a valid waiver must carry its SignedWaiver record');
      } else {
        const record = d.waiver.record;
        const issued = Date.parse(record.issuedAt);
        const expires = Date.parse(record.expiresAt);
        if (!(expires > issued)) {
          issue(['waiver', 'record', 'expiresAt'], 'valid waiver record must not expire before it is issued');
        }
        if (!(expires > Date.parse(d.decidedAt))) {
          issue(['waiver', 'record', 'expiresAt'], 'valid waiver record must not expire at or before decidedAt');
        }
        if (issued > Date.parse(d.decidedAt)) {
          issue(['waiver', 'record', 'issuedAt'], 'valid waiver record must not be issued after decidedAt');
        }
        if (d.evaluatedAt !== undefined) {
          const evaluated = Date.parse(d.evaluatedAt);
          if (!(expires > evaluated)) {
            issue(['waiver', 'record', 'expiresAt'], 'valid waiver record must not expire at or before evaluatedAt');
          }
          if (issued > evaluated) {
            issue(['waiver', 'record', 'issuedAt'], 'valid waiver record must not be issued after evaluatedAt');
          }
        }
        if (record.ruleTableDigest !== d.ruleTable.digest) {
          issue(['waiver', 'record', 'ruleTableDigest'], 'waiver ruleTableDigest must match decision ruleTable digest');
        }
        if (!record.assetIds.includes(d.assetId)) {
          issue(['waiver', 'record', 'assetIds'], 'waiver assetIds must include the decision assetId');
        }
        if (!record.requirementIds.includes(d.requirementId)) {
          issue(['waiver', 'record', 'requirementIds'], 'waiver requirementIds must include the decision requirementId');
        }
      }
    }
  });

export type ScopeOutcome = z.infer<typeof ScopeOutcomeSchema>;
export type ScopeReasonCode = z.infer<typeof ScopeReasonCodeSchema>;
export type Ed25519Signature = z.infer<typeof Ed25519SignatureSchema>;
export type SignedWaiver = z.infer<typeof SignedWaiverSchema>;
export type ScopeDecision = z.infer<typeof ScopeDecisionSchema>;
