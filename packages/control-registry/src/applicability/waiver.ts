/**
 * S4-APPLICABILITY — pure node:crypto Ed25519 signing/verification for waivers, exclusions,
 * human confirmations and rule tables, with scopeDigest domain separation (ADR-0007).
 * Mirrors packages/control-registry/src/signing.ts conventions.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { z } from 'zod';
import {
  Ed25519SignatureSchema,
  IsoDateTimeSchema,
  SCOPE_DOMAINS,
  Sha256HexSchema,
  SignedWaiverSchema,
  canonicalJson,
  sha256Hex,
  type SignedWaiver,
} from '@arx-sec/ir';
import {
  RuleTableSchema,
  SignedRuleTableSchema,
  computeRuleTableDigest,
  type RuleTable,
  type SignedRuleTable,
} from './rule-table.js';

type ScopeDomainKey = keyof typeof SCOPE_DOMAINS;

export const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;

export const SIGNING_ROLES = ['reviewer', 'approver', 'rule-author', 'exclusion-signer'] as const;
export type SigningRole = (typeof SIGNING_ROLES)[number];

export const SigningKeyEntrySchema = z
  .object({
    keyId: Sha256HexSchema,
    publicKeyPem: z.string().min(1),
    roles: z.array(z.enum(SIGNING_ROLES)).min(1),
    revokedAt: IsoDateTimeSchema.nullable().optional(),
    owner: z.string().min(1).optional(),
  })
  .strict();

export const ScopeTrustStoreSchema = z
  .object({
    keys: z.array(SigningKeyEntrySchema),
  })
  .strict();

export type SigningKeyEntry = z.infer<typeof SigningKeyEntrySchema>;
export type ScopeTrustStore = z.infer<typeof ScopeTrustStoreSchema>;
export type WaiverStatus = 'valid' | 'expired' | 'unsigned' | 'invalid' | 'revoked';

export function computeKeyId(publicKeyPem: string): string {
  return sha256Hex(createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' }));
}

export function generateScopeKeyPair(): { privateKeyPem: string; publicKeyPem: string; keyId: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem,
    keyId: computeKeyId(publicKeyPem),
  };
}

/** Strict canonical Base64 round-trip and exactly 64 decoded bytes (Ed25519 signature length). */
function isCanonicalEd25519Signature(value: string): boolean {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return false;
  const buf = Buffer.from(value, 'base64');
  return buf.length === 64 && buf.toString('base64') === value;
}

function signedBytes(domain: ScopeDomainKey, payload: unknown): Buffer {
  return Buffer.from(`${SCOPE_DOMAINS[domain]}\n${canonicalJson(payload)}`, 'utf8');
}

function keyIdForPrivate(privateKeyPem: string): string {
  return computeKeyId(createPublicKey(createPrivateKey(privateKeyPem)).export({ type: 'spki', format: 'pem' }).toString());
}

function signPayload(
  domain: ScopeDomainKey,
  payload: unknown,
  privateKeyPem: string,
  signedAt: string,
  action: string,
): { algorithm: 'ed25519'; keyId: string; signatureBase64: string; signedAt: string; action: string } {
  const signature = sign(null, signedBytes(domain, payload), createPrivateKey(privateKeyPem));
  return { algorithm: 'ed25519', keyId: keyIdForPrivate(privateKeyPem), signatureBase64: signature.toString('base64'), signedAt, action };
}

function findKey(trustStore: ScopeTrustStore, keyId: string): SigningKeyEntry | undefined {
  return trustStore.keys.find((k) => k.keyId === keyId);
}

/** Shared boolean verification: known key + required role + not revoked + no future skew + signature check. */
function verifySignature(
  bytes: Buffer,
  signature: { keyId: string; signatureBase64: string; signedAt: string },
  role: SigningRole,
  trustStore: ScopeTrustStore,
  now: string,
): boolean {
  const key = findKey(trustStore, signature.keyId);
  if (!key || !key.roles.includes(role)) return false;
  if (key.revokedAt !== null && key.revokedAt !== undefined && Date.parse(key.revokedAt) <= Date.parse(now)) return false;
  if (Date.parse(signature.signedAt) - Date.parse(now) > MAX_FUTURE_SKEW_MS) return false;
  if (!isCanonicalEd25519Signature(signature.signatureBase64)) return false;
  try {
    return verify(null, bytes, createPublicKey(key.publicKeyPem), Buffer.from(signature.signatureBase64, 'base64'));
  } catch {
    return false;
  }
}

export function signWaiver(
  unsignedWaiver: Omit<SignedWaiver, 'signature'>,
  privateKeyPem: string,
  opts: { signedAt: string },
): SignedWaiver {
  // Validate through the frozen IR schema (zod v4 cannot omit fields off refined schemas):
  // parse with a dummy signature, drop it, then sign the canonical unsigned record.
  const keyId = keyIdForPrivate(privateKeyPem);
  const probe = SignedWaiverSchema.parse({
    ...unsignedWaiver,
    signature: {
      algorithm: 'ed25519',
      keyId,
      signatureBase64: Buffer.alloc(64).toString('base64'),
      signedAt: opts.signedAt,
      action: 'arx.scope.waiver.v1',
    },
  });
  const { signature: _signature, ...record } = probe;
  const signature = signPayload('waiver', record, privateKeyPem, opts.signedAt, 'arx.scope.waiver.v1');
  return SignedWaiverSchema.parse({ ...record, signature: { ...signature, action: 'arx.scope.waiver.v1' } });
}

export interface WaiverVerification {
  status: WaiverStatus;
  reason?: string;
}

/** Deterministic order: unsigned → schema → time bounds → key → role → revoked → signature → expiry. */
export function verifyWaiver(
  waiver: unknown,
  trustStore: ScopeTrustStore,
  opts: { now: string; expectedRuleTableDigest?: string; expectedAssetId?: string; expectedRequirementId?: string },
): WaiverVerification {
  if (waiver === null || waiver === undefined) return { status: 'unsigned', reason: 'no waiver record' };
  const parsed = SignedWaiverSchema.safeParse(waiver);
  if (!parsed.success) return { status: 'invalid', reason: `schema: ${parsed.error.issues[0]?.message ?? 'invalid'}` };
  const w = parsed.data;
  const now = Date.parse(opts.now);
  if (w.signature.signedAt && Date.parse(w.signature.signedAt) - now > MAX_FUTURE_SKEW_MS) {
    return { status: 'invalid', reason: 'signature signedAt too far in the future' };
  }
  if (Date.parse(w.issuedAt) > now) return { status: 'invalid', reason: 'waiver not yet issued' };
  if (
    opts.expectedRuleTableDigest !== undefined &&
    w.ruleTableDigest !== opts.expectedRuleTableDigest
  ) {
    return { status: 'invalid', reason: 'ruleTableDigest mismatch' };
  }
  if (opts.expectedAssetId !== undefined && !w.assetIds.includes(opts.expectedAssetId)) {
    return { status: 'invalid', reason: 'assetIds mismatch' };
  }
  if (opts.expectedRequirementId !== undefined && !w.requirementIds.includes(opts.expectedRequirementId)) {
    return { status: 'invalid', reason: 'requirementIds mismatch' };
  }
  const key = findKey(trustStore, w.signature.keyId);
  if (!key) return { status: 'invalid', reason: 'unknown keyId' };
  if (!key.roles.includes('approver')) return { status: 'invalid', reason: 'key lacks approver role' };
  if (key.revokedAt !== null && key.revokedAt !== undefined && Date.parse(key.revokedAt) <= now) {
    return { status: 'revoked', reason: 'signing key revoked' };
  }
  const { signature: _signature, ...withoutSignature } = w;
  if (
    !isCanonicalEd25519Signature(w.signature.signatureBase64) ||
    !verify(null, signedBytes('waiver', withoutSignature), createPublicKey(key.publicKeyPem), Buffer.from(w.signature.signatureBase64, 'base64'))
  ) {
    return { status: 'invalid', reason: 'bad signature' };
  }
  if (Date.parse(w.expiresAt) <= now) return { status: 'expired', reason: 'waiver expired' };
  return { status: 'valid' };
}

export const ExclusionPayloadSchema = z
  .object({
    assetId: z.string().min(1),
    requirementId: z.string().min(1),
    ruleTableDigest: Sha256HexSchema,
    snapshotDigest: Sha256HexSchema,
    decidedAt: IsoDateTimeSchema,
    waiverId: z.string().nullable(),
  })
  .strict();

export const ExclusionSignatureSchema = Ed25519SignatureSchema.extend({
  action: z.literal('arx.scope.exclusion.v1'),
}).strict();

export type ExclusionPayload = z.infer<typeof ExclusionPayloadSchema>;
export type ExclusionSignature = z.infer<typeof ExclusionSignatureSchema>;

export function signExclusion(
  payload: ExclusionPayload,
  privateKeyPem: string,
  opts: { signedAt: string },
): ExclusionSignature {
  const parsed = ExclusionPayloadSchema.parse(payload);
  return ExclusionSignatureSchema.parse({
    ...signPayload('exclusion', parsed, privateKeyPem, opts.signedAt, 'arx.scope.exclusion.v1'),
    action: 'arx.scope.exclusion.v1',
  });
}

export function verifyExclusionSignature(
  payload: ExclusionPayload,
  signature: unknown,
  trustStore: ScopeTrustStore,
  opts: { now: string },
): boolean {
  const parsedPayload = ExclusionPayloadSchema.safeParse(payload);
  const parsedSignature = ExclusionSignatureSchema.safeParse(signature);
  if (!parsedPayload.success || !parsedSignature.success) return false;
  return verifySignature(signedBytes('exclusion', parsedPayload.data), parsedSignature.data, 'exclusion-signer', trustStore, opts.now);
}

export const HumanConfirmationPayloadSchema = z
  .object({
    assetId: z.string().min(1),
    requirementId: z.string().min(1),
    ruleTableDigest: Sha256HexSchema,
    snapshotDigest: Sha256HexSchema,
    confirmedBy: z.string().min(1),
    confirmedAt: IsoDateTimeSchema,
  })
  .strict();

export const HumanConfirmationSignatureSchema = Ed25519SignatureSchema.extend({
  action: z.literal('arx.scope.human-confirmation.v1'),
}).strict();

export const HumanConfirmationSchema = z
  .object({
    payload: HumanConfirmationPayloadSchema,
    signature: HumanConfirmationSignatureSchema,
  })
  .strict();

export type HumanConfirmationPayload = z.infer<typeof HumanConfirmationPayloadSchema>;
export type HumanConfirmation = z.infer<typeof HumanConfirmationSchema>;
export type HumanConfirmationRecord = HumanConfirmation;

export function signHumanConfirmation(
  payload: HumanConfirmationPayload,
  privateKeyPem: string,
  opts: { signedAt: string },
): HumanConfirmation {
  const parsed = HumanConfirmationPayloadSchema.parse(payload);
  return HumanConfirmationSchema.parse({
    payload: parsed,
    signature: {
      ...signPayload('humanConfirmation', parsed, privateKeyPem, opts.signedAt, 'arx.scope.human-confirmation.v1'),
      action: 'arx.scope.human-confirmation.v1',
    },
  });
}

export function verifyHumanConfirmation(
  payload: HumanConfirmationPayload,
  confirmation: unknown,
  trustStore: ScopeTrustStore,
  opts: { now: string },
): boolean {
  const parsedPayload = HumanConfirmationPayloadSchema.safeParse(payload);
  const parsedConfirmation = HumanConfirmationSchema.safeParse(confirmation);
  if (!parsedPayload.success || !parsedConfirmation.success) return false;
  if (canonicalJson(parsedConfirmation.data.payload) !== canonicalJson(parsedPayload.data)) return false;
  // Same future-skew bound as signature.signedAt: a confirmation cannot be dated ahead of `now`.
  const confirmedAtMs = Date.parse(parsedPayload.data.confirmedAt);
  if (!Number.isFinite(confirmedAtMs) || confirmedAtMs - Date.parse(opts.now) > MAX_FUTURE_SKEW_MS) return false;
  return verifySignature(
    signedBytes('humanConfirmation', parsedPayload.data),
    parsedConfirmation.data.signature,
    'reviewer',
    trustStore,
    opts.now,
  );
}

export function signRuleTable(table: RuleTable, privateKeyPem: string, opts: { signedAt: string }): SignedRuleTable {
  const parsed = RuleTableSchema.parse(table);
  return SignedRuleTableSchema.parse({
    table: parsed,
    digest: computeRuleTableDigest(parsed),
    signature: {
      ...signPayload('ruleTable', parsed, privateKeyPem, opts.signedAt, 'arx.scope.rule-table.v1'),
      action: 'arx.scope.rule-table.v1',
    },
  });
}

export function verifyRuleTable(signed: unknown, trustStore: ScopeTrustStore, opts: { now: string }): boolean {
  const parsed = SignedRuleTableSchema.safeParse(signed);
  if (!parsed.success) return false;
  if (parsed.data.digest !== computeRuleTableDigest(parsed.data.table)) return false;
  return verifySignature(
    signedBytes('ruleTable', parsed.data.table),
    parsed.data.signature,
    'rule-author',
    trustStore,
    opts.now,
  );
}
