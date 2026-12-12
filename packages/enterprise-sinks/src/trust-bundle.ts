/**
 * Multi-key trust-bundle rotation, revocation, and timestamped offline
 * verification (W25c). A TrustBundle pins an organization's signing keys with
 * validity windows: rotation retires (never deletes) the previous key so
 * historical DSSE signatures still verify, revocation rejects signatures made
 * at or after the revocation instant, and optional Rekor RFC 6962 inclusion
 * proofs verify fully offline alongside the DSSE signature.
 */
import { algorithmOf, loadPublicKey, verifyDsseEnvelope, type DsseEnvelope } from '@arx-sec/attest';
import { verifyRekorInclusionProof, type ExternalSignerAlgorithm, type RekorInclusionProof } from './trust.js';

export interface TrustedSigningKey {
  keyId: string;
  publicKeyPem: string;
  algorithm: ExternalSignerAlgorithm;
  /** ISO-8601 UTC instant from which signatures under this key are accepted. */
  validFrom: string;
  /** Optional ISO-8601 UTC expiry (set on rotation retirement). */
  validUntil?: string;
  /** Optional ISO-8601 UTC revocation instant; signatures at/after it are rejected. */
  revokedAt?: string;
  revocationReason?: string;
}

export interface TrustBundle {
  bundleVersion: '1';
  organization: string;
  updatedAt: string;
  keys: TrustedSigningKey[];
}

export interface TrustBundleVerifyOptions {
  /** Timestamp when the artifact was signed (defaults to now). Used to check key validity window & revocation. */
  signedAt?: Date;
  /** Optional Rekor RFC 6962 inclusion proof + leaf hash to verify offline alongside the DSSE signature. */
  rekorProof?: RekorInclusionProof;
  rekorLeafHash?: string;
}

export interface TrustBundleVerifyResult {
  ok: boolean;
  keyId?: string;
  rekorVerified?: boolean;
  errors: string[];
}

const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

function assertIsoUtc(value: string, field: string): void {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value) || !Number.isFinite(Date.parse(value))) {
    throw new Error(`TrustBundle: ${field} must be an ISO-8601 UTC timestamp, got ${JSON.stringify(value)}`);
  }
}

function assertTrustedKey(key: TrustedSigningKey): void {
  if (typeof key.keyId !== 'string' || key.keyId.length === 0) {
    throw new Error('TrustBundle: keyId must be a non-empty string');
  }
  if (key.algorithm !== 'ed25519' && key.algorithm !== 'ecdsa-p256') {
    throw new Error(`TrustBundle: key ${key.keyId} has unsupported algorithm ${JSON.stringify(key.algorithm)}`);
  }
  assertIsoUtc(key.validFrom, `key ${key.keyId} validFrom`);
  if (key.validUntil !== undefined) assertIsoUtc(key.validUntil, `key ${key.keyId} validUntil`);
  if (key.revokedAt !== undefined) assertIsoUtc(key.revokedAt, `key ${key.keyId} revokedAt`);
  let actual: ExternalSignerAlgorithm;
  try {
    actual = algorithmOf(loadPublicKey(key.publicKeyPem));
  } catch (e) {
    throw new Error(`TrustBundle: key ${key.keyId} has an invalid or unsupported public key PEM: ${(e as Error).message}`);
  }
  if (actual !== key.algorithm) {
    throw new Error(`TrustBundle: key ${key.keyId} PEM is ${actual}, not the declared ${key.algorithm}`);
  }
}

/** Creates a validated trust bundle: unique keyIds, ISO-8601 UTC dates, and loadable PEM keys matching their declared algorithm. */
export function createTrustBundle(organization: string, keys: TrustedSigningKey[], now?: Date): TrustBundle {
  if (typeof organization !== 'string' || organization.length === 0) {
    throw new Error('TrustBundle: organization must be a non-empty string');
  }
  const seen = new Set<string>();
  for (const key of keys) {
    assertTrustedKey(key);
    if (seen.has(key.keyId)) throw new Error(`TrustBundle: duplicate keyId ${key.keyId}`);
    seen.add(key.keyId);
  }
  return {
    bundleVersion: '1',
    organization,
    updatedAt: (now ?? new Date()).toISOString(),
    keys: keys.map((k) => ({ ...k })),
  };
}

/**
 * Adds `nextKey` and optionally retires a previous key by setting its
 * `validUntil` (never removing it), so signatures made before the rotation
 * instant still verify. Returns a new bundle; the input is not mutated.
 */
export function rotateTrustBundleKey(
  bundle: TrustBundle,
  nextKey: TrustedSigningKey,
  opts: { retirePreviousKeyId?: string; retiredAt?: Date } = {},
): TrustBundle {
  assertTrustedKey(nextKey);
  if (bundle.keys.some((k) => k.keyId === nextKey.keyId)) {
    throw new Error(`TrustBundle: key ${nextKey.keyId} already exists in the bundle`);
  }
  const retiredAt = (opts.retiredAt ?? new Date()).toISOString();
  const keys = bundle.keys.map((k) => ({ ...k }));
  if (opts.retirePreviousKeyId !== undefined) {
    const prev = keys.find((k) => k.keyId === opts.retirePreviousKeyId);
    if (!prev) throw new Error(`TrustBundle: cannot retire unknown key ${opts.retirePreviousKeyId}`);
    prev.validUntil = retiredAt;
  }
  keys.push({ ...nextKey });
  return { ...bundle, updatedAt: retiredAt, keys };
}

/** Marks a key revoked at `revokedAt` (default now); signatures at/after that instant are rejected. Input bundle is not mutated. */
export function revokeTrustBundleKey(bundle: TrustBundle, keyId: string, reason: string, revokedAt?: Date): TrustBundle {
  if (typeof reason !== 'string' || reason.length === 0) {
    throw new Error('TrustBundle: revocation reason must be a non-empty string');
  }
  if (!bundle.keys.some((k) => k.keyId === keyId)) {
    throw new Error(`TrustBundle: cannot revoke unknown key ${keyId}`);
  }
  const at = (revokedAt ?? new Date()).toISOString();
  const keys = bundle.keys.map((k) => (k.keyId === keyId ? { ...k, revokedAt: at, revocationReason: reason } : { ...k }));
  return { ...bundle, updatedAt: at, keys };
}

/**
 * Offline DSSE verification against a trust bundle at the artifact's signing
 * time. `ok` is true when at least one signature's keyid is trusted, its
 * validity window covers `signedAt`, it is not revoked at/after `signedAt`,
 * and the PAE signature verifies — and, when a Rekor proof is supplied, the
 * RFC 6962 inclusion proof verifies too. Unknown keyids fail closed; `errors`
 * collects every rejection reason.
 */
export function verifyDsseWithTrustBundle(
  envelope: DsseEnvelope,
  bundle: TrustBundle,
  opts: TrustBundleVerifyOptions = {},
): TrustBundleVerifyResult {
  const errors: string[] = [];
  const signedAt = opts.signedAt ?? new Date();
  if (!Number.isFinite(signedAt.getTime())) {
    return { ok: false, errors: ['signedAt is not a valid Date'] };
  }
  const t = signedAt.getTime();
  let keyId: string | undefined;

  const signatures = Array.isArray(envelope?.signatures) ? envelope.signatures : [];
  if (signatures.length === 0) errors.push('DSSE envelope has no signatures');

  for (const sig of signatures) {
    const key = bundle.keys.find((k) => k.keyId === sig?.keyid);
    if (!key) {
      errors.push(`unknown keyid ${JSON.stringify(sig?.keyid)}: not in trust bundle (fail-closed)`);
      continue;
    }
    if (t < Date.parse(key.validFrom)) {
      errors.push(`key ${key.keyId} was not yet valid at signing time ${signedAt.toISOString()} (validFrom ${key.validFrom})`);
      continue;
    }
    if (key.validUntil !== undefined && t > Date.parse(key.validUntil)) {
      errors.push(`key ${key.keyId} was retired at ${key.validUntil}, before signing time ${signedAt.toISOString()}`);
      continue;
    }
    if (key.revokedAt !== undefined && t >= Date.parse(key.revokedAt)) {
      errors.push(
        `key ${key.keyId} was revoked at ${key.revokedAt} (${key.revocationReason ?? 'no reason given'}), at or before signing time ${signedAt.toISOString()}`,
      );
      continue;
    }
    const result = verifyDsseEnvelope(envelope, key.publicKeyPem);
    if (result.ok) {
      keyId = key.keyId;
      break;
    }
    errors.push(`key ${key.keyId}: ${result.error ?? 'DSSE signature did not verify'}`);
  }

  let rekorVerified: boolean | undefined;
  if (opts.rekorProof !== undefined || opts.rekorLeafHash !== undefined) {
    if (opts.rekorProof === undefined || opts.rekorLeafHash === undefined) {
      errors.push('rekorProof and rekorLeafHash must be provided together');
      rekorVerified = false;
    } else {
      const r = verifyRekorInclusionProof(opts.rekorLeafHash, opts.rekorProof);
      rekorVerified = r.ok;
      if (!r.ok) errors.push(`Rekor inclusion proof: ${r.error ?? 'verification failed'}`);
    }
  }

  const ok = keyId !== undefined && rekorVerified !== false;
  return { ok, keyId, rekorVerified, errors };
}
