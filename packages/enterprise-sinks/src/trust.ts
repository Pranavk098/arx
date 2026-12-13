/**
 * Enterprise signer adapters (Sprint E2, W11b): customer KMS/HSM and keyless
 * OIDC/Rekor trust, with zero cloud-SDK imports. Signing is delegated to a
 * pluggable ExternalSignerAdapter (AWS KMS, GCP KMS, Azure Key Vault, or a
 * PKCS#11 HSM) whose `sign` returns raw signature bytes; the resulting DSSE v1
 * envelope verifies with @arx-sec/attest's verifyDsseEnvelope(). Rekor
 * transparency-log inclusion proofs verify 100% offline against a signed
 * checkpoint root using RFC 6962 SHA-256 Merkle audit paths.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { dssePreAuthEncoding, loadPublicKey, type DsseEnvelope } from '@arx-sec/attest';
import { defaultFetch, type FetchLike } from './fetch.js';

export type ExternalSignerAlgorithm = 'ed25519' | 'ecdsa-p256' | 'ecdsa-p384' | 'rs256';
export type ExternalSigningMode = 'customer-ca' | 'keyless-oidc';

/** Pluggable external signer: customer KMS, HSM, or an OIDC-issued keyless key. */
export interface ExternalSignerAdapter {
  keyId: string;
  algorithm: ExternalSignerAlgorithm;
  signingMode: ExternalSigningMode;
  /** Signs the DSSE v1 PAE bytes; returns signature bytes (DER for ECDSA, raw 64B for Ed25519, PKCS#1 v1.5 for RS256). */
  sign(paeBytes: Uint8Array): Promise<Uint8Array>;
  publicKeyPem(): Promise<string>;
}

/** Builds a standard PAE DSSE v1 envelope from an adapter, verifiable by verifyDsseEnvelope(). */
export async function signDsseWithAdapter(
  payloadType: string,
  payloadBytes: Uint8Array,
  adapter: ExternalSignerAdapter,
): Promise<DsseEnvelope> {
  const pae = dssePreAuthEncoding(payloadType, payloadBytes);
  const sig = await adapter.sign(pae);
  return {
    payloadType,
    payload: Buffer.from(payloadBytes).toString('base64'),
    signatures: [{ keyid: adapter.keyId, sig: Buffer.from(sig).toString('base64') }],
  };
}

function sha256Hex(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/** RFC 6962 leaf hash: SHA-256(0x00 || leaf). */
export function rekorLeafHash(leafBytes: Uint8Array): string {
  return sha256Hex(Buffer.concat([Buffer.from([0x00]), Buffer.from(leafBytes)]));
}

/** RFC 6962 internal node hash: SHA-256(0x01 || left || right). */
export function rekorNodeHash(left: Uint8Array, right: Uint8Array): string {
  return sha256Hex(Buffer.concat([Buffer.from([0x01]), Buffer.from(left), Buffer.from(right)]));
}

export interface RekorInclusionProof {
  treeSize: number;
  logIndex: number;
  /** Sibling hashes in RFC 6962 audit-path order, lowercase hex. */
  hashes: string[];
  /** Signed checkpoint root hash, lowercase hex. */
  rootHash: string;
}

export interface RekorInclusionVerification {
  ok: boolean;
  error?: string;
}

function hashChildren(left: Uint8Array, right: Uint8Array): Buffer {
  return createHash('sha256').update(Buffer.concat([Buffer.from([0x01]), Buffer.from(left), Buffer.from(right)])).digest();
}

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * RFC 6962 Merkle tree inclusion-proof verification: recomputes the root from
 * the leaf hash and sibling path (0x01 || left || right at each level) and
 * compares it to the signed checkpoint root hash. Fully offline.
 */
export function verifyRekorInclusionProof(leafHash: string, proof: RekorInclusionProof): RekorInclusionVerification {
  if (typeof leafHash !== 'string' || !HEX64.test(leafHash)) return { ok: false, error: 'leafHash must be 32-byte lowercase hex' };
  if (typeof proof.rootHash !== 'string' || !HEX64.test(proof.rootHash)) return { ok: false, error: 'rootHash must be 32-byte lowercase hex' };
  if (!Number.isInteger(proof.treeSize) || proof.treeSize < 1) return { ok: false, error: 'treeSize must be a positive integer' };
  if (!Number.isInteger(proof.logIndex) || proof.logIndex < 0 || proof.logIndex >= proof.treeSize) {
    return { ok: false, error: 'logIndex must satisfy 0 <= logIndex < treeSize' };
  }

  let fn = proof.logIndex;
  let sn = proof.treeSize - 1;
  let r = Buffer.from(leafHash, 'hex');

  for (const pHex of proof.hashes) {
    if (typeof pHex !== 'string' || !HEX64.test(pHex)) return { ok: false, error: `proof hash ${pHex} is not 32-byte lowercase hex` };
    if (sn === 0) return { ok: false, error: 'inclusion proof too long for treeSize' };
    const p = Buffer.from(pHex, 'hex');
    if ((fn & 1) === 1 || fn === sn) {
      r = hashChildren(p, r);
      while ((fn & 1) === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = hashChildren(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  if (sn !== 0) return { ok: false, error: 'inclusion proof too short for treeSize' };
  const root = Buffer.from(proof.rootHash, 'hex');
  if (r.length !== root.length || !timingSafeEqual(r, root)) {
    return { ok: false, error: 'recomputed root does not match the checkpoint root hash' };
  }
  return { ok: true };
}

export interface OidcIdentityExpectation {
  issuer: string;
  /** ECMAScript regex string matched against the `sub` claim. */
  subjectPattern: string;
}

export interface OidcIdentityVerification {
  ok: boolean;
  error?: string;
}

/**
 * Validates OIDC identity claims for GitHub Actions / workload-identity binding.
 * Claim validation only: token signature verification is the OIDC provider's JWKS
 * responsibility and is performed by the caller over the wire.
 */
export function verifyOidcIdentityClaims(
  jwtPayload: Record<string, unknown>,
  expected: OidcIdentityExpectation,
): OidcIdentityVerification {
  if (typeof jwtPayload.iss !== 'string') return { ok: false, error: 'missing or non-string iss claim' };
  if (typeof jwtPayload.sub !== 'string') return { ok: false, error: 'missing or non-string sub claim' };
  if (jwtPayload.iss !== expected.issuer) {
    return { ok: false, error: `issuer ${jwtPayload.iss} does not match expected ${expected.issuer}` };
  }
  let re: RegExp;
  try {
    re = new RegExp(expected.subjectPattern);
  } catch {
    return { ok: false, error: `invalid subjectPattern regex: ${expected.subjectPattern}` };
  }
  if (!re.test(jwtPayload.sub)) {
    return { ok: false, error: `subject ${jwtPayload.sub} does not match ${expected.subjectPattern}` };
  }
  return { ok: true };
}

export interface SubmitToRekorOptions {
  rekorUrl?: string;
  fetchImpl?: FetchLike;
}

/**
 * Submits a hashedrekord entry (DSSE envelope + public key) to a Rekor
 * transparency log and returns the parsed entry keyed by its uuid.
 */
export async function submitToRekor(
  envelope: DsseEnvelope,
  publicKeyPem: string,
  opts: SubmitToRekorOptions = {},
): Promise<Record<string, unknown>> {
  const fetchImpl = opts.fetchImpl ?? defaultFetch;
  const rekorUrl = (opts.rekorUrl ?? 'https://rekor.sigstore.dev').replace(/\/+$/, '');
  const publicKey = loadPublicKey(publicKeyPem);
  const der = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const envelopeBytes = Buffer.from(JSON.stringify(envelope), 'utf8');
  const hashedrekord = {
    apiVersion: '0.0.1',
    kind: 'hashedrekord',
    spec: {
      data: { hash: { algorithm: 'sha256', value: sha256Hex(envelopeBytes) } },
      signature: {
        content: envelope.signatures[0]?.sig ?? '',
        publicKey: { content: der.toString('base64') },
      },
    },
  };
  const res = await fetchImpl(`${rekorUrl}/api/v1/log/entries`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(hashedrekord),
  });
  if (!res.ok) throw new Error(`submitToRekor: rekor responded HTTP ${res.status}`);
  const entries = (await res.json()) as Record<string, Record<string, unknown>>;
  const first = Object.entries(entries)[0];
  return first ? { uuid: first[0], ...first[1] } : entries;
}
