/**
 * DSSE v1 envelopes signed and verified fully offline with node:crypto.
 * - `ed25519`    → signing mode `offline-key` (default)
 * - `ecdsa-p256` → signing mode `customer-ca` (PEM key, or X.509 certificate for verification)
 * Spec: https://github.com/secure-systems-lab/dsse/blob/master/protocol.md
 */
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  X509Certificate,
  type KeyObject,
} from 'node:crypto';
import { sha256 } from './canonical.js';

export type SigningAlgorithm = 'ed25519' | 'ecdsa-p256';
export type SigningMode = 'offline-key' | 'customer-ca';

export const IN_TOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json' as const;

export interface DsseSignature {
  keyid: string;
  sig: string;
}

export interface DsseEnvelope {
  payloadType: string;
  /** Standard base64 of the exact payload bytes. */
  payload: string;
  signatures: DsseSignature[];
}

export interface SigningKeyPair {
  privateKeyPem: string;
  publicKeyPem: string;
  keyId: string;
  algorithm: SigningAlgorithm;
}

export interface DsseVerifyResult {
  ok: boolean;
  /** keyid of the signature that verified, when ok. */
  keyId?: string;
  algorithm?: SigningAlgorithm;
  payload?: Buffer;
  error?: string;
}

/** DSSE v1 Pre-Authentication Encoding: `DSSEv1 SP LEN(type) SP type SP LEN(body) SP body` (lengths in bytes). */
export function dssePreAuthEncoding(payloadType: string, payload: Uint8Array | string): Buffer {
  const type = Buffer.from(payloadType, 'utf8');
  const body = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : Buffer.from(payload);
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${type.length} `, 'utf8'),
    type,
    Buffer.from(` ${body.length} `, 'utf8'),
    body,
  ]);
}

/** keyid = sha256 of the DER SubjectPublicKeyInfo. */
export function publicKeyId(key: KeyObject): string {
  return sha256(key.export({ type: 'spki', format: 'der' }));
}

export function algorithmOf(key: KeyObject): SigningAlgorithm {
  if (key.asymmetricKeyType === 'ed25519') return 'ed25519';
  if (key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1') return 'ecdsa-p256';
  throw new Error(`unsupported signing key type: ${key.asymmetricKeyType ?? 'unknown'}`);
}

export function signingModeFor(algorithm: SigningAlgorithm): SigningMode {
  return algorithm === 'ed25519' ? 'offline-key' : 'customer-ca';
}

/** Loads a public key from a PEM public key, PEM private key, or PEM X.509 certificate. */
export function loadPublicKey(pem: string): KeyObject {
  if (pem.includes('BEGIN CERTIFICATE')) return new X509Certificate(pem).publicKey;
  if (pem.includes('PRIVATE KEY')) return createPublicKey(createPrivateKey(pem));
  return createPublicKey(pem);
}

export function generateSigningKeyPair(algorithm: SigningAlgorithm = 'ed25519'): SigningKeyPair {
  const { privateKey, publicKey } =
    algorithm === 'ed25519'
      ? generateKeyPairSync('ed25519')
      : generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    keyId: publicKeyId(publicKey),
    algorithm,
  };
}

function rawSign(algorithm: SigningAlgorithm, data: Buffer, key: KeyObject): Buffer {
  return algorithm === 'ed25519' ? sign(null, data, key) : sign('sha256', data, key);
}

function rawVerify(algorithm: SigningAlgorithm, data: Buffer, key: KeyObject, sig: Buffer): boolean {
  return algorithm === 'ed25519' ? verify(null, data, key, sig) : verify('sha256', data, key, sig);
}

export interface SignDsseOptions {
  privateKeyPem: string;
  /** Defaults to the sha256 SPKI key id of the derived public key. */
  keyId?: string;
}

export function signDsseEnvelope(payloadType: string, payload: Uint8Array | string, opts: SignDsseOptions): DsseEnvelope {
  const privateKey = createPrivateKey(opts.privateKeyPem);
  const algorithm = algorithmOf(privateKey);
  const bytes = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : Buffer.from(payload);
  const sig = rawSign(algorithm, dssePreAuthEncoding(payloadType, bytes), privateKey);
  return {
    payloadType,
    payload: bytes.toString('base64'),
    signatures: [{ keyid: opts.keyId ?? publicKeyId(createPublicKey(privateKey)), sig: sig.toString('base64') }],
  };
}

/** Strict base64: rejects any input that does not round-trip byte-for-byte. */
function strictBase64(value: unknown): Buffer | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  const buf = Buffer.from(value, 'base64');
  return buf.toString('base64') === value ? buf : null;
}

/** Verifies that at least one signature over the DSSE v1 PAE is valid for `publicKeyPem`. */
export function verifyDsseEnvelope(envelope: DsseEnvelope, publicKeyPem: string): DsseVerifyResult {
  let key: KeyObject;
  let algorithm: SigningAlgorithm;
  try {
    key = loadPublicKey(publicKeyPem);
    algorithm = algorithmOf(key);
  } catch (e) {
    return { ok: false, error: `invalid public key: ${(e as Error).message}` };
  }
  if (!envelope || typeof envelope.payloadType !== 'string' || !Array.isArray(envelope.signatures)) {
    return { ok: false, error: 'malformed DSSE envelope' };
  }
  const payload = strictBase64(envelope.payload);
  if (!payload) return { ok: false, error: 'DSSE payload is not canonical base64' };
  if (envelope.signatures.length === 0) return { ok: false, error: 'DSSE envelope has no signatures' };

  const pae = dssePreAuthEncoding(envelope.payloadType, payload);
  for (const s of envelope.signatures) {
    const sig = strictBase64(s?.sig);
    if (!sig) continue;
    try {
      if (rawVerify(algorithm, pae, key, sig)) return { ok: true, keyId: s.keyid, algorithm, payload };
    } catch {
      // Malformed signature bytes for this algorithm: treat as non-matching.
    }
  }
  return { ok: false, error: 'no DSSE signature verifies against the supplied public key' };
}
