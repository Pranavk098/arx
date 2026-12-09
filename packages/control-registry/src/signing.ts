import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyLike } from 'node:crypto';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import {
  ControlCatalogSchema,
  SignedControlCatalogSchema,
  type ControlCatalog,
  type SignedControlCatalog,
} from './schema.js';

export interface CatalogKeyPair {
  privateKey: string;
  publicKey: string;
}

export function generateCatalogKeyPair(): CatalogKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

export function signControlCatalog(
  catalog: ControlCatalog,
  privateKey: KeyLike | string,
  options: { keyId: string; signedAt?: string },
): SignedControlCatalog {
  const parsed = ControlCatalogSchema.parse(catalog);
  const canonical = canonicalJson(parsed);
  const bytes = Buffer.from(canonical, 'utf8');
  const signature = sign(null, bytes, typeof privateKey === 'string' ? createPrivateKey(privateKey) : privateKey);
  return SignedControlCatalogSchema.parse({
    catalog: parsed,
    canonicalSha256: sha256Hex(bytes),
    signature: {
      algorithm: 'ed25519',
      keyId: options.keyId,
      signatureBase64: signature.toString('base64'),
      signedAt: options.signedAt ?? new Date().toISOString(),
    },
  });
}

function isCanonicalBase64(value: string): boolean {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return false;
  return Buffer.from(value, 'base64').toString('base64') === value;
}

function verifySignedBytes(signed: SignedControlCatalog, publicKey: KeyLike | string): boolean {
  try {
    const bytes = Buffer.from(canonicalJson(signed.catalog), 'utf8');
    if (sha256Hex(bytes) !== signed.canonicalSha256 || !isCanonicalBase64(signed.signature.signatureBase64)) return false;
    return verify(
      null,
      bytes,
      typeof publicKey === 'string' ? createPublicKey(publicKey) : publicKey,
      Buffer.from(signed.signature.signatureBase64, 'base64'),
    );
  } catch {
    return false;
  }
}

/** Returns false for malformed, tampered, non-canonical, wrong-key, or unreviewed catalogs. */
export function verifyControlCatalog(value: unknown, publicKey: KeyLike | string): value is SignedControlCatalog {
  const parsed = SignedControlCatalogSchema.safeParse(value);
  return parsed.success
    && parsed.data.catalog.controls.every((control) => control.reviewStatus === 'reviewed')
    && verifySignedBytes(parsed.data, publicKey);
}

export function verifySignedCatalogBytes(value: unknown, publicKey: KeyLike | string): value is SignedControlCatalog {
  const parsed = SignedControlCatalogSchema.safeParse(value);
  return parsed.success && verifySignedBytes(parsed.data, publicKey);
}
