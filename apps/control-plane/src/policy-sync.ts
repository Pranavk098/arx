/**
 * Signed runtime policy bundle distribution for deployed `@arx-sec/cedar-proxy` gateways.
 *
 * A `PolicyBundle` carries a tenant's Cedar rules and approved MCP tool locks. The control
 * plane signs the bundle's canonical JSON with the tenant's Ed25519 key, so a gateway can
 * verify the bundle fully offline against the tenant public key (embedded in the bundle, or
 * pinned via `expectedPublicKeyPem`). `bundleSha256` is the canonical-JSON content hash of
 * the bundle *excluding* the hash field itself, and doubles as the HTTP `ETag`.
 */
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import { z } from 'zod';

export const POLICY_BUNDLE_VERSION = '0.1.0' as const;

/** How long a freshly issued bundle stays valid. Gateways revalidate on every fetch anyway. */
export const DEFAULT_POLICY_BUNDLE_TTL_MS = 24 * 60 * 60 * 1000;

const SHA256_HEX = /^[0-9a-f]{64}$/;

export const PolicyBundleSchema = z.object({
  bundleVersion: z.literal(POLICY_BUNDLE_VERSION),
  tenantId: z.string().min(1),
  revision: z.number().int().min(0),
  issuedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  cedarRules: z.array(z.unknown()),
  mcpToolLocks: z.record(z.string(), z.string()),
  bundleSha256: z.string().regex(SHA256_HEX),
});
export type PolicyBundle = z.infer<typeof PolicyBundleSchema>;

export const SignedPolicyBundleSchema = z.object({
  bundle: PolicyBundleSchema,
  signatureAlg: z.literal('Ed25519'),
  keyId: z.string().min(1),
  publicKeyPem: z.string().min(1),
  signatureBase64Url: z.string().min(1),
});
export type SignedPolicyBundle = z.infer<typeof SignedPolicyBundleSchema>;

export interface PolicyBundleVerifyResult {
  ok: boolean;
  errors: string[];
}

/** Canonical content of the bundle with the self-referential hash field removed. */
function bundleContent(bundle: PolicyBundle): string {
  const { bundleSha256: _sha, ...content } = bundle;
  return canonicalJson(content);
}

/** Builds a bundle and fills in its canonical content hash. */
export function buildPolicyBundle(input: {
  tenantId: string;
  revision: number;
  issuedAt: string;
  expiresAt: string;
  cedarRules: unknown[];
  mcpToolLocks: Record<string, string>;
}): PolicyBundle {
  const content = { bundleVersion: POLICY_BUNDLE_VERSION, ...input };
  const bundleSha256 = sha256Hex(canonicalJson(content));
  return { ...content, bundleSha256 };
}

/** Ed25519 signature over the bundle's canonical JSON; `publicKeyPem`/`keyId` are derived from `signingKey`. */
export function signPolicyBundle(bundle: PolicyBundle, signingKey: string): SignedPolicyBundle {
  if (bundle.bundleSha256 !== sha256Hex(bundleContent(bundle))) throw new Error('bundleSha256 does not match bundle content');
  const privateKey = createPrivateKey(signingKey);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('policy bundle signing key must be Ed25519');
  const publicKeyPem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString();
  const signatureBase64Url = sign(null, Buffer.from(canonicalJson(bundle), 'utf8'), privateKey).toString('base64url');
  return { bundle, signatureAlg: 'Ed25519', keyId: sha256Hex(publicKeyPem), publicKeyPem, signatureBase64Url };
}

/**
 * Fail-closed verification: schema, `bundleSha256` against canonical content, then the Ed25519
 * signature. With `expectedPublicKeyPem`, the embedded key must match it and the signature is
 * checked against that key; otherwise the embedded `publicKeyPem` is used.
 */
export function verifySignedPolicyBundle(signed: unknown, expectedPublicKeyPem?: string): PolicyBundleVerifyResult {
  const parsed = SignedPolicyBundleSchema.safeParse(signed);
  if (!parsed.success) return { ok: false, errors: parsed.error.issues.map((i) => `${i.path.join('.') || 'bundle'}: ${i.message}`) };
  const s = parsed.data;
  const errors: string[] = [];
  if (s.bundle.bundleSha256 !== sha256Hex(bundleContent(s.bundle))) errors.push('bundleSha256 does not match bundle content');
  const keyPem = expectedPublicKeyPem ?? s.publicKeyPem;
  if (expectedPublicKeyPem !== undefined && s.publicKeyPem !== expectedPublicKeyPem) errors.push('publicKeyPem does not match the expected key');
  try {
    const key = createPublicKey(keyPem);
    const sigBytes = Buffer.from(s.signatureBase64Url, 'base64url');
    if (key.asymmetricKeyType !== 'ed25519') errors.push('public key is not Ed25519');
    else if (sigBytes.length !== 64 || sigBytes.toString('base64url') !== s.signatureBase64Url) errors.push('signature is not canonical 64-byte base64url');
    else if (!verify(null, Buffer.from(canonicalJson(s.bundle), 'utf8'), key, sigBytes)) errors.push('signature verification failed');
  } catch {
    errors.push('invalid public key');
  }
  return { ok: errors.length === 0, errors };
}
