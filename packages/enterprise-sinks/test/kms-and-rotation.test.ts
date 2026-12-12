import { describe, expect, it } from 'vitest';
import { createHash, createHmac, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import {
  dssePreAuthEncoding,
  generateSigningKeyPair,
  signDsseEnvelope,
  verifyDsseEnvelope,
  type SigningKeyPair,
} from '@arx-sec/attest';
import {
  AwsKmsSignerAdapter,
  GcpKmsSignerAdapter,
  VaultTransitSignerAdapter,
  createTrustBundle,
  revokeTrustBundleKey,
  rotateTrustBundleKey,
  verifyDsseWithTrustBundle,
  signDsseWithAdapter,
  rekorLeafHash,
  rekorNodeHash,
  type FetchLike,
  type FetchLikeInit,
  type TrustedSigningKey,
} from '../src/index.js';

const PAYLOAD_TYPE = 'application/vnd.in-toto+json';
const PAYLOAD = Buffer.from('{"_type":"https://in-toto.io/Statement/v1","subject":[]}\n', 'utf8');
const PAE = dssePreAuthEncoding(PAYLOAD_TYPE, PAYLOAD);

interface CapturedCall {
  url: string;
  init?: FetchLikeInit;
}

function okJson(body: unknown) {
  return {
    ok: true,
    status: 200,
    headers: { get: () => null },
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

function spkiDer(publicKeyPem: string): Buffer {
  return createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' }) as Buffer;
}

/** A real KMS signs the message whose SHA-256 digest was sent; node:crypto cannot sign a raw digest, so the mock checks the digest and signs the known PAE. */
function kmsSign(privateKeyPem: string, pae: Buffer, sentDigest: Buffer): Buffer {
  if (!sentDigest.equals(createHash('sha256').update(pae).digest())) {
    throw new Error('mock KMS: digest does not match the expected PAE bytes');
  }
  return sign('sha256', pae, createPrivateKey(privateKeyPem));
}

// --- AWS KMS ----------------------------------------------------------------

const AWS_CREDS = {
  accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
  secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
};

function mockAwsKms(keys: SigningKeyPair, calls: CapturedCall[]): FetchLike {
  return async (url, init) => {
    calls.push({ url, init });
    const target = init?.headers?.['x-amz-target'];
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    if (target === 'TrentService.GetPublicKey') {
      return okJson({ PublicKey: spkiDer(keys.publicKeyPem).toString('base64') });
    }
    if (target === 'TrentService.Sign') {
      const digest = Buffer.from(body.Message as string, 'base64');
      return okJson({ Signature: kmsSign(keys.privateKeyPem, PAE, digest).toString('base64') });
    }
    throw new Error(`unexpected X-Amz-Target ${target}`);
  };
}

describe('AwsKmsSignerAdapter', () => {
  it('signs a real DSSE envelope via SigV4 TrentService.Sign and verifies offline', async () => {
    const keys = generateSigningKeyPair('ecdsa-p256');
    const calls: CapturedCall[] = [];
    const adapter = new AwsKmsSignerAdapter({
      region: 'us-east-1',
      keyId: 'arn:aws:kms:us-east-1:123456789012:key/abcd-1234',
      ...AWS_CREDS,
      sessionToken: 'test-session-token',
      fetchImpl: mockAwsKms(keys, calls),
      now: () => new Date('2026-06-01T12:34:56Z'),
    });

    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, PAYLOAD, adapter);
    expect(envelope.signatures[0]!.keyid).toBe(adapter.keyId);
    expect(calls).toHaveLength(1);
    const { url, init } = calls[0]!;
    expect(url).toBe('https://kms.us-east-1.amazonaws.com/');
    expect(init?.method).toBe('POST');

    const headers = init?.headers ?? {};
    expect(headers['x-amz-target']).toBe('TrentService.Sign');
    expect(headers['content-type']).toBe('application/x-amz-json-1.1');
    expect(headers['x-amz-date']).toBe('20260601T123456Z');
    expect(headers['x-amz-security-token']).toBe('test-session-token');
    expect(headers.Authorization).toMatch(
      /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20260601\/us-east-1\/kms\/aws4_request, SignedHeaders=[a-z0-9;-]+, Signature=[0-9a-f]{64}$/,
    );

    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    expect(body.KeyId).toBe('arn:aws:kms:us-east-1:123456789012:key/abcd-1234');
    expect(body.MessageType).toBe('DIGEST');
    expect(body.SigningAlgorithm).toBe('ECDSA_SHA_256');
    expect(body.Message).toBe(createHash('sha256').update(dssePreAuthEncoding(PAYLOAD_TYPE, PAYLOAD)).digest('base64'));

    // Independently recompute the SigV4 signature from the captured request.
    const signedHeaders = /SignedHeaders=([^,]+)/.exec(headers.Authorization!)![1]!;
    const canonicalHeaders = signedHeaders
      .split(';')
      .map((n) => `${n}:${headers[n]!.trim().replace(/\s+/g, ' ')}\n`)
      .join('');
    const payloadHash = createHash('sha256').update(String(init?.body)).digest('hex');
    const canonicalRequest = ['POST', '/', '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
    const stringToSign = [
      'AWS4-HMAC-SHA256',
      '20260601T123456Z',
      '20260601/us-east-1/kms/aws4_request',
      createHash('sha256').update(canonicalRequest).digest('hex'),
    ].join('\n');
    const hmac = (k: string | Buffer, d: string) => createHmac('sha256', k).update(d).digest();
    const kSigning = hmac(hmac(hmac(hmac(`AWS4${AWS_CREDS.secretAccessKey}`, '20260601'), 'us-east-1'), 'kms'), 'aws4_request');
    const expectedSig = createHmac('sha256', kSigning).update(stringToSign).digest('hex');
    expect(headers.Authorization).toContain(`Signature=${expectedSig}`);

    // GetPublicKey returns SPKI DER converted to PEM, memoized across calls.
    const pem = await adapter.publicKeyPem();
    expect(pem.startsWith('-----BEGIN PUBLIC KEY-----\n')).toBe(true);
    expect(pem.endsWith('-----END PUBLIC KEY-----\n')).toBe(true);
    expect(spkiDer(pem).equals(spkiDer(keys.publicKeyPem))).toBe(true);
    await adapter.publicKeyPem();
    expect(calls.filter((c) => c.init?.headers?.['x-amz-target'] === 'TrentService.GetPublicKey')).toHaveLength(1);

    const result = verifyDsseEnvelope(envelope, pem);
    expect(result.ok, result.error).toBe(true);
    expect(result.algorithm).toBe('ecdsa-p256');
    expect(result.payload!.toString('utf8')).toBe(PAYLOAD.toString('utf8'));
  });

  it('propagates KMS HTTP errors', async () => {
    const adapter = new AwsKmsSignerAdapter({
      region: 'eu-west-1',
      keyId: 'k',
      ...AWS_CREDS,
      fetchImpl: async () => ({ ok: false, status: 400, headers: { get: () => null }, json: async () => ({}), text: async () => '' }),
    });
    await expect(adapter.sign(Buffer.from('x'))).rejects.toThrow(/HTTP 400/);
  });
});

// --- GCP Cloud KMS ----------------------------------------------------------

const GCP_NAME = 'projects/acme/locations/global/keyRings/ring/cryptoKeys/signing/cryptoKeyVersions/1';

function mockGcpKms(keys: SigningKeyPair, calls: CapturedCall[]): FetchLike {
  return async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith(':asymmetricSign')) {
      const body = JSON.parse(String(init?.body)) as { digest: { sha256: string } };
      const digest = Buffer.from(body.digest.sha256, 'base64');
      return okJson({ signature: kmsSign(keys.privateKeyPem, PAE, digest).toString('base64') });
    }
    if (url.endsWith('/publicKey')) return okJson({ pem: keys.publicKeyPem });
    throw new Error(`unexpected url ${url}`);
  };
}

describe('GcpKmsSignerAdapter', () => {
  it('signs a real ECDSA P-256 DSSE envelope over REST v1 and verifies offline', async () => {
    const keys = generateSigningKeyPair('ecdsa-p256');
    const calls: CapturedCall[] = [];
    const adapter = new GcpKmsSignerAdapter({
      keyVersionName: GCP_NAME,
      accessToken: 'gcp-test-token',
      fetchImpl: mockGcpKms(keys, calls),
    });

    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, PAYLOAD, adapter);
    expect(calls).toHaveLength(1);
    const { url, init } = calls[0]!;
    expect(url).toBe(`https://cloudkms.googleapis.com/v1/${GCP_NAME}:asymmetricSign`);
    expect(init?.method).toBe('POST');
    expect(init?.headers?.Authorization).toBe('Bearer gcp-test-token');
    const body = JSON.parse(String(init?.body)) as { digest: { sha256: string } };
    expect(body.digest.sha256).toBe(createHash('sha256').update(dssePreAuthEncoding(PAYLOAD_TYPE, PAYLOAD)).digest('base64'));

    const pem = await adapter.publicKeyPem();
    expect(pem).toBe(keys.publicKeyPem);
    await adapter.publicKeyPem();
    expect(calls.filter((c) => c.url.endsWith('/publicKey'))).toHaveLength(1);
    expect(calls[1]!.url).toBe(`https://cloudkms.googleapis.com/v1/${GCP_NAME}/publicKey`);
    expect(calls[1]!.init?.method).toBe('GET');

    const result = verifyDsseEnvelope(envelope, pem);
    expect(result.ok, result.error).toBe(true);
    expect(result.algorithm).toBe('ecdsa-p256');
  });

  it('supports an async accessToken provider', async () => {
    const keys = generateSigningKeyPair('ecdsa-p256');
    const calls: CapturedCall[] = [];
    const adapter = new GcpKmsSignerAdapter({
      keyVersionName: GCP_NAME,
      accessToken: async () => 'refreshed-token',
      fetchImpl: mockGcpKms(keys, calls),
    });
    await signDsseWithAdapter(PAYLOAD_TYPE, PAYLOAD, adapter);
    expect(calls[0]!.init?.headers?.Authorization).toBe('Bearer refreshed-token');
  });

  it.each([
    'projects/acme/locations/../keyRings/r/cryptoKeys/k/cryptoKeyVersions/1',
    'projects/acme/locations/global/keyRings/../../cryptoKeys/k/cryptoKeyVersions/1',
    'projects/acme/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1/../../evil',
    'projects/acme/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1?x=1',
    'projects/acme/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/0',
    'projects/acme/locations/global/keyRings/r/cryptoKeys/k',
    'projects/acme/locations/global/keyRings/r/cryptoKeys/k%2Fevil/cryptoKeyVersions/1',
  ])('rejects path-injection keyVersionName %s', (keyVersionName) => {
    expect(() => new GcpKmsSignerAdapter({ keyVersionName, accessToken: 't' })).toThrow(/keyVersionName/);
  });
});

// --- Vault Transit ----------------------------------------------------------

function mockVaultTransit(
  keys: { ed: SigningKeyPair; ec: SigningKeyPair; ecOld: SigningKeyPair },
  calls: CapturedCall[],
): FetchLike {
  const edRaw = spkiDer(keys.ed.publicKeyPem).subarray(-32).toString('base64');
  return async (url, init) => {
    calls.push({ url, init });
    if (url.includes('/sign/')) {
      const body = JSON.parse(String(init?.body)) as { input: string; hash_algorithm?: string; marshaling_algorithm?: string };
      const input = Buffer.from(body.input, 'base64');
      const isEcdsa = body.hash_algorithm === 'sha2-256';
      const sig = isEcdsa
        ? sign('sha256', input, createPrivateKey(keys.ec.privateKeyPem))
        : sign(null, input, createPrivateKey(keys.ed.privateKeyPem));
      return okJson({ data: { signature: `vault:v1:${sig.toString('base64')}` } });
    }
    if (url.endsWith('/keys/ed-key')) {
      return okJson({ data: { keys: { '1': { public_key: edRaw } } } });
    }
    if (url.endsWith('/keys/ec-key')) {
      return okJson({
        data: { keys: { '1': { public_key: keys.ecOld.publicKeyPem }, '2': { public_key: keys.ec.publicKeyPem } } },
      });
    }
    throw new Error(`unexpected url ${url}`);
  };
}

describe('VaultTransitSignerAdapter', () => {
  const keys = {
    ed: generateSigningKeyPair('ed25519'),
    ec: generateSigningKeyPair('ecdsa-p256'),
    ecOld: generateSigningKeyPair('ecdsa-p256'),
  };

  it('signs an Ed25519 DSSE envelope, strips vault:v1:, and converts the raw public key to SPKI PEM', async () => {
    const calls: CapturedCall[] = [];
    const adapter = new VaultTransitSignerAdapter({
      vaultAddr: 'https://vault.example.com/',
      token: 'vault-test-token',
      keyName: 'ed-key',
      algorithm: 'ed25519',
      fetchImpl: mockVaultTransit(keys, calls),
    });

    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, PAYLOAD, adapter);
    expect(calls).toHaveLength(1);
    const { url, init } = calls[0]!;
    expect(url).toBe('https://vault.example.com/v1/transit/sign/ed-key');
    expect(init?.method).toBe('POST');
    expect(init?.headers?.['X-Vault-Token']).toBe('vault-test-token');
    expect(init?.headers?.['X-Vault-Namespace']).toBeUndefined();
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    expect(body.input).toBe(dssePreAuthEncoding(PAYLOAD_TYPE, PAYLOAD).toString('base64'));
    expect(body.hash_algorithm).toBeUndefined();

    const pem = await adapter.publicKeyPem();
    expect(pem.startsWith('-----BEGIN PUBLIC KEY-----')).toBe(true);
    expect(spkiDer(pem).equals(spkiDer(keys.ed.publicKeyPem))).toBe(true);

    const result = verifyDsseEnvelope(envelope, pem);
    expect(result.ok, result.error).toBe(true);
    expect(result.algorithm).toBe('ed25519');
  });

  it('signs an ECDSA P-256 DSSE envelope with sha2-256/asn1, custom mount, namespace, and keyVersion', async () => {
    const calls: CapturedCall[] = [];
    const adapter = new VaultTransitSignerAdapter({
      vaultAddr: 'https://vault.example.com',
      token: 'vault-test-token',
      keyName: 'ec-key',
      mount: 'transit-prod',
      namespace: 'team-a',
      algorithm: 'ecdsa-p256',
      keyVersion: 2,
      fetchImpl: mockVaultTransit(keys, calls),
    });

    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, PAYLOAD, adapter);
    const { url, init } = calls[0]!;
    expect(url).toBe('https://vault.example.com/v1/transit-prod/sign/ec-key/2');
    expect(init?.headers?.['X-Vault-Token']).toBe('vault-test-token');
    expect(init?.headers?.['X-Vault-Namespace']).toBe('team-a');
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    expect(body.input).toBe(dssePreAuthEncoding(PAYLOAD_TYPE, PAYLOAD).toString('base64'));
    expect(body.hash_algorithm).toBe('sha2-256');
    expect(body.marshaling_algorithm).toBe('asn1');

    // Latest version (2) is selected by default for the public key.
    const pem = await adapter.publicKeyPem();
    expect(pem).toBe(keys.ec.publicKeyPem);
    const result = verifyDsseEnvelope(envelope, pem);
    expect(result.ok, result.error).toBe(true);
    expect(result.algorithm).toBe('ecdsa-p256');
  });

  it('selects the requested keyVersion public key', async () => {
    const calls: CapturedCall[] = [];
    const adapter = new VaultTransitSignerAdapter({
      vaultAddr: 'https://vault.example.com',
      token: 't',
      keyName: 'ec-key',
      algorithm: 'ecdsa-p256',
      keyVersion: 1,
      fetchImpl: mockVaultTransit(keys, calls),
    });
    expect(await adapter.publicKeyPem()).toBe(keys.ecOld.publicKeyPem);
  });

  it.each(['../evil', 'a/b', '..', 'key?x'])('rejects unsafe keyName %s', (keyName) => {
    expect(() => new VaultTransitSignerAdapter({ vaultAddr: 'https://v', token: 't', keyName })).toThrow(/keyName/);
  });

  it.each(['../evil', 'a/b', '..'])('rejects unsafe mount %s', (mount) => {
    expect(() => new VaultTransitSignerAdapter({ vaultAddr: 'https://v', token: 't', keyName: 'k', mount })).toThrow(/mount/);
  });
});

// --- Trust-bundle rotation, revocation, and timestamped verification --------

function trustedKey(keyId: string, kp: SigningKeyPair, validFrom: string): TrustedSigningKey {
  return { keyId, publicKeyPem: kp.publicKeyPem, algorithm: kp.algorithm, validFrom };
}

describe('TrustBundle rotation & revocation', () => {
  const v1 = generateSigningKeyPair('ecdsa-p256');
  const v2 = generateSigningKeyPair('ed25519');
  const env2026 = signDsseEnvelope(PAYLOAD_TYPE, PAYLOAD, { privateKeyPem: v1.privateKeyPem, keyId: 'key-v1' });
  const envV2 = signDsseEnvelope(PAYLOAD_TYPE, PAYLOAD, { privateKeyPem: v2.privateKeyPem, keyId: 'key-v2' });

  const bundle0 = createTrustBundle('acme', [trustedKey('key-v1', v1, '2026-01-01T00:00:00Z')]);
  const rotated = rotateTrustBundleKey(bundle0, trustedKey('key-v2', v2, '2027-01-01T00:00:00Z'), {
    retirePreviousKeyId: 'key-v1',
    retiredAt: new Date('2027-01-01T00:00:00Z'),
  });

  it('a 2026 signature under key-v1 still verifies after rotation retires key-v1 in 2027', () => {
    const r = verifyDsseWithTrustBundle(env2026, rotated, { signedAt: new Date('2026-06-15T00:00:00Z') });
    expect(r.ok, r.errors.join('; ')).toBe(true);
    expect(r.keyId).toBe('key-v1');
    expect(r.errors).toEqual([]);
    // Retirement keeps the old key in the bundle with validUntil set.
    expect(rotated.keys.map((k) => k.keyId)).toEqual(['key-v1', 'key-v2']);
    expect(rotated.keys[0]!.validUntil).toBe(new Date('2027-01-01T00:00:00Z').toISOString());
    // The input bundle is not mutated.
    expect(bundle0.keys[0]!.validUntil).toBeUndefined();
    expect(bundle0.keys).toHaveLength(1);
  });

  it('a 2028 signature under retired key-v1 is rejected, but key-v2 verifies', () => {
    const r = verifyDsseWithTrustBundle(env2026, rotated, { signedAt: new Date('2028-06-15T00:00:00Z') });
    expect(r.ok).toBe(false);
    expect(r.errors.join('; ')).toMatch(/retired/);

    const r2 = verifyDsseWithTrustBundle(envV2, rotated, { signedAt: new Date('2028-06-15T00:00:00Z') });
    expect(r2.ok, r2.errors.join('; ')).toBe(true);
    expect(r2.keyId).toBe('key-v2');
  });

  it('retroactive revocation at 2026-01-01 rejects the 2026 signature', () => {
    const revoked = revokeTrustBundleKey(rotated, 'key-v1', 'key compromised', new Date('2026-01-01T00:00:00Z'));
    const r = verifyDsseWithTrustBundle(env2026, revoked, { signedAt: new Date('2026-06-15T00:00:00Z') });
    expect(r.ok).toBe(false);
    expect(r.errors.join('; ')).toMatch(/revoked at 2026-01-01.*key compromised/);
    expect(revoked.keys[0]!.revocationReason).toBe('key compromised');
    // key-v2 is unaffected.
    expect(verifyDsseWithTrustBundle(envV2, revoked, { signedAt: new Date('2028-01-01T00:00:00Z') }).ok).toBe(true);
  });

  it('validity-window boundaries are inclusive; revocation boundary rejects at the instant', () => {
    const atValidFrom = verifyDsseWithTrustBundle(env2026, rotated, { signedAt: new Date('2026-01-01T00:00:00Z') });
    expect(atValidFrom.ok, atValidFrom.errors.join('; ')).toBe(true);
    const atValidUntil = verifyDsseWithTrustBundle(env2026, rotated, { signedAt: new Date('2027-01-01T00:00:00Z') });
    expect(atValidUntil.ok, atValidUntil.errors.join('; ')).toBe(true);
    const beforeValidFrom = verifyDsseWithTrustBundle(env2026, rotated, { signedAt: new Date('2025-12-31T23:59:59Z') });
    expect(beforeValidFrom.ok).toBe(false);

    const revoked = revokeTrustBundleKey(bundle0, 'key-v1', 'compromised', new Date('2026-06-15T00:00:00Z'));
    const atRevocation = verifyDsseWithTrustBundle(env2026, revoked, { signedAt: new Date('2026-06-15T00:00:00Z') });
    expect(atRevocation.ok).toBe(false);
  });

  it('fails closed on unknown keyids and tampered payloads', () => {
    const rogue = signDsseEnvelope(PAYLOAD_TYPE, PAYLOAD, { privateKeyPem: v1.privateKeyPem, keyId: 'rogue-key' });
    const r = verifyDsseWithTrustBundle(rogue, rotated, { signedAt: new Date('2026-06-15T00:00:00Z') });
    expect(r.ok).toBe(false);
    expect(r.errors.join('; ')).toMatch(/unknown keyid/);

    const tampered = { ...env2026, payload: Buffer.from('tampered payload').toString('base64') };
    const t = verifyDsseWithTrustBundle(tampered, rotated, { signedAt: new Date('2026-06-15T00:00:00Z') });
    expect(t.ok).toBe(false);
  });

  it('validates bundle creation, rotation, and revocation inputs', () => {
    const k = trustedKey('key-v1', v1, '2026-01-01T00:00:00Z');
    expect(() => createTrustBundle('acme', [k, k])).toThrow(/duplicate keyId/);
    expect(() => createTrustBundle('acme', [{ ...k, publicKeyPem: 'not a pem' }])).toThrow(/invalid or unsupported public key/);
    expect(() => createTrustBundle('acme', [{ ...k, validFrom: 'yesterday' }])).toThrow(/ISO-8601 UTC/);
    expect(() => createTrustBundle('acme', [{ ...k, algorithm: 'ed25519' }])).toThrow(/not the declared/);
    expect(() => createTrustBundle('', [k])).toThrow(/organization/);

    expect(() => rotateTrustBundleKey(bundle0, trustedKey('key-v1', v2, '2027-01-01T00:00:00Z'))).toThrow(/already exists/);
    expect(() => rotateTrustBundleKey(bundle0, trustedKey('key-v2', v2, '2027-01-01T00:00:00Z'), { retirePreviousKeyId: 'nope' })).toThrow(/unknown key/);
    expect(() => revokeTrustBundleKey(bundle0, 'nope', 'reason')).toThrow(/unknown key/);
    expect(() => revokeTrustBundleKey(bundle0, 'key-v1', '')).toThrow(/reason/);
  });
});

describe('verifyDsseWithTrustBundle + Rekor RFC 6962 proof', () => {
  const kp = generateSigningKeyPair('ed25519');
  const envelope = signDsseEnvelope(PAYLOAD_TYPE, PAYLOAD, { privateKeyPem: kp.privateKeyPem, keyId: 'key-v1' });
  const bundle = createTrustBundle('acme', [trustedKey('key-v1', kp, '2026-01-01T00:00:00Z')]);
  const signedAt = new Date('2026-06-15T00:00:00Z');

  // 4-leaf Merkle tree; leaf 0 is the hash of the DSSE envelope bytes.
  const leaf0 = rekorLeafHash(Buffer.from(JSON.stringify(envelope), 'utf8'));
  const leaves = [leaf0, ...[1, 2, 3].map((i) => rekorLeafHash(Buffer.from(`other-entry-${i}`)))];
  const h01 = rekorNodeHash(Buffer.from(leaves[0]!, 'hex'), Buffer.from(leaves[1]!, 'hex'));
  const h23 = rekorNodeHash(Buffer.from(leaves[2]!, 'hex'), Buffer.from(leaves[3]!, 'hex'));
  const root = rekorNodeHash(Buffer.from(h01, 'hex'), Buffer.from(h23, 'hex'));
  const proof = { treeSize: 4, logIndex: 0, hashes: [leaves[1]!, h23], rootHash: root };

  it('passes when both the DSSE signature and the inclusion proof are valid', () => {
    const r = verifyDsseWithTrustBundle(envelope, bundle, { signedAt, rekorProof: proof, rekorLeafHash: leaf0 });
    expect(r.ok, r.errors.join('; ')).toBe(true);
    expect(r.keyId).toBe('key-v1');
    expect(r.rekorVerified).toBe(true);
  });

  it('fails when the checkpoint root, a sibling hash, or the leaf hash is tampered', () => {
    const flip = (hex: string) => hex.slice(0, -1) + (parseInt(hex[hex.length - 1]!, 16) ^ 1).toString(16);

    const badRoot = verifyDsseWithTrustBundle(envelope, bundle, {
      signedAt,
      rekorProof: { ...proof, rootHash: flip(root) },
      rekorLeafHash: leaf0,
    });
    expect(badRoot.ok).toBe(false);
    expect(badRoot.rekorVerified).toBe(false);

    const badSibling = verifyDsseWithTrustBundle(envelope, bundle, {
      signedAt,
      rekorProof: { ...proof, hashes: [flip(leaves[1]!), h23] },
      rekorLeafHash: leaf0,
    });
    expect(badSibling.ok).toBe(false);
    expect(badSibling.rekorVerified).toBe(false);

    const badLeaf = verifyDsseWithTrustBundle(envelope, bundle, { signedAt, rekorProof: proof, rekorLeafHash: flip(leaf0) });
    expect(badLeaf.ok).toBe(false);
    expect(badLeaf.rekorVerified).toBe(false);
  });

  it('fails closed when only one of rekorProof/rekorLeafHash is supplied', () => {
    const r = verifyDsseWithTrustBundle(envelope, bundle, { signedAt, rekorProof: proof });
    expect(r.ok).toBe(false);
    expect(r.errors.join('; ')).toMatch(/together/);
  });
});
