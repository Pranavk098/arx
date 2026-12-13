import { describe, expect, it } from 'vitest';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { generateSigningKeyPair, verifyDsseEnvelope, type SigningAlgorithm } from '@arx-sec/attest';
import {
  signDsseWithAdapter,
  submitToRekor,
  verifyOidcIdentityClaims,
  verifyRekorInclusionProof,
  type ExternalSignerAdapter,
  type ExternalSignerAlgorithm,
  type FetchLike,
} from '../src/index.js';

const PAYLOAD_TYPE = 'application/vnd.in-toto+json';

/** Mock customer-KMS / HSM signer backed by a real node:crypto key. */
function pemAdapter(algorithm: ExternalSignerAlgorithm, privateKeyPem: string, publicKeyPem: string): ExternalSignerAdapter {
  const key = createPrivateKey(privateKeyPem);
  const pub = createPublicKey(publicKeyPem);
  const keyId = createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex');
  return {
    keyId,
    algorithm,
    signingMode: 'customer-ca',
    async sign(paeBytes: Uint8Array) {
      return algorithm === 'ed25519' ? sign(null, paeBytes, key) : sign('sha256', paeBytes, key);
    },
    async publicKeyPem() {
      return publicKeyPem;
    },
  };
}

describe.each<SigningAlgorithm>(['ed25519', 'ecdsa-p256'])('signDsseWithAdapter (%s)', (algorithm) => {
  it('produces a standard PAE DSSE v1 envelope that verifyDsseEnvelope accepts', async () => {
    const keys = generateSigningKeyPair(algorithm);
    const adapter = pemAdapter(algorithm, keys.privateKeyPem, keys.publicKeyPem);
    const payload = Buffer.from('{"_type":"https://in-toto.io/Statement/v1","subject":[]}\n', 'utf8');

    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, payload, adapter);
    expect(envelope.payloadType).toBe(PAYLOAD_TYPE);
    expect(envelope.signatures[0]!.keyid).toBe(adapter.keyId);

    const result = verifyDsseEnvelope(envelope, keys.publicKeyPem);
    expect(result.ok, result.error).toBe(true);
    expect(result.algorithm).toBe(algorithm);
    expect(result.payload!.toString('utf8')).toBe(payload.toString('utf8'));
  });

  it('rejects when the envelope is verified against a different key', async () => {
    const keys = generateSigningKeyPair(algorithm);
    const adapter = pemAdapter(algorithm, keys.privateKeyPem, keys.publicKeyPem);
    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, Buffer.from('x'), adapter);
    expect(verifyDsseEnvelope(envelope, generateSigningKeyPair(algorithm).publicKeyPem).ok).toBe(false);
  });
});

describe('signDsseWithAdapter (keyless OIDC)', () => {
  it('signs and verifies with a keyless-oidc adapter mode', async () => {
    const keys = generateSigningKeyPair('ed25519');
    const adapter: ExternalSignerAdapter = { ...pemAdapter('ed25519', keys.privateKeyPem, keys.publicKeyPem), signingMode: 'keyless-oidc' };
    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, Buffer.from('keyless'), adapter);
    expect(verifyDsseEnvelope(envelope, keys.publicKeyPem).ok).toBe(true);
  });
});

// --- RFC 6962 Merkle inclusion-proof verification ---------------------------

function h(...parts: Uint8Array[]): string {
  return createHash('sha256').update(Buffer.concat(parts)).digest('hex');
}
function leaf(data: Uint8Array): string {
  return h(Buffer.from([0x00]), data);
}
function node(left: string, right: string): string {
  return h(Buffer.from([0x01]), Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}
function flipHex(value: string): string {
  const last = value[value.length - 1]!;
  const flipped = (parseInt(last, 16) ^ 1).toString(16);
  return value.slice(0, -1) + flipped;
}

describe('verifyRekorInclusionProof (RFC 6962)', () => {
  const leaves = [0, 1, 2, 3].map((i) => leaf(Buffer.from(`leaf-${i}`)));
  const h01 = node(leaves[0]!, leaves[1]!);
  const h23 = node(leaves[2]!, leaves[3]!);
  const root = node(h01, h23);

  const proofs: [number, string[]][] = [
    [0, [leaves[1]!, h23]],
    [1, [leaves[0]!, h23]],
    [2, [leaves[3]!, h01]],
    [3, [leaves[2]!, h01]],
  ];

  it.each(proofs)('verifies a 4-leaf tree inclusion proof for leaf %i', (logIndex, hashes) => {
    const r = verifyRekorInclusionProof(leaves[logIndex]!, { treeSize: 4, logIndex, hashes, rootHash: root });
    expect(r.ok, r.error).toBe(true);
  });

  it('rejects a 1-bit tampered leaf, sibling, and root', () => {
    const good = { treeSize: 4, logIndex: 0, hashes: [leaves[1]!, h23], rootHash: root };
    expect(verifyRekorInclusionProof(leaves[0]!, good).ok).toBe(true);

    const tamperedLeaf = verifyRekorInclusionProof(flipHex(leaves[0]!), good);
    expect(tamperedLeaf.ok).toBe(false);

    const tamperedSibling = verifyRekorInclusionProof(leaves[0]!, { ...good, hashes: [flipHex(leaves[1]!), h23] });
    expect(tamperedSibling.ok).toBe(false);

    const tamperedRoot = verifyRekorInclusionProof(leaves[0]!, { ...good, rootHash: flipHex(root) });
    expect(tamperedRoot.ok).toBe(false);
  });

  it('verifies an unbalanced 3-leaf tree (rightmost leaf)', () => {
    const l = [0, 1, 2].map((i) => leaf(Buffer.from(`three-${i}`)));
    const h01 = node(l[0]!, l[1]!);
    const root3 = node(h01, l[2]!);
    const r = verifyRekorInclusionProof(l[2]!, { treeSize: 3, logIndex: 2, hashes: [h01], rootHash: root3 });
    expect(r.ok, r.error).toBe(true);
  });

  it('rejects malformed inputs', () => {
    expect(verifyRekorInclusionProof('zz', { treeSize: 4, logIndex: 0, hashes: [], rootHash: root }).ok).toBe(false);
    expect(verifyRekorInclusionProof(leaves[0]!, { treeSize: 4, logIndex: 4, hashes: [], rootHash: root }).ok).toBe(false);
    expect(verifyRekorInclusionProof(leaves[0]!, { treeSize: 4, logIndex: 0, hashes: [], rootHash: root }).ok).toBe(false);
  });
});

describe('verifyOidcIdentityClaims', () => {
  const expected = { issuer: 'https://token.actions.githubusercontent.com', subjectPattern: '^repo:acme/arx:ref:refs/heads/main$' };

  it('accepts a matching GitHub Actions workload identity', () => {
    const r = verifyOidcIdentityClaims(
      { iss: 'https://token.actions.githubusercontent.com', sub: 'repo:acme/arx:ref:refs/heads/main' },
      expected,
    );
    expect(r.ok, r.error).toBe(true);
  });

  it('rejects a wrong issuer or subject', () => {
    const wrongIss = verifyOidcIdentityClaims(
      { iss: 'https://evil.example.com', sub: 'repo:acme/arx:ref:refs/heads/main' },
      expected,
    );
    expect(wrongIss.ok).toBe(false);

    const wrongSub = verifyOidcIdentityClaims(
      { iss: 'https://token.actions.githubusercontent.com', sub: 'repo:acme/arx:ref:refs/heads/evil' },
      expected,
    );
    expect(wrongSub.ok).toBe(false);
  });

  it('rejects missing claims', () => {
    expect(verifyOidcIdentityClaims({}, expected).ok).toBe(false);
    expect(verifyOidcIdentityClaims({ iss: 'https://token.actions.githubusercontent.com' }, expected).ok).toBe(false);
  });
});

describe('submitToRekor', () => {
  it('POSTs a hashedrekord entry to the Rekor log entries API', async () => {
    const keys = generateSigningKeyPair('ed25519');
    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, Buffer.from('data'), pemAdapter('ed25519', keys.privateKeyPem, keys.publicKeyPem));

    let capturedUrl = '';
    let capturedBody: Record<string, unknown> = {};
    const fetchImpl: FetchLike = async (url, init) => {
      capturedUrl = url;
      capturedBody = JSON.parse((init?.body as string) ?? '{}') as Record<string, unknown>;
      return {
        ok: true,
        status: 201,
        headers: { get: () => null },
        json: async () => ({ deadbeef: { uuid: 'deadbeef', integratedTime: 1700000000, logIndex: 42 } }),
        text: async () => '',
      };
    };

    const res = await submitToRekor(envelope, keys.publicKeyPem, { rekorUrl: 'https://rekor.example.com', fetchImpl });
    expect(capturedUrl).toBe('https://rekor.example.com/api/v1/log/entries');
    expect(capturedBody.kind).toBe('hashedrekord');
    expect((capturedBody.spec as Record<string, unknown>).signature).toBeTruthy();
    expect(res.uuid).toBe('deadbeef');
    expect(res.logIndex).toBe(42);
  });
});
