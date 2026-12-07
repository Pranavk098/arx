import { describe, expect, it } from 'vitest';
import {
  dssePreAuthEncoding,
  generateSigningKeyPair,
  IN_TOTO_PAYLOAD_TYPE,
  signDsseEnvelope,
  verifyDsseEnvelope,
  type DsseEnvelope,
  type SigningAlgorithm,
} from '../src/index.js';

const PAYLOAD = '{"_type":"https://in-toto.io/Statement/v1","subject":[]}\n';

/** Flips one base64 character to a different valid one (changes exactly one decoded byte region). */
function flipB64(s: string, at = Math.floor(s.length / 2)): string {
  const c = s[at]!;
  return s.slice(0, at) + (c === 'A' ? 'B' : 'A') + s.slice(at + 1);
}

describe('DSSE v1 Pre-Authentication Encoding', () => {
  it('matches the spec byte layout with byte (not char) lengths', () => {
    expect(dssePreAuthEncoding('http://example.com/HelloWorld', 'hello world').toString('utf8')).toBe(
      'DSSEv1 29 http://example.com/HelloWorld 11 hello world',
    );
    const pae = dssePreAuthEncoding('t', 'é');
    expect(pae.equals(Buffer.concat([Buffer.from('DSSEv1 1 t 2 '), Buffer.from('é', 'utf8')]))).toBe(true);
    expect(dssePreAuthEncoding('', '').toString()).toBe('DSSEv1 0  0 ');
  });
});

describe.each<SigningAlgorithm>(['ed25519', 'ecdsa-p256'])('DSSE %s sign/verify (offline node:crypto)', (algorithm) => {
  const keys = generateSigningKeyPair(algorithm);
  const envelope = signDsseEnvelope(IN_TOTO_PAYLOAD_TYPE, PAYLOAD, { privateKeyPem: keys.privateKeyPem });

  it('generates PEM keys with a sha256 SPKI key id', () => {
    expect(keys.algorithm).toBe(algorithm);
    expect(keys.privateKeyPem).toContain('BEGIN PRIVATE KEY');
    expect(keys.publicKeyPem).toContain('BEGIN PUBLIC KEY');
    expect(keys.keyId).toMatch(/^[a-f0-9]{64}$/);
    expect(envelope.signatures[0]!.keyid).toBe(keys.keyId);
  });

  it('round-trips: signature verifies and payload decodes byte-for-byte', () => {
    const r = verifyDsseEnvelope(envelope, keys.publicKeyPem);
    expect(r.ok, r.error).toBe(true);
    expect(r.algorithm).toBe(algorithm);
    expect(r.keyId).toBe(keys.keyId);
    expect(r.payload!.toString('utf8')).toBe(PAYLOAD);
  });

  it('rejects a wrong public key (same and other algorithm)', () => {
    expect(verifyDsseEnvelope(envelope, generateSigningKeyPair(algorithm).publicKeyPem).ok).toBe(false);
    const other = algorithm === 'ed25519' ? 'ecdsa-p256' : 'ed25519';
    expect(verifyDsseEnvelope(envelope, generateSigningKeyPair(other).publicKeyPem).ok).toBe(false);
  });

  it('rejects a 1-byte payload tamper', () => {
    const bytes = Buffer.from(envelope.payload, 'base64');
    bytes[10] = bytes[10]! ^ 0x01;
    const tampered: DsseEnvelope = { ...envelope, payload: bytes.toString('base64') };
    expect(verifyDsseEnvelope(tampered, keys.publicKeyPem).ok).toBe(false);
  });

  it('rejects a 1-byte signature tamper and a payloadType swap', () => {
    const sig = Buffer.from(envelope.signatures[0]!.sig, 'base64');
    sig[sig.length - 5] = sig[sig.length - 5]! ^ 0x01;
    const tampered: DsseEnvelope = { ...envelope, signatures: [{ ...envelope.signatures[0]!, sig: sig.toString('base64') }] };
    expect(verifyDsseEnvelope(tampered, keys.publicKeyPem).ok).toBe(false);
    const flipped: DsseEnvelope = { ...envelope, signatures: [{ ...envelope.signatures[0]!, sig: flipB64(envelope.signatures[0]!.sig) }] };
    expect(verifyDsseEnvelope(flipped, keys.publicKeyPem).ok).toBe(false);
    expect(verifyDsseEnvelope({ ...envelope, payloadType: 'application/json' }, keys.publicKeyPem).ok).toBe(false);
  });

  it('accepts the private key PEM as verification input and rejects non-canonical base64', () => {
    expect(verifyDsseEnvelope(envelope, keys.privateKeyPem).ok).toBe(true);
    expect(verifyDsseEnvelope({ ...envelope, payload: `${envelope.payload}\n` }, keys.publicKeyPem).ok).toBe(false);
  });
});
