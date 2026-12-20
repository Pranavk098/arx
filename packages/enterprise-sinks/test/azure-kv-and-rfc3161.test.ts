import { describe, expect, it } from 'vitest';
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  X509Certificate,
  type JsonWebKey,
  type KeyObject,
} from 'node:crypto';
import {
  dssePreAuthEncoding,
  generateSigningKeyPair,
  signDsseEnvelope,
  verifyDsseEnvelope,
} from '@arx-sec/attest';
import {
  AzureKeyVaultSignerAdapter,
  validateAzureKeyVaultUrl,
  ieeeP1363ToDer,
  buildTimeStampReq,
  requestRfc3161Timestamp,
  verifyRfc3161Token,
  timestampDsseEnvelope,
  parseDer,
  signDsseWithAdapter,
  type FetchLike,
  type FetchLikeInit,
} from '../src/index.js';

const PAYLOAD_TYPE = 'application/vnd.in-toto+json';
const PAYLOAD = Buffer.from('{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"artifact.tgz"}]}\n', 'utf8');
const PAE = dssePreAuthEncoding(PAYLOAD_TYPE, PAYLOAD);

interface CapturedCall {
  url: string;
  init?: FetchLikeInit;
}

function okJson(body: unknown) {
  return {
    ok: true,
    status: 200,
    headers: { get: () => 'application/json' },
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

function okBinary(bytes: Buffer, includeArrayBuffer = true) {
  return {
    ok: true,
    status: 200,
    headers: { get: () => 'application/timestamp-reply' },
    json: async () => {
      throw new Error('binary response is not JSON');
    },
    text: async () => bytes.toString('latin1'),
    ...(includeArrayBuffer
      ? {
          arrayBuffer: async () =>
            bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer,
        }
      : {}),
  };
}

// ===========================================================================
// 1. Azure Key Vault Signer (E2.3b)
// ===========================================================================

describe('validateAzureKeyVaultUrl', () => {
  it('accepts standard Azure Key Vault HTTPS origins and normalizes trailing slash', () => {
    expect(validateAzureKeyVaultUrl('https://my-vault.vault.azure.net')).toBe('https://my-vault.vault.azure.net');
    expect(validateAzureKeyVaultUrl('https://my-vault.vault.azure.net/')).toBe('https://my-vault.vault.azure.net');
    expect(validateAzureKeyVaultUrl('https://ABC-123.VAULT.AZURE.NET/')).toBe('https://abc-123.vault.azure.net');
  });

  it.each([
    ['http://my-vault.vault.azure.net', /https:/],
    ['ftp://my-vault.vault.azure.net', /https:/],
    ['https://evil.com/vault.azure.net', /pathname|vault\.azure\.net/],
    ['https://my-vault.vault.azure.net.evil.com', /vault\.azure\.net/],
    ['https://my-vault.vault.azure.net@evil.com', /credentials/],
    ['https://user:pass@my-vault.vault.azure.net', /credentials/],
    ['https://my-vault.vault.azure.net?api-version=7.4', /query/],
    ['https://my-vault.vault.azure.net#frag', /fragment/],
    ['https://my-vault.vault.azure.net/keys/k/v', /pathname/],
    ['https://127.0.0.1', /IP literal/],
    ['https://[::1]', /IP literal/],
    ['https://my-vault.vault.azure.net:8443', /port/],
    ['https://ab.vault.azure.net', /vault\.azure\.net/],
    ['https://my-vault.vault.usgovcloudapi.net', /vault\.azure\.net/],
    ['', /non-empty/],
    [' https://my-vault.vault.azure.net', /whitespace/],
  ])('rejects invalid or SSRF-like URL %s', (rawUrl, pattern) => {
    expect(() => validateAzureKeyVaultUrl(rawUrl)).toThrow(pattern);
  });

  it('supports explicit dev overrides and explicit sovereign suffixes', () => {
    expect(
      validateAzureKeyVaultUrl('http://127.0.0.1:8443/', {
        allowCustomEndpoint: true,
        allowInsecureDevEndpoint: true,
      }),
    ).toBe('http://127.0.0.1:8443');

    expect(
      validateAzureKeyVaultUrl('https://gov-vault.vault.usgovcloudapi.net', {
        allowedSovereignSuffixes: ['vault.usgovcloudapi.net'],
      }),
    ).toBe('https://gov-vault.vault.usgovcloudapi.net');
  });

  it('accepts vault labels at the 3- and 24-character boundaries and with single hyphens', () => {
    const label24 = `a${'b'.repeat(22)}z`;
    expect(label24).toHaveLength(24);
    for (const label of ['a1b', 'my-vault-1', 'a-b', label24]) {
      expect(validateAzureKeyVaultUrl(`https://${label}.vault.azure.net`)).toBe(
        `https://${label}.vault.azure.net`,
      );
      expect(
        validateAzureKeyVaultUrl(`https://${label}.vault.usgovcloudapi.net`, {
          allowedSovereignSuffixes: ['vault.usgovcloudapi.net'],
        }),
      ).toBe(`https://${label}.vault.usgovcloudapi.net`);
    }
  });

  it.each([
    ['starts with digit', '1myvault'],
    ['single character', 'a'],
    ['two characters', 'ab'],
    ['consecutive hyphens', 'my--vault'],
    ['trailing hyphen', 'myvault-'],
    ['25 characters', `a${'b'.repeat(23)}z`],
  ])('rejects vault labels that %s for default and sovereign suffixes', (_desc, label) => {
    expect(() => validateAzureKeyVaultUrl(`https://${label}.vault.azure.net`)).toThrow(/does not match/);
    expect(() =>
      validateAzureKeyVaultUrl(`https://${label}.vault.usgovcloudapi.net`, {
        allowedSovereignSuffixes: ['vault.usgovcloudapi.net'],
      }),
    ).toThrow(/does not match/);
  });
});

describe('ieeeP1363ToDer', () => {
  it('adds canonical leading 0x00 when high bit >= 0x80 and strips leading zero padding', () => {
    // r starts with 0x80 (needs 0x00 prefix -> 33 bytes); s has 2 leading 0x00 bytes then 0x01 (stripped -> 30 bytes)
    const r = Buffer.alloc(32, 0x11);
    r[0] = 0x80;
    const s = Buffer.alloc(32, 0x22);
    s[0] = 0x00;
    s[1] = 0x00;
    s[2] = 0x01;
    const der = ieeeP1363ToDer(Buffer.concat([r, s]), 32);

    const parsed = parseDer(der);
    expect(parsed.tag).toBe(0x30);
    expect(parsed.children).toHaveLength(2);
    expect(parsed.children![0]!.tag).toBe(0x02);
    expect(parsed.children![0]!.content.length).toBe(33);
    expect(parsed.children![0]!.content[0]).toBe(0x00);
    expect(parsed.children![0]!.content[1]).toBe(0x80);
    expect(parsed.children![1]!.tag).toBe(0x02);
    expect(parsed.children![1]!.content.length).toBe(30);
    expect(parsed.children![1]!.content[0]).toBe(0x01);
  });

  it('encodes all-zero coordinate canonically as single 0x00 byte', () => {
    const raw = Buffer.alloc(64, 0x00);
    const der = ieeeP1363ToDer(raw, 32);
    expect(der.toString('hex')).toBe('3006020100020100');
  });

  it('rejects mismatched raw signature lengths', () => {
    expect(() => ieeeP1363ToDer(Buffer.alloc(63), 32)).toThrow(/expected 64/);
    expect(() => ieeeP1363ToDer(Buffer.alloc(65), 32)).toThrow(/expected 64/);
  });
});

function mockAzureKv(
  opts: {
    privateKey: KeyObject;
    publicJwk: JsonWebKey;
    expectedAlg: 'ES256' | 'ES384' | 'RS256';
    expectedHash: 'sha256' | 'sha384';
    ecdsaP1363: boolean;
    pae: Buffer;
  },
  calls: CapturedCall[],
): FetchLike {
  return async (url, init) => {
    calls.push({ url, init });
    if (init?.method === 'POST' && url.includes('/sign?')) {
      const body = JSON.parse(String(init.body)) as { alg: string; value: string };
      expect(body.alg).toBe(opts.expectedAlg);
      const sentDigest = Buffer.from(body.value, 'base64url');
      const expectedDigest = createHash(opts.expectedHash).update(opts.pae).digest();
      if (!sentDigest.equals(expectedDigest)) {
        throw new Error('mock AKV: digest does not match expected PAE');
      }
      const sig = opts.ecdsaP1363
        ? sign(opts.expectedHash, opts.pae, { key: opts.privateKey, dsaEncoding: 'ieee-p1363' })
        : sign(opts.expectedHash, opts.pae, opts.privateKey);
      return okJson({ kid: url.split('/sign?')[0], value: sig.toString('base64url') });
    }
    if (init?.method === 'GET') {
      return okJson({ key: { kid: url.split('?')[0], ...opts.publicJwk } });
    }
    throw new Error(`unexpected mock AKV call ${init?.method} ${url}`);
  };
}

describe('AzureKeyVaultSignerAdapter', () => {
  it('signs ES256 DSSE envelope (P1363 -> DER) and passes verifyDsseEnvelope offline', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicJwk = publicKey.export({ format: 'jwk' });
    const calls: CapturedCall[] = [];

    const adapter = new AzureKeyVaultSignerAdapter({
      vaultUrl: 'https://arx-prod.vault.azure.net/',
      keyName: 'release-signing-key',
      keyVersion: '4a7b2c9d8e1f40a2b3c4d5e6f708192a',
      accessToken: async () => 'entra-access-token',
      algorithm: 'ecdsa-p256',
      fetchImpl: mockAzureKv(
        { privateKey, publicJwk, expectedAlg: 'ES256', expectedHash: 'sha256', ecdsaP1363: true, pae: PAE },
        calls,
      ),
    });

    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, PAYLOAD, adapter);
    expect(envelope.signatures[0]!.keyid).toBe(
      'https://arx-prod.vault.azure.net/keys/release-signing-key/4a7b2c9d8e1f40a2b3c4d5e6f708192a',
    );
    expect(calls[0]!.url).toBe(
      'https://arx-prod.vault.azure.net/keys/release-signing-key/4a7b2c9d8e1f40a2b3c4d5e6f708192a/sign?api-version=7.4',
    );
    expect(calls[0]!.init?.headers?.Authorization).toBe('Bearer entra-access-token');

    const pem = await adapter.publicKeyPem();
    expect(pem).toContain('BEGIN PUBLIC KEY');
    // Memoized on second call
    await adapter.publicKeyPem();
    expect(calls.filter((c) => c.init?.method === 'GET')).toHaveLength(1);

    const verified = verifyDsseEnvelope(envelope, pem);
    expect(verified.ok, verified.error).toBe(true);
    expect(verified.algorithm).toBe('ecdsa-p256');
    expect(verified.payload!.equals(PAYLOAD)).toBe(true);
  });

  it('signs ES384 (P-384, 96-byte IEEE P1363 -> DER) and verifies with SHA-384', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const publicJwk = publicKey.export({ format: 'jwk' });
    const calls: CapturedCall[] = [];

    const adapter = new AzureKeyVaultSignerAdapter({
      vaultUrl: 'https://arx-p384.vault.azure.net',
      keyName: 'p384-key',
      keyVersion: 'v12345',
      accessToken: 'static-token',
      algorithm: 'ecdsa-p384',
      fetchImpl: mockAzureKv(
        { privateKey, publicJwk, expectedAlg: 'ES384', expectedHash: 'sha384', ecdsaP1363: true, pae: PAE },
        calls,
      ),
    });

    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, PAYLOAD, adapter);
    const pem = await adapter.publicKeyPem();
    const sigBytes = Buffer.from(envelope.signatures[0]!.sig, 'base64');
    expect(verify('sha384', PAE, createPublicKey(pem), sigBytes)).toBe(true);
  });

  it('signs RS256 (RSA PKCS#1 v1.5) and verifies with SHA-256', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicJwk = publicKey.export({ format: 'jwk' });
    const calls: CapturedCall[] = [];

    const adapter = new AzureKeyVaultSignerAdapter({
      vaultUrl: 'https://arx-rsa.vault.azure.net',
      keyName: 'rsa-key',
      keyVersion: 'abc123',
      accessToken: 'rsa-token',
      algorithm: 'rs256',
      fetchImpl: mockAzureKv(
        { privateKey, publicJwk, expectedAlg: 'RS256', expectedHash: 'sha256', ecdsaP1363: false, pae: PAE },
        calls,
      ),
    });

    const envelope = await signDsseWithAdapter(PAYLOAD_TYPE, PAYLOAD, adapter);
    const pem = await adapter.publicKeyPem();
    const sigBytes = Buffer.from(envelope.signatures[0]!.sig, 'base64');
    expect(verify('sha256', PAE, createPublicKey(pem), sigBytes)).toBe(true);
  });

  it('rejects invalid keyName and keyVersion in constructor', () => {
    expect(
      () =>
        new AzureKeyVaultSignerAdapter({
          vaultUrl: 'https://arx-prod.vault.azure.net',
          keyName: '../evil',
          keyVersion: 'abc123',
          accessToken: 't',
        }),
    ).toThrow(/keyName/);

    expect(
      () =>
        new AzureKeyVaultSignerAdapter({
          vaultUrl: 'https://arx-prod.vault.azure.net',
          keyName: 'good-key',
          keyVersion: 'bad-version/1',
          accessToken: 't',
        }),
    ).toThrow(/keyVersion/);
  });

  it('rejects mismatched JWK curve, bad signature length, and HTTP errors', async () => {
    const p384 = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const wrongCurveAdapter = new AzureKeyVaultSignerAdapter({
      vaultUrl: 'https://arx-prod.vault.azure.net',
      keyName: 'k',
      keyVersion: 'v1',
      accessToken: 't',
      algorithm: 'ecdsa-p256',
      fetchImpl: async () => okJson({ key: p384.publicKey.export({ format: 'jwk' }) }),
    });
    await expect(wrongCurveAdapter.publicKeyPem()).rejects.toThrow(/crv/);

    const badSigLenAdapter = new AzureKeyVaultSignerAdapter({
      vaultUrl: 'https://arx-prod.vault.azure.net',
      keyName: 'k',
      keyVersion: 'v1',
      accessToken: 't',
      algorithm: 'ecdsa-p256',
      fetchImpl: async () => okJson({ value: Buffer.alloc(16, 1).toString('base64url') }),
    });
    await expect(badSigLenAdapter.sign(PAE)).rejects.toThrow(/expected 64/);

    const httpErrorAdapter = new AzureKeyVaultSignerAdapter({
      vaultUrl: 'https://arx-prod.vault.azure.net',
      keyName: 'k',
      keyVersion: 'v1',
      accessToken: 't',
      fetchImpl: async () => ({
        ok: false,
        status: 403,
        headers: { get: () => null },
        json: async () => ({}),
        text: async () => '',
      }),
    });
    await expect(httpErrorAdapter.sign(PAE)).rejects.toThrow(/HTTP 403/);
  });
});

// ===========================================================================
// 2. Offline X.509 + CMS RFC 3161 Test Fixture Builder (pure Node 24)
// ===========================================================================

function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, body: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), Buffer.from(body)]);
}

function derSeq(items: readonly Uint8Array[]): Buffer {
  return derTlv(0x30, Buffer.concat(items.map((x) => Buffer.from(x))));
}

function derSet(items: readonly Uint8Array[]): Buffer {
  // DER SET OF orders elements lexicographically by encoded bytes.
  const sorted = [...items].map((x) => Buffer.from(x)).sort(Buffer.compare);
  return derTlv(0x31, Buffer.concat(sorted));
}

function derInt(value: bigint): Buffer {
  if (value === 0n) return Buffer.from([0x02, 0x01, 0x00]);
  let hex = value.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  const raw = Buffer.from(hex, 'hex');
  const body = (raw[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), raw]) : raw;
  return derTlv(0x02, body);
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map((p) => BigInt(p));
  const enc = (v: bigint): number[] => {
    if (v === 0n) return [0];
    const out: number[] = [];
    let cur = v;
    while (cur > 0n) {
      out.unshift(Number(cur & 0x7fn));
      cur >>= 7n;
    }
    for (let i = 0; i < out.length - 1; i++) out[i] = out[i]! | 0x80;
    return out;
  };
  const bytes = [...enc(parts[0]! * 40n + parts[1]!)];
  for (let i = 2; i < parts.length; i++) bytes.push(...enc(parts[i]!));
  return derTlv(0x06, Buffer.from(bytes));
}

function derBitString(bytes: Uint8Array): Buffer {
  return derTlv(0x03, Buffer.concat([Buffer.from([0x00]), Buffer.from(bytes)]));
}

function derGeneralizedTime(date: Date): Buffer {
  const pad = (n: number, w = 2) => String(n).padStart(w, '0');
  const s =
    `${pad(date.getUTCFullYear(), 4)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTlv(0x18, Buffer.from(s, 'ascii'));
}

function derDn(cn: string): Buffer {
  return derSeq([derSet([derSeq([derOid('2.5.4.3'), derTlv(0x0c, Buffer.from(cn, 'utf8'))])])]);
}

function derToCertPem(der: Buffer): string {
  const lines = der.toString('base64').match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
}

interface CertSpec {
  subjectCn: string;
  issuerCn: string;
  serial: bigint;
  notBefore: Date;
  notAfter: Date;
  subjectPublicKey: KeyObject;
  issuerPrivateKey: KeyObject;
  isCa: boolean;
  ekuOids?: readonly string[];
  /** extKeyUsage `critical` flag (RFC 3161 §2.3 requires TRUE). Defaults to true. */
  ekuCritical?: boolean;
  /** BasicConstraints pathLenConstraint (CA certs only). Omitted when undefined. */
  pathLen?: bigint;
}

function buildX509Cert(spec: CertSpec): { der: Buffer; pem: string; cert: X509Certificate; issuerDer: Buffer } {
  const isRsaIssuer = spec.issuerPrivateKey.asymmetricKeyType === 'rsa';
  const sigAlgId = isRsaIssuer
    ? derSeq([derOid('1.2.840.113549.1.1.11'), Buffer.from([0x05, 0x00])]) // sha256WithRSAEncryption
    : derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256

  const issuerDer = derDn(spec.issuerCn);
  const subjectDer = derDn(spec.subjectCn);
  const validity = derSeq([derGeneralizedTime(spec.notBefore), derGeneralizedTime(spec.notAfter)]);
  const spki = spec.subjectPublicKey.export({ type: 'spki', format: 'der' }) as Buffer;

  const extensions: Buffer[] = [];
  // BasicConstraints (2.5.29.19)
  const bcVal = spec.isCa
    ? derSeq([Buffer.from([0x01, 0x01, 0xff]), ...(spec.pathLen !== undefined ? [derInt(spec.pathLen)] : [])])
    : derSeq([]);
  extensions.push(derSeq([derOid('2.5.29.19'), Buffer.from([0x01, 0x01, 0xff]), derTlv(0x04, bcVal)]));
  // ExtendedKeyUsage (2.5.29.37)
  if (spec.ekuOids && spec.ekuOids.length > 0) {
    const ekuVal = derSeq(spec.ekuOids.map((o) => derOid(o)));
    // DER omits `critical` when FALSE (DEFAULT FALSE).
    const ekuCritical = spec.ekuCritical === false ? [] : [Buffer.from([0x01, 0x01, 0xff])];
    extensions.push(derSeq([derOid('2.5.29.37'), ...ekuCritical, derTlv(0x04, ekuVal)]));
  }

  const tbs = derSeq([
    derTlv(0xa0, derInt(2n)), // v3
    derInt(spec.serial),
    sigAlgId,
    issuerDer,
    validity,
    subjectDer,
    spki,
    derTlv(0xa3, derSeq(extensions)),
  ]);

  const sig = sign('sha256', tbs, spec.issuerPrivateKey);
  const der = derSeq([tbs, sigAlgId, derBitString(sig)]);
  const pem = derToCertPem(der);
  return { der, pem, cert: new X509Certificate(der), issuerDer };
}

interface BuildTokenOptions {
  messageImprint: Buffer;
  hashOid?: string;
  policyOid?: string;
  serial?: bigint;
  genTime: Date;
  nonce?: bigint;
  tsaKey: KeyObject;
  tsaCertDer: Buffer;
  tsaIssuerDer: Buffer;
  tsaSerial: bigint;
  includeSignedAttrs?: boolean;
  embedCerts?: readonly Buffer[];
  tamperTstInfo?: boolean;
  tamperSignedAttrs?: boolean;
  pkiStatus?: number;
  /**
   * RFC 5035/5816 signing-certificate attribute: 'v2' (ESSCertIDv2, default SHA-256, the default),
   * 'v2-sha384' (explicit AlgorithmIdentifier), 'v1' (ESSCertID, SHA-1), or 'none'.
   */
  essCert?: 'v2' | 'v2-sha384' | 'v1' | 'none';
  /** Certificate DER whose hash is placed in the ESSCertID(v2). Defaults to tsaCertDer. */
  essCertTargetDer?: Buffer;
  /** Include IssuerSerial in the ESSCertID(v2). Defaults to true. */
  essIssuerSerial?: boolean;
  /** Override IssuerSerial.serialNumber. Defaults to tsaSerial. */
  essIssuerSerialNumber?: bigint;
}

function buildSigningCertificateAttr(opts: BuildTokenOptions): Buffer | undefined {
  const mode = opts.essCert ?? 'v2';
  if (mode === 'none') return undefined;
  const target = opts.essCertTargetDer ?? opts.tsaCertDer;
  const issuerSerial =
    opts.essIssuerSerial === false
      ? []
      : [derSeq([derSeq([derTlv(0xa4, opts.tsaIssuerDer)]), derInt(opts.essIssuerSerialNumber ?? opts.tsaSerial)])];
  let attrOid: string;
  let essCertId: Buffer;
  if (mode === 'v1') {
    attrOid = '1.2.840.113549.1.9.16.2.12'; // id-aa-signingCertificate
    essCertId = derSeq([derTlv(0x04, createHash('sha1').update(target).digest()), ...issuerSerial]);
  } else if (mode === 'v2-sha384') {
    attrOid = '1.2.840.113549.1.9.16.2.47'; // id-aa-signingCertificateV2
    essCertId = derSeq([
      derSeq([derOid('2.16.840.1.101.3.4.2.2')]),
      derTlv(0x04, createHash('sha384').update(target).digest()),
      ...issuerSerial,
    ]);
  } else {
    attrOid = '1.2.840.113549.1.9.16.2.47';
    // hashAlgorithm DEFAULT id-sha256 is omitted in DER.
    essCertId = derSeq([derTlv(0x04, createHash('sha256').update(target).digest()), ...issuerSerial]);
  }
  // SigningCertificate(V2) ::= SEQUENCE { certs SEQUENCE OF ESSCertID(v2), policies OPTIONAL }
  return derSeq([derOid(attrOid), derSet([derSeq([derSeq([essCertId])])])]);
}

function buildCmsTimeStampToken(opts: BuildTokenOptions): Buffer {
  const hashOid = opts.hashOid ?? '2.16.840.1.101.3.4.2.1'; // sha256
  const hashAlgName =
    hashOid === '2.16.840.1.101.3.4.2.2' ? 'sha384' : hashOid === '2.16.840.1.101.3.4.2.3' ? 'sha512' : 'sha256';
  const digestAlgId = derSeq([derOid(hashOid), Buffer.from([0x05, 0x00])]);

  const tstFields: Buffer[] = [
    derInt(1n),
    derOid(opts.policyOid ?? '1.3.6.1.4.1.55555.1.1'),
    derSeq([digestAlgId, derTlv(0x04, opts.messageImprint)]),
    derInt(opts.serial ?? 0x123456n),
    derGeneralizedTime(opts.genTime),
  ];
  if (opts.nonce !== undefined) {
    tstFields.push(derInt(opts.nonce));
  }
  const tstInfoDer = derSeq(tstFields);

  const isRsa = opts.tsaKey.asymmetricKeyType === 'rsa';
  const sigAlgId = isRsa
    ? derSeq([derOid('1.2.840.113549.1.1.1'), Buffer.from([0x05, 0x00])]) // rsaEncryption
    : derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256

  let signedAttrsImplicit: Buffer | undefined;
  let signature: Buffer;

  if (opts.includeSignedAttrs !== false) {
    const tstDigest = createHash(hashAlgName).update(tstInfoDer).digest();
    const attrContentType = derSeq([derOid('1.2.840.113549.1.9.3'), derSet([derOid('1.2.840.113549.1.9.16.1.4')])]);
    const attrMessageDigest = derSeq([derOid('1.2.840.113549.1.9.4'), derSet([derTlv(0x04, tstDigest)])]);
    const attrSigningCert = buildSigningCertificateAttr(opts);
    const signedAttrsSet = derSet([attrContentType, attrMessageDigest, ...(attrSigningCert ? [attrSigningCert] : [])]);
    signature = sign(hashAlgName, signedAttrsSet, opts.tsaKey);

    const implicitBuf = Buffer.from(signedAttrsSet);
    implicitBuf[0] = 0xa0;
    if (opts.tamperSignedAttrs) {
      // Flip the last byte of signedAttrs (inside the last DER-sorted attribute) after signing.
      implicitBuf[implicitBuf.length - 1] = implicitBuf[implicitBuf.length - 1]! ^ 0x01;
    }
    signedAttrsImplicit = implicitBuf;
  } else {
    signature = sign(hashAlgName, tstInfoDer, opts.tsaKey);
  }

  const finalTstInfoDer = Buffer.from(tstInfoDer);
  if (opts.tamperTstInfo) {
    // Flip a byte in the serialNumber area without invalidating DER syntax.
    const idx = finalTstInfoDer.indexOf(Buffer.from([0x12, 0x34, 0x56]));
    if (idx >= 0) finalTstInfoDer[idx + 2] = 0x57;
  }

  const sid = derSeq([opts.tsaIssuerDer, derInt(opts.tsaSerial)]);
  const signerInfoFields: Buffer[] = [derInt(1n), sid, digestAlgId];
  if (signedAttrsImplicit) signerInfoFields.push(signedAttrsImplicit);
  signerInfoFields.push(sigAlgId, derTlv(0x04, signature));
  const signerInfo = derSeq(signerInfoFields);

  const encapContentInfo = derSeq([
    derOid('1.2.840.113549.1.9.16.1.4'),
    derTlv(0xa0, derTlv(0x04, finalTstInfoDer)),
  ]);

  const sdFields: Buffer[] = [derInt(3n), derSet([digestAlgId]), encapContentInfo];
  const certsToEmbed = opts.embedCerts ?? [opts.tsaCertDer];
  if (certsToEmbed.length > 0) {
    sdFields.push(derTlv(0xa0, Buffer.concat(certsToEmbed)));
  }
  sdFields.push(derSet([signerInfo]));

  const signedData = derSeq(sdFields);
  return derSeq([derOid('1.2.840.113549.1.7.2'), derTlv(0xa0, signedData)]);
}

function buildTimeStampResp(tokenDer: Buffer | null, status = 0, statusText?: string): Buffer {
  const statusFields: Buffer[] = [derInt(BigInt(status))];
  if (statusText) {
    statusFields.push(derSeq([derTlv(0x0c, Buffer.from(statusText, 'utf8'))]));
  }
  const statusInfo = derSeq(statusFields);
  return tokenDer ? derSeq([statusInfo, tokenDer]) : derSeq([statusInfo]);
}

// ===========================================================================
// 3. RFC 3161 Tests (E2.3c)
// ===========================================================================

describe('RFC 3161 Trusted Timestamping', () => {
  // Build deterministic offline PKI: Root CA (ECDSA P-256) -> TSA (ECDSA P-256 & RSA-2048).
  const caKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const tsaEcKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const tsaRsaKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rogueKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

  const ca = buildX509Cert({
    subjectCn: 'ARX Offline Test Root CA',
    issuerCn: 'ARX Offline Test Root CA',
    serial: 1n,
    notBefore: new Date('2025-01-01T00:00:00Z'),
    notAfter: new Date('2035-01-01T00:00:00Z'),
    subjectPublicKey: caKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    isCa: true,
  });

  const tsaEc = buildX509Cert({
    subjectCn: 'ARX Offline ECDSA TSA',
    issuerCn: 'ARX Offline Test Root CA',
    serial: 100n,
    notBefore: new Date('2026-01-01T00:00:00Z'),
    notAfter: new Date('2027-01-01T00:00:00Z'),
    subjectPublicKey: tsaEcKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    isCa: false,
    ekuOids: ['1.3.6.1.5.5.7.3.8'],
  });

  const tsaRsa = buildX509Cert({
    subjectCn: 'ARX Offline RSA TSA',
    issuerCn: 'ARX Offline Test Root CA',
    serial: 101n,
    notBefore: new Date('2026-01-01T00:00:00Z'),
    notAfter: new Date('2027-01-01T00:00:00Z'),
    subjectPublicKey: tsaRsaKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    isCa: false,
    ekuOids: ['1.3.6.1.5.5.7.3.8'],
  });

  const tsaNoEku = buildX509Cert({
    subjectCn: 'ARX TSA Without EKU',
    issuerCn: 'ARX Offline Test Root CA',
    serial: 102n,
    notBefore: new Date('2026-01-01T00:00:00Z'),
    notAfter: new Date('2027-01-01T00:00:00Z'),
    subjectPublicKey: tsaEcKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    isCa: false,
    ekuOids: ['1.3.6.1.5.5.7.3.3'], // codeSigning, NOT timeStamping
  });

  const rogueSelfSigned = buildX509Cert({
    subjectCn: 'Rogue Untrusted TSA',
    issuerCn: 'Rogue Untrusted TSA',
    serial: 999n,
    notBefore: new Date('2026-01-01T00:00:00Z'),
    notAfter: new Date('2027-01-01T00:00:00Z'),
    subjectPublicKey: rogueKeys.publicKey,
    issuerPrivateKey: rogueKeys.privateKey,
    isCa: false,
    ekuOids: ['1.3.6.1.5.5.7.3.8'],
  });

  const GEN_TIME = new Date('2026-06-15T12:00:00Z');
  const SAMPLE_DATA = Buffer.from('arx-evidence-artifact-bytes', 'utf8');

  function makeMockTsaFetch(opts: {
    genTime?: Date;
    status?: number;
    statusText?: string;
    includeArrayBuffer?: boolean;
    useRsa?: boolean;
    calls?: CapturedCall[];
  } = {}): FetchLike {
    return async (url, init) => {
      opts.calls?.push({ url, init });
      const reqBytes = Buffer.from(init?.body as Uint8Array);
      const req = parseDer(reqBytes);
      expect(req.tag).toBe(0x30);
      const imprintSeq = req.children![1]!;
      const hashOid = parseDer(imprintSeq.children![0]!.children![0]!.raw);
      expect(hashOid.tag).toBe(0x06);
      const digest = Buffer.from(imprintSeq.children![1]!.content);

      // Extract optional nonce (INTEGER after messageImprint / optional policy OID)
      let nonce: bigint | undefined;
      for (let i = 2; i < req.children!.length; i++) {
        if (req.children![i]!.tag === 0x02) {
          nonce = BigInt(`0x${Buffer.from(req.children![i]!.content).toString('hex')}`);
        }
      }

      const status = opts.status ?? 0;
      if (status >= 2) {
        return okBinary(buildTimeStampResp(null, status, opts.statusText ?? 'badRequest'), opts.includeArrayBuffer);
      }

      const tokenDer = buildCmsTimeStampToken({
        messageImprint: digest,
        genTime: opts.genTime ?? GEN_TIME,
        nonce,
        tsaKey: opts.useRsa ? tsaRsaKeys.privateKey : tsaEcKeys.privateKey,
        tsaCertDer: opts.useRsa ? tsaRsa.der : tsaEc.der,
        tsaIssuerDer: opts.useRsa ? tsaRsa.issuerDer : tsaEc.issuerDer,
        tsaSerial: opts.useRsa ? 101n : 100n,
      });

      return okBinary(buildTimeStampResp(tokenDer, status), opts.includeArrayBuffer);
    };
  }

  it('builds a valid DER TimeStampReq with SHA-256, nonce, policyOid, and certReq=true', () => {
    const req = buildTimeStampReq(SAMPLE_DATA, {
      hashAlgorithm: 'sha256',
      policyOid: '1.3.6.1.4.1.55555.1.1',
      nonce: 424242n,
      certReq: true,
    });
    expect(req.messageImprintHex).toBe(createHash('sha256').update(SAMPLE_DATA).digest('hex'));
    expect(req.nonce).toBe(424242n);
    const parsed = parseDer(req.der);
    expect(parsed.tag).toBe(0x30);
    expect(parsed.children).toHaveLength(5);
    expect(parsed.children![0]!.tag).toBe(0x02); // version = 1
    expect(parsed.children![2]!.tag).toBe(0x06); // policyOid
    expect(parsed.children![3]!.tag).toBe(0x02); // nonce
    expect(parsed.children![4]!.tag).toBe(0x01); // certReq = true
  });

  it('requests a timestamp over HTTPS and verifies offline against trustedCaPems and pinned trustedTsaCertPem', async () => {
    const calls: CapturedCall[] = [];
    const res = await requestRfc3161Timestamp('https://tsa.example.com/tsr', SAMPLE_DATA, {
      nonce: 987654321n,
      fetchImpl: makeMockTsaFetch({ calls }),
    });

    expect(calls).toHaveLength(1);
    expect(calls[0]!.init?.headers?.['Content-Type']).toBe('application/timestamp-query');
    expect(res.status).toBe(0);
    expect(res.genTime).toBe(GEN_TIME.toISOString());
    expect(res.nonce).toBe('987654321');
    expect(res.hashAlgorithm).toBe('sha256');
    expect(res.messageImprintHex).toBe(createHash('sha256').update(SAMPLE_DATA).digest('hex'));

    // Verify via CA trust anchor chain
    const vCa = verifyRfc3161Token(res.tokenDer, SAMPLE_DATA, {
      trustedCaPems: [ca.pem],
      expectedNonce: 987654321n,
      expectedPolicyOid: '1.3.6.1.4.1.55555.1.1',
    });
    expect(vCa.ok, vCa.error).toBe(true);
    expect(vCa.genTime).toBe(GEN_TIME.toISOString());
    expect(vCa.tsaSubject).toContain('ARX Offline ECDSA TSA');

    // Verify via pinned TSA certificate (also passing base64 string token)
    const vPin = verifyRfc3161Token(res.tokenBase64, SAMPLE_DATA, {
      trustedTsaCertPem: tsaEc.pem,
      expectedNonce: '987654321',
    });
    expect(vPin.ok, vPin.error).toBe(true);
  });

  it('verifies RSA-2048 TSA tokens, pinned TSA cert without embedded certs, PKIStatus=1, and latin1 fallback', async () => {
    // Request using RSA TSA + PKIStatus=1 (grantedWithMods) + mock without arrayBuffer()
    const res = await requestRfc3161Timestamp('https://tsa.example.com/tsr', SAMPLE_DATA, {
      fetchImpl: makeMockTsaFetch({ status: 1, useRsa: true, includeArrayBuffer: false }),
    });
    expect(res.status).toBe(1);
    const verifiedRsa = verifyRfc3161Token(res.tokenDer, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
    expect(verifiedRsa.ok, verifiedRsa.error).toBe(true);

    // Token with no embedded cert (resolved via pinned trustedTsaCertPem) and required signedAttrs
    const digest = createHash('sha256').update(SAMPLE_DATA).digest();
    const noEmbedToken = buildCmsTimeStampToken({
      messageImprint: digest,
      genTime: GEN_TIME,
      tsaKey: tsaEcKeys.privateKey,
      tsaCertDer: tsaEc.der,
      tsaIssuerDer: tsaEc.issuerDer,
      tsaSerial: 100n,
      includeSignedAttrs: true,
      embedCerts: [],
    });
    const verifiedPinned = verifyRfc3161Token(noEmbedToken, SAMPLE_DATA, { trustedTsaCertPem: tsaEc.pem });
    expect(verifiedPinned.ok, verifiedPinned.error).toBe(true);
  });

  it('rejects SignerInfo that omits signedAttrs for id-ct-TSTInfo (RFC 5652 §5.3 regression A17)', () => {
    const digest = createHash('sha256').update(SAMPLE_DATA).digest();
    const directToken = buildCmsTimeStampToken({
      messageImprint: digest,
      genTime: GEN_TIME,
      tsaKey: tsaEcKeys.privateKey,
      tsaCertDer: tsaEc.der,
      tsaIssuerDer: tsaEc.issuerDer,
      tsaSerial: 100n,
      includeSignedAttrs: false,
      embedCerts: [],
    });
    const rejected = verifyRfc3161Token(directToken, SAMPLE_DATA, { trustedTsaCertPem: tsaEc.pem });
    expect(rejected.ok).toBe(false);
    expect(rejected.error).toBe('SignerInfo.signedAttrs is required for id-ct-TSTInfo (RFC 5652 §5.3)');
  });

  it('enforces HTTPS on TSA URL unless allowInsecureDevEndpoint is set, and rejects PKIStatus=2', async () => {
    await expect(
      requestRfc3161Timestamp('http://127.0.0.1:8080/tsr', SAMPLE_DATA, { fetchImpl: makeMockTsaFetch() }),
    ).rejects.toThrow(/https:/);

    const devRes = await requestRfc3161Timestamp('http://127.0.0.1:8080/tsr', SAMPLE_DATA, {
      allowInsecureDevEndpoint: true,
      fetchImpl: makeMockTsaFetch(),
    });
    expect(devRes.status).toBe(0);

    await expect(
      requestRfc3161Timestamp('https://tsa.example.com/tsr', SAMPLE_DATA, {
        fetchImpl: makeMockTsaFetch({ status: 2, statusText: 'unacceptedPolicy' }),
      }),
    ).rejects.toThrow(/PKIStatus 2.*unacceptedPolicy/);
  });

  it('timestamps a DSSE envelope via timestampDsseEnvelope and verifies the receipt offline', async () => {
    const kp = generateSigningKeyPair('ed25519');
    const envelope = signDsseEnvelope(PAYLOAD_TYPE, PAYLOAD, { privateKeyPem: kp.privateKeyPem, keyId: kp.keyId });

    const ts = await timestampDsseEnvelope(envelope, 'https://tsa.example.com/tsr', {
      fetchImpl: makeMockTsaFetch(),
    });

    const sigBytes = Buffer.from(envelope.signatures[0]!.sig, 'base64');
    const verified = verifyRfc3161Token(ts.tokenDer, sigBytes, { trustedCaPems: [ca.pem] });
    expect(verified.ok, verified.error).toBe(true);
    expect(verified.genTime).toBe(GEN_TIME.toISOString());
    expect(verified.messageImprintHex).toBe(createHash('sha256').update(sigBytes).digest('hex'));
  });

  // --- Adversarial DER & Cryptographic Rejection Suite ---------------------

  describe('adversarial DER & CMS rejection', () => {
    const validImprint = createHash('sha256').update(SAMPLE_DATA).digest();
    const validToken = buildCmsTimeStampToken({
      messageImprint: validImprint,
      genTime: GEN_TIME,
      nonce: 777n,
      tsaKey: tsaEcKeys.privateKey,
      tsaCertDer: tsaEc.der,
      tsaIssuerDer: tsaEc.issuerDer,
      tsaSerial: 100n,
    });

    it('rejects DER length bomb (0x84 0xFF 0xFF 0xFF 0xFF)', () => {
      const bomb = Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x05, 0x00]);
      expect(() => parseDer(bomb)).toThrow(/exceeds remaining buffer/);
      const res = verifyRfc3161Token(bomb, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(res.ok).toBe(false);
      expect(res.error).toMatch(/exceeds remaining buffer/);
    });

    it('rejects DER indefinite length (0x80)', () => {
      const indef = Buffer.from([0x30, 0x80, 0x05, 0x00, 0x00, 0x00]);
      expect(() => parseDer(indef)).toThrow(/indefinite length/);
      const res = verifyRfc3161Token(indef, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(res.ok).toBe(false);
      expect(res.error).toMatch(/indefinite length/);
    });

    it('rejects non-minimal DER length encodings (0x81 0x05 and leading zero in long length)', () => {
      const nonMinimalShort = Buffer.from([0x30, 0x81, 0x02, 0x05, 0x00]);
      expect(() => parseDer(nonMinimalShort)).toThrow(/non-minimal length/);

      const leadingZeroLen = Buffer.from([0x30, 0x82, 0x00, 0x80, ...Buffer.alloc(128, 0x05)]);
      expect(() => parseDer(leadingZeroLen)).toThrow(/non-minimal long-form length/);
    });

    it('rejects non-minimal INTEGER encodings (redundant 0x00 and 0xFF)', () => {
      expect(() => parseDer(Buffer.from([0x02, 0x02, 0x00, 0x01]))).toThrow(/non-minimal INTEGER/);
      expect(() => parseDer(Buffer.from([0x02, 0x02, 0xff, 0x80]))).toThrow(/non-minimal INTEGER/);
    });

    it('rejects truncated TLV and trailing garbage bytes', () => {
      const truncated = validToken.subarray(0, validToken.length - 5);
      expect(verifyRfc3161Token(truncated, SAMPLE_DATA, { trustedCaPems: [ca.pem] }).ok).toBe(false);

      const trailing = Buffer.concat([validToken, Buffer.from([0x00])]);
      const trailingRes = verifyRfc3161Token(trailing, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(trailingRes.ok).toBe(false);
      expect(trailingRes.error).toMatch(/trailing/);
    });

    it('rejects DER nesting exceeding MAX_DER_DEPTH', () => {
      let nested = Buffer.from([0x05, 0x00]);
      for (let i = 0; i < 40; i++) {
        nested = derTlv(0x30, nested);
      }
      expect(() => parseDer(nested)).toThrow(/nesting depth/);
    });

    it('rejects wrong data digest and wrong expectedNonce', () => {
      const wrongData = verifyRfc3161Token(validToken, Buffer.from('different-data'), { trustedCaPems: [ca.pem] });
      expect(wrongData.ok).toBe(false);
      expect(wrongData.error).toMatch(/messageImprint/);

      const wrongNonce = verifyRfc3161Token(validToken, SAMPLE_DATA, {
        trustedCaPems: [ca.pem],
        expectedNonce: 778n,
      });
      expect(wrongNonce.ok).toBe(false);
      expect(wrongNonce.error).toMatch(/nonce/);
    });

    it('rejects tampered TSTInfo and tampered signedAttrs', () => {
      const tamperedTst = buildCmsTimeStampToken({
        messageImprint: validImprint,
        genTime: GEN_TIME,
        tsaKey: tsaEcKeys.privateKey,
        tsaCertDer: tsaEc.der,
        tsaIssuerDer: tsaEc.issuerDer,
        tsaSerial: 100n,
        tamperTstInfo: true,
      });
      const r1 = verifyRfc3161Token(tamperedTst, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(r1.ok).toBe(false);
      expect(r1.error).toMatch(/messageDigest/);

      const tamperedAttrs = buildCmsTimeStampToken({
        messageImprint: validImprint,
        genTime: GEN_TIME,
        tsaKey: tsaEcKeys.privateKey,
        tsaCertDer: tsaEc.der,
        tsaIssuerDer: tsaEc.issuerDer,
        tsaSerial: 100n,
        tamperSignedAttrs: true,
      });
      const r2 = verifyRfc3161Token(tamperedAttrs, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(r2.ok).toBe(false);
      expect(r2.error).toMatch(/messageDigest|signature/);
    });

    it('fails closed when trust anchors are missing or TSA cert is untrusted/self-signed', () => {
      const noAnchor = verifyRfc3161Token(validToken, SAMPLE_DATA, {});
      expect(noAnchor.ok).toBe(false);
      expect(noAnchor.error).toMatch(/fail-closed/);

      const rogueToken = buildCmsTimeStampToken({
        messageImprint: validImprint,
        genTime: GEN_TIME,
        tsaKey: rogueKeys.privateKey,
        tsaCertDer: rogueSelfSigned.der,
        tsaIssuerDer: rogueSelfSigned.issuerDer,
        tsaSerial: 999n,
      });
      const untrusted = verifyRfc3161Token(rogueToken, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(untrusted.ok).toBe(false);
      expect(untrusted.error).toMatch(/chain/);
    });

    it('rejects expired TSA certificate at genTime', () => {
      const afterExpiryToken = buildCmsTimeStampToken({
        messageImprint: validImprint,
        genTime: new Date('2028-01-01T00:00:00Z'), // tsaEc expires 2027-01-01
        tsaKey: tsaEcKeys.privateKey,
        tsaCertDer: tsaEc.der,
        tsaIssuerDer: tsaEc.issuerDer,
        tsaSerial: 100n,
      });
      const expired = verifyRfc3161Token(afterExpiryToken, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(expired.ok).toBe(false);
      expect(expired.error).toMatch(/not valid at genTime/);
    });

    it('rejects TSA certificate missing id-kp-timeStamping EKU unless explicitly disabled', () => {
      const noEkuToken = buildCmsTimeStampToken({
        messageImprint: validImprint,
        genTime: GEN_TIME,
        tsaKey: tsaEcKeys.privateKey,
        tsaCertDer: tsaNoEku.der,
        tsaIssuerDer: tsaNoEku.issuerDer,
        tsaSerial: 102n,
      });
      const rejected = verifyRfc3161Token(noEkuToken, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(rejected.ok).toBe(false);
      expect(rejected.error).toMatch(/1\.3\.6\.1\.5\.5\.7\.3\.8/);

      const allowedWhenDisabled = verifyRfc3161Token(noEkuToken, SAMPLE_DATA, {
        trustedCaPems: [ca.pem],
        requireTimeStampingEku: false,
      });
      expect(allowedWhenDisabled.ok, allowedWhenDisabled.error).toBe(true);
    });
  });

  // --- RFC 5816 ESSCertID/v2, critical TSA EKU & CA pathLenConstraint (#20) ---

  describe('RFC 5816 signing-certificate binding, critical EKU & pathLenConstraint', () => {
    const imprint = createHash('sha256').update(SAMPLE_DATA).digest();
    const ecTokenOpts = {
      messageImprint: imprint,
      genTime: GEN_TIME,
      tsaKey: tsaEcKeys.privateKey,
      tsaCertDer: tsaEc.der,
      tsaIssuerDer: tsaEc.issuerDer,
      tsaSerial: 100n,
    };

    it('accepts ESSCertIDv2 (SHA-256 default, SHA-384 explicit) and ESSCertID (SHA-1)', () => {
      for (const essCert of ['v2', 'v2-sha384', 'v1'] as const) {
        for (const essIssuerSerial of [true, false]) {
          const token = buildCmsTimeStampToken({ ...ecTokenOpts, essCert, essIssuerSerial });
          const res = verifyRfc3161Token(token, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
          expect(res.ok, `${essCert}/issuerSerial=${essIssuerSerial}: ${res.error}`).toBe(true);
          const pinned = verifyRfc3161Token(token, SAMPLE_DATA, { trustedTsaCertPem: tsaEc.pem });
          expect(pinned.ok, `${essCert} pinned: ${pinned.error}`).toBe(true);
        }
      }
    });

    it('rejects tokens missing both signingCertificate and signingCertificateV2 attributes', () => {
      const token = buildCmsTimeStampToken({ ...ecTokenOpts, essCert: 'none' });
      for (const opts of [{ trustedCaPems: [ca.pem] }, { trustedTsaCertPem: tsaEc.pem }]) {
        const res = verifyRfc3161Token(token, SAMPLE_DATA, opts);
        expect(res.ok).toBe(false);
        expect(res.error).toMatch(/missing required signingCertificate \(ESSCertID\) or signingCertificateV2/);
      }
    });

    it('rejects mismatched ESSCertIDv2/ESSCertID cert hash (certificate substitution attack)', () => {
      for (const essCert of ['v2', 'v2-sha384', 'v1'] as const) {
        // TSA signs a binding to a different certificate than the one presented as signer.
        const token = buildCmsTimeStampToken({ ...ecTokenOpts, essCert, essCertTargetDer: tsaRsa.der });
        const res = verifyRfc3161Token(token, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
        expect(res.ok).toBe(false);
        expect(res.error).toMatch(/certHash .* does not match the TSA signing certificate/);
      }
    });

    it('rejects ESSCertIDv2 issuerSerial whose serialNumber does not match the TSA certificate', () => {
      const token = buildCmsTimeStampToken({ ...ecTokenOpts, essIssuerSerialNumber: 101n });
      const res = verifyRfc3161Token(token, SAMPLE_DATA, { trustedCaPems: [ca.pem] });
      expect(res.ok).toBe(false);
      expect(res.error).toMatch(/issuerSerial\.serialNumber does not match/);
    });

    it('rejects a TSA certificate whose id-kp-timeStamping EKU extension is not critical', () => {
      const tsaNonCriticalEku = buildX509Cert({
        subjectCn: 'ARX TSA Non-Critical EKU',
        issuerCn: 'ARX Offline Test Root CA',
        serial: 103n,
        notBefore: new Date('2026-01-01T00:00:00Z'),
        notAfter: new Date('2027-01-01T00:00:00Z'),
        subjectPublicKey: tsaEcKeys.publicKey,
        issuerPrivateKey: caKeys.privateKey,
        isCa: false,
        ekuOids: ['1.3.6.1.5.5.7.3.8'],
        ekuCritical: false,
      });
      const token = buildCmsTimeStampToken({
        ...ecTokenOpts,
        tsaCertDer: tsaNonCriticalEku.der,
        tsaIssuerDer: tsaNonCriticalEku.issuerDer,
        tsaSerial: 103n,
      });
      for (const opts of [{ trustedCaPems: [ca.pem] }, { trustedTsaCertPem: tsaNonCriticalEku.pem }]) {
        const res = verifyRfc3161Token(token, SAMPLE_DATA, opts);
        expect(res.ok).toBe(false);
        expect(res.error).toBe('TSA certificate Extended Key Usage extension must be marked critical (RFC 3161 §2.3)');
      }
    });

    describe('multi-level CA chains', () => {
      const rootKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const interAKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const interBKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const leafKeys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const NOT_BEFORE = new Date('2025-01-01T00:00:00Z');
      const NOT_AFTER = new Date('2030-01-01T00:00:00Z');

      function caCert(subjectCn: string, issuerCn: string, serial: bigint, subjectKey: KeyObject, issuerKey: KeyObject, pathLen?: bigint) {
        return buildX509Cert({
          subjectCn,
          issuerCn,
          serial,
          notBefore: NOT_BEFORE,
          notAfter: NOT_AFTER,
          subjectPublicKey: subjectKey,
          issuerPrivateKey: issuerKey,
          isCa: true,
          pathLen,
        });
      }
      function tsaLeaf(issuerCn: string, issuerKey: KeyObject, serial: bigint) {
        return buildX509Cert({
          subjectCn: `ARX Chain TSA ${serial.toString()}`,
          issuerCn,
          serial,
          notBefore: NOT_BEFORE,
          notAfter: NOT_AFTER,
          subjectPublicKey: leafKeys.publicKey,
          issuerPrivateKey: issuerKey,
          isCa: false,
          ekuOids: ['1.3.6.1.5.5.7.3.8'],
        });
      }
      function chainToken(leaf: ReturnType<typeof tsaLeaf>, serial: bigint, intermediates: readonly Buffer[]): Buffer {
        return buildCmsTimeStampToken({
          messageImprint: imprint,
          genTime: GEN_TIME,
          tsaKey: leafKeys.privateKey,
          tsaCertDer: leaf.der,
          tsaIssuerDer: leaf.issuerDer,
          tsaSerial: serial,
          embedCerts: [leaf.der, ...intermediates],
        });
      }

      it('accepts a valid chain respecting pathLenConstraint 1 -> 0 -> leaf', () => {
        const root = caCert('Chain Root PL1', 'Chain Root PL1', 1n, rootKeys.publicKey, rootKeys.privateKey, 1n);
        const inter = caCert('Chain Inter PL0', 'Chain Root PL1', 2n, interAKeys.publicKey, rootKeys.privateKey, 0n);
        const leaf = tsaLeaf('Chain Inter PL0', interAKeys.privateKey, 300n);
        const res = verifyRfc3161Token(chainToken(leaf, 300n, [inter.der]), SAMPLE_DATA, { trustedCaPems: [root.pem] });
        expect(res.ok, res.error).toBe(true);
        expect(res.tsaSubject).toContain('ARX Chain TSA 300');
      });

      it('rejects a second-level intermediate CA below an intermediate with pathLenConstraint 0', () => {
        const root = caCert('Chain Root Open', 'Chain Root Open', 10n, rootKeys.publicKey, rootKeys.privateKey);
        const interA = caCert('Chain Inter A PL0', 'Chain Root Open', 11n, interAKeys.publicKey, rootKeys.privateKey, 0n);
        const interB = caCert('Chain Inter B', 'Chain Inter A PL0', 12n, interBKeys.publicKey, interAKeys.privateKey);
        const leaf = tsaLeaf('Chain Inter B', interBKeys.privateKey, 301n);
        const res = verifyRfc3161Token(chainToken(leaf, 301n, [interA.der, interB.der]), SAMPLE_DATA, {
          trustedCaPems: [root.pem],
        });
        expect(res.ok).toBe(false);
        expect(res.error).toBe(
          'TSA certificate chain failed verification against trustedCaPems (BasicConstraints pathLenConstraint exceeded)',
        );
      });

      it('rejects an intermediate CA below a trust anchor with pathLenConstraint 0', () => {
        const root = caCert('Chain Root PL0', 'Chain Root PL0', 20n, rootKeys.publicKey, rootKeys.privateKey, 0n);
        const inter = caCert('Chain Inter Under PL0', 'Chain Root PL0', 21n, interAKeys.publicKey, rootKeys.privateKey);
        const leaf = tsaLeaf('Chain Inter Under PL0', interAKeys.privateKey, 302n);
        const res = verifyRfc3161Token(chainToken(leaf, 302n, [inter.der]), SAMPLE_DATA, { trustedCaPems: [root.pem] });
        expect(res.ok).toBe(false);
        expect(res.error).toMatch(/pathLenConstraint exceeded/);

        // The same anchor still accepts a TSA leaf it issues directly (0 intermediates).
        const directLeaf = tsaLeaf('Chain Root PL0', rootKeys.privateKey, 303n);
        const direct = verifyRfc3161Token(chainToken(directLeaf, 303n, []), SAMPLE_DATA, { trustedCaPems: [root.pem] });
        expect(direct.ok, direct.error).toBe(true);
      });
    });
  });
});
