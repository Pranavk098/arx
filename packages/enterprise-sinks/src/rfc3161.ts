/**
 * Zero-SDK RFC 3161 Trusted Timestamping (E2.3c).
 *
 * Implements a strict pure-TypeScript ASN.1 DER encoder/decoder, RFC 3161
 * TimeStampReq construction, HTTPS TimeStampResp submission over FetchLike,
 * DSSE envelope timestamping, and 100% offline cryptographic verification of
 * CMS SignedData / TSTInfo / SignerInfo tokens with fail-closed trust-anchor,
 * validity-window, critical id-kp-timeStamping EKU (RFC 3161 §2.3), RFC 5816
 * ESSCertID/ESSCertIDv2 signing-certificate binding, and CA BasicConstraints
 * pathLenConstraint enforcement.
 */
import { createHash, randomBytes, timingSafeEqual, verify, X509Certificate } from 'node:crypto';
import type { DsseEnvelope } from '@arx-sec/attest';
import { defaultFetch, type FetchLike, type FetchLikeResponse } from './fetch.js';

export const MAX_DER_BYTES = 262_144;
export const MAX_DER_DEPTH = 32;

export type Rfc3161HashAlgorithm = 'sha256' | 'sha384' | 'sha512';

export interface DerNode {
  readonly tag: number;
  readonly constructed: boolean;
  /** Full TLV bytes (tag + length + content) as encoded in the input buffer. */
  readonly raw: Uint8Array;
  /** Value bytes (excluding tag and length). */
  readonly content: Uint8Array;
  /** Child TLV nodes when constructed is true; undefined for primitive tags. */
  readonly children?: readonly DerNode[];
}

export interface BuildTimeStampReqOptions {
  /** Hash algorithm for MessageImprint. Defaults to 'sha256'. */
  hashAlgorithm?: Rfc3161HashAlgorithm;
  /** Set true when dataOrDigest is already the raw digest for hashAlgorithm. Defaults to false. */
  alreadyHashed?: boolean;
  /** Optional TSA policy OID (dotted decimal). */
  policyOid?: string;
  /**
   * Optional request nonce. Defaults to a cryptographically random 64-bit positive integer.
   * Pass `null` to omit the nonce field.
   */
  nonce?: bigint | Uint8Array | null;
  /** Request TSA certificate inclusion in TimeStampToken. Defaults to true. */
  certReq?: boolean;
}

export interface BuiltTimeStampReq {
  readonly der: Buffer;
  readonly hashAlgorithm: Rfc3161HashAlgorithm;
  readonly messageImprint: Buffer;
  readonly messageImprintHex: string;
  readonly nonce?: bigint;
  readonly policyOid?: string;
  readonly certReq: boolean;
}

export interface RequestRfc3161Options extends BuildTimeStampReqOptions {
  /** Allow plain http:// TSA URLs for explicit local dev testing. Defaults to false. */
  allowInsecureDevEndpoint?: boolean;
  /** Additional HTTP headers to include on the TSA POST request. */
  headers?: Record<string, string>;
  fetchImpl?: FetchLike;
}

export interface Rfc3161TimestampResult {
  readonly tsaUrl: string;
  readonly status: number;
  readonly tokenDer: Buffer;
  readonly tokenBase64: string;
  readonly genTime: string;
  readonly serialNumber: string;
  readonly policyOid: string;
  readonly hashAlgorithm: Rfc3161HashAlgorithm;
  readonly messageImprintHex: string;
  readonly nonce?: string;
}

export interface VerifyRfc3161Options {
  /** Trusted CA certificate PEMs used to verify the TSA certificate chain (fail-closed). */
  trustedCaPems?: readonly string[];
  /** Pinned TSA signing certificate PEM (fail-closed). */
  trustedTsaCertPem?: string;
  /** Set true when expectedDataOrDigest is already a raw digest matching the token's hash algorithm. */
  alreadyHashed?: boolean;
  /** Optional nonce expected in TSTInfo.nonce. */
  expectedNonce?: bigint | string;
  /** Optional TSA policy OID expected in TSTInfo.policy. */
  expectedPolicyOid?: string;
  /**
   * Require a critical id-kp-timeStamping (1.3.6.1.5.5.7.3.8) Extended Key Usage extension on the
   * TSA cert (RFC 3161 §2.3). Defaults to true.
   */
  requireTimeStampingEku?: boolean;
}

export interface Rfc3161VerificationResult {
  readonly ok: boolean;
  readonly error?: string;
  readonly genTime?: string;
  readonly serialNumber?: string;
  readonly policyOid?: string;
  readonly hashAlgorithm?: Rfc3161HashAlgorithm;
  readonly messageImprintHex?: string;
  readonly nonce?: string;
  readonly tsaSubject?: string;
  readonly tsaFingerprint256?: string;
}

// ---------------------------------------------------------------------------
// OID constants
// ---------------------------------------------------------------------------

const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
const OID_SHA384 = '2.16.840.1.101.3.4.2.2';
const OID_SHA512 = '2.16.840.1.101.3.4.2.3';

const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_CT_TST_INFO = '1.2.840.113549.1.9.16.1.4';
const OID_CONTENT_TYPE = '1.2.840.113549.1.9.3';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';

const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const OID_SHA256_WITH_RSA = '1.2.840.113549.1.1.11';
const OID_SHA384_WITH_RSA = '1.2.840.113549.1.1.12';
const OID_SHA512_WITH_RSA = '1.2.840.113549.1.1.13';

const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
const OID_ECDSA_WITH_SHA384 = '1.2.840.10045.4.3.3';
const OID_ECDSA_WITH_SHA512 = '1.2.840.10045.4.3.4';

const OID_ED25519 = '1.3.101.112';

const OID_EXT_SUBJECT_KEY_ID = '2.5.29.14';
const OID_EXT_BASIC_CONSTRAINTS = '2.5.29.19';
const OID_EXT_KEY_USAGE = '2.5.29.37';
const OID_KP_TIME_STAMPING = '1.3.6.1.5.5.7.3.8';

// RFC 2634 / RFC 5035 signing-certificate attributes (RFC 5816 for TSAs).
const OID_AA_SIGNING_CERTIFICATE = '1.2.840.113549.1.9.16.2.12';
const OID_AA_SIGNING_CERTIFICATE_V2 = '1.2.840.113549.1.9.16.2.47';

const HASH_INFO: Record<Rfc3161HashAlgorithm, { oid: string; digestLen: number }> = {
  sha256: { oid: OID_SHA256, digestLen: 32 },
  sha384: { oid: OID_SHA384, digestLen: 48 },
  sha512: { oid: OID_SHA512, digestLen: 64 },
};

const OID_TO_HASH: Record<string, Rfc3161HashAlgorithm> = {
  [OID_SHA256]: 'sha256',
  [OID_SHA384]: 'sha384',
  [OID_SHA512]: 'sha512',
};

interface SigAlgSpec {
  readonly keyType: 'rsa' | 'ec' | 'ed25519';
  readonly fixedHash?: Rfc3161HashAlgorithm;
}

const SIG_ALG_SPECS: Record<string, SigAlgSpec> = {
  [OID_RSA_ENCRYPTION]: { keyType: 'rsa' },
  [OID_SHA256_WITH_RSA]: { keyType: 'rsa', fixedHash: 'sha256' },
  [OID_SHA384_WITH_RSA]: { keyType: 'rsa', fixedHash: 'sha384' },
  [OID_SHA512_WITH_RSA]: { keyType: 'rsa', fixedHash: 'sha512' },
  [OID_EC_PUBLIC_KEY]: { keyType: 'ec' },
  [OID_ECDSA_WITH_SHA256]: { keyType: 'ec', fixedHash: 'sha256' },
  [OID_ECDSA_WITH_SHA384]: { keyType: 'ec', fixedHash: 'sha384' },
  [OID_ECDSA_WITH_SHA512]: { keyType: 'ec', fixedHash: 'sha512' },
  [OID_ED25519]: { keyType: 'ed25519' },
};

// ---------------------------------------------------------------------------
// Strict ASN.1 DER Encoder & Decoder
// ---------------------------------------------------------------------------

function encodeDerLength(len: number): Buffer {
  if (!Number.isInteger(len) || len < 0) {
    throw new Error(`DER encode: invalid length ${len}`);
  }
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeTlv(tag: number, content: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(content.length), Buffer.from(content)]);
}

function encodeSequence(parts: readonly Uint8Array[]): Buffer {
  return encodeTlv(0x30, Buffer.concat(parts.map((p) => Buffer.from(p))));
}

function encodeNull(): Buffer {
  return Buffer.from([0x05, 0x00]);
}

function encodeBoolean(value: boolean): Buffer {
  return Buffer.from([0x01, 0x01, value ? 0xff : 0x00]);
}

function encodeOctetString(bytes: Uint8Array): Buffer {
  return encodeTlv(0x04, bytes);
}

function encodeNonNegativeInteger(value: bigint): Buffer {
  if (value < 0n) {
    throw new Error('DER encode: expected non-negative integer');
  }
  if (value === 0n) {
    return Buffer.from([0x02, 0x01, 0x00]);
  }
  let hex = value.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  const raw = Buffer.from(hex, 'hex');
  const body = (raw[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), raw]) : raw;
  return encodeTlv(0x02, body);
}

function encodeBase128(value: bigint): number[] {
  if (value === 0n) return [0];
  const out: number[] = [];
  let v = value;
  while (v > 0n) {
    out.unshift(Number(v & 0x7fn));
    v >>= 7n;
  }
  for (let i = 0; i < out.length - 1; i++) {
    out[i] = out[i]! | 0x80;
  }
  return out;
}

function encodeOid(oid: string): Buffer {
  if (typeof oid !== 'string' || !/^\d+(?:\.\d+)+$/.test(oid)) {
    throw new Error(`DER encode: invalid OID ${JSON.stringify(oid)}`);
  }
  const arcs = oid.split('.').map((part) => BigInt(part));
  if (arcs.length < 2) {
    throw new Error(`DER encode: OID ${oid} must have at least 2 arcs`);
  }
  const first = arcs[0]!;
  const second = arcs[1]!;
  if (first > 2n || (first < 2n && second >= 40n)) {
    throw new Error(`DER encode: invalid OID prefix in ${oid}`);
  }
  const bytes: number[] = [...encodeBase128(first * 40n + second)];
  for (let i = 2; i < arcs.length; i++) {
    bytes.push(...encodeBase128(arcs[i]!));
  }
  return encodeTlv(0x06, Buffer.from(bytes));
}

function decodeOidBytes(content: Uint8Array): string {
  if (content.length === 0) {
    throw new Error('DER: empty OBJECT IDENTIFIER');
  }
  const arcs: string[] = [];
  let pos = 0;
  let firstArcDecoded = false;

  while (pos < content.length) {
    if (arcs.length > 64) {
      throw new Error('DER: OBJECT IDENTIFIER arc count exceeds limit');
    }
    if (content[pos] === 0x80) {
      throw new Error('DER: non-minimal base-128 arc in OBJECT IDENTIFIER');
    }
    let val = 0n;
    let arcBytes = 0;
    let done = false;
    while (pos < content.length) {
      const b = content[pos++]!;
      arcBytes += 1;
      if (arcBytes > 16) {
        throw new Error('DER: OBJECT IDENTIFIER subidentifier exceeds 16 bytes');
      }
      val = (val << 7n) | BigInt(b & 0x7f);
      if ((b & 0x80) === 0) {
        done = true;
        break;
      }
    }
    if (!done) {
      throw new Error('DER: truncated OBJECT IDENTIFIER subidentifier');
    }
    if (!firstArcDecoded) {
      firstArcDecoded = true;
      if (val < 40n) {
        arcs.push('0', val.toString());
      } else if (val < 80n) {
        arcs.push('1', (val - 40n).toString());
      } else {
        arcs.push('2', (val - 80n).toString());
      }
    } else {
      arcs.push(val.toString());
    }
  }
  return arcs.join('.');
}

function decodeIntegerBigInt(node: DerNode): bigint {
  if (node.tag !== 0x02) {
    throw new Error(`DER: expected INTEGER (0x02), got 0x${node.tag.toString(16)}`);
  }
  const c = node.content;
  if (c.length === 0) throw new Error('DER: empty INTEGER');
  const negative = (c[0]! & 0x80) !== 0;
  let val = 0n;
  for (const byte of c) {
    val = (val << 8n) | BigInt(byte);
  }
  if (negative) {
    const bits = BigInt(c.length * 8);
    val -= 1n << bits;
  }
  return val;
}

function decodeNonNegativeBigInt(node: DerNode, field: string): bigint {
  const v = decodeIntegerBigInt(node);
  if (v < 0n) {
    throw new Error(`DER: ${field} must be non-negative`);
  }
  return v;
}

function parseDerNode(
  buf: Uint8Array,
  start: number,
  end: number,
  depth: number,
  maxDepth: number,
): { node: DerNode; nextOffset: number } {
  if (depth > maxDepth) {
    throw new Error(`DER: nesting depth exceeds maximum (${maxDepth})`);
  }
  if (start >= end) {
    throw new Error('DER: unexpected end of buffer reading tag');
  }

  let pos = start;
  const tag = buf[pos++]!;
  if ((tag & 0x1f) === 0x1f) {
    throw new Error(`DER: high-tag-number form (0x${tag.toString(16)}) is not supported`);
  }
  const constructed = (tag & 0x20) !== 0;

  if (pos >= end) {
    throw new Error('DER: truncated TLV missing length byte');
  }
  const firstLen = buf[pos++]!;
  let contentLen = 0;

  if (firstLen === 0x80) {
    throw new Error('DER: indefinite length encoding (0x80) is forbidden');
  } else if ((firstLen & 0x80) === 0) {
    contentLen = firstLen;
  } else {
    const numLenBytes = firstLen & 0x7f;
    if (numLenBytes === 0 || numLenBytes > 4) {
      throw new Error(`DER: invalid length-of-length (${numLenBytes} bytes)`);
    }
    if (pos + numLenBytes > end) {
      throw new Error('DER: truncated long-form length field');
    }
    if (buf[pos] === 0x00) {
      throw new Error('DER: non-minimal long-form length (redundant leading 0x00)');
    }
    for (let i = 0; i < numLenBytes; i++) {
      contentLen = contentLen * 256 + buf[pos++]!;
    }
    if (contentLen < 128) {
      throw new Error(`DER: non-minimal length encoding (${contentLen} encoded in long form)`);
    }
  }

  if (contentLen > end - pos) {
    throw new Error(`DER: declared length ${contentLen} exceeds remaining buffer (${end - pos} bytes)`);
  }

  const contentStart = pos;
  const contentEnd = pos + contentLen;
  const content = buf.subarray(contentStart, contentEnd);
  const raw = buf.subarray(start, contentEnd);

  // Strict canonicality checks on primitive universal types.
  if (!constructed) {
    if (tag === 0x01) {
      if (content.length !== 1 || (content[0] !== 0x00 && content[0] !== 0xff)) {
        throw new Error('DER: non-canonical BOOLEAN encoding');
      }
    } else if (tag === 0x02) {
      if (content.length === 0) {
        throw new Error('DER: empty INTEGER');
      }
      if (content.length > 1) {
        if (content[0] === 0x00 && (content[1]! & 0x80) === 0) {
          throw new Error('DER: non-minimal INTEGER (redundant leading 0x00)');
        }
        if (content[0] === 0xff && (content[1]! & 0x80) !== 0) {
          throw new Error('DER: non-minimal INTEGER (redundant leading 0xFF)');
        }
      }
    } else if (tag === 0x03) {
      if (content.length === 0) {
        throw new Error('DER: empty BIT STRING');
      }
      const unusedBits = content[0]!;
      if (unusedBits > 7 || (content.length === 1 && unusedBits !== 0)) {
        throw new Error(`DER: invalid BIT STRING unused-bits header (${unusedBits})`);
      }
      if (unusedBits > 0 && (content[content.length - 1]! & ((1 << unusedBits) - 1)) !== 0) {
        throw new Error('DER: non-zero unused trailing bits in BIT STRING');
      }
    } else if (tag === 0x05) {
      if (content.length !== 0) {
        throw new Error('DER: NULL must have zero length');
      }
    } else if (tag === 0x06) {
      decodeOidBytes(content);
    }
    return {
      node: { tag, constructed: false, raw, content },
      nextOffset: contentEnd,
    };
  }

  const children: DerNode[] = [];
  let childPos = contentStart;
  while (childPos < contentEnd) {
    const parsed = parseDerNode(buf, childPos, contentEnd, depth + 1, maxDepth);
    children.push(parsed.node);
    childPos = parsed.nextOffset;
  }

  return {
    node: { tag, constructed: true, raw, content, children },
    nextOffset: contentEnd,
  };
}

/**
 * Strictly parses a single ASN.1 DER value from `input`, enforcing size and
 * depth bounds, canonical lengths and INTEGERs, no indefinite lengths, and no
 * trailing bytes.
 */
export function parseDer(input: Uint8Array, maxBytes = MAX_DER_BYTES, maxDepth = MAX_DER_DEPTH): DerNode {
  if (!(input instanceof Uint8Array) || input.length === 0) {
    throw new Error('DER: input must be a non-empty Uint8Array');
  }
  if (input.length > maxBytes) {
    throw new Error(`DER: input size ${input.length} exceeds MAX_DER_BYTES (${maxBytes})`);
  }
  const { node, nextOffset } = parseDerNode(input, 0, input.length, 0, maxDepth);
  if (nextOffset !== input.length) {
    throw new Error(`DER: trailing ${input.length - nextOffset} byte(s) after root TLV`);
  }
  return node;
}

function expectTag(node: DerNode | undefined, tag: number, context: string): DerNode {
  if (!node) {
    throw new Error(`${context}: missing expected ASN.1 tag 0x${tag.toString(16)}`);
  }
  if (node.tag !== tag) {
    throw new Error(`${context}: expected ASN.1 tag 0x${tag.toString(16)}, got 0x${node.tag.toString(16)}`);
  }
  return node;
}

function expectChildren(node: DerNode, context: string): readonly DerNode[] {
  if (!node.constructed || !node.children) {
    throw new Error(`${context}: expected constructed ASN.1 node`);
  }
  return node.children;
}

function parseAlgorithmIdentifier(node: DerNode, context: string): string {
  const seq = expectTag(node, 0x30, context);
  const children = expectChildren(seq, context);
  if (children.length < 1 || children.length > 2) {
    throw new Error(`${context}: AlgorithmIdentifier must have 1 or 2 elements`);
  }
  const oidNode = expectTag(children[0], 0x06, `${context}.algorithm`);
  return decodeOidBytes(oidNode.content);
}

function parseGeneralizedTime(node: DerNode, context: string): Date {
  const timeNode = expectTag(node, 0x18, context);
  const raw = Buffer.from(timeNode.content).toString('ascii');
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$/.exec(raw);
  if (!m) {
    throw new Error(`${context}: invalid DER GeneralizedTime ${JSON.stringify(raw)}`);
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fracStr = m[7];
  if (fracStr !== undefined && fracStr.endsWith('0')) {
    throw new Error(`${context}: non-canonical GeneralizedTime trailing fractional zero`);
  }
  const ms = fracStr ? Number(fracStr.slice(0, 3).padEnd(3, '0')) : 0;

  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    throw new Error(`${context}: out-of-range GeneralizedTime ${JSON.stringify(raw)}`);
  }
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
  if (
    !Number.isFinite(date.getTime()) ||
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    throw new Error(`${context}: invalid calendar GeneralizedTime ${JSON.stringify(raw)}`);
  }
  return date;
}

// ---------------------------------------------------------------------------
// RFC 3161 TimeStampReq Builder
// ---------------------------------------------------------------------------

function computeMessageImprint(
  dataOrDigest: Uint8Array,
  hashAlgorithm: Rfc3161HashAlgorithm,
  alreadyHashed: boolean,
): Buffer {
  const info = HASH_INFO[hashAlgorithm];
  if (!info) {
    throw new Error(`RFC 3161: unsupported hashAlgorithm ${JSON.stringify(hashAlgorithm)}`);
  }
  if (alreadyHashed) {
    if (dataOrDigest.length !== info.digestLen) {
      throw new Error(
        `RFC 3161: alreadyHashed digest length ${dataOrDigest.length} does not match ${hashAlgorithm} (${info.digestLen} bytes)`,
      );
    }
    return Buffer.from(dataOrDigest);
  }
  return createHash(hashAlgorithm).update(dataOrDigest).digest();
}

function normalizeNonce(input: bigint | Uint8Array | null | undefined): bigint | undefined {
  if (input === null) return undefined;
  if (input === undefined) {
    const bytes = randomBytes(8);
    // Ensure non-zero positive 64-bit integer.
    bytes[0] = (bytes[0]! & 0x7f) | 0x01;
    return BigInt(`0x${bytes.toString('hex')}`);
  }
  if (typeof input === 'bigint') {
    if (input < 0n) throw new Error('RFC 3161: nonce must be non-negative');
    return input;
  }
  if (input.length === 0) throw new Error('RFC 3161: nonce bytes must be non-empty');
  return BigInt(`0x${Buffer.from(input).toString('hex')}`);
}

/**
 * Encodes an RFC 3161 `TimeStampReq` (v1) in canonical ASN.1 DER.
 */
export function buildTimeStampReq(
  dataOrDigest: Uint8Array,
  opts: BuildTimeStampReqOptions = {},
): BuiltTimeStampReq {
  const hashAlgorithm = opts.hashAlgorithm ?? 'sha256';
  const alreadyHashed = opts.alreadyHashed ?? false;
  const certReq = opts.certReq ?? true;
  const messageImprint = computeMessageImprint(dataOrDigest, hashAlgorithm, alreadyHashed);
  const nonce = normalizeNonce(opts.nonce);

  const hashAlgId = encodeSequence([encodeOid(HASH_INFO[hashAlgorithm].oid), encodeNull()]);
  const imprintSeq = encodeSequence([hashAlgId, encodeOctetString(messageImprint)]);

  const fields: Buffer[] = [encodeNonNegativeInteger(1n), imprintSeq];
  if (opts.policyOid !== undefined) {
    fields.push(encodeOid(opts.policyOid));
  }
  if (nonce !== undefined) {
    fields.push(encodeNonNegativeInteger(nonce));
  }
  if (certReq) {
    fields.push(encodeBoolean(true));
  }

  return {
    der: encodeSequence(fields),
    hashAlgorithm,
    messageImprint,
    messageImprintHex: messageImprint.toString('hex'),
    nonce,
    policyOid: opts.policyOid,
    certReq,
  };
}

// ---------------------------------------------------------------------------
// Internal CMS / TSTInfo / X.509 Parsers
// ---------------------------------------------------------------------------

interface ParsedTstInfo {
  readonly policyOid: string;
  readonly hashAlgorithm: Rfc3161HashAlgorithm;
  readonly messageImprint: Buffer;
  readonly serialNumber: bigint;
  readonly genTime: Date;
  readonly nonce?: bigint;
}

interface ParsedSignerInfo {
  readonly version: number;
  readonly sid:
    | { readonly kind: 'issuerAndSerial'; readonly issuerRaw: Buffer; readonly serialNumber: bigint }
    | { readonly kind: 'subjectKeyIdentifier'; readonly ski: Buffer };
  readonly digestAlgorithm: Rfc3161HashAlgorithm;
  readonly signedAttrsNode?: DerNode;
  readonly signatureAlgorithmOid: string;
  readonly signature: Buffer;
}

interface ParsedSignedData {
  readonly tstInfoDer: Buffer;
  readonly tstInfo: ParsedTstInfo;
  readonly embeddedCerts: readonly X509Certificate[];
  readonly signerInfos: readonly ParsedSignerInfo[];
}

function parseTstInfo(tstInfoDer: Uint8Array): ParsedTstInfo {
  const root = expectTag(parseDer(tstInfoDer), 0x30, 'TSTInfo');
  const children = expectChildren(root, 'TSTInfo');
  if (children.length < 5) {
    throw new Error('TSTInfo: truncated SEQUENCE (expected at least 5 fields)');
  }

  const version = decodeNonNegativeBigInt(expectTag(children[0], 0x02, 'TSTInfo.version'), 'TSTInfo.version');
  if (version !== 1n) {
    throw new Error(`TSTInfo: unsupported version ${version.toString()} (expected 1)`);
  }

  const policyOid = decodeOidBytes(expectTag(children[1], 0x06, 'TSTInfo.policy').content);

  const imprintSeq = expectTag(children[2], 0x30, 'TSTInfo.messageImprint');
  const imprintChildren = expectChildren(imprintSeq, 'TSTInfo.messageImprint');
  if (imprintChildren.length !== 2) {
    throw new Error('TSTInfo.messageImprint: expected 2 elements');
  }
  const hashAlgOid = parseAlgorithmIdentifier(imprintChildren[0]!, 'TSTInfo.messageImprint.hashAlgorithm');
  const hashAlgorithm = OID_TO_HASH[hashAlgOid];
  if (!hashAlgorithm) {
    throw new Error(`TSTInfo.messageImprint: unsupported hash algorithm OID ${hashAlgOid}`);
  }
  const hashedMessage = Buffer.from(expectTag(imprintChildren[1], 0x04, 'TSTInfo.messageImprint.hashedMessage').content);
  if (hashedMessage.length !== HASH_INFO[hashAlgorithm].digestLen) {
    throw new Error(
      `TSTInfo.messageImprint: digest length ${hashedMessage.length} does not match ${hashAlgorithm} (${HASH_INFO[hashAlgorithm].digestLen})`,
    );
  }

  const serialNumber = decodeNonNegativeBigInt(
    expectTag(children[3], 0x02, 'TSTInfo.serialNumber'),
    'TSTInfo.serialNumber',
  );
  const genTime = parseGeneralizedTime(children[4]!, 'TSTInfo.genTime');

  let idx = 5;
  // accuracy Accuracy OPTIONAL (SEQUENCE 0x30)
  if (idx < children.length && children[idx]!.tag === 0x30) {
    idx += 1;
  }
  // ordering BOOLEAN DEFAULT FALSE (0x01)
  if (idx < children.length && children[idx]!.tag === 0x01) {
    idx += 1;
  }
  // nonce INTEGER OPTIONAL (0x02)
  let nonce: bigint | undefined;
  if (idx < children.length && children[idx]!.tag === 0x02) {
    nonce = decodeNonNegativeBigInt(children[idx]!, 'TSTInfo.nonce');
    idx += 1;
  }
  // tsa [0] GeneralName OPTIONAL (0xa0)
  if (idx < children.length && children[idx]!.tag === 0xa0) {
    idx += 1;
  }
  // extensions [1] IMPLICIT Extensions OPTIONAL (0xa1)
  if (idx < children.length && children[idx]!.tag === 0xa1) {
    idx += 1;
  }
  if (idx !== children.length) {
    throw new Error(`TSTInfo: unexpected trailing element tag 0x${children[idx]!.tag.toString(16)}`);
  }

  return {
    policyOid,
    hashAlgorithm,
    messageImprint: hashedMessage,
    serialNumber,
    genTime,
    nonce,
  };
}

function parseSignerInfo(node: DerNode): ParsedSignerInfo {
  const seq = expectTag(node, 0x30, 'SignerInfo');
  const children = expectChildren(seq, 'SignerInfo');
  if (children.length < 5) {
    throw new Error('SignerInfo: truncated SEQUENCE');
  }

  const versionBig = decodeNonNegativeBigInt(expectTag(children[0], 0x02, 'SignerInfo.version'), 'SignerInfo.version');
  if (versionBig !== 1n && versionBig !== 3n) {
    throw new Error(`SignerInfo: unsupported CMS version ${versionBig.toString()}`);
  }
  const version = Number(versionBig);

  let sid: ParsedSignerInfo['sid'];
  if (version === 1) {
    const ias = expectTag(children[1], 0x30, 'SignerInfo.sid(IssuerAndSerialNumber)');
    const iasChildren = expectChildren(ias, 'SignerInfo.sid(IssuerAndSerialNumber)');
    if (iasChildren.length !== 2) {
      throw new Error('SignerInfo.sid(IssuerAndSerialNumber): expected 2 elements');
    }
    const issuerNode = expectTag(iasChildren[0], 0x30, 'SignerInfo.sid.issuer');
    const serialNumber = decodeNonNegativeBigInt(
      expectTag(iasChildren[1], 0x02, 'SignerInfo.sid.serialNumber'),
      'SignerInfo.sid.serialNumber',
    );
    sid = { kind: 'issuerAndSerial', issuerRaw: Buffer.from(issuerNode.raw), serialNumber };
  } else {
    const skiNode = expectTag(children[1], 0x80, 'SignerInfo.sid(SubjectKeyIdentifier)');
    if (skiNode.constructed || skiNode.content.length === 0) {
      throw new Error('SignerInfo.sid(SubjectKeyIdentifier): invalid SKI');
    }
    sid = { kind: 'subjectKeyIdentifier', ski: Buffer.from(skiNode.content) };
  }

  const digestAlgOid = parseAlgorithmIdentifier(children[2]!, 'SignerInfo.digestAlgorithm');
  const digestAlgorithm = OID_TO_HASH[digestAlgOid];
  if (!digestAlgorithm) {
    throw new Error(`SignerInfo.digestAlgorithm: unsupported hash algorithm OID ${digestAlgOid}`);
  }

  let idx = 3;
  let signedAttrsNode: DerNode | undefined;
  if (idx < children.length && children[idx]!.tag === 0xa0) {
    signedAttrsNode = children[idx]!;
    idx += 1;
  }

  if (idx + 1 >= children.length) {
    throw new Error('SignerInfo: missing signatureAlgorithm or signature');
  }
  const signatureAlgorithmOid = parseAlgorithmIdentifier(children[idx]!, 'SignerInfo.signatureAlgorithm');
  idx += 1;
  const signature = Buffer.from(expectTag(children[idx], 0x04, 'SignerInfo.signature').content);
  idx += 1;

  // unsignedAttrs [1] IMPLICIT UnsignedAttributes OPTIONAL (0xa1)
  if (idx < children.length && children[idx]!.tag === 0xa1) {
    idx += 1;
  }
  if (idx !== children.length) {
    throw new Error(`SignerInfo: unexpected trailing element tag 0x${children[idx]!.tag.toString(16)}`);
  }

  return {
    version,
    sid,
    digestAlgorithm,
    signedAttrsNode,
    signatureAlgorithmOid,
    signature,
  };
}

function parseTimeStampToken(tokenDer: Uint8Array): ParsedSignedData {
  const contentInfo = expectTag(parseDer(tokenDer), 0x30, 'ContentInfo');
  const ciChildren = expectChildren(contentInfo, 'ContentInfo');
  if (ciChildren.length !== 2) {
    throw new Error('ContentInfo: expected 2 elements');
  }
  const contentType = decodeOidBytes(expectTag(ciChildren[0], 0x06, 'ContentInfo.contentType').content);
  if (contentType !== OID_SIGNED_DATA) {
    throw new Error(`ContentInfo: expected id-signedData (${OID_SIGNED_DATA}), got ${contentType}`);
  }
  const contentWrapper = expectTag(ciChildren[1], 0xa0, 'ContentInfo.content');
  const contentWrapperChildren = expectChildren(contentWrapper, 'ContentInfo.content');
  if (contentWrapperChildren.length !== 1) {
    throw new Error('ContentInfo.content: expected single explicit SignedData element');
  }

  const signedData = expectTag(contentWrapperChildren[0], 0x30, 'SignedData');
  const sdChildren = expectChildren(signedData, 'SignedData');
  if (sdChildren.length < 4) {
    throw new Error('SignedData: truncated SEQUENCE');
  }

  // version CMSVersion (INTEGER)
  decodeNonNegativeBigInt(expectTag(sdChildren[0], 0x02, 'SignedData.version'), 'SignedData.version');

  // digestAlgorithms SET OF AlgorithmIdentifier
  const digestAlgs = expectTag(sdChildren[1], 0x31, 'SignedData.digestAlgorithms');
  for (const alg of expectChildren(digestAlgs, 'SignedData.digestAlgorithms')) {
    parseAlgorithmIdentifier(alg, 'SignedData.digestAlgorithms[]');
  }

  // encapContentInfo
  const eci = expectTag(sdChildren[2], 0x30, 'SignedData.encapContentInfo');
  const eciChildren = expectChildren(eci, 'SignedData.encapContentInfo');
  if (eciChildren.length !== 2) {
    throw new Error('SignedData.encapContentInfo: expected eContentType and eContent');
  }
  const eContentType = decodeOidBytes(expectTag(eciChildren[0], 0x06, 'encapContentInfo.eContentType').content);
  if (eContentType !== OID_CT_TST_INFO) {
    throw new Error(`encapContentInfo: expected id-ct-TSTInfo (${OID_CT_TST_INFO}), got ${eContentType}`);
  }
  const eContentWrapper = expectTag(eciChildren[1], 0xa0, 'encapContentInfo.eContent');
  const eContentChildren = expectChildren(eContentWrapper, 'encapContentInfo.eContent');
  if (eContentChildren.length !== 1) {
    throw new Error('encapContentInfo.eContent: expected single OCTET STRING');
  }
  const tstInfoDer = Buffer.from(expectTag(eContentChildren[0], 0x04, 'encapContentInfo.eContent.octetString').content);
  const tstInfo = parseTstInfo(tstInfoDer);

  let idx = 3;
  const embeddedCerts: X509Certificate[] = [];
  // certificates [0] IMPLICIT CertificateSet OPTIONAL (0xa0)
  if (idx < sdChildren.length && sdChildren[idx]!.tag === 0xa0) {
    const certNodes = expectChildren(sdChildren[idx]!, 'SignedData.certificates');
    for (const certNode of certNodes) {
      if (certNode.tag !== 0x30) {
        throw new Error(`SignedData.certificates: expected X.509 Certificate SEQUENCE (0x30), got 0x${certNode.tag.toString(16)}`);
      }
      embeddedCerts.push(new X509Certificate(Buffer.from(certNode.raw)));
    }
    idx += 1;
  }
  // crls [1] IMPLICIT RevocationInfoChoices OPTIONAL (0xa1)
  if (idx < sdChildren.length && sdChildren[idx]!.tag === 0xa1) {
    idx += 1;
  }

  // signerInfos SET OF SignerInfo (0x31)
  const signerInfosNode = expectTag(sdChildren[idx], 0x31, 'SignedData.signerInfos');
  idx += 1;
  if (idx !== sdChildren.length) {
    throw new Error(`SignedData: unexpected trailing element tag 0x${sdChildren[idx]!.tag.toString(16)}`);
  }

  const signerInfoChildren = expectChildren(signerInfosNode, 'SignedData.signerInfos');
  if (signerInfoChildren.length === 0) {
    throw new Error('SignedData.signerInfos: must contain at least one SignerInfo');
  }
  const signerInfos = signerInfoChildren.map((child) => parseSignerInfo(child));

  return { tstInfoDer, tstInfo, embeddedCerts, signerInfos };
}

interface ParsedCertMetadata {
  readonly serialNumber: bigint;
  readonly issuerRaw: Buffer;
  readonly subjectRaw: Buffer;
  readonly subjectKeyIdentifier?: Buffer;
  readonly ekuOids: readonly string[];
  /** extKeyUsage extension `critical` flag; undefined when the extension is absent. */
  readonly ekuCritical?: boolean;
  /** BasicConstraints extension; undefined when the extension is absent. */
  readonly basicConstraints?: { readonly cA: boolean; readonly pathLenConstraint?: bigint };
}

function parseCertificateMetadata(cert: X509Certificate): ParsedCertMetadata {
  const root = expectTag(parseDer(cert.raw), 0x30, 'X509Certificate');
  const certChildren = expectChildren(root, 'X509Certificate');
  if (certChildren.length !== 3) {
    throw new Error('X509Certificate: expected 3 elements');
  }
  const tbs = expectTag(certChildren[0], 0x30, 'TBSCertificate');
  const tbsChildren = expectChildren(tbs, 'TBSCertificate');

  let idx = 0;
  // version [0] EXPLICIT OPTIONAL
  if (idx < tbsChildren.length && tbsChildren[idx]!.tag === 0xa0) {
    idx += 1;
  }
  if (idx + 5 >= tbsChildren.length) {
    throw new Error('TBSCertificate: truncated structure');
  }
  const serialNumber = decodeNonNegativeBigInt(
    expectTag(tbsChildren[idx], 0x02, 'TBSCertificate.serialNumber'),
    'TBSCertificate.serialNumber',
  );
  idx += 1; // serialNumber
  idx += 1; // signature AlgorithmIdentifier
  const issuerNode = expectTag(tbsChildren[idx], 0x30, 'TBSCertificate.issuer');
  const issuerRaw = Buffer.from(issuerNode.raw);
  idx += 1; // issuer
  idx += 1; // validity
  const subjectRaw = Buffer.from(expectTag(tbsChildren[idx], 0x30, 'TBSCertificate.subject').raw);
  idx += 1; // subject
  idx += 1; // subjectPublicKeyInfo

  let subjectKeyIdentifier: Buffer | undefined;
  const ekuOids: string[] = [];
  let ekuCritical: boolean | undefined;
  let basicConstraints: ParsedCertMetadata['basicConstraints'];

  // Optional fields: issuerUniqueID [1], subjectUniqueID [2], extensions [3] EXPLICIT SEQUENCE OF Extension
  for (; idx < tbsChildren.length; idx++) {
    const field = tbsChildren[idx]!;
    if (field.tag === 0xa3) {
      const extWrapper = expectChildren(field, 'TBSCertificate.extensions');
      if (extWrapper.length !== 1) throw new Error('TBSCertificate.extensions: expected single SEQUENCE');
      const extSeq = expectTag(extWrapper[0], 0x30, 'TBSCertificate.extensions.seq');
      for (const ext of expectChildren(extSeq, 'TBSCertificate.extensions.seq')) {
        const extChildren = expectChildren(expectTag(ext, 0x30, 'Extension'), 'Extension');
        if (extChildren.length < 2 || extChildren.length > 3) continue;
        const oid = decodeOidBytes(expectTag(extChildren[0], 0x06, 'Extension.extnID').content);
        const valueNode = extChildren.length === 3 ? extChildren[2] : extChildren[1];
        const extnValue = expectTag(valueNode, 0x04, 'Extension.extnValue').content;
        // critical BOOLEAN DEFAULT FALSE
        const critical =
          extChildren.length === 3 && expectTag(extChildren[1], 0x01, 'Extension.critical').content[0] === 0xff;
        if (oid === OID_EXT_KEY_USAGE) {
          if (ekuCritical !== undefined) {
            throw new Error('TBSCertificate.extensions: duplicate extKeyUsage extension');
          }
          ekuCritical = critical;
          const ekuSeq = expectTag(parseDer(extnValue), 0x30, 'ExtKeyUsageSyntax');
          for (const kpNode of expectChildren(ekuSeq, 'ExtKeyUsageSyntax')) {
            ekuOids.push(decodeOidBytes(expectTag(kpNode, 0x06, 'KeyPurposeId').content));
          }
        } else if (oid === OID_EXT_SUBJECT_KEY_ID) {
          const skiNode = expectTag(parseDer(extnValue), 0x04, 'SubjectKeyIdentifier');
          subjectKeyIdentifier = Buffer.from(skiNode.content);
        } else if (oid === OID_EXT_BASIC_CONSTRAINTS) {
          if (basicConstraints !== undefined) {
            throw new Error('TBSCertificate.extensions: duplicate basicConstraints extension');
          }
          // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }
          const bcChildren = expectChildren(expectTag(parseDer(extnValue), 0x30, 'BasicConstraints'), 'BasicConstraints');
          let bcIdx = 0;
          let cA = false;
          if (bcIdx < bcChildren.length && bcChildren[bcIdx]!.tag === 0x01) {
            cA = bcChildren[bcIdx]!.content[0] === 0xff;
            bcIdx += 1;
          }
          let pathLenConstraint: bigint | undefined;
          if (bcIdx < bcChildren.length) {
            pathLenConstraint = decodeNonNegativeBigInt(
              expectTag(bcChildren[bcIdx], 0x02, 'BasicConstraints.pathLenConstraint'),
              'BasicConstraints.pathLenConstraint',
            );
            bcIdx += 1;
          }
          if (bcIdx !== bcChildren.length) {
            throw new Error('BasicConstraints: unexpected trailing element');
          }
          basicConstraints = { cA, pathLenConstraint };
        }
      }
    }
  }

  return { serialNumber, issuerRaw, subjectRaw, subjectKeyIdentifier, ekuOids, ekuCritical, basicConstraints };
}

// ---------------------------------------------------------------------------
// TSA HTTPS Request & Response Handling
// ---------------------------------------------------------------------------

function validateTsaUrl(rawUrl: string, allowInsecureDevEndpoint: boolean): string {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    throw new Error('requestRfc3161Timestamp: tsaUrl must be a non-empty string');
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`requestRfc3161Timestamp: invalid tsaUrl ${JSON.stringify(rawUrl)}`);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('requestRfc3161Timestamp: credentials in tsaUrl are forbidden');
  }
  if (parsed.protocol !== 'https:' && !(allowInsecureDevEndpoint && parsed.protocol === 'http:')) {
    throw new Error(`requestRfc3161Timestamp: tsaUrl must use https: (got ${parsed.protocol})`);
  }
  return parsed.toString();
}

async function readBinaryResponse(res: FetchLikeResponse): Promise<Buffer> {
  if (typeof res.arrayBuffer === 'function') {
    return Buffer.from(await res.arrayBuffer());
  }
  const text = await res.text();
  const latin1 = Buffer.from(text, 'latin1');
  if (latin1.length > 0 && latin1[0] === 0x30) {
    return latin1;
  }
  const trimmed = text.trim();
  const b64 = Buffer.from(trimmed, 'base64');
  if (b64.length > 0 && b64.toString('base64') === trimmed) {
    return b64;
  }
  return latin1;
}

/**
 * Submits an RFC 3161 `TimeStampReq` over HTTPS (`application/timestamp-query`),
 * validates `PKIStatus` (0=granted or 1=grantedWithMods), checks `TSTInfo`
 * imprint and nonce against the request, and returns the raw DER token and
 * parsed timestamp metadata.
 */
export async function requestRfc3161Timestamp(
  tsaUrl: string,
  dataOrDigest: Uint8Array,
  opts: RequestRfc3161Options = {},
): Promise<Rfc3161TimestampResult> {
  const normalizedUrl = validateTsaUrl(tsaUrl, opts.allowInsecureDevEndpoint === true);
  const built = buildTimeStampReq(dataOrDigest, opts);
  const fetchImpl = opts.fetchImpl ?? defaultFetch;

  const res = await fetchImpl(normalizedUrl, {
    method: 'POST',
    headers: {
      ...opts.headers,
      'Content-Type': 'application/timestamp-query',
      Accept: 'application/timestamp-reply',
    },
    body: built.der,
  });
  if (!res.ok) {
    throw new Error(`requestRfc3161Timestamp: TSA responded with HTTP ${res.status}`);
  }

  const respBytes = await readBinaryResponse(res);
  const respRoot = expectTag(parseDer(respBytes), 0x30, 'TimeStampResp');
  const respChildren = expectChildren(respRoot, 'TimeStampResp');
  if (respChildren.length < 1 || respChildren.length > 2) {
    throw new Error('TimeStampResp: expected 1 or 2 elements');
  }

  const statusInfo = expectTag(respChildren[0], 0x30, 'PKIStatusInfo');
  const statusChildren = expectChildren(statusInfo, 'PKIStatusInfo');
  if (statusChildren.length < 1) {
    throw new Error('PKIStatusInfo: missing status');
  }
  const statusBig = decodeNonNegativeBigInt(expectTag(statusChildren[0], 0x02, 'PKIStatusInfo.status'), 'PKIStatus');
  const status = Number(statusBig);

  let statusText = '';
  if (statusChildren.length >= 2 && statusChildren[1]!.tag === 0x30) {
    const parts = expectChildren(statusChildren[1]!, 'PKIFreeText').map((n) => Buffer.from(n.content).toString('utf8'));
    statusText = parts.length > 0 ? ` (${parts.join('; ')})` : '';
  }

  if (status !== 0 && status !== 1) {
    throw new Error(`requestRfc3161Timestamp: TSA rejected request with PKIStatus ${status}${statusText}`);
  }
  if (respChildren.length < 2) {
    throw new Error('requestRfc3161Timestamp: TSA granted response missing timeStampToken');
  }

  const tokenNode = expectTag(respChildren[1], 0x30, 'TimeStampResp.timeStampToken');
  const tokenDer = Buffer.from(tokenNode.raw);
  const parsed = parseTimeStampToken(tokenDer);

  if (
    parsed.tstInfo.hashAlgorithm !== built.hashAlgorithm ||
    parsed.tstInfo.messageImprint.length !== built.messageImprint.length ||
    !timingSafeEqual(parsed.tstInfo.messageImprint, built.messageImprint)
  ) {
    throw new Error('requestRfc3161Timestamp: TSA returned TSTInfo messageImprint mismatch');
  }
  if (built.nonce !== undefined && parsed.tstInfo.nonce !== built.nonce) {
    throw new Error('requestRfc3161Timestamp: TSA returned TSTInfo nonce mismatch');
  }

  return {
    tsaUrl: normalizedUrl,
    status,
    tokenDer,
    tokenBase64: tokenDer.toString('base64'),
    genTime: parsed.tstInfo.genTime.toISOString(),
    serialNumber: parsed.tstInfo.serialNumber.toString(16),
    policyOid: parsed.tstInfo.policyOid,
    hashAlgorithm: parsed.tstInfo.hashAlgorithm,
    messageImprintHex: parsed.tstInfo.messageImprint.toString('hex'),
    nonce: parsed.tstInfo.nonce !== undefined ? parsed.tstInfo.nonce.toString(10) : undefined,
  };
}

// ---------------------------------------------------------------------------
// Offline RFC 3161 Token Verification
// ---------------------------------------------------------------------------

function isCertValidAt(cert: X509Certificate, at: Date): boolean {
  const t = at.getTime();
  return t >= cert.validFromDate.getTime() && t <= cert.validToDate.getTime();
}

function matchesSignerIdentifier(meta: ParsedCertMetadata, sid: ParsedSignerInfo['sid']): boolean {
  if (sid.kind === 'issuerAndSerial') {
    return meta.serialNumber === sid.serialNumber && Buffer.compare(meta.issuerRaw, sid.issuerRaw) === 0;
  }
  return meta.subjectKeyIdentifier !== undefined && Buffer.compare(meta.subjectKeyIdentifier, sid.ski) === 0;
}

/**
 * RFC 5280 §4.2.1.9 / §6.1.4 (k)-(m): the issuing CA must assert BasicConstraints
 * `cA: TRUE`, and its `pathLenConstraint` (when present) bounds the number of
 * non-self-issued intermediate CA certificates that may follow it in the path.
 */
function caPermitsPath(meta: ParsedCertMetadata, nonSelfIssuedBelow: number): 'ok' | 'notCa' | 'pathLen' {
  const bc = meta.basicConstraints;
  if (!bc || !bc.cA) return 'notCa';
  if (bc.pathLenConstraint !== undefined && BigInt(nonSelfIssuedBelow) > bc.pathLenConstraint) return 'pathLen';
  return 'ok';
}

function verifyCertificateChain(
  leaf: X509Certificate,
  intermediates: readonly X509Certificate[],
  trustAnchors: readonly X509Certificate[],
  at: Date,
): { ok: boolean; pathLenViolated: boolean } {
  const MAX_CHAIN_DEPTH = 8;
  const visited = new Set<string>([leaf.fingerprint256]);
  const metaCache = new Map<string, ParsedCertMetadata>();
  const metaOf = (cert: X509Certificate): ParsedCertMetadata => {
    let meta = metaCache.get(cert.fingerprint256);
    if (!meta) {
      meta = parseCertificateMetadata(cert);
      metaCache.set(cert.fingerprint256, meta);
    }
    return meta;
  };
  let pathLenViolated = false;

  /** `nonSelfIssuedBelow`: count of non-self-issued intermediate CAs already in the path below `current`'s issuer. */
  function walk(current: X509Certificate, depth: number, nonSelfIssuedBelow: number): boolean {
    if (depth > MAX_CHAIN_DEPTH) return false;

    for (const ca of trustAnchors) {
      if (ca.ca && isCertValidAt(ca, at) && current.checkIssued(ca) && current.verify(ca.publicKey)) {
        const permit = caPermitsPath(metaOf(ca), nonSelfIssuedBelow);
        if (permit === 'pathLen') pathLenViolated = true;
        if (permit === 'ok') return true;
      }
    }

    for (const inter of intermediates) {
      if (visited.has(inter.fingerprint256)) continue;
      if (!inter.ca || !isCertValidAt(inter, at)) continue;
      if (current.checkIssued(inter) && current.verify(inter.publicKey)) {
        const interMeta = metaOf(inter);
        const permit = caPermitsPath(interMeta, nonSelfIssuedBelow);
        if (permit === 'pathLen') pathLenViolated = true;
        if (permit !== 'ok') continue;
        const selfIssued = Buffer.compare(interMeta.subjectRaw, interMeta.issuerRaw) === 0;
        visited.add(inter.fingerprint256);
        if (walk(inter, depth + 1, nonSelfIssuedBelow + (selfIssued ? 0 : 1))) return true;
        visited.delete(inter.fingerprint256);
      }
    }
    return false;
  }

  return { ok: walk(leaf, 0, 0), pathLenViolated };
}

// ---------------------------------------------------------------------------
// RFC 5035 / RFC 5816 Signing-Certificate (ESSCertID / ESSCertIDv2) Binding
// ---------------------------------------------------------------------------

interface EssCertRef {
  readonly attr: 'signingCertificate' | 'signingCertificateV2';
  readonly hashAlgorithm: 'sha1' | Rfc3161HashAlgorithm;
  readonly certHash: Buffer;
  readonly issuerSerial?: { readonly directoryNames: readonly Buffer[]; readonly serialNumber: bigint };
}

function parseIssuerSerial(node: DerNode | undefined, context: string): NonNullable<EssCertRef['issuerSerial']> {
  // IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }
  const children = expectChildren(expectTag(node, 0x30, context), context);
  if (children.length !== 2) {
    throw new Error(`${context}: expected 2 elements`);
  }
  const generalNames = expectChildren(expectTag(children[0], 0x30, `${context}.issuer`), `${context}.issuer`);
  if (generalNames.length === 0) {
    throw new Error(`${context}.issuer: GeneralNames must not be empty`);
  }
  const directoryNames: Buffer[] = [];
  for (const gn of generalNames) {
    // directoryName [4] EXPLICIT Name
    if (gn.tag === 0xa4) {
      const inner = expectChildren(gn, `${context}.issuer.directoryName`);
      if (inner.length !== 1) throw new Error(`${context}.issuer.directoryName: expected single Name`);
      directoryNames.push(Buffer.from(expectTag(inner[0], 0x30, `${context}.issuer.directoryName`).raw));
    }
  }
  const serialNumber = decodeNonNegativeBigInt(
    expectTag(children[1], 0x02, `${context}.serialNumber`),
    `${context}.serialNumber`,
  );
  return { directoryNames, serialNumber };
}

/**
 * Parses a SigningCertificate (ESSCertID, SHA-1) or SigningCertificateV2
 * (ESSCertIDv2, default SHA-256) attribute value and returns the first
 * ESSCertID, which per RFC 5035 §5.4 identifies the signing certificate.
 */
function parseSigningCertificateAttr(attrValues: readonly DerNode[], v2: boolean): EssCertRef {
  const attr = v2 ? 'signingCertificateV2' : 'signingCertificate';
  if (attrValues.length !== 1) {
    throw new Error(`SignerInfo ${attr} attribute must have exactly 1 value`);
  }
  const scChildren = expectChildren(expectTag(attrValues[0], 0x30, attr), attr);
  if (scChildren.length < 1 || scChildren.length > 2) {
    throw new Error(`${attr}: expected certs and optional policies`);
  }
  const certs = expectChildren(expectTag(scChildren[0], 0x30, `${attr}.certs`), `${attr}.certs`);
  if (certs.length === 0) {
    throw new Error(`${attr}.certs: must contain at least one ESSCertID`);
  }
  const idCtx = v2 ? `${attr}.certs[0](ESSCertIDv2)` : `${attr}.certs[0](ESSCertID)`;
  const idChildren = expectChildren(expectTag(certs[0], 0x30, idCtx), idCtx);

  let idx = 0;
  let hashAlgorithm: EssCertRef['hashAlgorithm'] = v2 ? 'sha256' : 'sha1';
  // ESSCertIDv2.hashAlgorithm AlgorithmIdentifier DEFAULT {algorithm id-sha256}
  if (v2 && idChildren[idx]?.tag === 0x30) {
    const oid = parseAlgorithmIdentifier(idChildren[idx]!, `${idCtx}.hashAlgorithm`);
    const hash = OID_TO_HASH[oid];
    if (!hash) {
      throw new Error(`${idCtx}: unsupported hash algorithm OID ${oid}`);
    }
    hashAlgorithm = hash;
    idx += 1;
  }
  const certHash = Buffer.from(expectTag(idChildren[idx], 0x04, `${idCtx}.certHash`).content);
  idx += 1;
  let issuerSerial: EssCertRef['issuerSerial'];
  if (idx < idChildren.length) {
    issuerSerial = parseIssuerSerial(idChildren[idx], `${idCtx}.issuerSerial`);
    idx += 1;
  }
  if (idx !== idChildren.length) {
    throw new Error(`${idCtx}: unexpected trailing element`);
  }
  return { attr, hashAlgorithm, certHash, issuerSerial };
}

function checkEssCertRef(ref: EssCertRef, cert: X509Certificate, meta: ParsedCertMetadata): string | undefined {
  const digest = createHash(ref.hashAlgorithm).update(cert.raw).digest();
  if (ref.certHash.length !== digest.length || !timingSafeEqual(ref.certHash, digest)) {
    return `SignerInfo ${ref.attr} certHash (${ref.hashAlgorithm}) does not match the TSA signing certificate`;
  }
  if (ref.issuerSerial) {
    if (ref.issuerSerial.serialNumber !== meta.serialNumber) {
      return `SignerInfo ${ref.attr} issuerSerial.serialNumber does not match the TSA signing certificate`;
    }
    if (
      ref.issuerSerial.directoryNames.length > 0 &&
      !ref.issuerSerial.directoryNames.some((dn) => Buffer.compare(dn, meta.issuerRaw) === 0)
    ) {
      return `SignerInfo ${ref.attr} issuerSerial.issuer does not match the TSA signing certificate issuer`;
    }
  }
  return undefined;
}

function verifySignedAttrsAndSignature(
  signerInfo: ParsedSignerInfo,
  tstInfoDer: Buffer,
  tsaCert: X509Certificate,
  tsaMeta: ParsedCertMetadata,
): { ok: true } | { ok: false; error: string } {
  const sigSpec = SIG_ALG_SPECS[signerInfo.signatureAlgorithmOid];
  if (!sigSpec) {
    return { ok: false, error: `unsupported SignerInfo signatureAlgorithm OID ${signerInfo.signatureAlgorithmOid}` };
  }
  if (tsaCert.publicKey.asymmetricKeyType !== sigSpec.keyType) {
    return {
      ok: false,
      error: `TSA public key type ${tsaCert.publicKey.asymmetricKeyType ?? 'unknown'} does not match signatureAlgorithm (${sigSpec.keyType})`,
    };
  }
  if (sigSpec.fixedHash !== undefined && sigSpec.fixedHash !== signerInfo.digestAlgorithm) {
    return {
      ok: false,
      error: `SignerInfo digestAlgorithm (${signerInfo.digestAlgorithm}) does not match signatureAlgorithm hash (${sigSpec.fixedHash})`,
    };
  }

  if (!signerInfo.signedAttrsNode) {
    return { ok: false, error: 'SignerInfo.signedAttrs is required for id-ct-TSTInfo (RFC 5652 §5.3)' };
  }

  const attrs = expectChildren(signerInfo.signedAttrsNode, 'SignerInfo.signedAttrs');
  let seenContentType = false;
  let seenMessageDigest = false;
  let essV1: EssCertRef | undefined;
  let essV2: EssCertRef | undefined;

  for (const attr of attrs) {
    const attrChildren = expectChildren(expectTag(attr, 0x30, 'Attribute'), 'Attribute');
    if (attrChildren.length !== 2) {
      return { ok: false, error: 'SignerInfo.signedAttrs contains malformed Attribute' };
    }
    const attrType = decodeOidBytes(expectTag(attrChildren[0], 0x06, 'Attribute.attrType').content);
    const attrValues = expectChildren(expectTag(attrChildren[1], 0x31, 'Attribute.attrValues'), 'Attribute.attrValues');

    if (attrType === OID_CONTENT_TYPE) {
      if (seenContentType) return { ok: false, error: 'SignerInfo.signedAttrs contains duplicate contentType attribute' };
      if (attrValues.length !== 1) return { ok: false, error: 'SignerInfo contentType attribute must have exactly 1 value' };
      const ctOid = decodeOidBytes(expectTag(attrValues[0], 0x06, 'contentType.value').content);
      if (ctOid !== OID_CT_TST_INFO) {
        return { ok: false, error: `SignerInfo contentType ${ctOid} does not match id-ct-TSTInfo` };
      }
      seenContentType = true;
    } else if (attrType === OID_MESSAGE_DIGEST) {
      if (seenMessageDigest) return { ok: false, error: 'SignerInfo.signedAttrs contains duplicate messageDigest attribute' };
      if (attrValues.length !== 1) return { ok: false, error: 'SignerInfo messageDigest attribute must have exactly 1 value' };
      const attrDigest = Buffer.from(expectTag(attrValues[0], 0x04, 'messageDigest.value').content);
      const expectedDigest = createHash(signerInfo.digestAlgorithm).update(tstInfoDer).digest();
      if (attrDigest.length !== expectedDigest.length || !timingSafeEqual(attrDigest, expectedDigest)) {
        return { ok: false, error: 'SignerInfo messageDigest does not match TSTInfo DER digest' };
      }
      seenMessageDigest = true;
    } else if (attrType === OID_AA_SIGNING_CERTIFICATE) {
      if (essV1) return { ok: false, error: 'SignerInfo.signedAttrs contains duplicate signingCertificate attribute' };
      essV1 = parseSigningCertificateAttr(attrValues, false);
    } else if (attrType === OID_AA_SIGNING_CERTIFICATE_V2) {
      if (essV2) return { ok: false, error: 'SignerInfo.signedAttrs contains duplicate signingCertificateV2 attribute' };
      essV2 = parseSigningCertificateAttr(attrValues, true);
    }
  }

  if (!seenContentType) {
    return { ok: false, error: 'SignerInfo.signedAttrs missing required contentType attribute' };
  }
  if (!seenMessageDigest) {
    return { ok: false, error: 'SignerInfo.signedAttrs missing required messageDigest attribute' };
  }

  // RFC 5652 §5.4: re-tag IMPLICIT [0] (0xA0) to EXPLICIT SET OF (0x31) before verifying.
  const dataToVerify = Buffer.from(signerInfo.signedAttrsNode.raw);
  dataToVerify[0] = 0x31;

  const verifyAlg = sigSpec.keyType === 'ed25519' ? null : signerInfo.digestAlgorithm;
  let validSig = false;
  try {
    validSig = verify(verifyAlg, dataToVerify, tsaCert.publicKey, signerInfo.signature);
  } catch {
    validSig = false;
  }
  if (!validSig) {
    return { ok: false, error: 'CMS SignerInfo cryptographic signature verification failed' };
  }

  // RFC 5816 §2.2.1 / RFC 5035: the signed signingCertificate(V2) attribute binds the
  // signature to the TSA certificate, defeating certificate substitution. Checked after
  // the signature so that only TSA-asserted (signed) bindings are evaluated.
  if (!essV1 && !essV2) {
    return {
      ok: false,
      error:
        'SignerInfo.signedAttrs missing required signingCertificate (ESSCertID) or signingCertificateV2 (ESSCertIDv2) attribute (RFC 5816)',
    };
  }
  for (const ref of [essV2, essV1]) {
    if (!ref) continue;
    const mismatch = checkEssCertRef(ref, tsaCert, tsaMeta);
    if (mismatch) return { ok: false, error: mismatch };
  }
  return { ok: true };
}

function decodeTokenInput(token: Uint8Array | string): Buffer {
  if (typeof token === 'string') {
    const trimmed = token.trim();
    if (trimmed.length === 0) {
      throw new Error('RFC 3161 token base64 string is empty');
    }
    const buf = Buffer.from(trimmed, 'base64');
    if (buf.length === 0 || buf.toString('base64') !== trimmed) {
      throw new Error('RFC 3161 token string is not canonical base64');
    }
    return buf;
  }
  return Buffer.from(token);
}

/**
 * Verifies an RFC 3161 `TimeStampToken` 100% offline.
 *
 * Fail-closed: requires `trustedCaPems` or `trustedTsaCertPem`, enforces strict
 * ASN.1 DER parsing, verifies `TSTInfo.messageImprint` (constant-time),
 * optional nonce/policy, CMS `SignerInfo` signature (including RFC 5652 §5.4
 * `signedAttrs`), trust-anchor chain or pinned TSA cert, validity window at
 * `genTime`, critical `id-kp-timeStamping` EKU (`1.3.6.1.5.5.7.3.8`, RFC 3161
 * §2.3), RFC 5816 `ESSCertID`/`ESSCertIDv2` signing-certificate binding, and
 * CA `BasicConstraints` `cA`/`pathLenConstraint` along the TSA chain.
 */
export function verifyRfc3161Token(
  token: Uint8Array | string,
  expectedDataOrDigest: Uint8Array,
  opts: VerifyRfc3161Options,
): Rfc3161VerificationResult {
  try {
    const hasPinned = typeof opts?.trustedTsaCertPem === 'string' && opts.trustedTsaCertPem.trim().length > 0;
    const hasCas = Array.isArray(opts?.trustedCaPems) && opts.trustedCaPems.length > 0;
    if (!hasPinned && !hasCas) {
      return {
        ok: false,
        error: 'RFC 3161 verification requires trustedCaPems or trustedTsaCertPem (fail-closed)',
      };
    }

    const tokenBytes = decodeTokenInput(token);
    const parsed = parseTimeStampToken(tokenBytes);
    const { tstInfo, tstInfoDer, embeddedCerts, signerInfos } = parsed;

    // 1. Check MessageImprint against expected data/digest (constant-time).
    const expectedImprint = computeMessageImprint(
      expectedDataOrDigest,
      tstInfo.hashAlgorithm,
      opts.alreadyHashed === true,
    );
    if (
      tstInfo.messageImprint.length !== expectedImprint.length ||
      !timingSafeEqual(tstInfo.messageImprint, expectedImprint)
    ) {
      return { ok: false, error: 'TSTInfo messageImprint does not match expected data digest' };
    }

    // 2. Check optional nonce and policy OID expectations.
    if (opts.expectedNonce !== undefined) {
      const expectedNonceBig = typeof opts.expectedNonce === 'bigint' ? opts.expectedNonce : BigInt(opts.expectedNonce);
      if (tstInfo.nonce === undefined || tstInfo.nonce !== expectedNonceBig) {
        return { ok: false, error: 'TSTInfo nonce does not match expectedNonce' };
      }
    }
    if (opts.expectedPolicyOid !== undefined && tstInfo.policyOid !== opts.expectedPolicyOid) {
      return {
        ok: false,
        error: `TSTInfo policy OID ${tstInfo.policyOid} does not match expected ${opts.expectedPolicyOid}`,
      };
    }

    // 3. Parse caller trust anchors.
    const pinnedTsaCert = hasPinned ? new X509Certificate(opts.trustedTsaCertPem!) : undefined;
    const trustedCaCerts = hasCas ? opts.trustedCaPems!.map((pem) => new X509Certificate(pem)) : [];

    // Candidate certs for SignerInfo lookup: embedded certs plus pinned TSA cert (if supplied).
    const candidates: X509Certificate[] = [...embeddedCerts];
    if (pinnedTsaCert && !candidates.some((c) => Buffer.compare(c.raw, pinnedTsaCert.raw) === 0)) {
      candidates.push(pinnedTsaCert);
    }

    const signerInfo = signerInfos[0]!;
    let matchedCert: X509Certificate | undefined;
    let matchedMeta: ParsedCertMetadata | undefined;
    for (const candidate of candidates) {
      const meta = parseCertificateMetadata(candidate);
      if (matchesSignerIdentifier(meta, signerInfo.sid)) {
        matchedCert = candidate;
        matchedMeta = meta;
        break;
      }
    }
    if (!matchedCert || !matchedMeta) {
      return { ok: false, error: 'no TSA signing certificate matches SignerInfo signer identifier' };
    }

    // 4. Trust-anchor enforcement (pinned cert and/or CA chain).
    if (pinnedTsaCert) {
      if (Buffer.compare(matchedCert.raw, pinnedTsaCert.raw) !== 0) {
        return { ok: false, error: 'TSA signing certificate does not match pinned trustedTsaCertPem' };
      }
    }
    if (trustedCaCerts.length > 0) {
      const chain = verifyCertificateChain(matchedCert, embeddedCerts, trustedCaCerts, tstInfo.genTime);
      if (!chain.ok) {
        return {
          ok: false,
          error: chain.pathLenViolated
            ? 'TSA certificate chain failed verification against trustedCaPems (BasicConstraints pathLenConstraint exceeded)'
            : 'TSA certificate chain failed verification against trustedCaPems',
        };
      }
    }

    // 5. Validity window check at genTime.
    if (!isCertValidAt(matchedCert, tstInfo.genTime)) {
      return {
        ok: false,
        error: `TSA certificate is not valid at genTime ${tstInfo.genTime.toISOString()} (valid ${matchedCert.validFromDate.toISOString()} to ${matchedCert.validToDate.toISOString()})`,
      };
    }

    // 6. Extended Key Usage check (id-kp-timeStamping).
    if (opts.requireTimeStampingEku !== false) {
      if (!matchedMeta.ekuOids.includes(OID_KP_TIME_STAMPING)) {
        return {
          ok: false,
          error: `TSA certificate is missing required Extended Key Usage id-kp-timeStamping (${OID_KP_TIME_STAMPING})`,
        };
      }
      if (matchedMeta.ekuCritical !== true) {
        return {
          ok: false,
          error: 'TSA certificate Extended Key Usage extension must be marked critical (RFC 3161 §2.3)',
        };
      }
    }

    // 7. CMS SignerInfo signature + signedAttrs verification.
    const sigCheck = verifySignedAttrsAndSignature(signerInfo, tstInfoDer, matchedCert, matchedMeta);
    if (!sigCheck.ok) {
      return { ok: false, error: sigCheck.error };
    }

    return {
      ok: true,
      genTime: tstInfo.genTime.toISOString(),
      serialNumber: tstInfo.serialNumber.toString(16),
      policyOid: tstInfo.policyOid,
      hashAlgorithm: tstInfo.hashAlgorithm,
      messageImprintHex: tstInfo.messageImprint.toString('hex'),
      nonce: tstInfo.nonce !== undefined ? tstInfo.nonce.toString(10) : undefined,
      tsaSubject: matchedCert.subject,
      tsaFingerprint256: matchedCert.fingerprint256,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// ---------------------------------------------------------------------------
// DSSE Envelope Timestamp Helper
// ---------------------------------------------------------------------------

/**
 * Requests an RFC 3161 timestamp over the raw signature bytes of the first
 * signature in a DSSE envelope, allowing DSSE bundles to carry an offline-
 * verifiable timestamp receipt alongside Rekor transparency proofs.
 */
export async function timestampDsseEnvelope(
  envelope: DsseEnvelope,
  tsaUrl: string,
  opts: RequestRfc3161Options = {},
): Promise<Rfc3161TimestampResult> {
  if (!envelope || !Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
    throw new Error('timestampDsseEnvelope: DSSE envelope must contain at least one signature');
  }
  const sigB64 = envelope.signatures[0]?.sig;
  if (typeof sigB64 !== 'string' || sigB64.length === 0) {
    throw new Error('timestampDsseEnvelope: DSSE envelope signature[0].sig is missing');
  }
  const sigBytes = Buffer.from(sigB64, 'base64');
  if (sigBytes.length === 0 || sigBytes.toString('base64') !== sigB64) {
    throw new Error('timestampDsseEnvelope: DSSE envelope signature[0].sig is not canonical base64');
  }
  return requestRfc3161Timestamp(tsaUrl, sigBytes, { ...opts, alreadyHashed: false });
}
