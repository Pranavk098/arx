/**
 * Single-use, short-TTL HITL (human-in-the-loop) approval tokens.
 *
 * A token is `<base64url(canonicalJson(payload))>.<base64url(signature)>` signed with
 * either HMAC-SHA256 or Ed25519. The payload is bound strictly to the server, tool,
 * canonical argument digest, and principal, so a token cannot be replayed, reused for
 * different arguments ("bait-and-switch"), or presented by a different identity.
 */
import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  KeyObject,
  randomBytes,
  sign,
  timingSafeEqual,
  verify,
} from 'node:crypto';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';

export type HitlAlgorithm = 'hmac-sha256' | 'ed25519';

export interface HitlTokenPayload {
  serverId: string;
  toolName: string;
  argsSha256: string;
  principalId: string;
  iat: number;
  exp: number;
  nonce: string;
}

export type HitlVerificationReason =
  | 'malformed'
  | 'invalid-signature'
  | 'expired'
  | 'binding-mismatch'
  | 'replay';

export interface HitlVerification {
  ok: boolean;
  reason?: HitlVerificationReason;
  payload?: HitlTokenPayload;
}

export type HitlAuthorityOptions =
  | { algorithm: 'hmac-sha256'; secret: string | Uint8Array }
  | { algorithm: 'ed25519'; privateKey: string | Buffer | KeyObject; publicKey: string | Buffer | KeyObject };

export interface HitlIssueInput {
  serverId: string;
  toolName: string;
  args: Record<string, unknown>;
  principalId: string;
  ttlMs?: number;
  nowMs?: number;
}

export interface HitlVerifyInput {
  serverId: string;
  toolName: string;
  argsSha256: string;
  principalId: string;
  nowMs?: number;
}

const DEFAULT_TTL_MS = 30_000;

function isPayload(v: unknown): v is HitlTokenPayload {
  if (v === null || typeof v !== 'object') return false;
  const p = v as Record<string, unknown>;
  return (
    typeof p.serverId === 'string' &&
    typeof p.toolName === 'string' &&
    typeof p.argsSha256 === 'string' &&
    typeof p.principalId === 'string' &&
    typeof p.iat === 'number' &&
    typeof p.exp === 'number' &&
    typeof p.nonce === 'string'
  );
}

export class HitlTokenAuthority {
  readonly algorithm: HitlAlgorithm;
  private readonly secret?: Buffer;
  private readonly privateKey?: KeyObject;
  private readonly publicKey?: KeyObject;
  // Never pruned: a single-use guarantee is permanent for the authority's lifetime.
  private readonly consumed: Set<string> = new Set();

  constructor(opts: HitlAuthorityOptions) {
    this.algorithm = opts.algorithm;
    if (opts.algorithm === 'hmac-sha256') {
      this.secret = Buffer.from(opts.secret);
    } else {
      this.privateKey = normalizePrivateKey(opts.privateKey);
      this.publicKey = normalizePublicKey(opts.publicKey);
    }
  }

  static generateEd25519(): { publicKey: KeyObject; privateKey: KeyObject } {
    return generateKeyPairSync('ed25519');
  }

  issue(input: HitlIssueInput): string {
    const ttlMs = input.ttlMs ?? DEFAULT_TTL_MS;
    const now = input.nowMs ?? Date.now();
    const payload: HitlTokenPayload = {
      serverId: input.serverId,
      toolName: input.toolName,
      argsSha256: sha256Hex(canonicalJson(input.args)),
      principalId: input.principalId,
      iat: now,
      exp: now + ttlMs,
      nonce: randomBytes(16).toString('hex'),
    };
    const body = canonicalJson(payload);
    const sig = this.sign(body);
    return `${Buffer.from(body, 'utf8').toString('base64url')}.${sig.toString('base64url')}`;
  }

  verify(token: string, input: HitlVerifyInput): HitlVerification {
    const dot = token.indexOf('.');
    if (dot <= 0) return { ok: false, reason: 'malformed' };
    const payloadPart = token.slice(0, dot);
    const sigPart = token.slice(dot + 1);
    const payloadBytes = Buffer.from(payloadPart, 'base64url');
    const sig = Buffer.from(sigPart, 'base64url');
    if (payloadBytes.toString('base64url') !== payloadPart || sig.toString('base64url') !== sigPart) {
      return { ok: false, reason: 'invalid-signature' };
    }
    const body = payloadBytes.toString('utf8');
    if (!this.verifySignature(body, sig)) return { ok: false, reason: 'invalid-signature' };

    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      return { ok: false, reason: 'malformed' };
    }
    if (!isPayload(parsed)) return { ok: false, reason: 'malformed' };

    const now = input.nowMs ?? Date.now();
    if (now > parsed.exp) return { ok: false, reason: 'expired', payload: parsed };

    if (
      parsed.serverId !== input.serverId ||
      parsed.toolName !== input.toolName ||
      parsed.principalId !== input.principalId ||
      parsed.argsSha256 !== input.argsSha256
    ) {
      return { ok: false, reason: 'binding-mismatch', payload: parsed };
    }

    if (this.consumed.has(parsed.nonce)) return { ok: false, reason: 'replay', payload: parsed };
    this.consumed.add(parsed.nonce);
    return { ok: true, payload: parsed };
  }

  private sign(body: string): Buffer {
    if (this.algorithm === 'hmac-sha256') {
      return createHmac('sha256', this.secret!).update(body).digest();
    }
    return sign(null, Buffer.from(body, 'utf8'), this.privateKey!);
  }

  private verifySignature(body: string, sig: Buffer): boolean {
    if (this.algorithm === 'hmac-sha256') {
      const expected = createHmac('sha256', this.secret!).update(body).digest();
      return expected.length === sig.length && timingSafeEqual(expected, sig);
    }
    return verify(null, Buffer.from(body, 'utf8'), this.publicKey!, sig);
  }
}

// createPrivateKey/createPublicKey do not accept an existing KeyObject, so pass it through.
function normalizePrivateKey(key: string | Buffer | KeyObject): KeyObject {
  return key instanceof KeyObject ? key : createPrivateKey(key);
}

function normalizePublicKey(key: string | Buffer | KeyObject): KeyObject {
  return key instanceof KeyObject ? key : createPublicKey(key);
}
