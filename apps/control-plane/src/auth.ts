/**
 * SSO assertion verification (OIDC JWT / structured SAML assertion), signed session
 * tokens and the RBAC permission matrix for the ARX control plane.
 *
 * Everything here uses `node:crypto` only. Signature checks are constant-time where a
 * shared secret is involved, and every failure surfaces as a typed `AuthError` carrying the
 * HTTP status the server should return (401 authentication / 403 authorization).
 */
import { createHmac, createPublicKey, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import { canonicalJson } from '@arx-sec/ir';
import { isRole, type Role, type User } from './store.js';

export class AuthError extends Error {
  constructor(
    readonly status: 401 | 403,
    message: string,
  ) {
    super(message);
    this.name = 'AuthError';
  }
}

// ── SSO ──────────────────────────────────────────────────────────────────────

export type SsoAlgorithm = 'HS256' | 'EdDSA' | 'RS256';

/** One trusted identity provider, bound to exactly one tenant. */
export interface TrustedIdpConfig {
  issuer: string;
  tenantId: string;
  algorithm: SsoAlgorithm;
  /** Shared secret for HS256. */
  sharedSecret?: string;
  /** SPKI PEM public key for EdDSA (Ed25519) / RS256. */
  publicKeyPem?: string;
  /** Expected `aud` claim, when the IdP sets one. */
  audience?: string;
  clockSkewSeconds?: number;
}

/** A structured SAML assertion: attribute claims plus a detached signature over their canonical JSON. */
export interface SamlAssertion {
  format: 'saml';
  claims: Record<string, unknown>;
  signatureBase64: string;
}

export type SsoAssertion = string | SamlAssertion;

export interface SsoIdentity {
  protocol: 'oidc' | 'saml';
  issuer: string;
  subject: string;
  email: string;
  displayName: string;
  tenantId: string;
  role: Role;
  groups: string[];
  exp: number;
}

const b64urlDecode = (s: string): Buffer => Buffer.from(s, 'base64url');

function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

function verifyBytes(idp: TrustedIdpConfig, data: Buffer, sig: Buffer): boolean {
  switch (idp.algorithm) {
    case 'HS256': {
      if (!idp.sharedSecret) throw new AuthError(401, `IdP ${idp.issuer} has no HS256 shared secret configured`);
      return safeEqual(createHmac('sha256', idp.sharedSecret).update(data).digest(), sig);
    }
    case 'EdDSA':
    case 'RS256': {
      if (!idp.publicKeyPem) throw new AuthError(401, `IdP ${idp.issuer} has no public key configured`);
      const key = createPublicKey(idp.publicKeyPem);
      const expected = idp.algorithm === 'EdDSA' ? 'ed25519' : 'rsa';
      if (key.asymmetricKeyType !== expected) throw new AuthError(401, `IdP ${idp.issuer} key is not ${expected}`);
      try {
        return cryptoVerify(idp.algorithm === 'EdDSA' ? null : 'sha256', data, key, sig);
      } catch {
        return false;
      }
    }
  }
}

/** Peeks the unverified `iss` so the caller can select the matching trusted IdP. Never trust the result alone. */
export function peekAssertionIssuer(assertion: SsoAssertion): string | undefined {
  try {
    if (typeof assertion === 'string') {
      const payload = JSON.parse(b64urlDecode(assertion.split('.')[1] ?? '').toString('utf8')) as { iss?: unknown };
      return typeof payload.iss === 'string' ? payload.iss : undefined;
    }
    return typeof assertion?.claims?.iss === 'string' ? assertion.claims.iss : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Verifies a signed OIDC ID token (compact JWS) or a structured SAML assertion against one
 * trusted IdP. Rejects: bad/forged signature, `alg` mismatch (incl. `none`), wrong issuer,
 * wrong audience, expired or not-yet-valid tokens, a tenant other than the IdP's own tenant,
 * and unknown roles.
 */
export function verifySsoAssertion(assertion: SsoAssertion, idp: TrustedIdpConfig, now: Date = new Date()): SsoIdentity {
  let claims: Record<string, unknown>;
  let protocol: SsoIdentity['protocol'];

  if (typeof assertion === 'string') {
    protocol = 'oidc';
    const parts = assertion.split('.');
    if (parts.length !== 3) throw new AuthError(401, 'malformed OIDC token');
    const [h, p, s] = parts as [string, string, string];
    let header: { alg?: unknown };
    try {
      header = JSON.parse(b64urlDecode(h).toString('utf8')) as { alg?: unknown };
      claims = JSON.parse(b64urlDecode(p).toString('utf8')) as Record<string, unknown>;
    } catch {
      throw new AuthError(401, 'malformed OIDC token');
    }
    if (header.alg !== idp.algorithm) throw new AuthError(401, `unexpected token alg ${String(header.alg)}`);
    if (!verifyBytes(idp, Buffer.from(`${h}.${p}`, 'utf8'), b64urlDecode(s))) throw new AuthError(401, 'invalid SSO signature');
  } else if (assertion && typeof assertion === 'object' && assertion.format === 'saml' && assertion.claims && typeof assertion.claims === 'object') {
    protocol = 'saml';
    claims = assertion.claims;
    const data = Buffer.from(canonicalJson(claims), 'utf8');
    if (!verifyBytes(idp, data, Buffer.from(String(assertion.signatureBase64 ?? ''), 'base64'))) throw new AuthError(401, 'invalid SSO signature');
  } else {
    throw new AuthError(401, 'unsupported SSO assertion format');
  }

  if (claims.iss !== idp.issuer) throw new AuthError(401, 'untrusted issuer');
  if (idp.audience !== undefined) {
    const aud = claims.aud;
    const ok = Array.isArray(aud) ? aud.includes(idp.audience) : aud === idp.audience;
    if (!ok) throw new AuthError(401, 'audience mismatch');
  }
  const skew = idp.clockSkewSeconds ?? 60;
  const nowSec = Math.floor(now.getTime() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp + skew <= nowSec) throw new AuthError(401, 'SSO assertion expired');
  if (typeof claims.nbf === 'number' && claims.nbf - skew > nowSec) throw new AuthError(401, 'SSO assertion not yet valid');
  if (typeof claims.sub !== 'string' || claims.sub.length === 0) throw new AuthError(401, 'missing sub');
  if (typeof claims.email !== 'string' || !claims.email.includes('@')) throw new AuthError(401, 'missing email');
  if (claims.tenantId !== idp.tenantId) throw new AuthError(401, 'assertion tenant does not match the IdP tenant');
  if (!isRole(claims.role)) throw new AuthError(401, 'unknown role');

  return {
    protocol,
    issuer: idp.issuer,
    subject: claims.sub,
    email: claims.email,
    displayName: typeof claims.name === 'string' ? claims.name : claims.email,
    tenantId: idp.tenantId,
    role: claims.role,
    groups: Array.isArray(claims.groups) ? claims.groups.filter((g): g is string => typeof g === 'string') : [],
    exp: claims.exp,
  };
}

// ── session tokens ───────────────────────────────────────────────────────────

export interface SessionClaims {
  userId: string;
  tenantId: string;
  role: Role;
  /** Unix seconds. */
  exp: number;
}

export interface SessionOptions {
  secret: string;
  ttlSeconds?: number;
  now?: Date;
}

export const DEFAULT_SESSION_TTL_SECONDS = 15 * 60;
const SESSION_PREFIX = 'arxs1';

function sessionMac(secret: string, payload: string): Buffer {
  return createHmac('sha256', secret).update(`${SESSION_PREFIX}.${payload}`).digest();
}

/** Issues a short-TTL HMAC-SHA256 session token bound to (userId, tenantId, role, exp). */
export function issueSessionToken(user: Pick<User, 'id' | 'tenantId' | 'role'>, opts: SessionOptions): string {
  if (opts.secret.length < 32) throw new Error('session secret must be at least 32 characters');
  const nowSec = Math.floor((opts.now ?? new Date()).getTime() / 1000);
  const claims: SessionClaims = { userId: user.id, tenantId: user.tenantId, role: user.role, exp: nowSec + (opts.ttlSeconds ?? DEFAULT_SESSION_TTL_SECONDS) };
  const payload = Buffer.from(canonicalJson(claims), 'utf8').toString('base64url');
  return `${SESSION_PREFIX}.${payload}.${sessionMac(opts.secret, payload).toString('base64url')}`;
}

/** Verifies a session token's MAC and expiry. The caller must still re-check the user is active. */
export function verifySessionToken(token: string, opts: Pick<SessionOptions, 'secret' | 'now'>): SessionClaims {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== SESSION_PREFIX) throw new AuthError(401, 'malformed session token');
  const payload = parts[1]!;
  if (!safeEqual(sessionMac(opts.secret, payload), b64urlDecode(parts[2]!))) throw new AuthError(401, 'invalid session token');
  let claims: SessionClaims;
  try {
    claims = JSON.parse(b64urlDecode(payload).toString('utf8')) as SessionClaims;
  } catch {
    throw new AuthError(401, 'malformed session token');
  }
  if (typeof claims.exp !== 'number' || claims.exp <= Math.floor((opts.now ?? new Date()).getTime() / 1000)) throw new AuthError(401, 'session expired');
  if (typeof claims.userId !== 'string' || typeof claims.tenantId !== 'string' || !isRole(claims.role)) throw new AuthError(401, 'malformed session token');
  return claims;
}

// ── RBAC ─────────────────────────────────────────────────────────────────────

export const ACTIONS = [
  'list',
  'export-oscal',
  'verify-audit',
  'register-capability',
  'request-approval',
  'decide-approval',
  'drift-scan',
  'scim-manage',
] as const;
export type Action = (typeof ACTIONS)[number];

const READ: Action[] = ['list', 'export-oscal', 'verify-audit'];
const REVIEW: Action[] = [...READ, 'decide-approval', 'drift-scan'];

export const RBAC_MATRIX: Readonly<Record<Role, ReadonlySet<Action>>> = {
  viewer: new Set(READ),
  developer: new Set<Action>([...READ, 'register-capability', 'request-approval']),
  'security-reviewer': new Set(REVIEW),
  'compliance-officer': new Set(REVIEW),
  'org-admin': new Set(ACTIONS),
};

/** Roles allowed to sign SOC 2 CC8.1 approval decisions. */
export const REVIEWER_ROLES: readonly Role[] = ['security-reviewer', 'compliance-officer', 'org-admin'];

export interface Actor {
  userId: string;
  tenantId: string;
  role: Role;
}

export function can(actor: Actor, action: Action, targetTenantId: string): boolean {
  return actor.tenantId === targetTenantId && RBAC_MATRIX[actor.role].has(action);
}

/**
 * Throws `AuthError(403)` unless `actor` may perform `action` in `targetTenantId`.
 * Cross-tenant requests always fail with the same generic message, whether or not the
 * target tenant exists.
 */
export function requirePermission(actor: Actor, action: Action, targetTenantId: string): void {
  if (actor.tenantId !== targetTenantId) throw new AuthError(403, 'forbidden');
  if (!RBAC_MATRIX[actor.role].has(action)) throw new AuthError(403, `role ${actor.role} may not ${action}`);
}
