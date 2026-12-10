/**
 * OIDC ID-token verification (via `jose`), signed session tokens and the RBAC
 * permission matrix for the ARX control plane.
 *
 * SSO is OIDC only: ID tokens are verified with `jose`'s `jwtVerify`, pinned to the
 * IdP's exact algorithm so `alg: none` and algorithm confusion are rejected, with
 * issuer/audience/expiry/tenant/role all enforced. Session tokens use HMAC-SHA256
 * with constant-time comparison. Every failure surfaces as a typed `AuthError`
 * carrying the HTTP status the server should return (401 authentication / 403
 * authorization).
 */
import { createRemoteJWKSet, decodeJwt, errors, importSPKI, jwtVerify, type JWTVerifyGetKey, type KeyInput } from 'jose';
import { createHmac, timingSafeEqual } from 'node:crypto';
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

export type SsoAlgorithm = 'RS256' | 'ES256' | 'EdDSA' | 'HS256';

/** One trusted identity provider, bound to exactly one tenant. */
export interface TrustedIdpConfig {
  issuer: string;
  tenantId: string;
  algorithm: SsoAlgorithm;
  /** Shared secret for HS256. */
  sharedSecret?: string;
  /** SPKI PEM public key for RS256 / ES256 / EdDSA. */
  publicKeyPem?: string;
  /** Optional JWKS endpoint; takes precedence over `sharedSecret` / `publicKeyPem`. */
  jwksUri?: string;
  /** Expected `aud` claim, when the IdP sets one. */
  audience?: string;
  clockSkewSeconds?: number;
}

export interface SsoIdentity {
  protocol: 'oidc';
  issuer: string;
  subject: string;
  email: string;
  displayName: string;
  tenantId: string;
  role: Role;
  groups: string[];
  exp: number;
}

const DEFAULT_CLOCK_SKEW_SECONDS = 30;

/** Resolves the verification key: remote JWKS, HS256 shared secret, or SPKI public key. */
async function verificationKey(idp: TrustedIdpConfig): Promise<KeyInput | JWTVerifyGetKey> {
  if (idp.jwksUri) return createRemoteJWKSet(new URL(idp.jwksUri));
  if (idp.algorithm === 'HS256') {
    if (!idp.sharedSecret) throw new AuthError(401, `IdP ${idp.issuer} has no HS256 shared secret configured`);
    return new TextEncoder().encode(idp.sharedSecret);
  }
  if (!idp.publicKeyPem) throw new AuthError(401, `IdP ${idp.issuer} has no public key configured`);
  return importSPKI(idp.publicKeyPem, idp.algorithm);
}

/** Peeks the unverified `iss` so the caller can select the matching trusted IdP. Never trust the result alone. */
export function peekAssertionIssuer(assertion: string): string | undefined {
  try {
    const iss = decodeJwt(assertion).iss;
    return typeof iss === 'string' ? iss : undefined;
  } catch {
    return undefined;
  }
}

/** Maps a `jose` verification failure to a typed `AuthError(401)`. */
function toAuthError(err: unknown): AuthError {
  if (err instanceof errors.JWTExpired) return new AuthError(401, 'SSO assertion expired');
  if (err instanceof errors.JWTClaimValidationFailed) {
    const claim = (err as { claim?: string }).claim;
    if (claim === 'iss') return new AuthError(401, 'untrusted issuer');
    if (claim === 'aud') return new AuthError(401, 'audience mismatch');
    if (claim === 'nbf') return new AuthError(401, 'SSO assertion not yet valid');
    if (claim === 'exp') return new AuthError(401, 'SSO assertion expired');
    return new AuthError(401, 'invalid SSO claims');
  }
  if (err instanceof errors.JWSSignatureVerificationFailed || err instanceof errors.JWSInvalid || err instanceof errors.JWTInvalid) {
    return new AuthError(401, 'invalid SSO signature');
  }
  if (err instanceof errors.JOSEAlgNotAllowed) return new AuthError(401, 'unexpected token alg');
  return new AuthError(401, 'invalid SSO assertion');
}

/**
 * Verifies a signed OIDC ID token (compact JWS) against one trusted IdP. Rejects:
 * bad/forged signature, `alg` mismatch (incl. `none` and algorithm confusion), wrong
 * issuer, wrong audience, expired or not-yet-valid tokens, a tenant other than the
 * IdP's own tenant, and unknown roles.
 */
export async function verifySsoAssertion(assertion: string, idp: TrustedIdpConfig, now: Date = new Date()): Promise<SsoIdentity> {
  const { payload } = await jwtVerify(assertion, await verificationKey(idp), {
    algorithms: [idp.algorithm],
    issuer: idp.issuer,
    ...(idp.audience !== undefined ? { audience: idp.audience } : {}),
    clockTolerance: idp.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS,
    currentDate: now,
  }).catch((err: unknown) => {
    throw toAuthError(err);
  });

  if (typeof payload.sub !== 'string' || payload.sub.length === 0) throw new AuthError(401, 'missing sub');
  if (typeof payload.email !== 'string' || !payload.email.includes('@')) throw new AuthError(401, 'missing email');
  if (typeof payload.exp !== 'number') throw new AuthError(401, 'missing exp');
  if (payload.tenantId !== idp.tenantId) throw new AuthError(401, 'assertion tenant does not match the IdP tenant');
  if (!isRole(payload.role)) throw new AuthError(401, 'unknown role');

  return {
    protocol: 'oidc',
    issuer: idp.issuer,
    subject: payload.sub,
    email: payload.email,
    displayName: typeof payload.name === 'string' ? payload.name : payload.email,
    tenantId: idp.tenantId,
    role: payload.role,
    groups: Array.isArray(payload.groups) ? payload.groups.filter((g): g is string => typeof g === 'string') : [],
    exp: payload.exp,
  };
}

// ── session tokens ───────────────────────────────────────────────────────────

const b64urlDecode = (s: string): Buffer => Buffer.from(s, 'base64url');

function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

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
