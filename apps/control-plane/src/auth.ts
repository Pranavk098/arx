/**
 * OIDC ID-token verification (via `jose`), signed session tokens and the RBAC
 * permission matrix for the ARX control plane.
 *
 * SSO is OIDC only: ID tokens are verified with `jose`'s `jwtVerify`, pinned to the
 * IdP's exact algorithm so `alg: none` and algorithm confusion are rejected, with
 * issuer/audience/azp/iat-age/expiry/tenant all enforced; SCIM, not the token, owns roles. Session tokens use HMAC-SHA256
 * with constant-time comparison. Every failure surfaces as a typed `AuthError`
 * carrying the HTTP status the server should return (401 authentication / 403
 * authorization).
 */
import { createRemoteJWKSet, decodeJwt, errors, importSPKI, jwtVerify, type JWTPayload, type JWTVerifyGetKey, type KeyInput } from 'jose';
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
  /**
   * Stable per-tenant IdP connection id. `/v1/auth/sso/:connectionId` resolves the IdP by
   * this id alone (never the token's self-asserted `iss`), so two tenants may share one OIDC
   * issuer while keeping distinct audiences, subjects and roles.
   */
  connectionId?: string;
  algorithm: SsoAlgorithm;
  /** Shared secret for HS256. */
  sharedSecret?: string;
  /** SPKI PEM public key for RS256 / ES256 / EdDSA. */
  publicKeyPem?: string;
  /** Optional JWKS endpoint; takes precedence over `sharedSecret` / `publicKeyPem`. Must be `https:` on a public host. */
  jwksUri?: string;
  /** Expected `aud` claim (this control plane's OIDC client id). Mandatory: tokens minted for other clients are refused. */
  audience: string;
  clockSkewSeconds?: number;
  /** Maximum age of the token's (mandatory) `iat`. Default 600 s. */
  maxTokenAgeSeconds?: number;
  /** Maximum `exp - iat` lifetime. Default 86400 s. */
  maxTokenLifetimeSeconds?: number;
  /** IdP group -> ARX role, used only for JIT-provisioned users. Unmapped users get `viewer`. */
  groupRoleMap?: Record<string, Role>;
  /** Just-in-time provisioning on `/v1/auth/sso/:connectionId`. Off by default (pre-provision via SCIM). */
  jitEnabled?: boolean;
  /** When JIT is enabled, restrict provisioning to verified emails in these domains (case-insensitive). */
  allowedEmailDomains?: string[];
  /** Role source for existing users: `scim` (default) keeps the SCIM role; `idp-groups` re-maps from groups. */
  roleAuthority?: 'scim' | 'idp-groups';
  /** Trust a self-asserted `role` claim for JIT-provisioned users. Unsafe; default false. */
  allowUnsafeRoleClaim?: boolean;
  /** Dev/test only: allow an `http:` or loopback/private-host `jwksUri`. Default false. */
  allowInsecureHttpJwks?: boolean;
}

export interface SsoIdentity {
  protocol: 'oidc';
  issuer: string;
  subject: string;
  email: string;
  /** True only when the token carries `email_verified: true` (strict boolean). */
  emailVerified: boolean;
  displayName: string;
  tenantId: string;
  /**
   * Role for a JIT-provisioned user: from `groupRoleMap`, or the `role` claim when
   * `allowUnsafeRoleClaim` is set, else `viewer`. Never applied to existing users (SCIM is the authority).
   */
  role: Role;
  groups: string[];
  exp: number;
}

const DEFAULT_CLOCK_SKEW_SECONDS = 30;

const DEFAULT_MAX_TOKEN_AGE_SECONDS = 600;
const DEFAULT_MAX_TOKEN_LIFETIME_SECONDS = 86_400;

/** Privilege order used to pick the strongest mapped group role. */
const ROLE_RANK: Readonly<Record<Role, number>> = { viewer: 0, developer: 1, 'security-reviewer': 2, 'compliance-officer': 2, 'org-admin': 3 };

/** True for loopback, link-local, private (RFC 1918 / ULA) and unspecified hosts. */
function isPrivateOrLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h.startsWith('::ffff:') ? h.slice(7) : h);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  if (h.includes(':')) {
    return h === '::' || h === '::1' || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h) || h.startsWith('::ffff:');
  }
  return false;
}

/**
 * Validates a trusted-IdP config: `audience` is mandatory and a `jwksUri` must be `https:`
 * on a non-loopback, non-private host unless `allowInsecureHttpJwks` is set. Throws `Error`.
 */
export function assertTrustedIdpConfig(idp: TrustedIdpConfig): void {
  if (typeof idp.audience !== 'string' || idp.audience.trim().length === 0) {
    throw new Error(`IdP ${idp.issuer} must configure a non-empty audience`);
  }
  if (idp.jwksUri !== undefined) {
    let url: URL;
    try {
      url = new URL(idp.jwksUri);
    } catch {
      throw new Error(`IdP ${idp.issuer} has an invalid jwksUri`);
    }
    if (idp.allowInsecureHttpJwks === true) {
      if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error(`IdP ${idp.issuer} jwksUri must be http(s)`);
    } else {
      if (url.protocol !== 'https:') throw new Error(`IdP ${idp.issuer} jwksUri must use https:`);
      if (isPrivateOrLoopbackHost(url.hostname)) throw new Error(`IdP ${idp.issuer} jwksUri must not point at a loopback or private host`);
    }
  }
}

/** One remote JWKS per URI, so jose's cache and refetch cooldown apply across logins. */
const remoteJwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function remoteJwks(jwksUri: string): ReturnType<typeof createRemoteJWKSet> {
  let jwks = remoteJwksCache.get(jwksUri);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(jwksUri));
    remoteJwksCache.set(jwksUri, jwks);
  }
  return jwks;
}

/** Resolves the verification key: remote JWKS, HS256 shared secret, or SPKI public key. */
async function verificationKey(idp: TrustedIdpConfig): Promise<KeyInput | JWTVerifyGetKey> {
  if (idp.jwksUri) return remoteJwks(idp.jwksUri);
  if (idp.algorithm === 'HS256') {
    if (!idp.sharedSecret) throw new AuthError(401, `IdP ${idp.issuer} has no HS256 shared secret configured`);
    return new TextEncoder().encode(idp.sharedSecret);
  }
  if (!idp.publicKeyPem) throw new AuthError(401, `IdP ${idp.issuer} has no public key configured`);
  return importSPKI(idp.publicKeyPem, idp.algorithm);
}

/** JIT role: strongest `groupRoleMap` match, else the raw claim only if explicitly allowed, else `viewer`. */
function resolveJitRole(idp: TrustedIdpConfig, groups: string[], roleClaim: Role | undefined): Role {
  let best: Role | undefined;
  for (const g of groups) {
    const mapped = idp.groupRoleMap && Object.prototype.hasOwnProperty.call(idp.groupRoleMap, g) ? idp.groupRoleMap[g] : undefined;
    if (isRole(mapped) && (best === undefined || ROLE_RANK[mapped] > ROLE_RANK[best])) best = mapped;
  }
  if (best !== undefined) return best;
  if (idp.allowUnsafeRoleClaim === true && roleClaim !== undefined) return roleClaim;
  return 'viewer';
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
  if ((err instanceof errors.JWTExpired || err instanceof errors.JWTClaimValidationFailed) && (err as { claim?: string }).claim === 'iat') {
    return new AuthError(401, 'SSO assertion iat missing, in the future or older than maxTokenAge');
  }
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

interface VerifiedAssertion {
  payload: JWTPayload;
  sub: string;
  email: string;
  emailVerified: boolean;
  displayName: string;
  exp: number;
  groups: string[];
}

/** Shared signature/claim verification: pinned alg, issuer, audience, `azp`, age and lifetime. */
async function verifyAssertionCore(assertion: string, idp: TrustedIdpConfig, now: Date): Promise<VerifiedAssertion> {
  try {
    assertTrustedIdpConfig(idp);
  } catch (err) {
    throw new AuthError(401, (err as Error).message);
  }
  const { payload } = await jwtVerify(assertion, await verificationKey(idp), {
    algorithms: [idp.algorithm],
    issuer: idp.issuer,
    audience: idp.audience,
    requiredClaims: ['iat', 'exp'],
    maxTokenAge: idp.maxTokenAgeSeconds ?? DEFAULT_MAX_TOKEN_AGE_SECONDS,
    clockTolerance: idp.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS,
    currentDate: now,
  }).catch((err: unknown) => {
    throw toAuthError(err);
  });

  if (typeof payload.sub !== 'string' || payload.sub.length === 0) throw new AuthError(401, 'missing sub');
  if (typeof payload.email !== 'string' || !payload.email.includes('@')) throw new AuthError(401, 'missing email');
  if (typeof payload.exp !== 'number') throw new AuthError(401, 'missing exp');
  if (typeof payload.iat !== 'number') throw new AuthError(401, 'missing iat');
  if (payload.exp - payload.iat > (idp.maxTokenLifetimeSeconds ?? DEFAULT_MAX_TOKEN_LIFETIME_SECONDS)) throw new AuthError(401, 'SSO assertion lifetime too long');
  if (payload.azp !== undefined && payload.azp !== idp.audience) throw new AuthError(401, 'azp mismatch');

  const groups = Array.isArray(payload.groups) ? payload.groups.filter((g): g is string => typeof g === 'string') : [];
  return {
    payload,
    sub: payload.sub,
    email: payload.email,
    emailVerified: payload.email_verified === true,
    displayName: typeof payload.name === 'string' ? payload.name : payload.email,
    exp: payload.exp,
    groups,
  };
}

/**
 * Verifies a signed OIDC ID token (compact JWS) against one trusted IdP. Rejects:
 * bad/forged signature, `alg` mismatch (incl. `none` and algorithm confusion), wrong
 * issuer, wrong or missing audience (and a mismatched `azp`), expired or not-yet-valid
 * tokens, a missing/stale `iat` or an over-long lifetime, a tenant other than the IdP's
 * own tenant, and unknown roles.
 */
export async function verifySsoAssertion(assertion: string, idp: TrustedIdpConfig, now: Date = new Date()): Promise<SsoIdentity> {
  const { payload, sub, email, emailVerified, displayName, exp, groups } = await verifyAssertionCore(assertion, idp, now);
  if (payload.tenantId !== idp.tenantId) throw new AuthError(401, 'assertion tenant does not match the IdP tenant');
  if (payload.role !== undefined && !isRole(payload.role)) throw new AuthError(401, 'unknown role');
  return {
    protocol: 'oidc',
    issuer: idp.issuer,
    subject: sub,
    email,
    emailVerified,
    displayName,
    tenantId: idp.tenantId,
    role: resolveJitRole(idp, groups, isRole(payload.role) ? payload.role : undefined),
    groups,
    exp,
  };
}

/**
 * Strict per-connection verification for `/v1/auth/sso/:connectionId`. Identical signature
 * checks to {@link verifySsoAssertion}, except: the IdP is resolved by its `connectionId`
 * (never the token's `iss`), the `tenantId` claim is optional but must match the connection
 * when present, and any self-asserted `role` claim is ignored — a JIT user's role comes
 * strictly from `groupRoleMap` (default `viewer`).
 */
export async function verifyConnectionAssertion(assertion: string, idp: TrustedIdpConfig, now: Date = new Date()): Promise<SsoIdentity> {
  const { payload, sub, email, emailVerified, displayName, exp, groups } = await verifyAssertionCore(assertion, idp, now);
  if (payload.tenantId !== undefined && payload.tenantId !== idp.tenantId) throw new AuthError(401, 'assertion tenant does not match the connection tenant');
  return {
    protocol: 'oidc',
    issuer: idp.issuer,
    subject: sub,
    email,
    emailVerified,
    displayName,
    tenantId: idp.tenantId,
    role: resolveJitRole(idp, groups, undefined),
    groups,
    exp,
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
  'link-user',
  'manage-jobs',
] as const;
export type Action = (typeof ACTIONS)[number];

const READ: Action[] = ['list', 'export-oscal', 'verify-audit'];
const REVIEW: Action[] = [...READ, 'decide-approval', 'drift-scan', 'manage-jobs'];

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
