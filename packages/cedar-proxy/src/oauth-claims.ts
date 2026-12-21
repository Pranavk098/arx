/**
 * OAuth resource-server claim validation for the MCP proxy: strict startup fail-closed
 * config validators, the singleton Bearer parser over `req.rawHeaders`, exact code-unit
 * RFC 9207 `iss` / RFC 8707 `aud` matchers, a safe RFC 6750/9728 `WWW-Authenticate`
 * builder, and the zero-dependency unverified JWT claims helper.
 *
 * Pure module: zero I/O, zero dependencies. HTTP error bodies and challenge headers
 * produced here never echo raw tokens, expected issuers, or untrusted claims.
 */
import { getRawHeaderValues } from './mcp-2026.js';

export type OAuthValidationResult =
  | { ok: true; principal: string; scopes: string[]; audience?: string | string[]; issuer?: string }
  | { ok: false; error: string };

export interface OAuthTokenCheck {
  /** Verifies a bearer token (signature, expiry, issuer) and returns its claims. */
  verifyToken(token: string): OAuthValidationResult | Promise<OAuthValidationResult>;
  /** RFC 9207 mix-up protection: the token's `iss` must equal this value EXACTLY (code units). */
  requiredIssuer?: string;
  /** RFC 8707: the token's `aud` must contain this value exactly (this proxy's resource identifier). */
  requiredAudience?: string;
  /** Every scope listed here must be granted by the token. */
  requiredScopes?: readonly string[];
  /** Advertised in `WWW-Authenticate` as `resource_metadata` (RFC 9728). */
  resourceMetadataUrl?: string;
}

const CONTROL_OR_WS_RE = /[\x00-\x1f\x7f\s]/;
const UNSAFE_CHALLENGE_RE = /["\\\r\n\x00-\x1f\x7f]/;
const HTTP_LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const URI_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;

/** Startup fail-closed validation of `requiredIssuer` (absolute https, or http loopback; no userinfo/query/fragment). */
export function validateOAuthIssuerConfig(requiredIssuer: unknown): void {
  validateOAuthUri(requiredIssuer, 'requiredIssuer', { allowQuery: false });
}

/** Startup fail-closed validation of `requiredAudience` (RFC 8707 aud is an opaque identifier: URI pins must be clean https/loopback; no userinfo/fragment/control chars). */
export function validateOAuthAudienceConfig(requiredAudience: unknown): void {
  if (requiredAudience === undefined) return;
  if (typeof requiredAudience !== 'string' || requiredAudience === '') {
    throw new TypeError('requiredAudience must be a non-empty string when set');
  }
  if (CONTROL_OR_WS_RE.test(requiredAudience) || UNSAFE_CHALLENGE_RE.test(requiredAudience)) {
    throw new TypeError('requiredAudience must not contain whitespace, control characters, quotes or backslashes');
  }
  if (/^https?:\/\//i.test(requiredAudience)) {
    // URL-shaped audience pins are validated as URIs; opaque identifiers (e.g. `arx`) stay allowed.
    validateOAuthUri(requiredAudience, 'requiredAudience', { allowQuery: true });
  } else if (URI_SCHEME_RE.test(requiredAudience)) {
    throw new TypeError('requiredAudience with a URI scheme must be an absolute https URL (or http loopback)');
  }
}

function validateOAuthUri(value: unknown, field: string, opts: { allowQuery: boolean }): void {
  if (value === undefined) return;
  if (typeof value !== 'string' || value === '') {
    throw new TypeError(`${field} must be a non-empty string URL when set`);
  }
  if (CONTROL_OR_WS_RE.test(value)) {
    throw new TypeError(`${field} must not contain whitespace or control characters`);
  }
  // Raw-string checks first: URL parsing hides empty fragments/queries/userinfo.
  if (value.includes('#')) {
    throw new TypeError(`${field} must not contain a fragment`);
  }
  if (value.includes('@')) {
    throw new TypeError(`${field} must not contain userinfo`);
  }
  if (!opts.allowQuery && value.includes('?')) {
    throw new TypeError(`${field} must not contain a query string`);
  }
  if (!/^https?:\/\//i.test(value)) {
    throw new TypeError(`${field} must be an absolute https URL (or http loopback)`);
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError(`${field} must be an absolute https URL (or http loopback)`);
  }
  if (url.host === '') {
    throw new TypeError(`${field} must contain a parseable host`);
  }
  if (url.protocol !== 'https:' && !isLoopbackHttp(url)) {
    throw new TypeError(`${field} must be an absolute https URL (or http loopback)`);
  }
  if (url.username !== '' || url.password !== '') {
    throw new TypeError(`${field} must not contain userinfo`);
  }
  if (url.hash !== '') {
    throw new TypeError(`${field} must not contain a fragment`);
  }
  if (!opts.allowQuery && url.search !== '') {
    throw new TypeError(`${field} must not contain a query string`);
  }
}

function isLoopbackHttp(url: URL): boolean {
  return url.protocol === 'http:' && HTTP_LOOPBACK_HOSTS.has(url.hostname);
}

/** Startup fail-closed validation of `resourceMetadataUrl` / `requiredScopes` against `WWW-Authenticate` header injection. */
export function validateOAuthChallengeConfig(oauth: {
  resourceMetadataUrl?: string;
  requiredScopes?: readonly string[];
}): void {
  if (oauth.resourceMetadataUrl !== undefined) {
    if (typeof oauth.resourceMetadataUrl !== 'string' || UNSAFE_CHALLENGE_RE.test(oauth.resourceMetadataUrl)) {
      throw new TypeError('resourceMetadataUrl must be a string without quotes, backslashes, CR/LF or control characters');
    }
  }
  for (const scope of oauth.requiredScopes ?? []) {
    if (typeof scope !== 'string' || scope === '' || UNSAFE_CHALLENGE_RE.test(scope)) {
      throw new TypeError('requiredScopes entries must be strings without quotes, backslashes, CR/LF or control characters');
    }
  }
}

export type BearerParseResult = { ok: true; token: string } | { ok: false; problem: 'missing' | 'duplicate' | 'malformed' };

const BEARER_TOKEN_RE = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/i;

/**
 * Parses `Authorization` as a strict singleton from `req.rawHeaders` (case-insensitive),
 * so Node's duplicate-header joining cannot mask a smuggled second token.
 */
export function parseBearerFromRawHeaders(rawHeaders: readonly string[]): BearerParseResult {
  const values = getRawHeaderValues(rawHeaders, 'Authorization');
  if (values.length === 0) return { ok: false, problem: 'missing' };
  if (values.length > 1) return { ok: false, problem: 'duplicate' };
  const m = BEARER_TOKEN_RE.exec(values[0] ?? '');
  if (m === null) return { ok: false, problem: 'malformed' };
  return { ok: true, token: m[1] ?? '' };
}

export interface BearerChallengeInput {
  error?: 'invalid_token' | 'insufficient_scope';
  errorDescription?: string;
  scope?: string;
  resourceMetadataUrl?: string;
}

/** Builds a safe RFC 6750 `WWW-Authenticate` value; unsafe attribute values are dropped, never echoed. */
export function bearerChallenge(input: BearerChallengeInput = {}): string {
  const safe = (v: string | undefined): string | undefined =>
    v !== undefined && !UNSAFE_CHALLENGE_RE.test(v) ? v : undefined;
  let out = 'Bearer realm="arx-mcp"';
  const error = safe(input.error);
  if (error !== undefined) out += `, error="${error}"`;
  const description = safe(input.errorDescription);
  if (description !== undefined) out += `, error_description="${description}"`;
  const scope = safe(input.scope);
  if (scope !== undefined) out += `, scope="${scope}"`;
  const meta = safe(input.resourceMetadataUrl);
  if (meta !== undefined) out += `, resource_metadata="${meta}"`;
  return out;
}

/** RFC 9207: exact code-unit equality, no URL folding, no case folding, no prefix matching. */
export function issuerMatches(issuer: unknown, requiredIssuer: string): boolean {
  return typeof issuer === 'string' && issuer !== '' && issuer === requiredIssuer;
}

/** RFC 8707: exact code-unit element match in a string or a non-empty array of ONLY non-empty strings. */
export function audienceMatches(audience: unknown, requiredAudience: string): boolean {
  if (typeof audience === 'string') return audience === requiredAudience;
  if (Array.isArray(audience)) {
    return (
      audience.length > 0 &&
      audience.every((a) => typeof a === 'string' && a !== '') &&
      (audience as string[]).includes(requiredAudience)
    );
  }
  return false;
}

const MAX_JWT_LENGTH = 16384;
const MAX_JWT_SEGMENT_BYTES = 65536;
const BASE64URL_RE = /^[A-Za-z0-9_-]*={0,2}$/;

/**
 * Decodes the claims of a compact JWS JWT **without any signature verification**.
 * This helper performs NO cryptographic check whatsoever — it exists solely for
 * `verifyToken` callbacks to extract claims AFTER verifying the token's signature.
 * Rejects 5-segment JWE tokens, `alg: "none"`, non-canonical base64url and invalid UTF-8.
 */
export function decodeJwtClaimsUnverified(token: string): Record<string, unknown> {
  if (typeof token !== 'string' || token === '' || token.length > MAX_JWT_LENGTH) {
    throw new TypeError('decodeJwtClaimsUnverified: token is not a bounded string');
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => p === '')) {
    throw new TypeError('decodeJwtClaimsUnverified: token must be a 3-segment compact JWS (JWE and alg=none rejected)');
  }
  const header = decodeSegmentToJson(parts[0] ?? '');
  if (!isPlainObject(header)) throw new TypeError('decodeJwtClaimsUnverified: JWT header must be a JSON object');
  if (header.alg === 'none') throw new TypeError('decodeJwtClaimsUnverified: alg "none" is not accepted');
  if (typeof header.alg !== 'string') throw new TypeError('decodeJwtClaimsUnverified: JWT header alg must be a string');
  const claims = decodeSegmentToJson(parts[1] ?? '');
  if (!isPlainObject(claims)) throw new TypeError('decodeJwtClaimsUnverified: JWT payload must be a JSON object');
  return claims;
}

function decodeSegmentToJson(segment: string): unknown {
  if (!BASE64URL_RE.test(segment)) throw new TypeError('decodeJwtClaimsUnverified: non-canonical base64url segment');
  const bytes = Buffer.from(segment, 'base64url');
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_JWT_SEGMENT_BYTES) {
    throw new TypeError('decodeJwtClaimsUnverified: segment byte size out of bounds');
  }
  if (bytes.toString('base64url') !== segment.replace(/=+$/, '')) {
    throw new TypeError('decodeJwtClaimsUnverified: non-canonical base64url segment');
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new TypeError('decodeJwtClaimsUnverified: segment is not valid UTF-8');
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new TypeError('decodeJwtClaimsUnverified: segment is not valid JSON');
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
