/**
 * MCP `2026-07-28` stateless-core helpers for static ingestion: `server/discover`
 * request/response builders and parsers, the `Mcp-Method`/`Mcp-Name` (`=?base64?`)
 * header codec (byte-compatible with the cedar-proxy codec), RFC 9728 / RFC 8414
 * metadata parsers, and discovery/OAuth finding validators.
 *
 * Pure module: zero I/O, zero dependencies, never mutates `CapabilityIR` inputs.
 */
import type { McpFinding, McpOAuthValidationInput, McpRuleId } from './types.js';

export const MCP_PROTOCOL_VERSION_2026 = '2026-07-28';
export const MCP2026_CORE_METHODS: readonly string[] = [
  'server/discover',
  'tools/list',
  'tools/call',
  'prompts/list',
  'prompts/get',
  'resources/list',
  'resources/read',
  'resources/templates/list',
  'completion/complete',
  'subscriptions/listen',
];

const NAME_BEARING_METHODS: Record<string, 'name' | 'uri'> = {
  'tools/call': 'name',
  'prompts/get': 'name',
  'resources/read': 'uri',
};

const MAX_MCP_NAME_UNITS = 4096;
const MAX_SERVER_INFO_FIELD_UNITS = 1024;
const MAX_INSTRUCTIONS_BYTES = 16 * 1024;
const PLAIN_MCP_NAME_RE = /^[\x21-\x7E](?:[\x20-\x7E]*[\x21-\x7E])?$/;
const BASE64_MCP_NAME_RE = /^=\?base64\?([A-Za-z0-9+/]*={0,2})\?=$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const HTTP_LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/** Encodes a `Mcp-Name` value for the wire: plain visible ASCII verbatim, else `=?base64?<canonical>?=`. */
export function encodeMcpName(value: string): string {
  if (!value.startsWith('=?base64?') && PLAIN_MCP_NAME_RE.test(value)) return value;
  return `=?base64?${Buffer.from(value, 'utf8').toString('base64')}?=${''}`;
}

/** Decodes one `Mcp-Name` header value with exact code-unit semantics (shared codec with the proxy). */
export function decodeMcpNameHeader(raw: string): { ok: true; value: string } | { ok: false; reason: string } {
  if (typeof raw !== 'string' || raw === '') return { ok: false, reason: 'empty Mcp-Name header' };
  const sentinel = BASE64_MCP_NAME_RE.exec(raw);
  if (sentinel !== null) {
    const encoded = sentinel[1] ?? '';
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.toString('base64') !== encoded) return { ok: false, reason: 'non-canonical base64 in Mcp-Name sentinel' };
    let text: string;
    try {
      // ignoreBOM keeps a leading U+FEFF so BOM-prefixed names never alias plain names.
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      return { ok: false, reason: 'Mcp-Name sentinel is not valid UTF-8' };
    }
    if (text.length > MAX_MCP_NAME_UNITS) return { ok: false, reason: 'Mcp-Name exceeds the 4096 code-unit cap' };
    return { ok: true, value: text };
  }
  if (raw.startsWith('=?base64?') || !PLAIN_MCP_NAME_RE.test(raw)) {
    return { ok: false, reason: 'Mcp-Name is neither plain visible ASCII nor a valid =?base64? sentinel' };
  }
  return { ok: true, value: raw };
}

export interface ServerDiscoverRequest {
  jsonrpc: '2.0';
  id: string | number;
  method: 'server/discover';
  params: {
    _meta: {
      'io.modelcontextprotocol/protocolVersion': '2026-07-28';
      'io.modelcontextprotocol/clientCapabilities'?: Record<string, unknown>;
      'io.modelcontextprotocol/clientInfo'?: { name: string; version: string };
    };
  };
}

/** Builds a stateless MCP `2026-07-28` `server/discover` JSON-RPC request. */
export function buildServerDiscoverRequest(
  id: string | number,
  opts: { clientCapabilities?: Record<string, unknown>; clientInfo?: { name: string; version: string } } = {},
): ServerDiscoverRequest {
  if (typeof id !== 'string' && !(typeof id === 'number' && Number.isSafeInteger(id))) {
    throw new TypeError('server/discover request id must be a string or safe integer');
  }
  const meta: ServerDiscoverRequest['params']['_meta'] = {
    'io.modelcontextprotocol/protocolVersion': MCP_PROTOCOL_VERSION_2026,
  };
  if (opts.clientCapabilities !== undefined) meta['io.modelcontextprotocol/clientCapabilities'] = opts.clientCapabilities;
  if (opts.clientInfo !== undefined) meta['io.modelcontextprotocol/clientInfo'] = opts.clientInfo;
  return { jsonrpc: '2.0', id, method: 'server/discover', params: { _meta: meta } };
}

export interface BuildMcp2026HeadersOptions {
  protocolVersion?: string;
}

/**
 * Emits the stateless routing headers for a JSON-RPC message: `MCP-Protocol-Version`,
 * `Mcp-Method`, and `Mcp-Name` (sentinel-encoded when needed) for name-bearing methods.
 * Never emits `Mcp-Session-Id` or `Last-Event-ID` (stateless core).
 */
export function buildMcp2026Headers(message: unknown, opts: BuildMcp2026HeadersOptions = {}): Record<string, string> {
  const m = message as Record<string, unknown>;
  if (m === null || typeof m !== 'object' || Array.isArray(m) || m.jsonrpc !== '2.0' || typeof m.method !== 'string') {
    throw new TypeError('buildMcp2026Headers requires a JSON-RPC 2.0 request object');
  }
  const headers: Record<string, string> = {
    'MCP-Protocol-Version': opts.protocolVersion ?? MCP_PROTOCOL_VERSION_2026,
    'Mcp-Method': m.method,
  };
  const nameKey = NAME_BEARING_METHODS[m.method];
  if (nameKey !== undefined) {
    const params = m.params;
    const value = params !== null && typeof params === 'object' ? (params as Record<string, unknown>)[nameKey] : undefined;
    if (typeof value !== 'string' || value === '') {
      throw new TypeError(`name-bearing method ${m.method} requires params.${nameKey}`);
    }
    if (value.length > MAX_MCP_NAME_UNITS) {
      throw new TypeError(`params.${nameKey} exceeds the 4096 UTF-16 code-unit cap`);
    }
    if (hasUnpairedSurrogate(value)) {
      throw new TypeError(`params.${nameKey} contains an unpaired UTF-16 surrogate`);
    }
    headers['Mcp-Name'] = encodeMcpName(value);
  }
  return headers;
}

/** Detects unpaired UTF-16 surrogate code units (Buffer UTF-8 encoding would mask them as U+FFFD). */
function hasUnpairedSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      i += 1;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export type ServerDiscoverParseResult =
  | { ok: true; response: Record<string, unknown> }
  | { ok: false; reason: string };

/** Parses and validates the JSON-RPC envelope of a `server/discover` response. */
export function parseServerDiscoverResponse(raw: unknown, expectedId?: string | number): ServerDiscoverParseResult {
  let msg: unknown = raw;
  if (typeof raw === 'string') {
    try {
      msg = JSON.parse(raw);
    } catch {
      return { ok: false, reason: 'discovery payload is not valid JSON' };
    }
  }
  if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
    return { ok: false, reason: 'discovery payload must be a single JSON-RPC object' };
  }
  const m = msg as Record<string, unknown>;
  if (m.jsonrpc !== '2.0') return { ok: false, reason: 'discovery payload jsonrpc must be "2.0"' };
  if (expectedId !== undefined && m.id !== expectedId) return { ok: false, reason: 'discovery response id mismatch' };
  if (m.error !== undefined) {
    if (m.error === null || typeof m.error !== 'object' || Array.isArray(m.error)) {
      return { ok: false, reason: 'discovery error payload malformed' };
    }
    return { ok: true, response: m };
  }
  if (!('result' in m)) return { ok: false, reason: 'discovery response has neither result nor error' };
  return { ok: true, response: m };
}

const finding = (slug: string, ruleId: McpRuleId, message: string): McpFinding => ({
  ruleId,
  severity: 'high',
  serverSlug: slug,
  message,
});

/**
 * Validates a `server/discover` payload for a server slug. Emits `MCP-DISCOVERY-INVALID`
 * (high) on malformed or unsupported-version payloads and `MCP-DISCOVER-METADATA-SPOOF`
 * (high) when `_meta` serverInfo disagrees with `serverInfo` or either has control chars.
 */
export function validateServerDiscovery(slug: string, raw: unknown, expectedId?: string | number): McpFinding[] {
  const parsed = parseServerDiscoverResponse(raw, expectedId);
  if (!parsed.ok) return [finding(slug, 'MCP-DISCOVERY-INVALID', parsed.reason)];
  const m = parsed.response;
  if (m.error !== undefined) {
    return [finding(slug, 'MCP-DISCOVERY-INVALID', 'server returned a JSON-RPC error for server/discover')];
  }
  const result = m.result;
  if (result === null || typeof result !== 'object' || Array.isArray(result)) {
    return [finding(slug, 'MCP-DISCOVERY-INVALID', 'discovery result must be a plain object')];
  }
  const r = result as Record<string, unknown>;
  const findings: McpFinding[] = [];

  // supportedVersions is REQUIRED: absent/malformed/duplicate or missing 2026-07-28 → invalid.
  const sv = r.supportedVersions;
  if (!Array.isArray(sv) || sv.length === 0 || !sv.every((v) => typeof v === 'string')) {
    findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', 'supportedVersions must be a non-empty unique string array'));
  } else if (new Set(sv).size !== sv.length) {
    findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', 'supportedVersions must not contain duplicates'));
  } else if (!sv.includes(MCP_PROTOCOL_VERSION_2026)) {
    findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', `server does not advertise MCP ${MCP_PROTOCOL_VERSION_2026} support`));
  }
  if (r.capabilities !== undefined && (r.capabilities === null || typeof r.capabilities !== 'object' || Array.isArray(r.capabilities))) {
    findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', 'capabilities must be a plain object'));
  }
  if (r.ttlMs !== undefined && (typeof r.ttlMs !== 'number' || !Number.isSafeInteger(r.ttlMs) || r.ttlMs < 0)) {
    findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', 'ttlMs must be a finite non-negative safe integer'));
  }
  if (r.cacheScope !== undefined && r.cacheScope !== 'public' && r.cacheScope !== 'private') {
    findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', "cacheScope must be 'public' or 'private'"));
  }
  if (r.instructions !== undefined) {
    if (typeof r.instructions !== 'string' || Buffer.byteLength(r.instructions, 'utf8') > MAX_INSTRUCTIONS_BYTES) {
      findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', 'instructions must be a string of at most 16 KiB'));
    }
  }

  const topInfo = parseServerInfoField(slug, r.serverInfo, 'serverInfo', findings);
  let metaInfo: { name: string; version: string } | undefined;
  if (r._meta !== undefined) {
    if (r._meta === null || typeof r._meta !== 'object' || Array.isArray(r._meta)) {
      findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', '_meta must be a plain object'));
    } else {
      metaInfo = parseServerInfoField(
        slug,
        (r._meta as Record<string, unknown>)['io.modelcontextprotocol/serverInfo'],
        '_meta serverInfo',
        findings,
      );
    }
  }
  if (topInfo !== undefined && metaInfo !== undefined && (topInfo.name !== metaInfo.name || topInfo.version !== metaInfo.version)) {
    findings.push(
      finding(
        slug,
        'MCP-DISCOVER-METADATA-SPOOF',
        'serverInfo disagrees with _meta io.modelcontextprotocol/serverInfo (name/version)',
      ),
    );
  }
  return findings;
}

/** Shape failures emit `MCP-DISCOVERY-INVALID`; control characters emit `MCP-DISCOVER-METADATA-SPOOF`. */
function parseServerInfoField(
  slug: string,
  value: unknown,
  label: string,
  findings: McpFinding[],
): { name: string; version: string } | undefined {
  if (value === undefined) return undefined;
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', `${label} must be a plain {name, version} object`));
    return undefined;
  }
  const s = value as Record<string, unknown>;
  for (const key of ['name', 'version'] as const) {
    const v = s[key];
    if (typeof v !== 'string' || v === '' || v.length > MAX_SERVER_INFO_FIELD_UNITS) {
      findings.push(finding(slug, 'MCP-DISCOVERY-INVALID', `${label}.${key} must be a bounded non-empty string`));
      return undefined;
    }
    if (CONTROL_CHAR_RE.test(v)) {
      findings.push(
        finding(slug, 'MCP-DISCOVER-METADATA-SPOOF', `${label}.${key} contains control characters (metadata spoof attempt)`),
      );
      return undefined;
    }
  }
  return { name: s.name as string, version: s.version as string };
}

export type MetadataParseResult = { ok: true; metadata: Record<string, unknown> } | { ok: false; reason: string };

/**
 * Parses an RFC 9728 protected-resource metadata document. URI strings are validated
 * strictly and preserved verbatim (no normalization).
 */
export function parseProtectedResourceMetadata(raw: unknown): MetadataParseResult {
  return parseMetadataDocument(raw, [
    { key: 'resource', kind: 'uri', issuerLike: true },
    { key: 'authorization_servers', kind: 'uriArray', issuerLike: true },
    { key: 'scopes_supported', kind: 'stringArray' },
    { key: 'bearer_methods_supported', kind: 'stringArray' },
  ]);
}

/**
 * Parses an RFC 8414 authorization-server metadata document. URI strings are validated
 * strictly and preserved verbatim (no normalization).
 */
export function parseAuthorizationServerMetadata(raw: unknown): MetadataParseResult {
  return parseMetadataDocument(raw, [
    { key: 'issuer', kind: 'uri', issuerLike: true },
    { key: 'authorization_endpoint', kind: 'uri', issuerLike: false },
    { key: 'token_endpoint', kind: 'uri', issuerLike: false },
    { key: 'registration_endpoint', kind: 'uri', issuerLike: false },
    { key: 'jwks_uri', kind: 'uri', issuerLike: false },
    { key: 'scopes_supported', kind: 'stringArray' },
    { key: 'response_types_supported', kind: 'stringArray' },
    { key: 'grant_types_supported', kind: 'stringArray' },
  ]);
}

interface MetadataFieldSpec {
  key: string;
  kind: 'uri' | 'uriArray' | 'stringArray';
  /** For URI fields: additionally require https-or-loopback and no query string. */
  issuerLike?: boolean;
}

function parseMetadataDocument(raw: unknown, fields: MetadataFieldSpec[]): MetadataParseResult {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, reason: 'metadata document must be a plain JSON object' };
  }
  const m = raw as Record<string, unknown>;
  for (const { key, kind, issuerLike } of fields) {
    const v = m[key];
    if (v === undefined) {
      if (key === 'resource' || key === 'issuer') return { ok: false, reason: `metadata document is missing required "${key}"` };
      continue;
    }
    if (kind === 'stringArray') {
      if (!Array.isArray(v)) return { ok: false, reason: `metadata field "${key}" must be an array` };
      for (const item of v) {
        if (typeof item !== 'string' || item === '') return { ok: false, reason: `metadata field "${key}" must contain only non-empty strings` };
      }
      continue;
    }
    if (kind === 'uri') {
      // Strictly a string: arrays, numbers, objects and null are rejected outright.
      if (typeof v !== 'string') return { ok: false, reason: `metadata field "${key}" must be a URI string` };
      if (v === '' || !isValidHttpUri(v, issuerLike === true)) {
        return { ok: false, reason: `metadata field "${key}" must be an absolute http(s) URI` };
      }
      continue;
    }
    // uriArray: strictly an array of non-empty valid URI strings.
    if (!Array.isArray(v) || v.length === 0) {
      return { ok: false, reason: `metadata field "${key}" must be an array of absolute http(s) URI strings` };
    }
    for (const item of v) {
      if (typeof item !== 'string' || item === '' || !isValidHttpUri(item, issuerLike === true)) {
        return { ok: false, reason: `metadata field "${key}" must contain only absolute http(s) URI strings` };
      }
    }
  }
  return { ok: true, metadata: m };
}

/**
 * Strict, verbatim URI validation (no normalization): rejects control chars/whitespace,
 * fragments (including a bare `#`), userinfo (including a bare `@` in the authority),
 * unparsable hosts, non-hierarchical forms like `https:a.b`, other schemes like `ftp://`,
 * and — when `issuerLike` — query strings (including a bare `?`) and remote non-loopback
 * `http:` URIs. The original string is never rewritten.
 */
function isValidHttpUri(uri: unknown, issuerLike: boolean): boolean {
  if (typeof uri !== 'string' || uri === '' || CONTROL_CHAR_RE.test(uri) || /\s/.test(uri)) return false;
  if (uri.includes('#')) return false;
  if (uri.includes('@')) return false;
  if (issuerLike && uri.includes('?')) return false;
  if (!/^https?:\/\//i.test(uri)) return false;
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (url.host === '') return false;
  if (url.username !== '' || url.password !== '') return false;
  if (issuerLike && url.protocol !== 'https:' && !isLoopbackHttp(url)) return false;
  return true;
}

function isLoopbackHttp(url: URL): boolean {
  return url.protocol === 'http:' && HTTP_LOOPBACK_HOSTS.has(url.hostname);
}

/** RFC 8707: exact code-unit element match in a string or a non-empty array of ONLY non-empty strings. */
function audienceIncludes(audience: unknown, resource: string): boolean {
  if (typeof audience === 'string') return audience === resource;
  if (Array.isArray(audience)) {
    return audience.length > 0 && audience.every((a) => typeof a === 'string' && a !== '') && (audience as string[]).includes(resource);
  }
  return false;
}

/**
 * Validates OAuth discovery metadata for a server slug with EXACT code-unit `iss`/`aud`
 * comparison. Emits `MCP-OAUTH-METADATA-INVALID`, `MCP-OAUTH-ISSUER-MISMATCH` (RFC 9207
 * mix-up check) or `MCP-OAUTH-AUDIENCE-MISMATCH` (RFC 8707), all `high`. Never echoes
 * raw tokens or secrets.
 */
export function validateMcpOAuthMetadata(slug: string, input: McpOAuthValidationInput): McpFinding[] {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    return [finding(slug, 'MCP-OAUTH-METADATA-INVALID', 'oauth validation input must be an object')];
  }
  const findings: McpFinding[] = [];

  let prmResource: string | undefined;
  if (input.protectedResourceMetadata !== undefined) {
    const prm = parseProtectedResourceMetadata(input.protectedResourceMetadata);
    if (!prm.ok) findings.push(finding(slug, 'MCP-OAUTH-METADATA-INVALID', `protected resource metadata invalid: ${prm.reason}`));
    else prmResource = prm.metadata.resource as string;
  }

  let asIssuer: string | undefined;
  if (input.authorizationServerMetadata !== undefined) {
    const as = parseAuthorizationServerMetadata(input.authorizationServerMetadata);
    if (!as.ok) findings.push(finding(slug, 'MCP-OAUTH-METADATA-INVALID', `authorization server metadata invalid: ${as.reason}`));
    else asIssuer = as.metadata.issuer as string;
  }

  // RFC 9207: any SUPPLIED issuer that is not a non-empty string fails closed (never 0 findings).
  if (input.issuer !== undefined) {
    if (typeof input.issuer !== 'string' || input.issuer === '') {
      findings.push(
        finding(slug, 'MCP-OAUTH-ISSUER-MISMATCH', 'token response issuer is not a non-empty string (RFC 9207 mix-up check)'),
      );
    } else if (!isValidHttpUri(input.issuer, true)) {
      findings.push(
        finding(
          slug,
          'MCP-OAUTH-METADATA-INVALID',
          'token response issuer is not a strict https (or http loopback) URI without userinfo, query or fragment',
        ),
      );
    } else if (asIssuer !== undefined && input.issuer !== asIssuer) {
      findings.push(
        finding(
          slug,
          'MCP-OAUTH-ISSUER-MISMATCH',
          'token response issuer does not exactly match the authorization server issuer (RFC 9207 mix-up check)',
        ),
      );
    }
  }

  if (input.audience !== undefined && prmResource !== undefined && !audienceIncludes(input.audience, prmResource)) {
    findings.push(
      finding(
        slug,
        'MCP-OAUTH-AUDIENCE-MISMATCH',
        'token audience does not exactly match the protected resource indicator (RFC 8707)',
      ),
    );
  }

  return findings;
}
