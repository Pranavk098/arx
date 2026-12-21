/**
 * MCP `2026-07-28` stateless-core helpers: era classification, strict `rawHeaders`
 * singleton parsing, the `Mcp-Method`/`Mcp-Name` (`=?base64?`) wire codec, pre/post-body
 * parity validators, the post-body downgrade guard, `server/discover` response validation
 * and the Cedar policy request builder.
 *
 * Pure module: zero I/O, zero dependencies, safe to unit-test offline.
 */
import type { InvocationPrincipal, ToolInvocationRequest } from './types.js';

export const MCP_PROTOCOL_VERSION_2026 = '2026-07-28';
export const LEGACY_MCP_VERSIONS = new Set(['2025-11-25', '2025-06-18', '2025-03-26']);
export const SUPPORTED_MCP_VERSIONS: readonly string[] = [MCP_PROTOCOL_VERSION_2026, ...LEGACY_MCP_VERSIONS];

/** Closed core method allowlist for `Mcp-Method` on `2026-07-28` requests. */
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

/** Methods that carry an identity in `Mcp-Name` (`params.name`, or `params.uri` for `resources/read`). */
const NAME_BEARING_METHODS = new Set(['tools/call', 'prompts/get', 'resources/read']);

const MAX_MCP_NAME_UNITS = 4096;
const MAX_SERVER_INFO_FIELD_UNITS = 1024;
const MAX_DISCOVER_INSTRUCTIONS_BYTES = 16 * 1024;
const PLAIN_MCP_NAME_RE = /^[\x21-\x7E](?:[\x20-\x7E]*[\x21-\x7E])?$/;
const BASE64_MCP_NAME_RE = /^=\?base64\?([A-Za-z0-9+/]*={0,2})\?=$/;
const MCP_METHOD_SYNTAX_RE = /^[\x21-\x7E]+$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

/** Reads every raw value of one header (case-insensitive) directly from `req.rawHeaders`. */
export function getRawHeaderValues(rawHeaders: readonly string[], name: string): string[] {
  const lower = name.toLowerCase();
  const out: string[] = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if ((rawHeaders[i] ?? '').toLowerCase() === lower) out.push(rawHeaders[i + 1] ?? '');
  }
  return out;
}

export type McpEraClassification =
  | { kind: 'modern' }
  | { kind: 'legacy' }
  | { kind: 'reject'; status: number; code: number; message: string; data?: unknown };

/**
 * Classifies the request era from `rawHeaders` alone (before any body read).
 * - Exact `2026-07-28` → modern.
 * - Legacy/absent version with any `Mcp-Method`/`Mcp-Name` header → reject `400 -32020` (downgrade).
 * - Unknown version → reject `400 -32022`.
 * - Legacy/absent version without modern routing headers → legacy (byte-for-byte 2025 behavior).
 */
export function classifyMcpEra(rawHeaders: readonly string[]): McpEraClassification {
  const versions = getRawHeaderValues(rawHeaders, 'MCP-Protocol-Version');
  if (versions.length > 1) {
    return { kind: 'reject', status: 400, code: -32020, message: 'duplicate MCP-Protocol-Version header' };
  }
  const version = versions[0];
  const hasModernRoutingHeaders =
    getRawHeaderValues(rawHeaders, 'Mcp-Method').length > 0 || getRawHeaderValues(rawHeaders, 'Mcp-Name').length > 0;
  if (version === undefined) {
    if (hasModernRoutingHeaders) {
      return {
        kind: 'reject',
        status: 400,
        code: -32020,
        message: 'modern MCP routing headers require MCP-Protocol-Version: 2026-07-28',
      };
    }
    return { kind: 'legacy' };
  }
  if (version === MCP_PROTOCOL_VERSION_2026) return { kind: 'modern' };
  if (LEGACY_MCP_VERSIONS.has(version)) {
    if (hasModernRoutingHeaders) {
      return { kind: 'reject', status: 400, code: -32020, message: 'protocol downgrade attempt detected' };
    }
    return { kind: 'legacy' };
  }
  return {
    kind: 'reject',
    status: 400,
    code: -32022,
    message: 'UnsupportedProtocolVersion',
    data: { supported: [...SUPPORTED_MCP_VERSIONS], requested: version },
  };
}

export interface ModernRequestInfo {
  /** Validated `Mcp-Method` header value (allowlisted). */
  method: string;
  /** Decoded `Mcp-Name` value (exact code units) when the method is name-bearing. */
  nameDecoded?: string;
  /** Canonically re-encoded upstream `Mcp-Name` header value. */
  nameEncoded?: string;
}

export type ModernPreBodyResult =
  | { ok: true; modern: ModernRequestInfo }
  | { ok: false; status: number; code: number; message: string; data?: unknown };

/**
 * Strict pre-body validation of a modern `2026-07-28` POST (runs BEFORE `readBody`):
 * JSON content-type, singleton `Mcp-Method`/`Mcp-Name` headers, closed method allowlist
 * and the `=?base64?` codec. Returns the verified request info used for upstream
 * header reconstruction.
 */
export function validateModernPostRequest(
  rawHeaders: readonly string[],
  contentType: unknown,
  allowedExtensionMethods: readonly string[] = [],
): ModernPreBodyResult {
  const ct = typeof contentType === 'string' ? contentType.trim() : '';
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(ct)) {
    return { ok: false, status: 400, code: -32020, message: 'MCP 2026-07-28 requests require a JSON Content-Type' };
  }
  const methods = getRawHeaderValues(rawHeaders, 'Mcp-Method');
  if (methods.length > 1) return { ok: false, status: 400, code: -32020, message: 'duplicate Mcp-Method header' };
  if (methods.length === 0) return { ok: false, status: 400, code: -32020, message: 'missing Mcp-Method header' };
  const method = methods[0] ?? '';
  if (!MCP_METHOD_SYNTAX_RE.test(method) || method.startsWith('=?base64?')) {
    return { ok: false, status: 400, code: -32020, message: 'invalid Mcp-Method header syntax' };
  }
  if (!MCP2026_CORE_METHODS.includes(method) && !allowedExtensionMethods.includes(method)) {
    return { ok: false, status: 404, code: -32601, message: 'Method not found' };
  }
  const names = getRawHeaderValues(rawHeaders, 'Mcp-Name');
  if (names.length > 1) return { ok: false, status: 400, code: -32020, message: 'duplicate Mcp-Name header' };
  const nameBearing = NAME_BEARING_METHODS.has(method);
  if (!nameBearing && names.length > 0) {
    return { ok: false, status: 400, code: -32020, message: `unexpected Mcp-Name header for ${method}` };
  }
  if (nameBearing) {
    if (names.length === 0) {
      return { ok: false, status: 400, code: -32020, message: `missing Mcp-Name header for ${method}` };
    }
    const decoded = decodeMcpNameHeader(names[0] ?? '');
    if (!decoded.ok) return { ok: false, status: 400, code: -32020, message: 'invalid Mcp-Name header encoding' };
    return {
      ok: true,
      modern: { method, nameDecoded: decoded.value, nameEncoded: encodeMcpName(decoded.value) },
    };
  }
  return { ok: true, modern: { method } };
}

export type McpNameDecodeResult = { ok: true; value: string } | { ok: false; reason: string };

/**
 * Decodes one `Mcp-Name` header value with EXACT code-unit semantics and no normalization:
 * either plain visible ASCII (not starting with `=?base64?`) or the strict
 * `=?base64?<canonical-padded-base64>?=` sentinel (fatal UTF-8, length cap, no junk).
 */
export function decodeMcpNameHeader(raw: string): McpNameDecodeResult {
  if (typeof raw !== 'string' || raw === '') return { ok: false, reason: 'empty Mcp-Name header' };
  const sentinel = BASE64_MCP_NAME_RE.exec(raw);
  if (sentinel !== null) {
    const encoded = sentinel[1] ?? '';
    let bytes: Buffer;
    try {
      bytes = Buffer.from(encoded, 'base64');
    } catch {
      return { ok: false, reason: 'invalid base64 in Mcp-Name sentinel' };
    }
    if (bytes.toString('base64') !== encoded) {
      return { ok: false, reason: 'non-canonical base64 in Mcp-Name sentinel' };
    }
    let text: string;
    try {
      // ignoreBOM keeps a leading U+FEFF in the decoded value so BOM-prefixed
      // names can never silently alias the plain name.
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      return { ok: false, reason: 'Mcp-Name sentinel is not valid UTF-8' };
    }
    if (text.length > MAX_MCP_NAME_UNITS) {
      return { ok: false, reason: 'Mcp-Name exceeds the 4096 code-unit cap' };
    }
    return { ok: true, value: text };
  }
  if (raw.startsWith('=?base64?') || !PLAIN_MCP_NAME_RE.test(raw)) {
    return { ok: false, reason: 'Mcp-Name is neither plain visible ASCII nor a valid =?base64? sentinel' };
  }
  return { ok: true, value: raw };
}

/** Re-encodes a validated `Mcp-Name` value for the upstream header (plain ASCII verbatim, else sentinel). */
export function encodeMcpName(value: string): string {
  if (!value.startsWith('=?base64?') && PLAIN_MCP_NAME_RE.test(value)) return value;
  return `=?base64?${Buffer.from(value, 'utf8').toString('base64')}?=${''}`;
}

export type ModernBodyResult =
  | { ok: true }
  | { ok: false; status: number; code: number; message: string; data?: unknown };

/**
 * Post-body structural strictness + exact code-unit parity for a modern request.
 * Rejects notifications, client-sent result/error, malformed `_meta`, and any
 * `Mcp-Method`/`Mcp-Name` header-vs-body mismatch with zero upstream calls.
 */
export function validateModernBody(msg: unknown, modern: ModernRequestInfo): ModernBodyResult {
  const m = msg as Record<string, unknown>;
  if (m.jsonrpc !== '2.0') {
    return { ok: false, status: 400, code: -32600, message: 'invalid request: jsonrpc must be "2.0"' };
  }
  if (m.method === undefined) {
    return { ok: false, status: 400, code: -32600, message: 'invalid request: method is required on modern POSTs' };
  }
  const id = m.id;
  if (typeof id !== 'string' && !(typeof id === 'number' && Number.isSafeInteger(id))) {
    return {
      ok: false,
      status: 400,
      code: -32600,
      message: 'invalid request: a non-null string or safe-integer id is required (no notifications)',
    };
  }
  if ('result' in m || 'error' in m) {
    return { ok: false, status: 400, code: -32600, message: 'invalid request: client-sent result/error is not a request' };
  }
  if (typeof m.method !== 'string' || m.method !== modern.method) {
    return { ok: false, status: 400, code: -32020, message: 'Mcp-Method header/body mismatch' };
  }
  if (m.params !== undefined && (m.params === null || typeof m.params !== 'object' || Array.isArray(m.params))) {
    return { ok: false, status: 400, code: -32602, message: 'invalid params: object required' };
  }
  const params = (m.params ?? {}) as Record<string, unknown>;
  if (params._meta !== undefined) {
    if (params._meta === null || typeof params._meta !== 'object' || Array.isArray(params._meta)) {
      return { ok: false, status: 400, code: -32602, message: 'invalid params._meta: object required' };
    }
    const meta = params._meta as Record<string, unknown>;
    const pv = meta['io.modelcontextprotocol/protocolVersion'];
    if (pv !== undefined && (typeof pv !== 'string' || pv !== MCP_PROTOCOL_VERSION_2026)) {
      return {
        ok: false,
        status: 400,
        code: -32020,
        message: 'protocol version downgrade detected in _meta',
      };
    }
    const caps = meta['io.modelcontextprotocol/clientCapabilities'];
    if (caps !== undefined && (caps === null || typeof caps !== 'object' || Array.isArray(caps))) {
      return { ok: false, status: 400, code: -32602, message: 'invalid clientCapabilities: object required' };
    }
    const info = meta['io.modelcontextprotocol/clientInfo'];
    if (info !== undefined && !isValidClientInfo(info)) {
      return { ok: false, status: 400, code: -32602, message: 'invalid clientInfo: bounded control-char-free {name, version} required' };
    }
  }
  if (NAME_BEARING_METHODS.has(modern.method)) {
    const key = modern.method === 'resources/read' ? 'uri' : 'name';
    const value = params[key];
    if (typeof value !== 'string' || value === '') {
      return { ok: false, status: 400, code: -32602, message: `invalid params.${key}: non-empty string required` };
    }
    if (value !== modern.nameDecoded) {
      return { ok: false, status: 400, code: -32020, message: 'Mcp-Name header/body mismatch' };
    }
  }
  return { ok: true };
}

/**
 * Post-body downgrade guard for ALL eras: when `params._meta['io.modelcontextprotocol/
 * protocolVersion']` is present it must be a supported version AND equal an explicit
 * `MCP-Protocol-Version` header verbatim. Returns the HTTP/JSON-RPC rejection or `null`.
 */
export function guardBodyProtocolVersion(msg: unknown, rawHeaders: readonly string[]): { status: number; code: number; message: string } | null {
  const m = msg as Record<string, unknown>;
  const params = m.params;
  if (params === null || typeof params !== 'object' || Array.isArray(params)) return null;
  const meta = (params as Record<string, unknown>)._meta;
  if (meta === null || typeof meta !== 'object' || Array.isArray(meta)) return null;
  const pv = (meta as Record<string, unknown>)['io.modelcontextprotocol/protocolVersion'];
  if (pv === undefined) return null;
  if (typeof pv !== 'string' || !SUPPORTED_MCP_VERSIONS.includes(pv)) {
    return { status: 400, code: -32020, message: 'unsupported or malformed _meta protocolVersion' };
  }
  const headerValues = getRawHeaderValues(rawHeaders, 'MCP-Protocol-Version');
  if (headerValues.length !== 1 || headerValues[0] !== pv) {
    return { status: 400, code: -32020, message: '_meta protocolVersion does not match the MCP-Protocol-Version header' };
  }
  return null;
}

function isValidClientInfo(info: unknown): boolean {
  if (info === null || typeof info !== 'object' || Array.isArray(info)) return false;
  const s = info as Record<string, unknown>;
  return (
    typeof s.name === 'string' &&
    s.name !== '' &&
    typeof s.version === 'string' &&
    s.version !== '' &&
    s.name.length <= MAX_SERVER_INFO_FIELD_UNITS &&
    s.version.length <= MAX_SERVER_INFO_FIELD_UNITS &&
    !CONTROL_CHAR_RE.test(s.name) &&
    !CONTROL_CHAR_RE.test(s.version)
  );
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Validates the shape of an upstream `server/discover` success `result`; `null` when valid. */
export function validateDiscoverResult(result: unknown): string | null {
  if (!isPlainObject(result)) return 'result must be a plain object';
  const r = result;
  if (r.supportedVersions !== undefined) {
    const sv = r.supportedVersions;
    if (!Array.isArray(sv) || sv.length === 0 || !sv.every((v) => typeof v === 'string')) {
      return 'supportedVersions must be a non-empty array of unique strings';
    }
    if (new Set(sv).size !== sv.length) return 'supportedVersions must not contain duplicates';
  }
  if (r.ttlMs !== undefined && (typeof r.ttlMs !== 'number' || !Number.isSafeInteger(r.ttlMs) || r.ttlMs < 0)) {
    return 'ttlMs must be a finite non-negative safe integer';
  }
  if (r.cacheScope !== undefined && r.cacheScope !== 'public' && r.cacheScope !== 'private') {
    return "cacheScope must be 'public' or 'private'";
  }
  if (r.instructions !== undefined) {
    if (typeof r.instructions !== 'string' || Buffer.byteLength(r.instructions, 'utf8') > MAX_DISCOVER_INSTRUCTIONS_BYTES) {
      return 'instructions must be a string of at most 16 KiB';
    }
  }
  let hasTop = false;
  let hasMeta = false;
  if (r.serverInfo !== undefined) {
    if (!isValidClientInfo(r.serverInfo)) return 'serverInfo must be a bounded control-char-free {name, version} object';
    hasTop = true;
  }
  if (r._meta !== undefined) {
    if (!isPlainObject(r._meta)) return '_meta must be a plain object';
    const ms = r._meta['io.modelcontextprotocol/serverInfo'];
    if (ms !== undefined) {
      if (!isValidClientInfo(ms)) return '_meta serverInfo must be a bounded control-char-free {name, version} object';
      hasMeta = true;
    }
  }
  if (hasTop && hasMeta) {
    const top = r.serverInfo as Record<string, unknown>;
    const meta = (r._meta as Record<string, unknown>)['io.modelcontextprotocol/serverInfo'] as Record<string, unknown>;
    if (top.name !== meta.name || top.version !== meta.version) {
      return 'serverInfo and _meta serverInfo disagree';
    }
  }
  return null;
}

/** Builds the Cedar policy request used to gate a modern `server/discover` call. */
export function buildDiscoverPolicyRequest(serverId: string, principal: InvocationPrincipal): ToolInvocationRequest {
  return {
    serverId,
    toolName: 'server/discover',
    arguments: {},
    annotations: { readOnlyHint: true },
    principal,
    method: 'server/discover',
  };
}

/**
 * Strict validation of an upstream `server/discover` RESPONSE (parsed message, not the
 * transport branch): a single JSON-RPC 2.0 object whose `id` matches the request and
 * which has strictly XOR `result`/`error`. JSON-RPC error responses pass through
 * unchanged; success results additionally pass `validateDiscoverResult`.
 * Returns the failure reason, or `null` when the response is acceptable.
 */
export function validateDiscoverResponse(msg: unknown, expectedId: string | number | null): string | null {
  if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
    return 'server/discover response must be a single JSON-RPC object';
  }
  const m = msg as Record<string, unknown>;
  if (m.jsonrpc !== '2.0') return 'server/discover response jsonrpc must be "2.0"';
  if (m.id !== expectedId) return 'server/discover response id does not match the request id';
  if ('method' in m) return 'server/discover response must not contain a method field';
  const hasResult = 'result' in m;
  const hasError = 'error' in m;
  if (hasResult === hasError) return 'server/discover response must have exactly one of result or error';
  if (hasError) {
    if (m.error === null || typeof m.error !== 'object' || Array.isArray(m.error)) {
      return 'server/discover response error must be a JSON-RPC error object';
    }
    return null;
  }
  return validateDiscoverResult(m.result);
}
