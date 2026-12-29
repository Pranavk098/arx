/**
 * Streamable HTTP / SSE MCP reverse proxy (`node:http` + global `fetch`, no extra deps).
 * Every client→server JSON-RPC message passes `McpJsonRpcGate.handleClientMessage` before it
 * can reach the upstream; every upstream JSON-RPC message (plain JSON or SSE `data:` events)
 * passes `handleServerMessage` (response firewall, sampling block, tools/list TOFU check).
 * Optional OAuth 2.1 bearer validation checks issuer (RFC 9207), audience (RFC 8707) and
 * scopes so a token minted for a different resource is never accepted, and caller
 * credentials are stripped before forwarding by default.
 *
 * MCP `2026-07-28` stateless core (`E6-MCP26`): era classification, `Mcp-Method`/`Mcp-Name`
 * singleton gating, post-body downgrade defense, `server/discover` Cedar gating and
 * verified upstream header reconstruction all live in `mcp-2026.ts`; OAuth claim
 * validation helpers live in `oauth-claims.ts`. Legacy `2025-*` requests keep
 * byte-for-byte existing behavior.
 */
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import type { TLSSocket } from 'node:tls';
import { McpJsonRpcGate, type GateOutcome, type McpJsonRpcGateOptions, type TraceSpanContext } from './stdio-proxy.js';
import { inspectToolResponse } from './response-firewall.js';
import { cedarEngineVersion } from './policy.js';
import { McpArgGuard } from './arg-guard.js';
import { parseTraceparent } from './otel.js';
import {
  MCP_PROTOCOL_VERSION_2026,
  buildDiscoverPolicyRequest,
  classifyMcpEra,
  guardBodyProtocolVersion,
  validateDiscoverResponse,
  validateModernBody,
  validateModernPostRequest,
  type ModernRequestInfo,
} from './mcp-2026.js';
import {
  audienceMatches,
  bearerChallenge,
  issuerMatches,
  parseBearerFromRawHeaders,
  validateOAuthAudienceConfig,
  validateOAuthChallengeConfig,
  validateOAuthIssuerConfig,
  type OAuthTokenCheck,
  type OAuthValidationResult,
} from './oauth-claims.js';
import type { InvocationPrincipal, MtlsPrincipalContext } from './types.js';

export type { OAuthTokenCheck, OAuthValidationResult } from './oauth-claims.js';

export interface HttpMcpProxyTlsOptions {
  /** PEM-encoded server certificate chain. */
  certPem: string;
  /** PEM-encoded server private key. */
  keyPem: string;
  /** PEM-encoded CA certificate(s) trusted to verify client certificates. */
  caPem: string;
  /** Require a CA-verified client certificate on every connection (default true). */
  requireClientCert?: boolean;
  /** Minimum TLS protocol version (default `'TLSv1.2'`). */
  minVersion?: 'TLSv1.2' | 'TLSv1.3';
}

export interface HttpMcpProxyOptions {
  /** Upstream Streamable HTTP MCP endpoint, e.g. `http://127.0.0.1:9000/mcp`. */
  upstreamUrl: string;
  /** Gate configuration; with OAuth, the principal id is replaced by the token's principal. */
  gate: McpJsonRpcGateOptions;
  /** Listen host (default `127.0.0.1`). */
  host?: string;
  /** Listen port (default 0: ephemeral). */
  port?: number;
  /** MCP route (default `/mcp`). */
  pathPrefix?: string;
  oauth?: OAuthTokenCheck;
  /** Extra MCP `2026-07-28` methods allowed besides the closed core set (default none). */
  allowedExtensionMethods?: readonly string[];
  /** Drop the caller's `Authorization` header before forwarding (default true; always dropped on `2026-07-28`). */
  stripUpstreamAuth?: boolean;
  /** Extra headers sent upstream, e.g. the proxy's own upstream credential. */
  upstreamHeaders?: Record<string, string>;
  /** Max request body size in bytes (default 4 MiB). */
  maxRequestBytes?: number;
  /** Optional TLS / mTLS server configuration (`node:https`). */
  tls?: HttpMcpProxyTlsOptions;
}

export interface HttpMcpProxyHandle {
  /** Base URL of the proxy, e.g. `http://127.0.0.1:53211`. */
  url: string;
  host: string;
  port: number;
  close(): Promise<void>;
}

const FORWARDED_REQUEST_HEADERS = ['content-type', 'accept', 'mcp-session-id', 'mcp-protocol-version', 'last-event-id'];
const FORWARDED_RESPONSE_HEADERS = ['mcp-session-id', 'cache-control'];

export async function startHttpMcpProxy(opts: HttpMcpProxyOptions): Promise<HttpMcpProxyHandle> {
  const host = opts.host ?? '127.0.0.1';
  const pathPrefix = opts.pathPrefix ?? '/mcp';
  const stripAuth = opts.stripUpstreamAuth ?? true;
  const maxRequestBytes = opts.maxRequestBytes ?? 4 * 1024 * 1024;
  const requireClientCert = opts.tls !== undefined ? (opts.tls.requireClientCert ?? true) : false;
  const allowedExtensionMethods = opts.allowedExtensionMethods ?? [];

  if (opts.tls !== undefined) {
    if (typeof opts.tls.certPem !== 'string' || opts.tls.certPem.trim() === '') {
      throw new TypeError('TLS configuration requires non-empty certPem');
    }
    if (typeof opts.tls.keyPem !== 'string' || opts.tls.keyPem.trim() === '') {
      throw new TypeError('TLS configuration requires non-empty keyPem');
    }
    if (requireClientCert && (typeof opts.tls.caPem !== 'string' || opts.tls.caPem.trim() === '')) {
      throw new TypeError('mTLS requireClientCert=true requires non-empty caPem');
    }
  }

  if (opts.oauth !== undefined) {
    validateOAuthIssuerConfig(opts.oauth.requiredIssuer);
    validateOAuthAudienceConfig(opts.oauth.requiredAudience);
    validateOAuthChallengeConfig(opts.oauth);
  }
  for (const method of allowedExtensionMethods) {
    if (typeof method !== 'string' || !/^[\x21-\x7E]+$/.test(method) || method.startsWith('=?base64?')) {
      throw new TypeError('allowedExtensionMethods entries must be visible-ASCII method names');
    }
  }

  // Normalize argGuard once so hydrated schemas and regex caches are shared across per-request gates.
  const baseGateOpts: McpJsonRpcGateOptions =
    opts.gate.argGuard !== undefined && !(opts.gate.argGuard instanceof McpArgGuard)
      ? { ...opts.gate, argGuard: new McpArgGuard(opts.gate.argGuard) }
      : opts.gate;
  const defaultGate = new McpJsonRpcGate(baseGateOpts);

  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    if (req.method === 'GET' && path === '/healthz') {
      sendJson(res, 200, { ok: true, mode: baseGateOpts.observeOnly === true ? 'observe' : 'enforce', cedarVersion: cedarEngineVersion() });
      return;
    }
    if (path !== pathPrefix) {
      sendJson(res, 404, { error: 'not found' });
      return;
    }

    // Era classification (pre-body): singleton header enforcement + downgrade defense.
    const era = classifyMcpEra(req.rawHeaders);
    if (era.kind === 'reject') {
      sendJson(res, era.status, rpcError(null, era.code, era.message, era.data));
      return;
    }
    const isModern = era.kind === 'modern';

    let principal: InvocationPrincipal = baseGateOpts.principal;
    let principalChanged = false;

    if (opts.tls !== undefined && requireClientCert) {
      const mtls = verifyMtlsClient(req);
      if (!mtls.ok) {
        sendJson(res, 401, { error: mtls.error });
        return;
      }
      principal = {
        ...principal,
        id: `mtls:${mtls.identity}`,
        mtls: mtls.context,
      };
      principalChanged = true;
    }

    if (opts.oauth !== undefined) {
      const auth = await authenticate(req, opts.oauth, isModern);
      if (!auth.ok) {
        res.setHeader('WWW-Authenticate', auth.challenge);
        sendJson(res, auth.status, { error: auth.error });
        return;
      }
      principal = { ...principal, id: auth.principal };
      principalChanged = true;
    }

    const gate = principalChanged ? new McpJsonRpcGate({ ...baseGateOpts, principal }) : defaultGate;

    const abort = new AbortController();
    res.on('close', () => abort.abort());

    let headers = upstreamHeaders(req, stripAuth, opts.upstreamHeaders);
    let modern: ModernRequestInfo | undefined;
    if (isModern && req.method === 'POST') {
      const pre = validateModernPostRequest(req.rawHeaders, req.headers['content-type'], allowedExtensionMethods);
      if (!pre.ok) {
        sendJson(res, pre.status, rpcError(null, pre.code, pre.message, pre.data));
        return;
      }
      modern = pre.modern;
      headers = modernUpstreamHeaders(modern, opts.upstreamHeaders);
    }
    const upstream = { url: opts.upstreamUrl, headers, signal: abort.signal };

    if (req.method === 'POST') {
      await handlePost(req, res, gate, upstream, maxRequestBytes, { modern, gateOpts: baseGateOpts, principal });
    } else if (req.method === 'GET') {
      if (isModern) {
        res.setHeader('Allow', 'POST');
        sendJson(res, 405, { error: 'method not allowed' });
        return;
      }
      await relayUpstream(res, gate, upstream, await fetch(upstream.url, { method: 'GET', headers: upstream.headers, signal: abort.signal }));
    } else if (req.method === 'DELETE') {
      if (isModern) {
        res.setHeader('Allow', 'POST');
        sendJson(res, 405, { error: 'method not allowed' });
        return;
      }
      const r = await fetch(upstream.url, { method: 'DELETE', headers: upstream.headers, signal: abort.signal });
      res.writeHead(r.status).end();
    } else {
      res.setHeader('Allow', 'GET, POST, DELETE');
      sendJson(res, 405, { error: 'method not allowed' });
    }
  };

  const requestListener = (req: IncomingMessage, res: ServerResponse): void => {
    handler(req, res).catch((err: unknown) => {
      if (!res.headersSent) {
        sendJson(res, 502, rpcError(null, -32603, 'ARX proxy upstream error', { message: errorMessage(err) }));
      } else {
        res.destroy();
      }
    });
  };

  const server: Server | HttpsServer =
    opts.tls !== undefined
      ? createHttpsServer(
          {
            cert: opts.tls.certPem,
            key: opts.tls.keyPem,
            ca: opts.tls.caPem,
            requestCert: requireClientCert,
            rejectUnauthorized: requireClientCert,
            minVersion: opts.tls.minVersion ?? 'TLSv1.2',
          },
          requestListener,
        )
      : createServer(requestListener);

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port ?? 0, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const port = (server.address() as AddressInfo).port;
  const scheme = opts.tls !== undefined ? 'https' : 'http';

  return {
    url: `${scheme}://${host.includes(':') ? `[${host}]` : host}:${port}`,
    host,
    port,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
        server.closeAllConnections();
      }),
  };
}

/** Alias for `startHttpMcpProxy`. */
export const createHttpMcpProxy = startHttpMcpProxy;

interface UpstreamTarget {
  url: string;
  headers: Record<string, string>;
  signal: AbortSignal;
}

interface PostContext {
  modern?: ModernRequestInfo;
  gateOpts: McpJsonRpcGateOptions;
  principal: InvocationPrincipal;
}

async function handlePost(
  req: IncomingMessage,
  res: ServerResponse,
  gate: McpJsonRpcGate,
  upstream: UpstreamTarget,
  maxRequestBytes: number,
  ctx: PostContext,
): Promise<void> {
  const body = await readBody(req, maxRequestBytes);
  if (body === null) {
    sendJson(res, 413, rpcError(null, -32600, 'request body too large'));
    return;
  }
  let msg: unknown;
  try {
    msg = JSON.parse(body);
  } catch {
    sendJson(res, 400, rpcError(null, -32700, 'parse error'));
    return;
  }
  if (Array.isArray(msg) || msg === null || typeof msg !== 'object') {
    sendJson(res, 400, rpcError(null, -32600, 'invalid request: a single JSON-RPC object is required'));
    return;
  }

  if (ctx.modern !== undefined) {
    const v = validateModernBody(msg, ctx.modern);
    if (!v.ok) {
      sendJson(res, v.status, rpcError(null, v.code, v.message, v.data));
      return;
    }
  } else {
    const guard = guardBodyProtocolVersion(msg, req.rawHeaders);
    if (guard !== null) {
      sendJson(res, guard.status, rpcError(null, guard.code, guard.message));
      return;
    }
  }

  const rawTraceparent = typeof req.headers.traceparent === 'string' ? req.headers.traceparent : undefined;
  const parsedTp = parseTraceparent(rawTraceparent);
  const traceContext: TraceSpanContext | undefined =
    parsedTp !== null ? { traceId: parsedTp.traceId, parentSpanId: parsedTp.spanId } : undefined;

  const outcome = gate.handleClientMessage(msg, traceContext);
  if (outcome.type === 'block') {
    sendJson(res, 200, outcome.response);
    return;
  }

  const record = msg as { method?: unknown; id?: unknown };
  const method = typeof record.method === 'string' ? record.method : undefined;
  const rpcId =
    typeof record.id === 'string' || (typeof record.id === 'number' && Number.isSafeInteger(record.id)) ? record.id : null;

  if (method === 'server/discover') {
    if (ctx.modern === undefined) {
      sendJson(res, 400, rpcError(rpcId, -32600, 'server/discover requires MCP-Protocol-Version: 2026-07-28'));
      return;
    }
    const decision = ctx.gateOpts.policy.evaluate(buildDiscoverPolicyRequest(ctx.gateOpts.serverId, ctx.principal));
    if (ctx.gateOpts.auditLog !== undefined) {
      ctx.gateOpts.auditLog.append({
        serverId: ctx.gateOpts.serverId,
        toolName: 'server/discover',
        principalId: ctx.principal.id,
        argsSha256: sha256Hex(canonicalJson({})),
        effect: decision.effect,
        reasons: decision.reasons,
        matchedRuleIds: decision.matchedRuleIds,
        latencyMs: decision.latencyMs,
      });
    }
    ctx.gateOpts.observeCollector?.record({
      ts: Date.now(),
      serverId: ctx.gateOpts.serverId,
      method: 'server/discover',
      toolName: 'server/discover',
      argKeys: [],
      hosts: [],
      effect: decision.effect,
    });
    if (decision.effect !== 'PERMIT' && ctx.gateOpts.observeOnly !== true) {
      sendJson(
        res,
        200,
        rpcError(rpcId, -32003, 'CEDAR policy denied server/discover', {
          effect: decision.effect,
          reasons: decision.reasons,
          matchedRuleIds: decision.matchedRuleIds,
        }),
      );
      return;
    }
  }

  const r = await fetch(upstream.url, {
    method: 'POST',
    headers: upstream.headers,
    body: JSON.stringify(outcome.message),
    signal: upstream.signal,
  });
  await relayUpstream(res, gate, upstream, r, {
    suppressSessionId: ctx.modern !== undefined,
    ...(method === 'server/discover' ? { discover: { id: rpcId } } : {}),
  });
}

interface RelayOptions {
  /** Modern mode: never surface an upstream `Mcp-Session-Id` to the client. */
  suppressSessionId?: boolean;
  /**
   * When set, the upstream reply is a `server/discover` response for this client request
   * id. The response envelope is validated on EVERY reply path (JSON, SSE, odd content
   * types): only a single JSON-RPC 2.0 object with matching `id` and strictly XOR
   * `result`/`error` is relayed; anything else answers HTTP 502 `-32603`
   * `ARX_INVALID_DISCOVER_RESULT` (or a replacement SSE error event once SSE headers
   * are sent).
   */
  discover?: { id: string | number | null };
}

/** Relays an upstream response (JSON or SSE) to the client, gating every JSON-RPC message. */
async function relayUpstream(
  res: ServerResponse,
  gate: McpJsonRpcGate,
  upstream: UpstreamTarget,
  r: Response,
  opts: RelayOptions = {},
): Promise<void> {
  const suppressSessionId = opts.suppressSessionId === true;
  const discover = opts.discover;
  for (const h of FORWARDED_RESPONSE_HEADERS) {
    if (suppressSessionId && h === 'mcp-session-id') continue;
    const v = r.headers.get(h);
    if (v !== null) res.setHeader(h, v);
  }
  // Media-type checks are case-insensitive so `Application/JSON` cannot skip validation.
  const contentType = r.headers.get('content-type') ?? '';
  const ctLower = contentType.toLowerCase();

  if (ctLower.includes('text/event-stream') && r.body !== null) {
    res.writeHead(r.status, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    const decoder = new TextDecoder();
    const framer = new SseFramer();
    const discoverState: DiscoverSseState | undefined = discover !== undefined ? { id: discover.id, responded: false } : undefined;
    const write = (body: string | null): void => {
      if (body !== null) res.write(`${body}\n\n`);
    };
    for await (const chunk of r.body as unknown as AsyncIterable<Uint8Array>) {
      for (const lines of framer.push(decoder.decode(chunk, { stream: true }))) {
        write(handleSseEvent(lines, gate, upstream, discoverState));
      }
    }
    for (const lines of framer.finish()) {
      write(handleSseEvent(lines, gate, upstream, discoverState));
    }
    // A discover stream that ends without ever yielding a matching response fails closed once.
    if (discoverState !== undefined && !discoverState.responded) {
      write(errorEventBody(discoverState.id, 'server/discover SSE stream ended without a matching response'));
    }
    res.end();
    return;
  }

  const text = await r.text();
  if (!ctLower.includes('application/json') || text.trim() === '') {
    if (discover !== undefined) {
      sendJson(res, 502, rpcError(discover.id, -32603, 'ARX_INVALID_DISCOVER_RESULT', {
        reason: 'upstream media type for server/discover is neither application/json nor text/event-stream',
      }));
      return;
    }
    if (contentType !== '') res.setHeader('content-type', contentType);
    res.writeHead(r.status).end(text);
    return;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    sendJson(res, 502, rpcError(discover !== undefined ? discover.id : null, -32603, 'upstream returned invalid JSON'));
    return;
  }
  if (discover !== undefined) {
    const bad = validateDiscoverResponse(parsed, discover.id);
    if (bad !== null) {
      sendJson(res, 502, rpcError(discover.id, -32603, 'ARX_INVALID_DISCOVER_RESULT', { reason: bad }));
      return;
    }
  }
  const messages = Array.isArray(parsed) ? parsed : [parsed];
  const gated = messages
    .map((m) => (Array.isArray(parsed) ? gateJsonValue(m, gate, upstream, 1) : gateServerMessage(m, gate, upstream)))
    .filter((m) => m !== null);
  if (gated.length === 0) {
    res.writeHead(202).end();
    return;
  }
  sendJson(res, r.status, Array.isArray(parsed) ? gated : gated[0]);
}

/**
 * Gates one upstream message. A blocked server→client request (e.g. `sampling/createMessage`)
 * is dropped and its error reply is sent back upstream; a blocked response is replaced by the
 * gate's JSON-RPC error. Returns `null` when nothing should reach the client.
 */
function gateServerMessage(msg: unknown, gate: McpJsonRpcGate, upstream: UpstreamTarget): unknown {
  const outcome: GateOutcome = gate.handleServerMessage(msg);
  if (outcome.type === 'forward') return outcome.message;
  const isServerRequest = msg !== null && typeof msg === 'object' && typeof (msg as { method?: unknown }).method === 'string';
  if (!isServerRequest) return outcome.response;
  if ((msg as { id?: unknown }).id !== undefined) {
    void fetch(upstream.url, {
      method: 'POST',
      headers: upstream.headers,
      body: JSON.stringify(outcome.response),
      signal: AbortSignal.timeout(5000),
    })
      .then((r) => r.body?.cancel())
      .catch(() => undefined);
  }
  return null;
}

/** Max nesting depth of a gated JSON value; deeper arrays are dropped fail-closed. */
const MAX_GATED_JSON_DEPTH = 4;

/**
 * Gates one JSON value that arrived inside an array (SSE `data:` frame or JSON body).
 * Nested arrays are gated recursively, so `[[reply]]` cannot hide a tool reply or a
 * `sampling/createMessage` request from the Ring-3 firewall. Non-object elements
 * (strings, numbers, `null`) are dropped fail-closed, and an array whose elements are
 * all dropped is dropped itself. Returns `null` when nothing should reach the client.
 */
function gateJsonValue(value: unknown, gate: McpJsonRpcGate, upstream: UpstreamTarget, depth: number): unknown {
  if (Array.isArray(value)) {
    if (depth > MAX_GATED_JSON_DEPTH) return null; // absurd nesting: fail closed
    const gated = value.map((el) => gateJsonValue(el, gate, upstream, depth + 1)).filter((v) => v !== null);
    return gated.length === 0 ? null : gated;
  }
  if (value === null || typeof value !== 'object') return null; // non-object element: drop
  return gateServerMessage(value, gate, upstream);
}

/**
 * Stateful SSE line/event framer per WHATWG EventSource: line endings are `\n`, `\r\n`,
 * or a bare `\r`. Tracks a trailing `\r` across chunk boundaries so a leading `\n` in the
 * next chunk is swallowed as part of that `\r\n` (never producing a spurious blank line).
 * Emits completed events as their field lines (terminator blank line excluded).
 */
export class SseFramer {
  private buf = '';
  private pendingCr = false;
  private line = '';
  private eventLines: string[] = [];

  /** Feeds one decoded text chunk; returns every event completed by this chunk. */
  push(text: string): string[][] {
    this.buf += text;
    const events: string[][] = [];
    let i = 0;
    const n = this.buf.length;
    while (i < n) {
      if (this.pendingCr) {
        this.pendingCr = false;
        if (this.buf[i] === '\n') {
          i += 1;
          continue; // the '\n' belongs to the previous '\r'; the line already ended
        }
      }
      const ch = this.buf[i]!;
      if (ch === '\r' || ch === '\n') {
        i += 1;
        this.completeLine(events);
        if (ch === '\r') this.pendingCr = true;
        continue;
      }
      let j = i + 1;
      while (j < n && this.buf[j] !== '\r' && this.buf[j] !== '\n') j += 1;
      this.line += this.buf.slice(i, j);
      i = j;
    }
    this.buf = '';
    return events;
  }

  /** Flushes any trailing unterminated line/event at stream end. */
  finish(): string[][] {
    const events: string[][] = [];
    if (this.line !== '' || this.eventLines.length > 0) {
      this.completeLine(events);
      if (this.eventLines.length > 0) {
        events.push(this.eventLines);
        this.eventLines = [];
      }
    }
    return events;
  }

  private completeLine(events: string[][]): void {
    const isBlank = this.line === '';
    this.eventLines.push(this.line);
    this.line = '';
    if (isBlank) {
      events.push(this.eventLines.slice(0, -1));
      this.eventLines = [];
    }
  }
}

/** Per-stream state for a `server/discover` SSE reply: the expected id and whether the (single) response was emitted. */
interface DiscoverSseState {
  id: string | number | null;
  responded: boolean;
}

function errorEventBody(id: string | number | null, reason: string): string {
  return `data: ${JSON.stringify(rpcError(id, -32603, 'ARX_INVALID_DISCOVER_RESULT', { reason }))}`;
}

function rebuildEvent(preamble: string[], dataLines: string[]): string {
  return [...preamble, ...dataLines.map((d) => (d === '' ? 'data:' : `data: ${d}`))].join('\n');
}

/**
 * Handles one SSE event's field lines. Only standard WHATWG SSE fields (`data`, `event`,
 * `id`, `retry`) are accepted; every unknown field line (including BOM-prefixed lines
 * such as `\uFEFFdata:...`) is dropped so raw upstream text can never smuggle past
 * framing. Output is always a canonically rebuilt `\n`-joined event body.
 * - Outside `server/discover` streams (`discover === undefined`): comments (`:...`),
 *   `id`-only / `retry` / `event` frames, and empty `data:` frames are preserved in
 *   rebuilt form (preserving legacy `2025-*` keep-alives and `Last-Event-ID` resume points).
 *   A JSON-array payload is gated element by element (nested arrays included), and a payload
 *   that is not valid JSON is inspected as text by the Ring-3 firewall (benign legacy text
 *   stays byte-identical).
 * - On `server/discover` streams (`discover !== undefined`): comments and empty data
 *   events are ignored; pure notifications/server requests (string `method` with neither
 *   `result` nor `error`) pass through the normal Ring-3 gate; any message carrying
 *   `result` or `error` (including a hybrid message combining `method` with `result`/
 *   `error`) is validated as the single discover response (failing closed once with
 *   `-32603` if invalid); everything after the first response is dropped.
 */
function handleSseEvent(
  lines: string[],
  gate: McpJsonRpcGate,
  upstream: UpstreamTarget,
  discover?: DiscoverSseState,
): string | null {
  const data: string[] = [];
  const meta: string[] = [];
  const legacyPreamble: string[] = [];
  for (const line of lines) {
    if (line.startsWith(':')) {
      legacyPreamble.push(line);
      continue;
    }
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    const value = colon === -1 ? '' : (line[colon + 1] === ' ' ? line.slice(colon + 2) : line.slice(colon + 1));
    if (field === 'data') {
      data.push(value);
    } else if (field === 'event' || field === 'id' || field === 'retry') {
      const rebuilt = value === '' ? `${field}:` : `${field}: ${value}`;
      meta.push(rebuilt);
      legacyPreamble.push(rebuilt);
    }
    // Unknown fields (including BOM-prefixed lines like "\uFEFFdata") are dropped.
  }

  const payload = data.join('\n');
  if (payload.trim() === '') {
    if (discover !== undefined) return null; // discover streams ignore comments & empty data events
    if (legacyPreamble.length === 0 && data.length === 0) return null;
    return rebuildEvent(legacyPreamble, data);
  }

  let msg: unknown;
  let parseFailed = false;
  try {
    msg = JSON.parse(payload);
  } catch {
    parseFailed = true;
  }

  if (discover !== undefined) {
    if (discover.responded) return null; // suppress everything after the (single) response
    if (parseFailed) {
      discover.responded = true;
      return errorEventBody(discover.id, 'SSE data frame is not valid JSON');
    }
    if (Array.isArray(msg)) {
      discover.responded = true;
      return errorEventBody(discover.id, 'server/discover response must be a single JSON-RPC object');
    }
    const m = msg as Record<string, unknown>;
    const isObj = m !== null && typeof m === 'object';
    const hasResultOrError = isObj && ('result' in m || 'error' in m);
    // Reject hybrid messages combining `method` with `result` or `error` as invalid discover responses.
    if (isObj && typeof m.method === 'string' && !hasResultOrError) {
      // Pure JSON-RPC notification or server→client request: normal Ring-3 gate, never a -32603.
      const out = gateServerMessage(msg, gate, upstream);
      return out === null ? null : rebuildEvent(meta, [JSON.stringify(out)]);
    }
    if (!hasResultOrError) {
      return null; // JSON object with neither method nor result/error: nothing to validate
    }
    discover.responded = true;
    const bad = validateDiscoverResponse(msg, discover.id);
    if (bad !== null) return errorEventBody(discover.id, bad);
    const out = gateServerMessage(msg, gate, upstream);
    return out === null ? null : rebuildEvent(meta, [JSON.stringify(out)]);
  }

  if (parseFailed) {
    // Non-JSON payload: scan it as text so an injected directive or a leaked credential
    // cannot ride along in an unparseable frame; benign legacy text stays byte-identical.
    return handleUnparsedSsePayload(payload, data, legacyPreamble, gate);
  }
  if (Array.isArray(msg)) {
    // JSON-array payload: gate EVERY element, recursively. Wrapping a tool reply (or a
    // `sampling/createMessage` request) in `[...]` — or in `[[...]]` — must not bypass the
    // Ring-3 firewall.
    const gated = msg.map((el) => gateJsonValue(el, gate, upstream, 1)).filter((m) => m !== null);
    if (gated.length === 0) return null;
    return rebuildEvent(legacyPreamble, [JSON.stringify(gated)]);
  }
  const out = gateServerMessage(msg, gate, upstream);
  return out === null ? null : rebuildEvent(legacyPreamble, [JSON.stringify(out)]);
}

/**
 * Handles a `data:` payload that is not valid JSON. The text is inspected with the Ring-3
 * response firewall: benign legacy plain text is relayed byte-identically, an injected
 * directive or leaked credential is redacted, and a blocking finding replaces the event
 * with a `RESPONSE-FIREWALL-BLOCKED` JSON-RPC error.
 */
function handleUnparsedSsePayload(
  payload: string,
  data: string[],
  legacyPreamble: string[],
  gate: McpJsonRpcGate,
): string | null {
  const opts = gate.responseFirewallOptions;
  if (opts === false) return rebuildEvent(legacyPreamble, data);
  const inspected = inspectToolResponse({ result: { text: payload } }, { ...opts, field: 'result' });
  if (inspected.action === 'allow') return rebuildEvent(legacyPreamble, data);
  if (inspected.action === 'redact') {
    const text = (inspected.sanitizedMessage as { result: { text: string } }).result.text;
    return rebuildEvent(legacyPreamble, text.split('\n'));
  }
  return rebuildEvent(legacyPreamble, [
    JSON.stringify(
      rpcError(null, -32003, 'RESPONSE-FIREWALL-BLOCKED', {
        effect: 'DENY',
        reasons: ['RESPONSE-FIREWALL-BLOCKED'],
        findings: inspected.findings,
      }),
    ),
  ]);
}

type MtlsOutcome =
  | { ok: true; identity: string; context: MtlsPrincipalContext }
  | { ok: false; error: string };

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

/**
 * Handler-level fail-closed verification of the TLS socket's verified peer certificate.
 * Deliberately ignores any client-supplied headers (`X-Client-Cert`, `X-Forwarded-Client-Cert`, etc.).
 */
function verifyMtlsClient(req: IncomingMessage): MtlsOutcome {
  const socket = req.socket as Partial<TLSSocket> | null | undefined;
  if (socket === null || socket === undefined || socket.encrypted !== true || socket.authorized !== true) {
    return { ok: false, error: 'mTLS client certificate is missing or unauthorized' };
  }
  if (typeof socket.getPeerCertificate !== 'function') {
    return { ok: false, error: 'TLS socket cannot expose peer certificate' };
  }
  const peer = socket.getPeerCertificate(false);
  if (peer === null || peer === undefined || typeof peer.fingerprint256 !== 'string' || peer.fingerprint256 === '') {
    return { ok: false, error: 'mTLS peer certificate is empty' };
  }

  const validFrom = Date.parse(peer.valid_from);
  const validTo = Date.parse(peer.valid_to);
  const now = Date.now();
  if (!Number.isFinite(validFrom) || !Number.isFinite(validTo) || now < validFrom || now > validTo) {
    return { ok: false, error: 'mTLS peer certificate is expired or not yet valid' };
  }

  const rawCn = (peer.subject as unknown as Record<string, unknown> | undefined)?.CN;
  if (Array.isArray(rawCn)) {
    return { ok: false, error: 'mTLS peer certificate has ambiguous multi-value CN' };
  }
  let cn = '';
  if (typeof rawCn === 'string') {
    if (CONTROL_CHAR_RE.test(rawCn)) {
      return { ok: false, error: 'mTLS peer certificate CN contains invalid control characters' };
    }
    cn = rawCn.trim();
  }

  const san: string[] = [];
  if (typeof peer.subjectaltname === 'string' && peer.subjectaltname.trim() !== '') {
    for (const part of peer.subjectaltname.split(',')) {
      const trimmed = part.trim();
      if (trimmed === '') continue;
      if (CONTROL_CHAR_RE.test(trimmed)) {
        return { ok: false, error: 'mTLS peer certificate SAN contains invalid control characters' };
      }
      const colon = trimmed.indexOf(':');
      if (colon > 0 && colon < trimmed.length - 1) {
        san.push(trimmed);
      }
    }
  }

  const identity = cn !== '' ? cn : (san[0] ?? '');
  if (identity === '') {
    return { ok: false, error: 'mTLS peer certificate contains neither a valid CN nor SAN identity' };
  }

  const rawIssuerCn = (peer.issuer as unknown as Record<string, unknown> | undefined)?.CN;
  const issuerCn =
    typeof rawIssuerCn === 'string' && !CONTROL_CHAR_RE.test(rawIssuerCn) && rawIssuerCn.trim() !== ''
      ? rawIssuerCn.trim()
      : undefined;

  return {
    ok: true,
    identity,
    context: {
      cn,
      san,
      fingerprint256: peer.fingerprint256,
      ...(issuerCn !== undefined ? { issuerCn } : {}),
    },
  };
}

type AuthOutcome = { ok: true; principal: string } | { ok: false; status: 401 | 403; error: string; challenge: string };

async function authenticate(req: IncomingMessage, oauth: OAuthTokenCheck, isModern: boolean): Promise<AuthOutcome> {
  const meta = oauth.resourceMetadataUrl;
  const fail = (status: 401 | 403, code: 'invalid_token' | 'insufficient_scope', error: string, scope?: string): AuthOutcome => ({
    ok: false,
    status,
    error,
    challenge: bearerChallenge({ error: code, errorDescription: error, scope, resourceMetadataUrl: meta }),
  });

  const bearer = parseBearerFromRawHeaders(req.rawHeaders);
  if (!bearer.ok) {
    if (bearer.problem === 'missing') {
      return { ok: false, status: 401, error: 'missing bearer token', challenge: bearerChallenge({ resourceMetadataUrl: meta }) };
    }
    return fail(401, 'invalid_token', 'malformed or duplicate Authorization header');
  }

  // MCP 2026-07-28 fail-closed pin enforcement: BOTH resource pins must be configured.
  if (isModern && (oauth.requiredIssuer === undefined || oauth.requiredAudience === undefined)) {
    const error = 'OAuth resource server pins incomplete for MCP 2026-07-28';
    return {
      ok: false,
      status: 401,
      error,
      challenge: bearerChallenge({ error: 'invalid_token', errorDescription: error, resourceMetadataUrl: meta }),
    };
  }

  // Static, non-echoing failure message: verifier errors must never leak raw tokens,
  // expected issuers, or untrusted claims into the 401 body or WWW-Authenticate header.
  const VERIFIER_FAILED = 'token verification failed';

  let verified: unknown;
  try {
    verified = await oauth.verifyToken(bearer.token);
  } catch {
    return fail(401, 'invalid_token', VERIFIER_FAILED);
  }
  if (
    verified === null ||
    typeof verified !== 'object' ||
    (verified as { ok?: unknown }).ok !== true
  ) {
    return fail(401, 'invalid_token', VERIFIER_FAILED);
  }
  const result = verified as Extract<OAuthValidationResult, { ok: true }>;

  // RFC 9207: exact code-unit issuer equality, no implicit unverified-JWT fallback.
  if (oauth.requiredIssuer !== undefined && !issuerMatches(result.issuer, oauth.requiredIssuer)) {
    return fail(401, 'invalid_token', 'token issuer does not match this resource');
  }
  // RFC 8707: exact code-unit audience element match (403 contract preserved for 2025-* callers).
  if (oauth.requiredAudience !== undefined && !audienceMatches(result.audience, oauth.requiredAudience)) {
    return fail(403, 'invalid_token', 'token audience does not match this resource');
  }
  const required = oauth.requiredScopes ?? [];
  const missing = required.filter((s) => !result.scopes.includes(s));
  if (missing.length > 0) {
    return fail(403, 'insufficient_scope', `missing scope(s): ${missing.join(' ')}`, required.join(' '));
  }
  return { ok: true, principal: result.principal };
}

function upstreamHeaders(req: IncomingMessage, stripAuth: boolean, extra?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of FORWARDED_REQUEST_HEADERS) {
    const v = req.headers[h];
    if (typeof v === 'string') out[h] = v;
  }
  if (!stripAuth && typeof req.headers.authorization === 'string') out.authorization = req.headers.authorization;
  if (out['content-type'] === undefined && req.method === 'POST') out['content-type'] = 'application/json';
  if (out.accept === undefined) out.accept = 'application/json, text/event-stream';
  return { ...out, ...extra };
}

/**
 * Modern `2026-07-28` upstream headers: reconstructed from VALIDATED body values only —
 * never from raw caller header strings. Session/auth headers are always stripped.
 */
function modernUpstreamHeaders(modern: ModernRequestInfo, extra?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': MCP_PROTOCOL_VERSION_2026,
    'mcp-method': modern.method,
  };
  if (modern.nameEncoded !== undefined) out['mcp-name'] = modern.nameEncoded;
  return extra !== undefined ? { ...out, ...extra } : out;
}

function readBody(req: IncomingMessage, limit: number): Promise<string | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let overflow = false;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) overflow = true;
      else chunks.push(chunk);
    });
    req.on('end', () => resolve(overflow ? null : Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) });
  res.end(text);
}

function rpcError(id: string | number | null, code: number, message: string, data?: unknown): unknown {
  return { jsonrpc: '2.0', id, error: { code, message, ...(data !== undefined ? { data } : {}) } };
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
