/**
 * Streamable HTTP / SSE MCP reverse proxy (`node:http` + global `fetch`, no extra deps).
 * Every client→server JSON-RPC message passes `McpJsonRpcGate.handleClientMessage` before it
 * can reach the upstream; every upstream JSON-RPC message (plain JSON or SSE `data:` events)
 * passes `handleServerMessage` (response firewall, sampling block, tools/list TOFU check).
 * Optional OAuth 2.1 bearer validation checks audience and scopes so a token minted for a
 * different resource is never accepted (confused-deputy / token-passthrough defence), and
 * caller credentials are stripped before forwarding by default.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import type { TLSSocket } from 'node:tls';
import { McpJsonRpcGate, type GateOutcome, type McpJsonRpcGateOptions, type TraceSpanContext } from './stdio-proxy.js';
import { cedarEngineVersion } from './policy.js';
import { McpArgGuard } from './arg-guard.js';
import { parseTraceparent } from './otel.js';
import type { InvocationPrincipal, MtlsPrincipalContext } from './types.js';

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

export type OAuthValidationResult =
  | { ok: true; principal: string; scopes: string[]; audience: string | string[] }
  | { ok: false; error: string };

export interface OAuthTokenCheck {
  /** Verifies a bearer token (signature, expiry, issuer) and returns its claims. */
  verifyToken(token: string): OAuthValidationResult | Promise<OAuthValidationResult>;
  /** The token's `aud` must contain this value (this proxy's resource identifier). */
  requiredAudience?: string;
  /** Every scope listed here must be granted by the token. */
  requiredScopes?: readonly string[];
  /** Advertised in `WWW-Authenticate` as `resource_metadata` (RFC 9728). */
  resourceMetadataUrl?: string;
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
  /** Drop the caller's `Authorization` header before forwarding (default true). */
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
      const auth = await authenticate(req, opts.oauth);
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
    const upstream = { url: opts.upstreamUrl, headers: upstreamHeaders(req, stripAuth, opts.upstreamHeaders), signal: abort.signal };

    if (req.method === 'POST') {
      await handlePost(req, res, gate, upstream, maxRequestBytes);
    } else if (req.method === 'GET') {
      await relayUpstream(res, gate, upstream, await fetch(upstream.url, { method: 'GET', headers: upstream.headers, signal: abort.signal }));
    } else if (req.method === 'DELETE') {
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

async function handlePost(
  req: IncomingMessage,
  res: ServerResponse,
  gate: McpJsonRpcGate,
  upstream: UpstreamTarget,
  maxRequestBytes: number,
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

  const rawTraceparent = typeof req.headers.traceparent === 'string' ? req.headers.traceparent : undefined;
  const parsedTp = parseTraceparent(rawTraceparent);
  const traceContext: TraceSpanContext | undefined =
    parsedTp !== null ? { traceId: parsedTp.traceId, parentSpanId: parsedTp.spanId } : undefined;

  const outcome = gate.handleClientMessage(msg, traceContext);
  if (outcome.type === 'block') {
    sendJson(res, 200, outcome.response);
    return;
  }

  const r = await fetch(upstream.url, {
    method: 'POST',
    headers: upstream.headers,
    body: JSON.stringify(outcome.message),
    signal: upstream.signal,
  });
  await relayUpstream(res, gate, upstream, r);
}

/** Relays an upstream response (JSON or SSE) to the client, gating every JSON-RPC message. */
async function relayUpstream(res: ServerResponse, gate: McpJsonRpcGate, upstream: UpstreamTarget, r: Response): Promise<void> {
  for (const h of FORWARDED_RESPONSE_HEADERS) {
    const v = r.headers.get(h);
    if (v !== null) res.setHeader(h, v);
  }
  const contentType = r.headers.get('content-type') ?? '';

  if (contentType.includes('text/event-stream') && r.body !== null) {
    res.writeHead(r.status, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    const decoder = new TextDecoder();
    let buffer = '';
    for await (const chunk of r.body as unknown as AsyncIterable<Uint8Array>) {
      buffer += decoder.decode(chunk, { stream: true }).replace(/\r\n/g, '\n');
      let idx: number;
      while ((idx = buffer.indexOf('\n\n')) >= 0) {
        const raw = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        const out = gateSseEvent(raw, gate, upstream);
        if (out !== null) res.write(out + '\n\n');
      }
    }
    buffer += decoder.decode();
    if (buffer.trim() !== '') {
      const out = gateSseEvent(buffer, gate, upstream);
      if (out !== null) res.write(out + '\n\n');
    }
    res.end();
    return;
  }

  const text = await r.text();
  if (!contentType.includes('application/json') || text.trim() === '') {
    if (contentType !== '') res.setHeader('content-type', contentType);
    res.writeHead(r.status).end(text);
    return;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    sendJson(res, 502, rpcError(null, -32603, 'upstream returned invalid JSON'));
    return;
  }
  const messages = Array.isArray(parsed) ? parsed : [parsed];
  const gated = messages.map((m) => gateServerMessage(m, gate, upstream)).filter((m) => m !== null);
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

/** Rewrites one SSE event block; non-JSON `data:` passes through untouched. */
function gateSseEvent(raw: string, gate: McpJsonRpcGate, upstream: UpstreamTarget): string | null {
  const other: string[] = [];
  const data: string[] = [];
  for (const line of raw.split('\n')) {
    if (line.startsWith('data:')) data.push(line.slice(line.startsWith('data: ') ? 6 : 5));
    else other.push(line);
  }
  if (data.length === 0) return raw;
  let msg: unknown;
  try {
    msg = JSON.parse(data.join('\n'));
  } catch {
    return raw;
  }
  const out = gateServerMessage(msg, gate, upstream);
  if (out === null) return null;
  return [...other, `data: ${JSON.stringify(out)}`].join('\n');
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

async function authenticate(req: IncomingMessage, oauth: OAuthTokenCheck): Promise<AuthOutcome> {
  const meta = oauth.resourceMetadataUrl !== undefined ? `, resource_metadata="${oauth.resourceMetadataUrl}"` : '';
  const fail = (status: 401 | 403, code: string, error: string, extra = ''): AuthOutcome => ({
    ok: false,
    status,
    error,
    challenge: `Bearer realm="arx-mcp", error="${code}"${extra}${meta}`,
  });

  const header = req.headers.authorization ?? '';
  const m = /^Bearer\s+(\S+)\s*$/i.exec(header);
  if (m === null) return { ok: false, status: 401, error: 'missing bearer token', challenge: `Bearer realm="arx-mcp"${meta}` };

  let result: OAuthValidationResult;
  try {
    result = await oauth.verifyToken(m[1]!);
  } catch (err) {
    return fail(401, 'invalid_token', `token verification failed: ${errorMessage(err)}`);
  }
  if (!result.ok) return fail(401, 'invalid_token', result.error);

  if (oauth.requiredAudience !== undefined) {
    const audiences = Array.isArray(result.audience) ? result.audience : [result.audience];
    if (!audiences.includes(oauth.requiredAudience)) {
      return fail(403, 'invalid_token', 'token audience does not match this resource');
    }
  }
  const required = oauth.requiredScopes ?? [];
  const missing = required.filter((s) => !result.scopes.includes(s));
  if (missing.length > 0) {
    return fail(403, 'insufficient_scope', `missing scope(s): ${missing.join(' ')}`, `, scope="${required.join(' ')}"`);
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
