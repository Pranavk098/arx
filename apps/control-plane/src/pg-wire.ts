/**
 * Zero-dependency PostgreSQL v3.0 wire-protocol executor for the control plane.
 *
 * Pure `node:net` / `node:tls` / `node:crypto` implementation of `PgQueryExecutor`, so the
 * Postgres backend needs no npm driver (air-gapped installs included).
 *
 *   - TLS via `SSLRequest`; `sslmode=require|verify-ca|verify-full` fail closed when the server
 *     refuses TLS, `prefer` falls back to plaintext, `disable` never asks. With
 *     `NODE_ENV=production` a URL without `sslmode` defaults to `verify-full` (CA configured) or
 *     `require` (no CA), never `prefer`.
 *   - Authentication: SCRAM-SHA-256 (client nonce prefix check, bounded PBKDF2 iteration count,
 *     constant-time server-signature verification before login), upgraded to SCRAM-SHA-256-PLUS
 *     with RFC 5929 `tls-server-end-point` channel binding when TLS is active and the server
 *     advertises it (`channelBinding: 'require'` refuses the downgrade). Over TLS without PLUS the
 *     client signals downgrade awareness with the RFC 5802 `y,,` GS2 header; certs whose signature
 *     has no RFC 5929 hash (Ed25519, RSA-PSS) fall back to SCRAM-SHA-256 in `prefer` and fail closed
 *     in `require`. Cleartext, MD5 and trust (`AuthenticationOk` before SASL) are refused whenever a
 *     password is configured, unless `requireAuth: 'any'` / `?require_auth=any` opts in.
 *   - Framing: every backend message length is bounded to `[4, maxMessageBytes]` before its
 *     payload is buffered; a violation, or any malformed message, destroys the socket so a
 *     half-read response is never handed to the next caller.
 *   - Row accumulation is capped at `maxRows` (default 100_000) per result set; exceeding it
 *     aborts the query and destroys the connection so a runaway server cannot OOM the control plane.
 *   - Parameterized queries always use the Extended Query protocol with an unnamed statement and
 *     portal: parameter values never pass through SQL text.
 *   - `PgWirePool.query()` refuses transaction-control SQL; transactions run only through
 *     `transaction(fn)` on a dedicated connection. A connection that comes back to the pool still
 *     inside a transaction is destroyed, never reused.
 */
import { createHash, createHmac, pbkdf2, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { promisify } from 'node:util';
import type { PgQueryExecutor, PgQueryResult } from './pg-store.js';

const pbkdf2Async = promisify(pbkdf2);

export type PgSslMode = 'disable' | 'prefer' | 'require' | 'verify-ca' | 'verify-full';
const SSL_MODES: readonly PgSslMode[] = ['disable', 'prefer', 'require', 'verify-ca', 'verify-full'];

/** `scram-sha-256` refuses cleartext, MD5 and passwordless `AuthenticationOk`; `any` accepts all. */
export type PgRequireAuth = 'scram-sha-256' | 'any';
const REQUIRE_AUTH_MODES: readonly PgRequireAuth[] = ['scram-sha-256', 'any'];

/** SCRAM channel-binding policy: `prefer` uses PLUS when TLS is active, `require` refuses any downgrade. */
export type PgChannelBinding = 'disable' | 'prefer' | 'require';
const CHANNEL_BINDING_MODES: readonly PgChannelBinding[] = ['disable', 'prefer', 'require'];

export interface PgWireConfig {
  host: string;
  port: number;
  user: string;
  password?: string;
  database: string;
  sslmode: PgSslMode;
  /** PEM CA bundle used for `verify-ca` / `verify-full`. */
  caPem?: string;
  /** Accepted authentication methods. Defaults to `scram-sha-256` whenever `password` is non-empty. */
  requireAuth?: PgRequireAuth;
  /** SCRAM channel-binding policy over TLS. Defaults to `prefer`. */
  channelBinding?: PgChannelBinding;
  applicationName?: string;
  connectTimeoutMs?: number;
  queryTimeoutMs?: number;
  maxMessageBytes?: number;
  /** Maximum rows accumulated per result set before the query is aborted. Defaults to 100_000. */
  maxRows?: number;
}

export interface PgWirePoolOptions {
  maxConnections?: number;
}

export const DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_ROWS = 100_000;
const DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
const DEFAULT_QUERY_TIMEOUT_MS = 30_000;
const SCRAM_MIN_ITERATIONS = 4096;
const SCRAM_MAX_ITERATIONS = 1_000_000;
const PROTOCOL_V3 = 196608;
const SSL_REQUEST_CODE = 80877103; // 0x04d2162f

export class PgWireError extends Error {
  readonly code: string | undefined;
  readonly severity: string | undefined;
  constructor(message: string, opts: { code?: string; severity?: string } = {}) {
    super(message);
    this.name = 'PgWireError';
    this.code = opts.code;
    this.severity = opts.severity;
  }
}

// ── URL parsing ──────────────────────────────────────────────────────────────

function decodeUrlPart(raw: string, what: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new PgWireError(`Postgres URL has malformed percent-encoding in the ${what}`);
  }
}

export interface ParsePostgresUrlOptions {
  /** PEM CA bundle (e.g. from `ARX_CP_PG_CA_PEM`); wins over a `sslrootcert` URL parameter. */
  caPem?: string;
}

/**
 * Parses `postgres://` / `postgresql://` URLs. Throws `PgWireError` on anything else.
 * Supports `sslmode`, `sslrootcert` (PEM file path), `require_auth`, `channel_binding`,
 * `application_name` and `connect_timeout`. Without `sslmode`, `NODE_ENV=production` selects
 * `verify-full` when a CA is configured and `require` otherwise; other environments keep libpq's
 * `prefer`.
 */
export function parsePostgresUrl(url: string, opts: ParsePostgresUrlOptions = {}): PgWireConfig {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new PgWireError('invalid Postgres URL');
  }
  if (u.protocol !== 'postgres:' && u.protocol !== 'postgresql:') {
    throw new PgWireError(`unsupported Postgres URL scheme "${u.protocol}"`);
  }
  const host = u.hostname.startsWith('[') && u.hostname.endsWith(']') ? u.hostname.slice(1, -1) : u.hostname;
  if (!host) throw new PgWireError('Postgres URL has no host');
  const port = u.port ? Number(u.port) : 5432;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new PgWireError('Postgres URL has an invalid port');
  const user = decodeUrlPart(u.username, 'user');
  if (!user) throw new PgWireError('Postgres URL has no user');
  const rawDb = decodeUrlPart(u.pathname.replace(/^\//, ''), 'database');
  let caPem = opts.caPem;
  const rootCert = u.searchParams.get('sslrootcert');
  if (caPem === undefined && rootCert) {
    try {
      caPem = readFileSync(rootCert, 'utf8');
    } catch {
      throw new PgWireError('cannot read the sslrootcert file named in the Postgres URL');
    }
  }
  const sslRaw = u.searchParams.get('sslmode') ?? (process.env.NODE_ENV === 'production' ? (caPem ? 'verify-full' : 'require') : 'prefer');
  if (!(SSL_MODES as readonly string[]).includes(sslRaw)) throw new PgWireError(`unsupported sslmode "${sslRaw}"`);
  const config: PgWireConfig = { host, port, user, database: rawDb || user, sslmode: sslRaw as PgSslMode };
  if (u.password) config.password = decodeUrlPart(u.password, 'password');
  if (caPem) config.caPem = caPem;
  const requireAuth = u.searchParams.get('require_auth');
  if (requireAuth !== null) {
    if (!(REQUIRE_AUTH_MODES as readonly string[]).includes(requireAuth)) throw new PgWireError(`unsupported require_auth "${requireAuth}"`);
    config.requireAuth = requireAuth as PgRequireAuth;
  }
  const channelBinding = u.searchParams.get('channel_binding');
  if (channelBinding !== null) {
    if (!(CHANNEL_BINDING_MODES as readonly string[]).includes(channelBinding)) throw new PgWireError(`unsupported channel_binding "${channelBinding}"`);
    config.channelBinding = channelBinding as PgChannelBinding;
  }
  const app = u.searchParams.get('application_name');
  if (app) config.applicationName = app;
  const ct = u.searchParams.get('connect_timeout');
  if (ct !== null) {
    const seconds = Number(ct);
    if (!Number.isFinite(seconds) || seconds < 0) throw new PgWireError('invalid connect_timeout');
    if (seconds > 0) config.connectTimeoutMs = seconds * 1000;
  }
  return config;
}

// ── value encoding / decoding ────────────────────────────────────────────────

/** Encodes a JS array as a Postgres array literal: `{"a","b\\"c",NULL}`; nested arrays nest. */
function encodePgArray(arr: readonly unknown[]): string {
  const parts = arr.map((el) => {
    if (Array.isArray(el)) return encodePgArray(el);
    const enc = encodePgParam(el);
    if (enc === null) return 'NULL';
    return `"${enc.replace(/[\\"]/g, (c) => `\\${c}`)}"`;
  });
  return `{${parts.join(',')}}`;
}

/**
 * Encodes a JS parameter in Postgres text format; `null` means SQL NULL. Arrays become Postgres
 * array literals (for `text[]` etc.); other objects become JSON. JSONB columns that hold a JSON
 * array must be passed `JSON.stringify(value)` explicitly.
 */
export function encodePgParam(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v === 'boolean') return v ? 't' : 'f';
  if (v instanceof Date) return v.toISOString();
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return `\\x${Buffer.from(v).toString('hex')}`;
  if (Array.isArray(v)) return encodePgArray(v);
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

function parsePgTimestamp(raw: string, withZone: boolean): Date | string {
  let s = raw.replace(' ', 'T');
  const tz = /([+-])(\d{2})(?::?(\d{2}))?(?::?(\d{2}))?$/.exec(s);
  if (tz && withZone) {
    s = `${s.slice(0, tz.index)}${tz[1]}${tz[2]}:${tz[3] ?? '00'}`;
  } else if (!withZone && !/Z$/.test(s)) {
    s = `${s}Z`;
  }
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? raw : d;
}

/** Decodes one text-format column value by its type OID. */
export function decodePgValue(oid: number, raw: string | null): unknown {
  if (raw === null) return null;
  switch (oid) {
    case 16:
      return raw === 't';
    case 21:
    case 23:
    case 700:
    case 701:
      return Number(raw);
    case 20: {
      const n = Number(raw);
      return Number.isSafeInteger(n) ? n : raw;
    }
    case 114:
    case 3802:
      return JSON.parse(raw);
    case 1114:
      return parsePgTimestamp(raw, false);
    case 1184:
      return parsePgTimestamp(raw, true);
    case 17:
      return raw.startsWith('\\x') ? Buffer.from(raw.slice(2), 'hex') : raw;
    default:
      return raw;
  }
}

// ── message framing ──────────────────────────────────────────────────────────

function cstr(s: string): Buffer {
  return Buffer.concat([Buffer.from(s, 'utf8'), Buffer.from([0])]);
}

function frame(type: string, body: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header.write(type, 0, 'latin1');
  header.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([header, body]);
}

function int32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n, 0);
  return b;
}

function int16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeInt16BE(n, 0);
  return b;
}

interface BackendMessage {
  type: string;
  body: Buffer;
}

class Reader {
  private pos = 0;
  constructor(private readonly buf: Buffer) {}
  int32(): number {
    if (this.pos + 4 > this.buf.length) throw new PgWireError('malformed backend message: truncated integer');
    const v = this.buf.readInt32BE(this.pos);
    this.pos += 4;
    return v;
  }
  int16(): number {
    if (this.pos + 2 > this.buf.length) throw new PgWireError('malformed backend message: truncated integer');
    const v = this.buf.readInt16BE(this.pos);
    this.pos += 2;
    return v;
  }
  cstr(): string {
    const end = this.buf.indexOf(0, this.pos);
    if (end < 0) throw new PgWireError('malformed backend message: unterminated string');
    const s = this.buf.toString('utf8', this.pos, end);
    this.pos = end + 1;
    return s;
  }
  bytes(n: number): Buffer {
    if (this.pos + n > this.buf.length) throw new PgWireError('malformed backend message: truncated field');
    const b = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return b;
  }
  rest(): Buffer {
    return this.buf.subarray(this.pos);
  }
}

function parseErrorFields(body: Buffer): PgWireError {
  const fields: Record<string, string> = {};
  let pos = 0;
  while (pos < body.length && body[pos] !== 0) {
    const code = String.fromCharCode(body[pos]!);
    const end = body.indexOf(0, pos + 1);
    if (end < 0) break;
    fields[code] = body.toString('utf8', pos + 1, end);
    pos = end + 1;
  }
  const opts: { code?: string; severity?: string } = {};
  if (fields.C) opts.code = fields.C;
  if (fields.V ?? fields.S) opts.severity = fields.V ?? fields.S;
  return new PgWireError(fields.M ?? 'unknown Postgres error', opts);
}

// ── SCRAM-SHA-256 ────────────────────────────────────────────────────────────

const hmac = (key: Buffer, data: string): Buffer => createHmac('sha256', key).update(data).digest();

function parseScramAttrs(msg: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const part of msg.split(',')) {
    const i = part.indexOf('=');
    if (i > 0) out.set(part.slice(0, i), part.slice(i + 1));
  }
  return out;
}

// ── RFC 5929 tls-server-end-point channel binding ─────────────────────────────

/** Certificate signature OID → RFC 5929 hash; MD5/SHA-1 signatures are upgraded to SHA-256. */
const CERT_SIG_HASH: Record<string, string> = {
  '1.2.840.113549.1.1.4': 'sha256', // md5WithRSAEncryption
  '1.2.840.113549.1.1.5': 'sha256', // sha1WithRSAEncryption
  '1.2.840.113549.1.1.11': 'sha256', // sha256WithRSAEncryption
  '1.2.840.113549.1.1.12': 'sha384', // sha384WithRSAEncryption
  '1.2.840.113549.1.1.13': 'sha512', // sha512WithRSAEncryption
  '1.2.840.10045.4.3.2': 'sha256', // ecdsa-with-SHA256
  '1.2.840.10045.4.3.3': 'sha384', // ecdsa-with-SHA384
  '1.2.840.10045.4.3.4': 'sha512', // ecdsa-with-SHA512
};

/** Reads one DER tag/length header at `pos` and returns its content range; throws on truncation. */
function derElement(buf: Buffer, pos: number): { tag: number; start: number; end: number } {
  if (pos + 2 > buf.length) throw new PgWireError('malformed peer certificate: truncated DER header');
  const tag = buf[pos]!;
  let len = buf[pos + 1]!;
  let start = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || start + n > buf.length) throw new PgWireError('malformed peer certificate: bad DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start + i]!;
    start += n;
  }
  const end = start + len;
  if (end > buf.length) throw new PgWireError('malformed peer certificate: truncated DER element');
  return { tag, start, end };
}

function derOid(buf: Buffer): string {
  if (buf.length === 0) throw new PgWireError('malformed peer certificate: empty OID');
  const first = buf[0]!;
  const parts = [first < 40 ? 0 : first < 80 ? 1 : 2, first < 40 ? first : first < 80 ? first - 40 : first - 80];
  let v = 0;
  for (let i = 1; i < buf.length; i++) {
    v = v * 128 + (buf[i]! & 0x7f);
    if (!(buf[i]! & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

/**
 * RFC 5929 hash name for the certificate's signature algorithm, or `null` when it cannot be
 * derived (Ed25519, RSA-PSS, ...). Malformed DER still throws.
 */
export function certSignatureHash(certDer: Buffer): string | null {
  // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, signatureAlgorithm SEQUENCE { OID, .. }, .. }
  const cert = derElement(certDer, 0);
  const tbs = derElement(certDer, cert.start);
  const sigAlg = derElement(certDer, tbs.end);
  const oid = derElement(certDer, sigAlg.start);
  if (cert.tag !== 0x30 || tbs.tag !== 0x30 || sigAlg.tag !== 0x30 || oid.tag !== 0x06) {
    throw new PgWireError('malformed peer certificate: unexpected DER structure');
  }
  const sigOid = derOid(certDer.subarray(oid.start, oid.end));
  return CERT_SIG_HASH[sigOid] ?? null;
}

/**
 * RFC 5929 `tls-server-end-point` channel-binding data: the hash of the server's DER certificate,
 * using SHA-256 for MD5/SHA-1/SHA-256 certificate signatures and the matching hash for SHA-384/512.
 */
export function tlsServerEndPointData(certDer: Buffer): Buffer {
  const hash = certSignatureHash(certDer);
  if (!hash) throw new PgWireError('unsupported certificate signature algorithm for tls-server-end-point channel binding');
  return createHash(hash).update(certDer).digest();
}

// ── client ───────────────────────────────────────────────────────────────────

export type PgTxStatus = 'I' | 'T' | 'E';

/** One Postgres connection with a FIFO-serialized query queue. */
export class PgWireClient implements PgQueryExecutor {
  readonly config: PgWireConfig;
  private socket: net.Socket | tls.TLSSocket | null = null;
  private buffer: Buffer = Buffer.alloc(0);
  private readonly inbox: BackendMessage[] = [];
  private waiter: { resolve: (m: BackendMessage) => void; reject: (e: Error) => void } | null = null;
  private fatal: Error | null = null;
  private chain: Promise<unknown> = Promise.resolve();
  private connected = false;
  private closing = false;
  txStatus: PgTxStatus = 'I';
  readonly parameters: Record<string, string> = {};

  constructor(config: PgWireConfig) {
    this.config = config;
  }

  get maxMessageBytes(): number {
    return this.config.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
  }

  get maxRows(): number {
    return this.config.maxRows ?? DEFAULT_MAX_ROWS;
  }

  /** True once connected and while the socket is healthy. */
  get alive(): boolean {
    return this.connected && this.fatal === null && this.socket !== null && !this.socket.destroyed;
  }

  async connect(): Promise<void> {
    if (this.connected) return;
    const timeoutMs = this.config.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const err = new PgWireError(`connect timeout after ${timeoutMs}ms`);
        this.fail(err);
        reject(err);
      }, timeoutMs);
      timer.unref();
    });
    try {
      await Promise.race([this.handshake(), timeout]);
      this.connected = true;
    } catch (err) {
      this.fail(err instanceof Error ? err : new PgWireError(String(err)));
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  private async handshake(): Promise<void> {
    const { host, port, sslmode } = this.config;
    const raw = await new Promise<net.Socket>((resolve, reject) => {
      const s = net.connect({ host, port });
      s.once('connect', () => {
        s.removeListener('error', reject);
        resolve(s);
      });
      s.once('error', reject);
    });
    this.socket = raw;
    raw.setNoDelay(true);

    if (sslmode !== 'disable') {
      const answer = await new Promise<string>((resolve, reject) => {
        const onData = (d: Buffer) => {
          cleanup();
          if (d.length !== 1) reject(new PgWireError('unexpected response to SSLRequest'));
          else resolve(String.fromCharCode(d[0]!));
        };
        const onError = (e: Error) => {
          cleanup();
          reject(e);
        };
        const onClose = () => {
          cleanup();
          reject(new PgWireError('connection closed during SSLRequest'));
        };
        const cleanup = () => {
          raw.removeListener('data', onData);
          raw.removeListener('error', onError);
          raw.removeListener('close', onClose);
        };
        raw.on('data', onData);
        raw.once('error', onError);
        raw.once('close', onClose);
        raw.write(Buffer.concat([int32(8), int32(SSL_REQUEST_CODE)]));
      });
      if (answer === 'S') {
        const verify = sslmode === 'verify-ca' || sslmode === 'verify-full';
        const opts: tls.ConnectionOptions = { socket: raw, rejectUnauthorized: verify };
        if (net.isIP(host) === 0) opts.servername = host;
        if (this.config.caPem) opts.ca = this.config.caPem;
        // verify-ca checks the chain but not the host name.
        if (sslmode === 'verify-ca') opts.checkServerIdentity = () => undefined;
        const secure = tls.connect(opts);
        await new Promise<void>((resolve, reject) => {
          secure.once('secureConnect', () => {
            secure.removeListener('error', reject);
            resolve();
          });
          secure.once('error', reject);
        });
        this.socket = secure;
      } else if (answer === 'N') {
        if (sslmode !== 'prefer') {
          raw.destroy();
          throw new PgWireError(`server refused TLS but sslmode=${sslmode} requires it`);
        }
      } else {
        raw.destroy();
        throw new PgWireError('unexpected response to SSLRequest');
      }
    }

    const sock = this.socket!;
    sock.on('data', (d: Buffer) => this.onData(d));
    sock.on('error', (e: Error) => this.fail(e instanceof PgWireError ? e : new PgWireError(`socket error: ${e.message}`)));
    sock.on('close', () => this.fail(new PgWireError('connection closed')));

    const params: Buffer[] = [cstr('user'), cstr(this.config.user), cstr('database'), cstr(this.config.database), cstr('client_encoding'), cstr('UTF8')];
    if (this.config.applicationName) params.push(cstr('application_name'), cstr(this.config.applicationName));
    const body = Buffer.concat([int32(PROTOCOL_V3), ...params, Buffer.from([0])]);
    sock.write(Buffer.concat([int32(body.length + 4), body]));

    try {
      await this.authenticate();
      for (;;) {
        const msg = await this.next();
        if (msg.type === 'Z') {
          this.txStatus = String.fromCharCode(msg.body[0] ?? 73) as PgTxStatus;
          return;
        }
        if (msg.type === 'E') throw parseErrorFields(msg.body);
        if (msg.type === 'S') this.onParameterStatus(msg.body);
        // 'K' BackendKeyData and 'N' notices need no action.
      }
    } catch (err) {
      // Any auth refusal or malformed message poisons the connection: never reuse it.
      const e = err instanceof Error ? err : new PgWireError(String(err));
      this.fail(e);
      throw e;
    }
  }

  /** Effective `requireAuth`: SCRAM-only whenever a non-empty password is configured. */
  private get requireAuth(): PgRequireAuth {
    return this.config.requireAuth ?? (this.config.password ? 'scram-sha-256' : 'any');
  }

  private async authenticate(): Promise<void> {
    let scram: { clientNonce: string; clientFirstBare: string; channelBinding: string; expectedServerSignature?: Buffer } | null = null;
    let scramVerified = false;
    const scramOnly = this.requireAuth === 'scram-sha-256';
    for (;;) {
      const msg = await this.next();
      if (msg.type === 'E') throw parseErrorFields(msg.body);
      if (msg.type !== 'R') throw new PgWireError(`unexpected message "${msg.type}" during authentication`);
      const r = new Reader(msg.body);
      const code = r.int32();
      if (scramOnly && (code === 3 || code === 5)) {
        throw new PgWireError(`server requested ${code === 3 ? 'cleartext' : 'MD5'} password authentication but require_auth=scram-sha-256`);
      }
      switch (code) {
        case 0:
          if (scram && !scramVerified) throw new PgWireError('server sent AuthenticationOk before proving the SCRAM server signature');
          if (scramOnly && !scramVerified) throw new PgWireError('server sent AuthenticationOk without SCRAM-SHA-256 authentication but require_auth=scram-sha-256');
          return;
        case 3:
          this.send(frame('p', cstr(this.requirePassword())));
          break;
        case 5: {
          const salt = r.bytes(4);
          const inner = createHash('md5').update(this.requirePassword() + this.config.user).digest('hex');
          const outer = createHash('md5').update(Buffer.concat([Buffer.from(inner), salt])).digest('hex');
          this.send(frame('p', cstr(`md5${outer}`)));
          break;
        }
        case 10: {
          const mechanisms: string[] = [];
          for (;;) {
            const m = r.cstr();
            if (m === '') break;
            mechanisms.push(m);
          }
          const tlsSock = this.socket instanceof tls.TLSSocket ? this.socket : null;
          const cbMode = this.config.channelBinding ?? 'prefer';
          if (cbMode === 'require' && !tlsSock) throw new PgWireError('channel_binding=require but the connection is not using TLS');
          const plus = cbMode !== 'disable' && tlsSock !== null && mechanisms.includes('SCRAM-SHA-256-PLUS');
          if (cbMode === 'require' && !plus) throw new PgWireError('channel_binding=require but the server does not offer SCRAM-SHA-256-PLUS (refusing downgrade)');
          let mechanism = plus ? 'SCRAM-SHA-256-PLUS' : 'SCRAM-SHA-256';
          let gs2Header = 'n,,';
          let channelBinding = 'biws'; // base64('n,,')
          if (plus) {
            const der = tlsSock!.getPeerCertificate().raw;
            if (!der || der.length === 0) throw new PgWireError('TLS peer certificate is unavailable for channel binding');
            const hash = certSignatureHash(der);
            if (hash === null) {
              // Ed25519/RSA-PSS certs have no RFC 5929 hash: require fails closed, prefer downgrades.
              if (cbMode === 'require') throw new PgWireError('unsupported certificate signature algorithm for tls-server-end-point channel binding but channel_binding=require');
              mechanism = 'SCRAM-SHA-256';
            } else {
              gs2Header = 'p=tls-server-end-point,,';
              channelBinding = Buffer.concat([Buffer.from(gs2Header, 'utf8'), createHash(hash).update(der).digest()]).toString('base64');
            }
          } else if (tlsSock && cbMode !== 'disable') {
            // RFC 5802: the client supports channel binding but the server did not advertise PLUS.
            gs2Header = 'y,,';
            channelBinding = 'eSws'; // base64('y,,')
          }
          if (!mechanisms.includes(mechanism)) throw new PgWireError(`no supported SASL mechanism (server offers ${mechanisms.join(', ')})`);
          this.requirePassword();
          const clientNonce = randomBytes(24).toString('base64');
          const clientFirstBare = `n=*,r=${clientNonce}`;
          const first = Buffer.from(`${gs2Header}${clientFirstBare}`, 'utf8');
          scram = { clientNonce, clientFirstBare, channelBinding };
          this.send(frame('p', Buffer.concat([cstr(mechanism), int32(first.length), first])));
          break;
        }
        case 11: {
          if (!scram || scram.expectedServerSignature) throw new PgWireError('unexpected AuthenticationSASLContinue');
          const serverFirst = r.rest().toString('utf8');
          const attrs = parseScramAttrs(serverFirst);
          const nonce = attrs.get('r');
          const saltB64 = attrs.get('s');
          const iterations = Number(attrs.get('i'));
          if (!nonce || !nonce.startsWith(scram.clientNonce) || nonce.length <= scram.clientNonce.length) {
            throw new PgWireError('SCRAM server nonce does not extend the client nonce');
          }
          if (!saltB64) throw new PgWireError('SCRAM server-first message has no salt');
          if (!Number.isInteger(iterations) || iterations < SCRAM_MIN_ITERATIONS || iterations > SCRAM_MAX_ITERATIONS) {
            throw new PgWireError(`SCRAM iteration count ${attrs.get('i')} outside [${SCRAM_MIN_ITERATIONS}, ${SCRAM_MAX_ITERATIONS}]`);
          }
          const salted = await pbkdf2Async(this.requirePassword(), Buffer.from(saltB64, 'base64'), iterations, 32, 'sha256');
          const clientKey = hmac(salted, 'Client Key');
          const storedKey = createHash('sha256').update(clientKey).digest();
          const clientFinalNoProof = `c=${scram.channelBinding},r=${nonce}`;
          const authMessage = `${scram.clientFirstBare},${serverFirst},${clientFinalNoProof}`;
          const clientSignature = hmac(storedKey, authMessage);
          const proof = Buffer.alloc(clientKey.length);
          for (let i = 0; i < proof.length; i++) proof[i] = clientKey[i]! ^ clientSignature[i]!;
          const serverKey = hmac(salted, 'Server Key');
          scram.expectedServerSignature = hmac(serverKey, authMessage);
          this.send(frame('p', Buffer.from(`${clientFinalNoProof},p=${proof.toString('base64')}`, 'utf8')));
          break;
        }
        case 12: {
          if (!scram?.expectedServerSignature) throw new PgWireError('unexpected AuthenticationSASLFinal');
          const attrs = parseScramAttrs(r.rest().toString('utf8'));
          if (attrs.has('e')) throw new PgWireError(`SCRAM server error: ${attrs.get('e')}`);
          const v = Buffer.from(attrs.get('v') ?? '', 'base64');
          const expected = scram.expectedServerSignature;
          if (v.length !== expected.length || !timingSafeEqual(v, expected)) {
            throw new PgWireError('SCRAM server signature mismatch');
          }
          scramVerified = true;
          break;
        }
        default:
          throw new PgWireError(`unsupported authentication method ${code}`);
      }
    }
  }

  private requirePassword(): string {
    if (this.config.password === undefined) throw new PgWireError('server requested a password but none was configured');
    return this.config.password;
  }

  private onParameterStatus(body: Buffer): void {
    const r = new Reader(body);
    const k = r.cstr();
    this.parameters[k] = r.cstr();
  }

  private send(buf: Buffer): void {
    if (!this.socket || this.socket.destroyed) throw this.fatal ?? new PgWireError('connection is closed');
    this.socket.write(buf);
  }

  private onData(chunk: Buffer): void {
    if (this.fatal) return;
    this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : chunk;
    while (this.buffer.length >= 5) {
      const type = String.fromCharCode(this.buffer[0]!);
      const len = this.buffer.readInt32BE(1);
      if (len < 4 || len > this.maxMessageBytes) {
        this.fail(new PgWireError(`backend message length ${len} outside [4, ${this.maxMessageBytes}]`));
        return;
      }
      if (this.buffer.length < len + 1) return;
      const body = Buffer.from(this.buffer.subarray(5, len + 1));
      this.buffer = this.buffer.subarray(len + 1);
      this.deliver({ type, body });
    }
  }

  private deliver(msg: BackendMessage): void {
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w.resolve(msg);
    } else {
      this.inbox.push(msg);
    }
  }

  private next(): Promise<BackendMessage> {
    const queued = this.inbox.shift();
    if (queued) return Promise.resolve(queued);
    if (this.fatal) return Promise.reject(this.fatal);
    return new Promise((resolve, reject) => {
      this.waiter = { resolve, reject };
    });
  }

  /** Marks the connection dead, destroys the socket and rejects any pending read. */
  private fail(err: Error): void {
    if (this.fatal) return;
    this.fatal = this.closing ? new PgWireError('connection is closed') : err;
    this.socket?.destroy();
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w.reject(this.fatal);
    }
  }

  query<Row = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<PgQueryResult<Row>> {
    const run = this.chain.then(() => this.runQuery<Row>(sql, params));
    this.chain = run.catch(() => undefined);
    return run;
  }

  private async runQuery<Row>(sql: string, params?: readonly unknown[]): Promise<PgQueryResult<Row>> {
    if (!this.connected) await this.connect();
    if (this.fatal) throw this.fatal;
    const timeoutMs = this.config.queryTimeoutMs ?? DEFAULT_QUERY_TIMEOUT_MS;
    const timer = setTimeout(() => this.fail(new PgWireError(`query timeout after ${timeoutMs}ms`)), timeoutMs);
    timer.unref();
    try {
      if (params && params.length > 0) this.sendExtended(sql, params);
      else this.send(frame('Q', cstr(sql)));
      return await this.collect<Row>();
    } finally {
      clearTimeout(timer);
    }
  }

  private sendExtended(sql: string, params: readonly unknown[]): void {
    if (params.length > 65535) throw new PgWireError('too many query parameters');
    const parse = frame('P', Buffer.concat([cstr(''), cstr(sql), int16(0)]));
    const values: Buffer[] = [];
    for (const p of params) {
      const enc = encodePgParam(p);
      if (enc === null) values.push(int32(-1));
      else {
        const b = Buffer.from(enc, 'utf8');
        values.push(int32(b.length), b);
      }
    }
    const bind = frame('B', Buffer.concat([cstr(''), cstr(''), int16(0), int16(params.length), ...values, int16(0)]));
    const describe = frame('D', Buffer.concat([Buffer.from('P', 'latin1'), cstr('')]));
    const execute = frame('E', Buffer.concat([cstr(''), int32(0)]));
    const sync = frame('S', Buffer.alloc(0));
    this.send(Buffer.concat([parse, bind, describe, execute, sync]));
  }

  private async collect<Row>(): Promise<PgQueryResult<Row>> {
    const state: { fields: { name: string; oid: number }[]; rows: Row[]; rowCount: number | null; error: PgWireError | null } = {
      fields: [],
      rows: [],
      rowCount: null,
      error: null,
    };
    for (;;) {
      const msg = await this.next();
      if (msg.type === 'Z') {
        this.txStatus = String.fromCharCode(msg.body[0] ?? 73) as PgTxStatus;
        if (state.error) throw state.error;
        return { rows: state.rows, rowCount: state.rowCount };
      }
      try {
        this.decodeResponseMessage(msg, state);
      } catch (err) {
        // A malformed message leaves the rest of this response unread: kill the connection so
        // those rows can never be handed to the next query on it.
        const e = err instanceof PgWireError ? err : new PgWireError(`malformed backend message: ${(err as Error).message}`);
        this.fail(e);
        throw e;
      }
    }
  }

  private decodeResponseMessage<Row>(
    msg: BackendMessage,
    state: { fields: { name: string; oid: number }[]; rows: Row[]; rowCount: number | null; error: PgWireError | null },
  ): void {
    switch (msg.type) {
      case 'T': {
        const r = new Reader(msg.body);
        const n = r.int16();
        state.fields = [];
        state.rows = [];
        for (let i = 0; i < n; i++) {
          const name = r.cstr();
          r.int32(); // table oid
          r.int16(); // column attnum
          const oid = r.int32();
          r.int16(); // type size
          r.int32(); // type modifier
          r.int16(); // format code
          state.fields.push({ name, oid });
        }
        break;
      }
      case 'D': {
        const r = new Reader(msg.body);
        const n = r.int16();
        const row: Record<string, unknown> = {};
        for (let i = 0; i < n; i++) {
          const len = r.int32();
          const raw = len < 0 ? null : r.bytes(len).toString('utf8');
          const f = state.fields[i];
          row[f?.name ?? `col${i}`] = decodePgValue(f?.oid ?? 25, raw);
        }
        state.rows.push(row as Row);
        if (state.rows.length > this.maxRows) {
          throw new PgWireError(`query result exceeded the maxRows cap of ${this.maxRows}`);
        }
        break;
      }
      case 'C': {
        const tag = new Reader(msg.body).cstr();
        const m = /(\d+)$/.exec(tag);
        state.rowCount = m ? Number(m[1]) : null;
        break;
      }
      case 'E':
        state.error = parseErrorFields(msg.body);
        break;
      case 'S':
        this.onParameterStatus(msg.body);
        break;
      default:
        // '1' ParseComplete, '2' BindComplete, 'n' NoData, 'I' EmptyQuery, 'N' notice, 'A' notify.
        break;
    }
  }

  /** Sends Terminate and closes the socket. Safe to call more than once. */
  async close(): Promise<void> {
    if (this.closing) return;
    this.closing = true;
    await this.chain;
    const sock = this.socket;
    if (sock && !sock.destroyed) {
      await new Promise<void>((resolve) => {
        sock.once('close', () => resolve());
        sock.end(frame('X', Buffer.alloc(0)));
        setTimeout(() => {
          sock.destroy();
          resolve();
        }, 1000).unref();
      });
    }
    this.fail(new PgWireError('connection is closed'));
  }
}

// ── pool ─────────────────────────────────────────────────────────────────────

/** Strips leading whitespace, `--` line comments and (nested) block comments. */
function stripLeadingSqlComments(sql: string): string {
  let i = 0;
  for (;;) {
    while (i < sql.length && /\s/.test(sql[i]!)) i++;
    if (sql.startsWith('--', i)) {
      const nl = sql.indexOf('\n', i);
      if (nl < 0) return '';
      i = nl + 1;
    } else if (sql.startsWith('/*', i)) {
      let depth = 0;
      while (i < sql.length) {
        if (sql.startsWith('/*', i)) {
          depth++;
          i += 2;
        } else if (sql.startsWith('*/', i)) {
          depth--;
          i += 2;
          if (depth === 0) break;
        } else i++;
      }
      if (depth !== 0) return '';
    } else {
      return sql.slice(i);
    }
  }
}

const TX_CONTROL_RE = /^(BEGIN|START\s+TRANSACTION|COMMIT|END|ROLLBACK|ABORT|SAVEPOINT|RELEASE|PREPARE\s+TRANSACTION)\b/i;

/** True when the first statement of `sql` is transaction-control SQL (comments ignored). */
export function isTransactionControlSql(sql: string): boolean {
  return TX_CONTROL_RE.test(stripLeadingSqlComments(sql));
}

/**
 * Bounded connection pool. Every `query()` checks out a connection for that one statement, so
 * concurrent callers never share session state. Transaction-control SQL is refused in `query()`:
 * transactions run only through `transaction(fn)`, which holds one dedicated connection from
 * BEGIN to COMMIT/ROLLBACK. A connection released while still inside a transaction (`T`) or an
 * aborted one (`E`) is destroyed, never returned to the idle list.
 */
export class PgWirePool implements PgQueryExecutor {
  readonly config: PgWireConfig;
  readonly maxConnections: number;
  private readonly all = new Set<PgWireClient>();
  private readonly idle: PgWireClient[] = [];
  private readonly waiters: { resolve: (c: PgWireClient) => void; reject: (e: Error) => void }[] = [];
  private closed = false;

  constructor(config: PgWireConfig, opts: PgWirePoolOptions = {}) {
    this.config = config;
    this.maxConnections = Math.max(1, opts.maxConnections ?? 4);
  }

  /** Number of live connections owned by the pool. */
  get size(): number {
    return this.all.size;
  }

  private async acquire(): Promise<PgWireClient> {
    if (this.closed) throw new PgWireError('pool is closed');
    for (;;) {
      const c = this.idle.pop();
      if (!c) break;
      if (c.alive) return c;
      this.all.delete(c);
    }
    if (this.all.size < this.maxConnections) {
      const c = new PgWireClient(this.config);
      this.all.add(c);
      try {
        await c.connect();
      } catch (err) {
        this.all.delete(c);
        this.handOff();
        throw err;
      }
      return c;
    }
    return new Promise((resolve, reject) => this.waiters.push({ resolve, reject }));
  }

  private release(c: PgWireClient): void {
    // A connection still inside a transaction (or an aborted one) must never be reused: the next
    // borrower's statements would silently run inside someone else's transaction.
    if (this.closed || !c.alive || c.txStatus !== 'I') {
      this.all.delete(c);
      void c.close();
      this.handOff();
      return;
    }
    const w = this.waiters.shift();
    if (w) w.resolve(c);
    else this.idle.push(c);
  }

  /** Lets a waiter open a fresh connection after one was discarded. */
  private handOff(): void {
    if (this.closed || this.all.size >= this.maxConnections) return;
    const w = this.waiters.shift();
    if (w) this.acquire().then(w.resolve, w.reject);
  }

  async query<Row = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<PgQueryResult<Row>> {
    if (this.closed) throw new PgWireError('pool is closed');
    if (isTransactionControlSql(sql)) {
      throw new PgWireError('transaction-control SQL is not allowed in PgWirePool.query(); use pool.transaction(fn) so the transaction owns one dedicated connection');
    }
    const c = await this.acquire();
    try {
      return await c.query<Row>(sql, params);
    } finally {
      this.release(c);
    }
  }

  /**
   * Runs `fn` inside BEGIN..COMMIT on one dedicated connection; rolls back if `fn` throws. The
   * `tx` executor stops working once the transaction has ended.
   */
  async transaction<T>(fn: (tx: PgQueryExecutor) => Promise<T>): Promise<T> {
    const c = await this.acquire();
    let open = true;
    const tx: PgQueryExecutor = {
      query: (sql, params) => (open ? c.query(sql, params) : Promise.reject(new PgWireError('transaction has already ended'))),
    };
    try {
      await c.query('BEGIN');
      const out = await fn(tx);
      await c.query('COMMIT');
      return out;
    } catch (err) {
      if (c.alive) await c.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      open = false;
      this.release(c);
    }
  }

  /** Terminates every connection and rejects queued acquirers. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    for (const w of this.waiters.splice(0)) w.reject(new PgWireError('pool is closed'));
    const clients = [...this.all];
    this.all.clear();
    this.idle.length = 0;
    await Promise.all(clients.map((c) => c.close()));
  }
}

/** Builds the default zero-dependency Postgres executor from a URL or a parsed config. */
export function createPgWireExecutor(url: string | PgWireConfig, opts: PgWirePoolOptions = {}): PgWirePool {
  const config = typeof url === 'string' ? parsePostgresUrl(url) : url;
  return new PgWirePool(config, opts);
}
