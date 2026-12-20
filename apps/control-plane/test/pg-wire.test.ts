import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PostgresControlPlaneStore } from '../src/pg-store.js';
import {
  DEFAULT_MAX_ROWS,
  PgWireClient,
  PgWireError,
  PgWirePool,
  certSignatureHash,
  createPgWireExecutor,
  decodePgValue,
  encodePgParam,
  isTransactionControlSql,
  parsePostgresUrl,
  tlsServerEndPointData,
  type PgWireConfig,
} from '../src/pg-wire.js';
import { createControlPlaneStore, resolveStoreConfigFromEnv } from '../src/store-factory.js';
import {
  TLS_CERT_ED25519_PEM,
  TLS_CERT_MD5_PEM,
  TLS_CERT_PSS_PEM,
  TLS_CERT_SHA1_PEM,
  TLS_CERT_SHA256_PEM,
  TLS_CERT_SHA384_PEM,
  TLS_CERT_SHA512_PEM,
  TLS_ED25519_KEY_PEM,
  TLS_KEY_PEM,
} from './pg-wire-tls-certs.js';

// ── in-process mock Postgres v3 server ───────────────────────────────────────

interface MockResult {
  fields?: { name: string; oid: number }[];
  rows?: (string | null)[][];
  tag?: string;
}

interface MockOptions {
  ssl?: 'N' | 'S';
  /** When answering `S`, wrap the socket in TLS with this key/cert (PEM, SHA-256-signed fixture). */
  tls?: { key: string; cert: string };
  /** Defaults to `scram`, matching the client's secure `requireAuth` default. */
  auth?: 'trust' | 'cleartext' | 'md5' | 'scram' | 'truncated';
  password?: string;
  /** SASL mechanisms advertised in AuthenticationSASL. Defaults to `['SCRAM-SHA-256']`. */
  mechanisms?: string[];
  scram?: { iterations?: number; badServerSignature?: boolean; badNonce?: boolean; channelBindingCert?: string };
  lengthBomb?: boolean;
  /** Raw backend messages to send for `sql` instead of a normal response (ReadyForQuery is appended for Simple Query). */
  raw?: (sql: string) => Buffer[] | null;
  handler?: (sql: string, params: (string | null)[], conn: number) => MockResult;
}

interface MockLogEntry {
  conn: number;
  sql: string;
  params: (string | null)[];
  extended: boolean;
}

const hmac = (key: Buffer, data: string) => createHmac('sha256', key).update(data).digest();

function msg(type: string, body: Buffer = Buffer.alloc(0)): Buffer {
  const h = Buffer.alloc(5);
  h.write(type, 0, 'latin1');
  h.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([h, body]);
}
const i32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n);
  return b;
};
const i16 = (n: number) => {
  const b = Buffer.alloc(2);
  b.writeInt16BE(n);
  return b;
};
const cs = (s: string) => Buffer.concat([Buffer.from(s), Buffer.from([0])]);
const pemToDer = (pem: string) => Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
const auth = (code: number, extra: Buffer = Buffer.alloc(0)) => msg('R', Buffer.concat([i32(code), extra]));
const errorMsg = (message: string, code = 'XX000') => msg('E', Buffer.concat([cs('SERROR'), cs(`C${code}`), cs(`M${message}`), Buffer.from([0])]));

class MockPgServer {
  readonly log: MockLogEntry[] = [];
  readonly sockets = new Set<net.Socket>();
  /** Every PasswordMessage body received in cleartext/MD5 mode. */
  readonly passwords: string[] = [];
  /** SASL exchanges: negotiated mechanism plus the raw client-first / client-final messages. */
  readonly sasl: { mechanism: string; clientFirst: string; clientFinal: string }[] = [];
  sslRequests = 0;
  connections = 0;
  private server: net.Server;
  port = 0;

  constructor(private readonly opts: MockOptions = {}) {
    this.server = net.createServer((s) => this.onConnection(s));
  }

  async start(): Promise<this> {
    await new Promise<void>((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    this.port = (this.server.address() as net.AddressInfo).port;
    return this;
  }

  config(over: Partial<PgWireConfig> = {}): PgWireConfig {
    return { host: '127.0.0.1', port: this.port, user: 'arx', password: this.opts.password ?? 'pw', database: 'arx', sslmode: 'disable', ...over };
  }

  get openSockets(): number {
    return [...this.sockets].filter((s) => !s.destroyed).length;
  }

  async stop(): Promise<void> {
    for (const s of this.sockets) s.destroy();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  private onConnection(sock: net.Socket): void {
    const conn = ++this.connections;
    this.sockets.add(sock);
    sock.on('close', () => this.sockets.delete(sock));
    sock.on('error', () => undefined);
    let out: net.Socket | tls.TLSSocket = sock;
    let buf = Buffer.alloc(0);
    let started = false;
    let tx: 'I' | 'T' | 'E' = 'I';
    let stage: 'startup' | 'password' | 'sasl-initial' | 'sasl-final' | 'ready' = 'startup';
    const password = this.opts.password ?? 'pw';
    let user = '';
    let md5Salt = Buffer.alloc(0);
    let scram: { clientFirstBare: string; serverFirst: string; nonce: string; salted: Buffer; mechanism: string; gs2: string } | null = null;
    let pending: { sql: string; params: (string | null)[] } | null = null;

    const ready = () => {
      out.write(Buffer.concat([msg('S', Buffer.concat([cs('server_version'), cs('16.0')])), msg('K', Buffer.concat([i32(1), i32(2)])), msg('Z', Buffer.from(tx))]));
      stage = 'ready';
    };

    const runSql = (sql: string, params: (string | null)[], extended: boolean): Buffer[] => {
      this.log.push({ conn, sql, params, extended });
      if (this.opts.lengthBomb) {
        const bomb = Buffer.alloc(5);
        bomb.write('D', 0, 'latin1');
        bomb.writeInt32BE(0x7fffffff, 1);
        return [bomb];
      }
      const raw = this.opts.raw?.(sql);
      if (raw) return raw;
      if (/(^|;)\s*(BEGIN|START TRANSACTION)/i.test(sql)) {
        tx = 'T';
        return [msg('C', cs('BEGIN'))];
      }
      if (/^\s*(COMMIT|ROLLBACK)/i.test(sql)) {
        const tag = tx === 'E' ? 'ROLLBACK' : sql.trim().toUpperCase();
        tx = 'I';
        return [msg('C', cs(tag))];
      }
      if (tx === 'E') return [errorMsg('current transaction is aborted', '25P02')];
      let res: MockResult;
      try {
        res = this.opts.handler?.(sql, params, conn) ?? { tag: 'SELECT 0' };
      } catch (e) {
        if (tx === 'T') tx = 'E';
        return [errorMsg((e as Error).message)];
      }
      const out: Buffer[] = [];
      if (res.fields) {
        out.push(
          msg(
            'T',
            Buffer.concat([i16(res.fields.length), ...res.fields.map((f) => Buffer.concat([cs(f.name), i32(0), i16(0), i32(f.oid), i16(-1), i32(-1), i16(0)]))]),
          ),
        );
      } else if (extended) out.push(msg('n'));
      for (const row of res.rows ?? []) {
        out.push(
          msg(
            'D',
            Buffer.concat([i16(row.length), ...row.map((v) => (v === null ? i32(-1) : Buffer.concat([i32(Buffer.byteLength(v)), Buffer.from(v)])))]),
          ),
        );
      }
      out.push(msg('C', cs(res.tag ?? `SELECT ${(res.rows ?? []).length}`)));
      return out;
    };

    const handle = (type: string | null, body: Buffer) => {
      if (type === null) {
        const code = body.readInt32BE(0);
        if (code === 80877103) {
          this.sslRequests++;
          const answer = this.opts.ssl ?? 'N';
          sock.write(answer);
          if (answer === 'S' && this.opts.tls) {
            sock.removeListener('data', onData);
            const secure = new tls.TLSSocket(sock, { isServer: true, key: this.opts.tls.key, cert: this.opts.tls.cert });
            secure.on('error', () => undefined);
            out = secure;
            secure.on('data', onData);
          }
          return;
        }
        started = true;
        const parts = body.subarray(4).toString('utf8').split('\0');
        for (let i = 0; i + 1 < parts.length; i += 2) if (parts[i] === 'user') user = parts[i + 1]!;
        const mode = this.opts.auth ?? 'scram';
        if (mode === 'truncated') {
          out.write(msg('R', Buffer.from([0, 0])));
        } else if (mode === 'trust') {
          out.write(auth(0));
          ready();
        } else if (mode === 'cleartext') {
          stage = 'password';
          out.write(auth(3));
        } else if (mode === 'md5') {
          stage = 'password';
          md5Salt = randomBytes(4);
          out.write(auth(5, md5Salt));
        } else {
          stage = 'sasl-initial';
          out.write(auth(10, Buffer.concat([...(this.opts.mechanisms ?? ['SCRAM-SHA-256']).map(cs), Buffer.from([0])])));
        }
        return;
      }
      if (stage === 'password' && type === 'p') {
        const got = body.subarray(0, body.length - 1).toString('utf8');
        this.passwords.push(got);
        const expected =
          (this.opts.auth ?? 'trust') === 'cleartext'
            ? password
            : `md5${createHash('md5')
                .update(Buffer.concat([Buffer.from(createHash('md5').update(password + user).digest('hex')), md5Salt]))
                .digest('hex')}`;
        if (got !== expected) {
          out.end(errorMsg('password authentication failed', '28P01'));
          return;
        }
        out.write(auth(0));
        ready();
        return;
      }
      if (stage === 'sasl-initial' && type === 'p') {
        const mechEnd = body.indexOf(0);
        const mechanism = body.toString('utf8', 0, mechEnd);
        expect(this.opts.mechanisms ?? ['SCRAM-SHA-256']).toContain(mechanism);
        const len = body.readInt32BE(mechEnd + 1);
        const clientFirst = body.toString('utf8', mechEnd + 5, mechEnd + 5 + len);
        const plusAdvertised = (this.opts.mechanisms ?? ['SCRAM-SHA-256']).includes('SCRAM-SHA-256-PLUS');
        let gs2: string;
        if (mechanism === 'SCRAM-SHA-256-PLUS') gs2 = 'p=tls-server-end-point,,';
        else if (clientFirst.startsWith('y,,')) {
          // RFC 5802: 'y' is only legal when the server did not advertise PLUS (real Postgres agrees).
          if (plusAdvertised) {
            out.end(errorMsg('client sent an unexpected channel binding flag', '28P01'));
            return;
          }
          gs2 = 'y,,';
        } else gs2 = 'n,,';
        if (!clientFirst.startsWith(gs2)) {
          out.end(errorMsg('invalid SCRAM GS2 header', '28P01'));
          return;
        }
        const clientFirstBare = clientFirst.slice(gs2.length);
        const clientNonce = /r=([^,]+)/.exec(clientFirstBare)![1]!;
        const nonce = this.opts.scram?.badNonce ? `attacker${randomBytes(12).toString('base64')}` : clientNonce + randomBytes(12).toString('base64');
        const salt = randomBytes(16);
        const iterations = this.opts.scram?.iterations ?? 4096;
        const serverFirst = `r=${nonce},s=${salt.toString('base64')},i=${iterations}`;
        const salted = iterations >= 1 && iterations <= 1_000_000 ? pbkdf2Sync(password, salt, iterations, 32, 'sha256') : Buffer.alloc(32);
        scram = { clientFirstBare, serverFirst, nonce, salted, mechanism, gs2 };
        this.sasl.push({ mechanism, clientFirst, clientFinal: '' });
        stage = 'sasl-final';
        out.write(auth(11, Buffer.from(serverFirst)));
        return;
      }
      if (stage === 'sasl-final' && type === 'p' && scram) {
        const clientFinal = body.toString('utf8');
        this.sasl[this.sasl.length - 1]!.clientFinal = clientFinal;
        // Build client-final-no-proof from the server's own channel-binding data (the TLS fixture
        // cert is SHA-256-signed) or the GS2 flag parsed from client-first, so a stripped or
        // altered c= attribute fails the proof check.
        const cbCert = this.opts.scram?.channelBindingCert ?? this.opts.tls?.cert;
        const expectedC =
          scram.mechanism === 'SCRAM-SHA-256-PLUS'
            ? Buffer.concat([Buffer.from('p=tls-server-end-point,,'), createHash('sha256').update(pemToDer(cbCert!)).digest()]).toString('base64')
            : Buffer.from(scram.gs2, 'utf8').toString('base64');
        const withoutProof = `c=${expectedC},r=${scram.nonce}`;
        const proof = Buffer.from(/p=([^,]+)$/.exec(clientFinal)![1]!, 'base64');
        const authMessage = `${scram.clientFirstBare},${scram.serverFirst},${withoutProof}`;
        const storedKey = createHash('sha256').update(hmac(scram.salted, 'Client Key')).digest();
        const clientSig = hmac(storedKey, authMessage);
        const clientKey = Buffer.from(proof.map((b, i) => b ^ clientSig[i]!));
        if (!createHash('sha256').update(clientKey).digest().equals(storedKey)) {
          out.end(errorMsg('password authentication failed', '28P01'));
          return;
        }
        const serverSig = this.opts.scram?.badServerSignature ? randomBytes(32) : hmac(hmac(scram.salted, 'Server Key'), authMessage);
        out.write(auth(12, Buffer.from(`v=${serverSig.toString('base64')}`)));
        out.write(auth(0));
        ready();
        return;
      }
      if (stage !== 'ready') return;
      if (type === 'Q') {
        const sql = body.toString('utf8', 0, body.length - 1);
        out.write(Buffer.concat([...runSql(sql, [], false), msg('Z', Buffer.from(tx))]));
      } else if (type === 'P') {
        const nameEnd = body.indexOf(0);
        const sqlEnd = body.indexOf(0, nameEnd + 1);
        pending = { sql: body.toString('utf8', nameEnd + 1, sqlEnd), params: [] };
        out.write(msg('1'));
      } else if (type === 'B' && pending) {
        let pos = body.indexOf(0) + 1;
        pos = body.indexOf(0, pos) + 1;
        const nFormats = body.readInt16BE(pos);
        pos += 2 + nFormats * 2;
        const n = body.readInt16BE(pos);
        pos += 2;
        for (let i = 0; i < n; i++) {
          const len = body.readInt32BE(pos);
          pos += 4;
          if (len < 0) pending.params.push(null);
          else {
            pending.params.push(body.toString('utf8', pos, pos + len));
            pos += len;
          }
        }
        out.write(msg('2'));
      } else if (type === 'E' && pending) {
        const outMsgs = runSql(pending.sql, pending.params, true);
        out.write(Buffer.concat(outMsgs));
        pending = null;
      } else if (type === 'S') {
        out.write(msg('Z', Buffer.from(tx)));
      } else if (type === 'X') {
        out.end();
      }
    };

    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (!started) {
          if (buf.length < 4) return;
          const len = buf.readInt32BE(0);
          if (buf.length < len) return;
          const body = buf.subarray(4, len);
          buf = buf.subarray(len);
          handle(null, body);
          continue;
        }
        if (buf.length < 5) return;
        const len = buf.readInt32BE(1);
        if (buf.length < len + 1) return;
        const type = String.fromCharCode(buf[0]!);
        const body = buf.subarray(5, len + 1);
        buf = buf.subarray(len + 1);
        handle(type, body);
      }
    };
    sock.on('data', onData);
  }
}

const servers: MockPgServer[] = [];
async function mock(opts: MockOptions = {}): Promise<MockPgServer> {
  const s = await new MockPgServer(opts).start();
  servers.push(s);
  return s;
}

afterEach(async () => {
  for (const s of servers.splice(0)) await s.stop();
});

// ── tests ────────────────────────────────────────────────────────────────────

describe('parsePostgresUrl', () => {
  it('parses host, port, database, percent-encoded credentials and options', () => {
    const c = parsePostgresUrl('postgresql://ar%40x:p%3Aw%2Fd%23@db.internal:6432/arx_prod?sslmode=verify-full&application_name=cp&connect_timeout=5');
    expect(c).toEqual({
      host: 'db.internal',
      port: 6432,
      user: 'ar@x',
      password: 'p:w/d#',
      database: 'arx_prod',
      sslmode: 'verify-full',
      applicationName: 'cp',
      connectTimeoutMs: 5000,
    });
  });

  it('supports IPv6 literals, IPv4 and the default port, database and sslmode', () => {
    expect(parsePostgresUrl('postgres://u@[::1]/d')).toMatchObject({ host: '::1', port: 5432, database: 'd', sslmode: 'prefer' });
    expect(parsePostgresUrl('postgres://u:p@10.0.0.5')).toMatchObject({ host: '10.0.0.5', port: 5432, database: 'u', password: 'p' });
    for (const mode of ['disable', 'prefer', 'require', 'verify-ca', 'verify-full'] as const) {
      expect(parsePostgresUrl(`postgres://u@h/d?sslmode=${mode}`).sslmode).toBe(mode);
    }
  });

  it('rejects invalid URLs, other schemes, missing users and unknown sslmodes', () => {
    expect(() => parsePostgresUrl('not a url')).toThrow(PgWireError);
    expect(() => parsePostgresUrl('mysql://u@h/d')).toThrow(/scheme/);
    expect(() => parsePostgresUrl('postgres://h/d')).toThrow(/user/);
    expect(() => parsePostgresUrl('postgres://u@h/d?sslmode=allow')).toThrow(/sslmode/);
  });
});

describe('value codecs', () => {
  it('encodes parameters in Postgres text format', () => {
    expect(encodePgParam(null)).toBeNull();
    expect(encodePgParam(undefined)).toBeNull();
    expect(encodePgParam(true)).toBe('t');
    expect(encodePgParam(false)).toBe('f');
    expect(encodePgParam(new Date('2026-01-02T03:04:05.678Z'))).toBe('2026-01-02T03:04:05.678Z');
    expect(encodePgParam(Buffer.from([0xde, 0xad]))).toBe('\\xdead');
    expect(encodePgParam(new Uint8Array([1, 2]))).toBe('\\x0102');
    expect(encodePgParam({ a: [1] })).toBe('{"a":[1]}');
    expect(encodePgParam(['x'])).toBe('{"x"}');
    expect(encodePgParam(42)).toBe('42');
    expect(encodePgParam("it's")).toBe("it's");
  });

  it('decodes every supported OID', () => {
    expect(decodePgValue(16, 't')).toBe(true);
    expect(decodePgValue(16, 'f')).toBe(false);
    expect(decodePgValue(21, '7')).toBe(7);
    expect(decodePgValue(23, '-12')).toBe(-12);
    expect(decodePgValue(20, '9007199254740991')).toBe(9007199254740991);
    expect(decodePgValue(20, '9007199254740993')).toBe('9007199254740993');
    expect(decodePgValue(700, '1.5')).toBe(1.5);
    expect(decodePgValue(701, '2.25')).toBe(2.25);
    expect(decodePgValue(114, '{"a":1}')).toEqual({ a: 1 });
    expect(decodePgValue(3802, '["x"]')).toEqual(['x']);
    expect((decodePgValue(1184, '2026-01-02 03:04:05.678+00') as Date).toISOString()).toBe('2026-01-02T03:04:05.678Z');
    expect((decodePgValue(1184, '2026-01-02 08:34:05+05:30') as Date).toISOString()).toBe('2026-01-02T03:04:05.000Z');
    expect((decodePgValue(1114, '2026-01-02 03:04:05') as Date).toISOString()).toBe('2026-01-02T03:04:05.000Z');
    expect(decodePgValue(17, '\\xdead')).toEqual(Buffer.from([0xde, 0xad]));
    expect(decodePgValue(25, 'text')).toBe('text');
    expect(decodePgValue(1043, 'varchar')).toBe('varchar');
    expect(decodePgValue(2950, '00000000-0000-0000-0000-000000000000')).toBe('00000000-0000-0000-0000-000000000000');
    expect(decodePgValue(23, null)).toBeNull();
  });
});

describe('authentication', () => {
  it('completes a full SCRAM-SHA-256 handshake', async () => {
    const server = await mock({ auth: 'scram', password: 's3cr3t', handler: () => ({ fields: [{ name: 'one', oid: 23 }], rows: [['1']] }) });
    const client = new PgWireClient(server.config());
    await expect(client.query('SELECT 1 AS one')).resolves.toEqual({ rows: [{ one: 1 }], rowCount: 1 });
    await client.close();
  });

  it('rejects a wrong SCRAM server signature before accepting login', async () => {
    const server = await mock({ auth: 'scram', scram: { badServerSignature: true } });
    const client = new PgWireClient(server.config());
    await expect(client.connect()).rejects.toThrow(/server signature mismatch/);
    await client.close();
  });

  it.each([1000, 4095, 1_000_001])('rejects SCRAM iteration count %i (PBKDF2 DoS guard)', async (iterations) => {
    const server = await mock({ auth: 'scram', scram: { iterations } });
    const client = new PgWireClient(server.config());
    await expect(client.connect()).rejects.toThrow(/iteration count/);
    await client.close();
  });

  it('rejects a SCRAM server nonce that does not extend the client nonce', async () => {
    const server = await mock({ auth: 'scram', scram: { badNonce: true } });
    const client = new PgWireClient(server.config());
    await expect(client.connect()).rejects.toThrow(/nonce/);
    await client.close();
  });

  it('supports MD5 and cleartext passwords under requireAuth=any and surfaces auth failures', async () => {
    for (const mode of ['md5', 'cleartext'] as const) {
      const server = await mock({ auth: mode, password: 'pa$$', handler: () => ({ fields: [{ name: 'ok', oid: 16 }], rows: [['t']] }) });
      const client = new PgWireClient(server.config({ requireAuth: 'any' }));
      await expect(client.query('SELECT true AS ok')).resolves.toMatchObject({ rows: [{ ok: true }] });
      await client.close();
      const bad = new PgWireClient(server.config({ password: 'nope', requireAuth: 'any' }));
      await expect(bad.connect()).rejects.toMatchObject({ name: 'PgWireError', code: '28P01' });
      await bad.close();
    }
  });
});

describe('TLS negotiation', () => {
  it.each(['require', 'verify-ca', 'verify-full'] as const)('fails closed when the server refuses TLS under sslmode=%s', async (sslmode) => {
    const server = await mock({ ssl: 'N' });
    const client = new PgWireClient(server.config({ sslmode }));
    await expect(client.connect()).rejects.toThrow(/refused TLS/);
    expect(server.sslRequests).toBe(1);
    await client.close();
  });

  it('continues in plaintext under sslmode=prefer and never asks under sslmode=disable', async () => {
    const server = await mock({ ssl: 'N' });
    const prefer = new PgWireClient(server.config({ sslmode: 'prefer' }));
    await expect(prefer.query('SELECT 1')).resolves.toBeDefined();
    expect(server.sslRequests).toBe(1);
    await prefer.close();
    const disable = new PgWireClient(server.config({ sslmode: 'disable' }));
    await disable.connect();
    expect(server.sslRequests).toBe(1);
    await disable.close();
  });
});

describe('wire framing safety', () => {
  it('destroys the socket and rejects on a message length bomb', async () => {
    const server = await mock({ lengthBomb: true });
    const client = new PgWireClient(server.config({ maxMessageBytes: 1024 }));
    const err = await client.query('SELECT 1').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PgWireError);
    expect((err as Error).message).toMatch(/length .* outside/);
    expect(client.alive).toBe(false);
    await new Promise((r) => setTimeout(r, 50));
    expect(server.openSockets).toBe(0);
    await client.close();
  });

  it('rejects and destroys the socket when the query timeout expires', async () => {
    const silent = net.createServer((s) => s.on('data', () => undefined));
    await new Promise<void>((r) => silent.listen(0, '127.0.0.1', r));
    const client = new PgWireClient({ host: '127.0.0.1', user: 'arx', database: 'arx', sslmode: 'disable', port: (silent.address() as net.AddressInfo).port, connectTimeoutMs: 200 });
    await expect(client.connect()).rejects.toThrow(/connect timeout/);
    await client.close();
    silent.close();

    const slow = await mock({ handler: () => ({}) });
    const c2 = new PgWireClient(slow.config({ queryTimeoutMs: 100 }));
    await c2.connect();
    // Pause the server side so the query never answers.
    for (const s of slow.sockets) s.pause();
    await expect(c2.query('SELECT pg_sleep(10)')).rejects.toThrow(/query timeout/);
    expect(c2.alive).toBe(false);
    await c2.close();
  });

  it('surfaces ErrorResponse as PgWireError and keeps the connection usable', async () => {
    const server = await mock({
      handler: (sql) => {
        if (sql.includes('boom')) throw new Error('relation "boom" does not exist');
        return { fields: [{ name: 'x', oid: 23 }], rows: [['2']] };
      },
    });
    const client = new PgWireClient(server.config());
    await expect(client.query('SELECT * FROM boom')).rejects.toMatchObject({ name: 'PgWireError', message: 'relation "boom" does not exist' });
    await expect(client.query('SELECT 2 AS x')).resolves.toMatchObject({ rows: [{ x: 2 }] });
    await client.close();
  });
});

describe('query execution', () => {
  it('uses Simple Query without params and Extended Query with $1..$n, never interpolating values', async () => {
    const server = await mock({
      handler: () => ({
        fields: [
          { name: 'b', oid: 16 },
          { name: 'i', oid: 23 },
          { name: 'big', oid: 20 },
          { name: 'f', oid: 701 },
          { name: 'j', oid: 3802 },
          { name: 'ts', oid: 1184 },
          { name: 'bin', oid: 17 },
          { name: 'n', oid: 25 },
        ],
        rows: [['t', '42', '9007199254740993', '3.5', '{"k":[1,2]}', '2026-03-04 05:06:07.89+00', '\\x0102ff', null]],
      }),
    });
    const client = new PgWireClient(server.config());
    await client.query('SELECT 1');
    const evil = "x'); DROP TABLE tenants; --";
    const when = new Date('2026-03-04T05:06:07.890Z');
    const res = await client.query('SELECT $1, $2, $3, $4, $5, $6, $7, $8', [evil, true, null, undefined, when, Buffer.from([1, 2, 255]), { a: 1 }, 7]);
    expect(server.log[0]).toMatchObject({ sql: 'SELECT 1', extended: false });
    expect(server.log[1]).toEqual({
      conn: 1,
      sql: 'SELECT $1, $2, $3, $4, $5, $6, $7, $8',
      params: [evil, 't', null, null, '2026-03-04T05:06:07.890Z', '\\x0102ff', '{"a":1}', '7'],
      extended: true,
    });
    expect(res.rowCount).toBe(1);
    expect(res.rows[0]).toEqual({
      b: true,
      i: 42,
      big: '9007199254740993',
      f: 3.5,
      j: { k: [1, 2] },
      ts: when,
      bin: Buffer.from([1, 2, 255]),
      n: null,
    });
    await client.close();
  });

  it('serializes concurrent queries FIFO on one connection', async () => {
    const server = await mock({ handler: (sql) => ({ fields: [{ name: 'v', oid: 25 }], rows: [[sql]] }) });
    const client = new PgWireClient(server.config());
    const results = await Promise.all(['a', 'b', 'c', 'd'].map((v) => client.query(`SELECT '${v}'`)));
    expect(results.map((r) => r.rows[0]!.v)).toEqual(["SELECT 'a'", "SELECT 'b'", "SELECT 'c'", "SELECT 'd'"]);
    expect(server.connections).toBe(1);
    await client.close();
  });
});

describe('PgWirePool', () => {
  it('runs each transaction(fn) on one dedicated connection, so concurrent transactions never interleave', async () => {
    const server = await mock({ handler: () => ({ tag: 'SELECT 1', fields: [{ name: 'x', oid: 23 }], rows: [['1']] }) });
    const pool = new PgWirePool(server.config(), { maxConnections: 4 });
    // Warm several connections so work could spread across them.
    await Promise.all([pool.query('SELECT 1'), pool.query('SELECT 2'), pool.query('SELECT 3')]);
    const txn = (tag: string) =>
      pool.transaction(async (tx) => {
        await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [tag]);
        await tx.query('INSERT INTO t VALUES ($1)', [tag]);
      });
    await Promise.all([txn('a'), txn('b'), txn('c')]);
    const entries = server.log.filter((e) => !/^SELECT [123]$/.test(e.sql));
    for (const tag of ['a', 'b', 'c']) {
      const ins = entries.find((e) => e.sql.startsWith('INSERT') && e.params[0] === tag)!;
      const onConn = entries.filter((e) => e.conn === ins.conn).map((e) => e.sql.split(' ')[0]);
      // Each connection's log is a sequence of whole BEGIN, SELECT, INSERT, COMMIT groups.
      for (let i = 0; i < onConn.length; i += 4) expect(onConn.slice(i, i + 4)).toEqual(['BEGIN', 'SELECT', 'INSERT', 'COMMIT']);
    }
    await pool.close();
    await new Promise((r) => setTimeout(r, 50));
    expect(server.openSockets).toBe(0);
  });

  it('transaction(fn) commits on success and rolls back when fn throws', async () => {
    const server = await mock({ handler: () => ({ tag: 'INSERT 0 1' }) });
    const pool = createPgWireExecutor(`postgres://arx:pw@127.0.0.1:${server.port}/arx?sslmode=disable`, { maxConnections: 2 });
    await expect(pool.transaction(async (tx) => (await tx.query('INSERT INTO t VALUES ($1)', ['ok'])).rowCount)).resolves.toBe(1);
    await expect(
      pool.transaction(async (tx) => {
        await tx.query('INSERT INTO t VALUES ($1)', ['bad']);
        throw new Error('abort');
      }),
    ).rejects.toThrow('abort');
    const sqls = server.log.map((e) => e.sql);
    expect(sqls).toEqual(['BEGIN', 'INSERT INTO t VALUES ($1)', 'COMMIT', 'BEGIN', 'INSERT INTO t VALUES ($1)', 'ROLLBACK']);
    await pool.close();
    await new Promise((r) => setTimeout(r, 50));
    expect(server.openSockets).toBe(0);
    await expect(pool.query('SELECT 1')).rejects.toThrow(/pool is closed/);
  });

  it('bounds connections at maxConnections and queues the rest', async () => {
    const server = await mock({ handler: () => ({ tag: 'SELECT 0' }) });
    const pool = new PgWirePool(server.config(), { maxConnections: 2 });
    await Promise.all(Array.from({ length: 10 }, (_, i) => pool.query(`SELECT ${i}`)));
    expect(server.connections).toBe(2);
    expect(pool.size).toBe(2);
    await pool.close();
    await new Promise((r) => setTimeout(r, 50));
    expect(server.openSockets).toBe(0);
  });

  it('is the default executor for the postgres store backend', async () => {
    const server = await mock({ handler: () => ({ tag: 'CREATE TABLE' }) });
    const handle = await createControlPlaneStore({ backend: 'postgres', postgresUrl: `postgres://arx:pw@127.0.0.1:${server.port}/arx?sslmode=disable` });
    expect(handle.backend).toBe('postgres');
    expect(server.log.filter((e) => /^CREATE TABLE/.test(e.sql))).toHaveLength(7);
    await handle.store.close();
    await new Promise((r) => setTimeout(r, 50));
    expect(server.openSockets).toBe(0);
  });
});

// ── W30-RT Epic 5 red-team regressions (A5, A6, A7, A8) ──────────────────────

describe('W30-RT A5: TLS and authentication downgrade prevention', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it.each(['cleartext', 'md5'] as const)('refuses %s password auth by default when a password is set, and never sends it', async (auth) => {
    const server = await mock({ auth, password: 'Sup3rS3cret' });
    const client = new PgWireClient(server.config({ password: 'Sup3rS3cret' }));
    const err = await client.connect().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PgWireError);
    expect((err as Error).message).toMatch(/require_auth=scram-sha-256/);
    expect(client.alive).toBe(false);
    await new Promise((r) => setTimeout(r, 30));
    expect(server.passwords).toEqual([]);
    await client.close();
  });

  it('PoC 4: sslmode=prefer MITM answering N then AuthenticationCleartextPassword never receives the password', async () => {
    const server = await mock({ ssl: 'N', auth: 'cleartext', password: 'Sup3rS3cret' });
    const client = createPgWireExecutor(`postgres://arx:Sup3rS3cret@127.0.0.1:${server.port}/arx`);
    expect(client.config.sslmode).toBe('prefer');
    await expect(client.query('SELECT 1')).rejects.toThrow(/cleartext password authentication but require_auth=scram-sha-256/);
    await new Promise((r) => setTimeout(r, 30));
    expect(server.passwords).toEqual([]);
    await client.close();
  });

  it('refuses AuthenticationOk without SCRAM (server impersonation) when a password is set', async () => {
    const server = await mock({ auth: 'trust' });
    const client = new PgWireClient(server.config());
    await expect(client.connect()).rejects.toThrow(/AuthenticationOk without SCRAM-SHA-256/);
    expect(client.alive).toBe(false);
    await client.close();
  });

  it('allows trust/cleartext/MD5 only with an explicit requireAuth=any, and trust without a password', async () => {
    const server = await mock({ auth: 'trust' });
    for (const cfg of [server.config({ requireAuth: 'any' }), server.config({ password: undefined }), server.config({ password: '' })]) {
      const c = new PgWireClient(cfg);
      await expect(c.query('SELECT 1')).resolves.toBeDefined();
      await c.close();
    }
    const strict = new PgWireClient(server.config({ password: undefined, requireAuth: 'scram-sha-256' }));
    await expect(strict.connect()).rejects.toThrow(/require_auth=scram-sha-256/);
    await strict.close();
  });

  it('parses require_auth from the URL and rejects unknown values', () => {
    expect(parsePostgresUrl('postgres://u:p@h/d?require_auth=any').requireAuth).toBe('any');
    expect(parsePostgresUrl('postgres://u:p@h/d?require_auth=scram-sha-256').requireAuth).toBe('scram-sha-256');
    expect(parsePostgresUrl('postgres://u:p@h/d').requireAuth).toBeUndefined();
    expect(() => parsePostgresUrl('postgres://u:p@h/d?require_auth=md5')).toThrow(PgWireError);
  });

  it('defaults sslmode to require (no CA) or verify-full (CA) under NODE_ENV=production', () => {
    vi.stubEnv('NODE_ENV', 'production');
    expect(parsePostgresUrl('postgres://u:p@h/d').sslmode).toBe('require');
    expect(parsePostgresUrl('postgres://u:p@h/d', { caPem: 'PEM' })).toMatchObject({ sslmode: 'verify-full', caPem: 'PEM' });
    expect(parsePostgresUrl('postgres://u:p@h/d?sslmode=disable').sslmode).toBe('disable');
    vi.stubEnv('NODE_ENV', 'development');
    expect(parsePostgresUrl('postgres://u:p@h/d').sslmode).toBe('prefer');
  });

  it('reads sslrootcert from the URL as the CA bundle and fails closed when it is unreadable', () => {
    vi.stubEnv('NODE_ENV', 'production');
    const dir = mkdtempSync(join(tmpdir(), 'pgwire-ca-'));
    try {
      const file = join(dir, 'root.crt');
      writeFileSync(file, '-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n');
      const c = parsePostgresUrl(`postgres://u:p@h/d?sslrootcert=${encodeURIComponent(file)}`);
      expect(c.sslmode).toBe('verify-full');
      expect(c.caPem).toContain('BEGIN CERTIFICATE');
      // An explicit caPem option (ARX_CP_PG_CA_PEM) wins over sslrootcert.
      expect(parsePostgresUrl(`postgres://u:p@h/d?sslrootcert=${encodeURIComponent(file)}`, { caPem: 'ENV' }).caPem).toBe('ENV');
      expect(() => parsePostgresUrl(`postgres://u:p@h/d?sslrootcert=${encodeURIComponent(join(dir, 'missing.crt'))}`)).toThrow(PgWireError);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('production URL without sslmode fails closed when the server answers N to SSLRequest', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    const server = await mock({ ssl: 'N' });
    const pool = createPgWireExecutor(`postgres://arx:pw@127.0.0.1:${server.port}/arx`);
    await expect(pool.query('SELECT 1')).rejects.toThrow(/refused TLS but sslmode=require/);
    expect(server.log).toEqual([]);
    await pool.close();
    await expect(createControlPlaneStore({ backend: 'postgres', postgresUrl: `postgres://arx:pw@127.0.0.1:${server.port}/arx` })).rejects.toThrow(/refused TLS/);
  });

  it('wraps malformed percent-encoding as PgWireError, not URIError', () => {
    for (const url of ['postgres://u:%E0%A4%A@h/d', 'postgres://%E0%A4%A:p@h/d', 'postgres://u:p@h/%E0%A4%A']) {
      const err = (() => {
        try {
          parsePostgresUrl(url);
        } catch (e) {
          return e;
        }
        return null;
      })();
      expect(err).toBeInstanceOf(PgWireError);
      expect((err as Error).message).toMatch(/percent-encoding/);
    }
  });

  it('store-factory reads ARX_CP_PG_CA_PEM', () => {
    const cfg = resolveStoreConfigFromEnv({ ARX_CP_DB_BACKEND: 'postgres', ARX_CP_POSTGRES_URL: 'postgres://u:p@h/d', ARX_CP_PG_CA_PEM: 'PEM-CA' });
    expect(cfg.postgresCaPem).toBe('PEM-CA');
    expect(resolveStoreConfigFromEnv({ ARX_CP_DB_BACKEND: 'postgres', ARX_CP_POSTGRES_URL: 'postgres://u:p@h/d' }).postgresCaPem).toBeUndefined();
  });
});

describe('W30-RT A6: Postgres array parameter encoding', () => {
  it('encodes JS arrays as Postgres array literals with quoting, escaping, NULL and nesting', () => {
    expect(encodePgParam([])).toBe('{}');
    expect(encodePgParam(['evidence-delivery'])).toBe('{"evidence-delivery"}');
    expect(encodePgParam(['a', 'b"c', 'd\\e', null, undefined, 'NULL', 'x,y}{', ' sp '])).toBe('{"a","b\\"c","d\\\\e",NULL,NULL,"NULL","x,y}{"," sp "}');
    expect(encodePgParam([1, 2.5, true])).toBe('{"1","2.5","t"}');
    expect(encodePgParam([[1, 2], [3, null]])).toBe('{{"1","2"},{"3",NULL}}');
    expect(encodePgParam([{ k: 'v"' }])).toBe('{"{\\"k\\":\\"v\\\\\\"\\"}"}');
  });

  it('sends claim({kinds})-style text[] parameters as array literals over the wire', async () => {
    const server = await mock({ handler: () => ({ tag: 'SELECT 0' }) });
    const pool = new PgWirePool(server.config());
    await pool.query('SELECT 1 WHERE $1::text[] IS NOT NULL', [['evidence-delivery', 'drift-scan']]);
    expect(server.log[0]!.params).toEqual(['{"evidence-delivery","drift-scan"}']);
    await pool.close();
  });

  it('PostgresControlPlaneStore passes JSONB arrays as explicit JSON, never as array literals', async () => {
    const userFields = ['id', 'tenant_id', 'external_id', 'email', 'display_name', 'role', 'active', 'groups_json', 'created_at', 'updated_at'];
    const server = await mock({
      handler: (sql, params) => {
        if (sql.startsWith('INSERT INTO users')) {
          return {
            fields: userFields.map((name) => ({ name, oid: name === 'active' ? 16 : name === 'groups_json' ? 3802 : 25 })),
            rows: [[params[0]!, params[1]!, null, params[3]!, params[4]!, params[5]!, params[6]!, params[7]!, params[8]!, params[9]!]],
            tag: 'INSERT 0 1',
          };
        }
        if (sql.startsWith('INSERT INTO audit_log')) return { fields: [{ name: 'seq', oid: 20 }], rows: [['1']], tag: 'INSERT 0 1' };
        return { tag: 'SELECT 0' };
      },
    });
    const pool = new PgWirePool(server.config());
    const store = new PostgresControlPlaneStore(pool);
    const user = await store.upsertUser('t1', { id: 'u1', email: 'a@x', role: 'developer', groups: ['eng', 'sec'] });
    expect(user.groups).toEqual(['eng', 'sec']);
    expect(server.log.find((e) => e.sql.startsWith('INSERT INTO users'))!.params[7]).toBe('["eng","sec"]');
    await store.appendAudit('t1', { actorId: 'a', action: 'x', resource: 'r', detail: ['d1', 'd2'] });
    expect(server.log.find((e) => e.sql.startsWith('INSERT INTO audit_log'))!.params[5]).toBe('["d1","d2"]');
    await pool.close();
  });
});

describe('W30-RT A7: PgWirePool transaction isolation', () => {
  it('classifies transaction-control SQL, ignoring leading comments', () => {
    for (const sql of ['BEGIN', ' begin isolation level serializable', '/* c */ BEGIN', '/* a /* nested */ b */ commit', '-- c\nSTART TRANSACTION', 'ROLLBACK', 'END', 'ABORT', 'SAVEPOINT s', 'RELEASE s', "PREPARE TRANSACTION 'x'"]) {
      expect(isTransactionControlSql(sql), sql).toBe(true);
    }
    for (const sql of ["SELECT 'BEGIN'", 'BEGINNING', 'INSERT INTO t VALUES (1)', '/* BEGIN */ SELECT 1', 'PREPARE q AS SELECT 1']) {
      expect(isTransactionControlSql(sql), sql).toBe(false);
    }
  });

  it('PoC 2: rejects raw and comment-prefixed transaction control in pool.query() without sending it', async () => {
    const server = await mock();
    const pool = new PgWirePool(server.config());
    for (const sql of ['BEGIN', '/* c */ BEGIN', '-- c\nBEGIN', 'START TRANSACTION', 'COMMIT', 'ROLLBACK']) {
      await expect(pool.query(sql)).rejects.toThrow(/pool\.transaction\(fn\)/);
    }
    expect(server.log).toEqual([]);
    await pool.close();
  });

  it.each([1, 4])('PoC 1: a concurrent unrelated write never lands inside a rolled-back appendAudit (maxConnections=%i)', async (maxConnections) => {
    const server = await mock({
      handler: (sql) => {
        if (sql.startsWith('INSERT INTO audit_log')) throw new Error('audit insert failed');
        return { tag: sql.startsWith('INSERT') ? 'INSERT 0 1' : 'SELECT 0' };
      },
    });
    const pool = new PgWirePool(server.config(), { maxConnections });
    const store = new PostgresControlPlaneStore(pool);
    const [audit, requestB] = await Promise.allSettled([
      store.appendAudit('t1', { actorId: 'a', action: 'x', resource: 'r' }),
      pool.query('INSERT INTO cp_jobs VALUES ($1)', ['request-B']),
    ]);
    expect(audit.status).toBe('rejected');
    expect(requestB.status).toBe('fulfilled');
    const begin = server.log.findIndex((e) => e.sql === 'BEGIN');
    const rollback = server.log.findIndex((e) => e.sql === 'ROLLBACK');
    const auditConn = server.log[begin]!.conn;
    const inside = server.log.slice(begin, rollback + 1).filter((e) => e.conn === auditConn).map((e) => e.sql.split(' ').slice(0, 2).join(' '));
    expect(inside).toEqual(['BEGIN', 'SELECT pg_advisory_xact_lock(hashtext($1))', 'SELECT entry_hash', 'INSERT INTO', 'ROLLBACK']);
    expect(inside.filter((s) => s === 'INSERT INTO')).toHaveLength(1);
    await pool.close();
  });

  it('destroys a connection released while still inside a transaction instead of reusing it', async () => {
    const server = await mock({ handler: () => ({ tag: 'SELECT 1', fields: [{ name: 'x', oid: 23 }], rows: [['1']] }) });
    const pool = new PgWirePool(server.config(), { maxConnections: 1 });
    // A multi-statement simple query slips past the leading-keyword check and leaves the session in 'T'.
    await pool.query('SELECT 1; BEGIN');
    expect(pool.size).toBe(0);
    await pool.query('SELECT 2');
    expect(server.connections).toBe(2);
    expect(server.log.map((e) => e.conn)).toEqual([1, 2]);
    await pool.close();
    await new Promise((r) => setTimeout(r, 50));
    expect(server.openSockets).toBe(0);
  });

  it('a transaction executor that escapes fn cannot run queries after the transaction ended', async () => {
    const server = await mock({ handler: () => ({ tag: 'SELECT 0' }) });
    const pool = new PgWirePool(server.config(), { maxConnections: 1 });
    let leaked: { query: (sql: string) => Promise<unknown> } | null = null;
    await pool.transaction(async (tx) => {
      leaked = tx;
    });
    await expect(leaked!.query('DELETE FROM tenants')).rejects.toThrow(/transaction has already ended/);
    expect(server.log.map((e) => e.sql)).toEqual(['BEGIN', 'COMMIT']);
    await pool.close();
  });
});

describe('W30-RT A8: no response desync after a protocol parse error', () => {
  const rowDesc = msg('T', Buffer.concat([i16(1), cs('col0'), i32(0), i16(0), i32(25), i16(-1), i32(-1), i16(0)]));
  const dataRow = (v: string) => msg('D', Buffer.concat([i16(1), i32(Buffer.byteLength(v)), Buffer.from(v)]));
  const poisoned = (sql: string): Buffer[] | null =>
    sql.includes('tenant A')
      ? [rowDesc, msg('D', Buffer.concat([i16(1), i32(100), Buffer.from('short')])), dataRow('tenantA-SECRET-row'), msg('C', cs('SELECT 2'))]
      : null;

  it('Reader throws PgWireError (not RangeError) on a truncated integer and kills the connection', async () => {
    const server = await mock({ raw: (sql) => (sql.includes('trunc') ? [msg('T', Buffer.from([0]))] : null) });
    const client = new PgWireClient(server.config());
    const err = await client.query('SELECT trunc').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PgWireError);
    expect((err as Error).message).toBe('malformed backend message: truncated integer');
    expect(client.alive).toBe(false);
    await client.close();
  });

  it('PoC: rows left over from a malformed response are never handed to the next caller', async () => {
    const server = await mock({ raw: poisoned, handler: (sql) => ({ fields: [{ name: 'v', oid: 25 }], rows: [[`result-of:${sql}`]] }) });
    const client = new PgWireClient(server.config());
    await expect(client.query("SELECT 'tenant A'")).rejects.toThrow(/truncated field/);
    expect(client.alive).toBe(false);
    const b = await client.query("SELECT 'tenant B'").catch((e: unknown) => e);
    expect(b).toBeInstanceOf(PgWireError);
    expect(JSON.stringify(b)).not.toContain('SECRET');
    await client.close();

    const pool = new PgWirePool(server.config(), { maxConnections: 1 });
    await expect(pool.query("SELECT 'tenant A'")).rejects.toThrow(/truncated field/);
    await expect(pool.query("SELECT 'tenant B'")).resolves.toEqual({ rows: [{ v: "result-of:SELECT 'tenant B'" }], rowCount: 1 });
    await expect(pool.query("SELECT 'tenant C'")).resolves.toEqual({ rows: [{ v: "result-of:SELECT 'tenant C'" }], rowCount: 1 });
    await pool.close();
  });

  it('a malformed authentication message fails the handshake and destroys the socket', async () => {
    const server = await mock({ auth: 'truncated' });
    const client = new PgWireClient(server.config());
    await expect(client.connect()).rejects.toThrow('malformed backend message: truncated integer');
    expect(client.alive).toBe(false);
    await new Promise((r) => setTimeout(r, 50));
    expect(server.openSockets).toBe(0);
    await client.close();
  });
});

// ── E6-27 (#27): SCRAM-SHA-256-PLUS channel binding & row cap ─────────────────

const PLUS_MECHANISMS = ['SCRAM-SHA-256-PLUS', 'SCRAM-SHA-256'];
const tlsMock = (over: MockOptions = {}) => mock({ ssl: 'S', tls: { key: TLS_KEY_PEM, cert: TLS_CERT_SHA256_PEM }, mechanisms: PLUS_MECHANISMS, ...over });
const expectedCb = (certPem: string) =>
  Buffer.concat([Buffer.from('p=tls-server-end-point,,'), createHash('sha256').update(pemToDer(certPem)).digest()]).toString('base64');

describe('E6-27: SCRAM-SHA-256-PLUS channel binding', () => {
  it('binds tls-server-end-point when TLS is active and the server advertises PLUS', async () => {
    const server = await tlsMock({ handler: () => ({ fields: [{ name: 'one', oid: 23 }], rows: [['1']] }) });
    const client = new PgWireClient(server.config({ sslmode: 'require' }));
    await expect(client.query('SELECT 1 AS one')).resolves.toEqual({ rows: [{ one: 1 }], rowCount: 1 });
    const exchange = server.sasl[0]!;
    expect(exchange.mechanism).toBe('SCRAM-SHA-256-PLUS');
    expect(exchange.clientFirst.startsWith('p=tls-server-end-point,,n=*,r=')).toBe(true);
    expect(exchange.clientFinal.startsWith(`c=${expectedCb(TLS_CERT_SHA256_PEM)},r=`)).toBe(true);
    await client.close();
  });

  it('binds channel binding under sslmode=verify-full with a pinned CA', async () => {
    const server = await tlsMock();
    const client = new PgWireClient(server.config({ sslmode: 'verify-full', caPem: TLS_CERT_SHA256_PEM }));
    await expect(client.query('SELECT 1')).resolves.toBeDefined();
    expect(server.sasl[0]!.mechanism).toBe('SCRAM-SHA-256-PLUS');
    await client.close();
  });

  it('signals downgrade awareness with the RFC 5802 y,, GS2 header over TLS when PLUS is not advertised', async () => {
    const server = await tlsMock({ mechanisms: ['SCRAM-SHA-256'] });
    const client = new PgWireClient(server.config({ sslmode: 'require' }));
    await expect(client.query('SELECT 1')).resolves.toBeDefined();
    expect(server.sasl[0]!.mechanism).toBe('SCRAM-SHA-256');
    expect(server.sasl[0]!.clientFirst.startsWith('y,,n=*,r=')).toBe(true);
    expect(server.sasl[0]!.clientFinal.startsWith('c=eSws,')).toBe(true); // base64('y,,')
    await client.close();
  });

  it('never uses PLUS without TLS even when the server advertises it', async () => {
    const server = await mock({ ssl: 'N', mechanisms: PLUS_MECHANISMS });
    const client = new PgWireClient(server.config());
    await expect(client.query('SELECT 1')).resolves.toBeDefined();
    expect(server.sasl[0]!.mechanism).toBe('SCRAM-SHA-256');
    expect(server.sasl[0]!.clientFinal.startsWith('c=biws,')).toBe(true);
    await client.close();
  });

  it('channel_binding=require refuses a TLS server that does not offer PLUS', async () => {
    const server = await tlsMock({ mechanisms: ['SCRAM-SHA-256'] });
    const client = new PgWireClient(server.config({ sslmode: 'require', channelBinding: 'require' }));
    await expect(client.connect()).rejects.toThrow(/refusing downgrade/);
    expect(client.alive).toBe(false);
    await client.close();
  });

  it('channel_binding=require refuses a plaintext connection', async () => {
    const server = await mock({ ssl: 'N', mechanisms: PLUS_MECHANISMS });
    const client = new PgWireClient(server.config({ channelBinding: 'require' }));
    await expect(client.connect()).rejects.toThrow(/not using TLS/);
    await client.close();
  });

  it('channel_binding=disable keeps plain SCRAM-SHA-256 even when PLUS is offered', async () => {
    const server = await tlsMock();
    const client = new PgWireClient(server.config({ sslmode: 'require', channelBinding: 'disable' }));
    await expect(client.query('SELECT 1')).resolves.toBeDefined();
    expect(server.sasl[0]!.mechanism).toBe('SCRAM-SHA-256');
    expect(server.sasl[0]!.clientFirst.startsWith('n,,')).toBe(true);
    await client.close();
  });

  it('rejects when only PLUS is offered but TLS is inactive', async () => {
    const server = await mock({ ssl: 'N', mechanisms: ['SCRAM-SHA-256-PLUS'] });
    const client = new PgWireClient(server.config());
    await expect(client.connect()).rejects.toThrow(/no supported SASL mechanism/);
    await client.close();
  });

  it('falls back to SCRAM-SHA-256 in prefer mode for an Ed25519 certificate (no RFC 5929 hash)', async () => {
    const server = await tlsMock({ tls: { key: TLS_ED25519_KEY_PEM, cert: TLS_CERT_ED25519_PEM } });
    const client = new PgWireClient(server.config({ sslmode: 'require' }));
    await expect(client.query('SELECT 1')).resolves.toBeDefined();
    expect(server.sasl[0]!.mechanism).toBe('SCRAM-SHA-256');
    expect(server.sasl[0]!.clientFirst.startsWith('n,,')).toBe(true);
    expect(server.sasl[0]!.clientFinal.startsWith('c=biws,')).toBe(true);
    await client.close();
  });

  it('falls back to SCRAM-SHA-256 in prefer mode for an RSA-PSS certificate', async () => {
    const server = await tlsMock({ tls: { key: TLS_KEY_PEM, cert: TLS_CERT_PSS_PEM } });
    const client = new PgWireClient(server.config({ sslmode: 'require' }));
    await expect(client.query('SELECT 1')).resolves.toBeDefined();
    expect(server.sasl[0]!.mechanism).toBe('SCRAM-SHA-256');
    expect(server.sasl[0]!.clientFirst.startsWith('n,,')).toBe(true);
    await client.close();
  });

  it('fails closed in require mode when the certificate signature has no RFC 5929 hash', async () => {
    const server = await tlsMock({ tls: { key: TLS_ED25519_KEY_PEM, cert: TLS_CERT_ED25519_PEM } });
    const client = new PgWireClient(server.config({ sslmode: 'require', channelBinding: 'require' }));
    await expect(client.connect()).rejects.toThrow(/unsupported certificate signature algorithm .* channel_binding=require/);
    expect(client.alive).toBe(false);
    await client.close();
  });

  it('rejects an Ed25519 certificate when only PLUS is offered (fallback mechanism unavailable)', async () => {
    const server = await tlsMock({ mechanisms: ['SCRAM-SHA-256-PLUS'], tls: { key: TLS_ED25519_KEY_PEM, cert: TLS_CERT_ED25519_PEM } });
    const client = new PgWireClient(server.config({ sslmode: 'require' }));
    await expect(client.connect()).rejects.toThrow(/no supported SASL mechanism/);
    await client.close();
  });

  it('fails authentication when the channel-binding data does not match the server certificate', async () => {
    // The server expects channel binding to a different certificate (MITM with its own cert).
    const server = await tlsMock({ scram: { channelBindingCert: TLS_CERT_SHA384_PEM } });
    const client = new PgWireClient(server.config({ sslmode: 'require' }));
    await expect(client.connect()).rejects.toMatchObject({ name: 'PgWireError', code: '28P01' });
    expect(client.alive).toBe(false);
    await client.close();
  });

  it('parses channel_binding from the URL and rejects unknown values', () => {
    for (const mode of ['disable', 'prefer', 'require'] as const) {
      expect(parsePostgresUrl(`postgres://u:p@h/d?channel_binding=${mode}`).channelBinding).toBe(mode);
    }
    expect(parsePostgresUrl('postgres://u:p@h/d').channelBinding).toBeUndefined();
    expect(() => parsePostgresUrl('postgres://u:p@h/d?channel_binding=tls-unique')).toThrow(/channel_binding/);
  });
});

describe('E6-27: RFC 5929 tls-server-end-point hash selection', () => {
  it.each([
    ['sha256', TLS_CERT_SHA256_PEM],
    ['sha384', TLS_CERT_SHA384_PEM],
    ['sha512', TLS_CERT_SHA512_PEM],
  ] as const)('hashes a %s-signed certificate with the matching hash', (alg, pem) => {
    const der = pemToDer(pem);
    expect(tlsServerEndPointData(der)).toEqual(createHash(alg).update(der).digest());
  });

  it('upgrades MD5 and SHA-1 certificate signatures to SHA-256', () => {
    for (const pem of [TLS_CERT_MD5_PEM, TLS_CERT_SHA1_PEM]) {
      const der = pemToDer(pem);
      expect(tlsServerEndPointData(der)).toEqual(createHash('sha256').update(der).digest());
    }
  });

  it('rejects an unsupported certificate signature algorithm', () => {
    const der = pemToDer(TLS_CERT_SHA256_PEM);
    // sha256WithRSAEncryption OID ends in 0x0b; patch the outer signatureAlgorithm to an unknown arc.
    const oidBytes = Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]);
    const at = der.lastIndexOf(oidBytes);
    expect(at).toBeGreaterThan(0);
    const patched = Buffer.from(der);
    patched[at + oidBytes.length - 1] = 0x63;
    expect(() => tlsServerEndPointData(patched)).toThrow(/unsupported certificate signature algorithm/);
    for (const pem of [TLS_CERT_ED25519_PEM, TLS_CERT_PSS_PEM]) {
      expect(certSignatureHash(pemToDer(pem))).toBeNull();
      expect(() => tlsServerEndPointData(pemToDer(pem))).toThrow(/unsupported certificate signature algorithm/);
    }
  });

  it('certSignatureHash maps supported signature algorithms and returns null for Ed25519/RSA-PSS', () => {
    expect(certSignatureHash(pemToDer(TLS_CERT_SHA256_PEM))).toBe('sha256');
    expect(certSignatureHash(pemToDer(TLS_CERT_SHA384_PEM))).toBe('sha384');
    expect(certSignatureHash(pemToDer(TLS_CERT_SHA512_PEM))).toBe('sha512');
    expect(certSignatureHash(pemToDer(TLS_CERT_SHA1_PEM))).toBe('sha256');
    expect(certSignatureHash(pemToDer(TLS_CERT_MD5_PEM))).toBe('sha256');
    expect(certSignatureHash(pemToDer(TLS_CERT_ED25519_PEM))).toBeNull();
    expect(certSignatureHash(pemToDer(TLS_CERT_PSS_PEM))).toBeNull();
  });

  it('rejects malformed certificate DER', () => {
    expect(() => tlsServerEndPointData(Buffer.from([0x30, 0x00]))).toThrow(PgWireError);
    expect(() => tlsServerEndPointData(Buffer.from([0x30, 0x82, 0xff]))).toThrow(PgWireError);
    expect(() => tlsServerEndPointData(pemToDer(TLS_CERT_SHA256_PEM).subarray(0, 20))).toThrow(PgWireError);
  });
});

describe('E6-27: maxRows cap', () => {
  const rows = (n: number): MockResult => ({ fields: [{ name: 'i', oid: 23 }], rows: Array.from({ length: n }, (_, i) => [String(i)]), tag: `SELECT ${n}` });

  it('aborts the query and destroys the connection when rows exceed maxRows', async () => {
    const server = await mock({ handler: () => rows(5) });
    const client = new PgWireClient(server.config({ maxRows: 4 }));
    await expect(client.query('SELECT i FROM t')).rejects.toThrow(/maxRows cap of 4/);
    expect(client.alive).toBe(false);
    await new Promise((r) => setTimeout(r, 50));
    expect(server.openSockets).toBe(0);
    await client.close();
  });

  it('accepts a result exactly at maxRows', async () => {
    const server = await mock({ handler: () => rows(4) });
    const client = new PgWireClient(server.config({ maxRows: 4 }));
    await expect(client.query('SELECT i FROM t')).resolves.toMatchObject({ rowCount: 4 });
    await client.close();
  });

  it('enforces the cap on extended queries too', async () => {
    const server = await mock({ handler: () => rows(3) });
    const client = new PgWireClient(server.config({ maxRows: 2 }));
    await expect(client.query('SELECT i FROM t WHERE x = $1', [1])).rejects.toThrow(/maxRows cap of 2/);
    expect(client.alive).toBe(false);
    await client.close();
  });

  it('defaults to DEFAULT_MAX_ROWS = 100_000', async () => {
    expect(DEFAULT_MAX_ROWS).toBe(100_000);
    const server = await mock({ handler: () => rows(10) });
    const client = new PgWireClient(server.config());
    await expect(client.query('SELECT i FROM t')).resolves.toMatchObject({ rowCount: 10 });
    await client.close();
  });

  it('the pool discards the capped connection and serves the next query on a fresh one', async () => {
    const server = await mock({ handler: (sql) => (sql.includes('big') ? rows(5) : rows(1)) });
    const pool = new PgWirePool(server.config({ maxRows: 4 }), { maxConnections: 1 });
    await expect(pool.query('SELECT big')).rejects.toThrow(/maxRows/);
    await expect(pool.query('SELECT small')).resolves.toMatchObject({ rowCount: 1 });
    expect(server.connections).toBe(2);
    await pool.close();
  });
});
