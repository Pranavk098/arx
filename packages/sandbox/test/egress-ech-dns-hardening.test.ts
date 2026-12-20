// #24: transparent gateway ECH rejection, original-destination port forensics, DNS QTYPE allowlist + per-client
// rate limiting with sampled drop logs, and the unified `entrypoint.sh capture` startup in docker.ts.
import dgram from 'node:dgram';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  buildCaptureContainerArgs,
  buildTransparentEgressSpec,
  CAPTURE_ENTRYPOINT,
  CAPTURE_PORT_MAP,
  DEFAULT_CAPTURE_COMMAND,
  DockerCleanRoomV2Provider,
  generateCleanRoomPersona,
  parseEgressLog,
  withNftPortMap,
  type DockerRunFn,
  type TransparentEgressSpec,
} from '../src/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const IMAGE_DIR = path.resolve(HERE, '..', '..', '..', 'deploy', 'docker', 'clean-room');

type TlsResult = { status: 'ok'; host: string } | { status: 'incomplete' } | { status: 'invalid'; reason: string; host?: string };
interface CaptureEvent {
  method: string;
  host: string;
  port: number | null;
  allowed: boolean;
  reason: string;
  originalDstPort?: number | null;
  originalDstPortSource?: string;
  nonStandardDstPort?: boolean | null;
  qtype?: number;
  suppressed?: number;
}
interface CaptureServer {
  tcpPort: number;
  dnsPort: number;
  portMapPorts: Record<number, number>;
  events: CaptureEvent[];
  close(): Promise<void>;
}
interface Limiter {
  readonly size: number;
  take(key: string): { allowed: boolean; log: boolean; suppressed: number };
}
interface ProxyModule {
  TLS_EXT_ECH: number;
  DNS_ALLOWED_QTYPES: readonly number[];
  extractTlsSni(b: Buffer): TlsResult;
  parseDnsQuestion(b: Buffer): { name: string; qtype: number } | null;
  isDnsQtypeAllowed(qtype: number): boolean;
  createDnsRateLimiter(o: Record<string, unknown>): Limiter;
  parseConntrackOriginalDstPort(text: string, o: { srcAddress: string; srcPort: number; listenPort: number }): number | null;
  parsePortMap(text: string | undefined): { port: number; originalPort: number }[];
  resolveOriginalDstPort(
    socket: { localPort?: number; remoteAddress?: string; remotePort?: number },
    o: { catchAllPort: number; portMap?: Map<number, number>; readConntrack?: (s: unknown) => number | null },
  ): { port: number | null; source: string; nonStandardDstPort: boolean | null };
  createTransparentCaptureServer(opts: Record<string, unknown>): Promise<CaptureServer>;
}

let proxy: ProxyModule;
const tmpDirs: string[] = [];
const tmp = () => {
  const d = mkdtempSync(path.join(os.tmpdir(), 'sf-e624-'));
  tmpDirs.push(d);
  return d;
};
beforeAll(async () => {
  proxy = (await import(pathToFileURL(path.join(IMAGE_DIR, 'transparent-proxy.mjs')).href)) as ProxyModule;
});
afterAll(() => {
  for (const d of tmpDirs) rmSync(d, { recursive: true, force: true });
});

// ---------- wire builders ----------
const u16 = (n: number) => Buffer.from([(n >> 8) & 255, n & 255]);

function clientHello(name: string, extraExts: Buffer[] = []): Buffer {
  const b = Buffer.from(name, 'latin1');
  const list = Buffer.concat([Buffer.from([0]), u16(b.length), b]);
  const sni = Buffer.concat([u16(list.length), list]);
  const ext = Buffer.concat([u16(0), u16(sni.length), sni, Buffer.concat([u16(0x002b), u16(3), Buffer.from([2, 3, 4])]), ...extraExts]);
  const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 7), Buffer.from([0]), u16(2), Buffer.from([0x13, 0x01]), Buffer.from([1, 0]), u16(ext.length), ext]);
  const hs = Buffer.concat([Buffer.from([1, (body.length >> 16) & 255, (body.length >> 8) & 255, body.length & 255]), body]);
  return Buffer.concat([Buffer.from([0x16, 3, 1]), u16(hs.length), hs]);
}

/** An outer ECH extension (type 0xfe0d) with an opaque payload, as a real ECH client would send. */
const echExt = (payload = Buffer.alloc(40, 0xab)) => Buffer.concat([u16(0xfe0d), u16(payload.length), payload]);

function dnsQuery(name: string, qtype: number, id: number): Buffer {
  const labels = name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  return Buffer.concat([u16(id), u16(0x0100), u16(1), u16(0), u16(0), u16(0), ...labels, Buffer.from([0]), u16(qtype), u16(1)]);
}

function dnsAnswer(query: Buffer, ip: number[]): Buffer {
  const out = Buffer.concat([query, Buffer.from([0xc0, 0x0c]), u16(1), u16(1), Buffer.from([0, 0, 0, 60]), u16(4), Buffer.from(ip)]);
  out.writeUInt16BE(0x8180, 2);
  out.writeUInt16BE(1, 6);
  return out;
}

const connectAndSend = (port: number, payload: Buffer) =>
  new Promise<{ received: Buffer }>((resolve) => {
    const chunks: Buffer[] = [];
    const s = net.connect({ host: '127.0.0.1', port }, () => s.write(payload));
    s.on('data', (d: Buffer) => chunks.push(d));
    s.on('error', () => {});
    s.on('close', () => resolve({ received: Buffer.concat(chunks) }));
  });

const waitFor = async (cond: () => boolean, ms = 3000) => {
  const end = Date.now() + ms;
  while (!cond() && Date.now() < end) await new Promise((r) => setTimeout(r, 10));
};

/** UDP DNS client that resolves with the reply, or null after `ms` with no reply. */
const ask = (port: number, q: Buffer, ms = 1500) =>
  new Promise<Buffer | null>((resolve) => {
    const c = dgram.createSocket('udp4');
    const t = setTimeout(() => {
      c.close();
      resolve(null);
    }, ms);
    c.on('message', (m) => {
      clearTimeout(t);
      c.close();
      resolve(m);
    });
    c.send(q, port, '127.0.0.1');
  });

/** Fake upstream resolver: answers every query with a public A record and counts what it saw. */
async function fakeUpstream() {
  const seen: { name: string; qtype: number }[] = [];
  const sock = dgram.createSocket('udp4');
  sock.on('message', (msg, rinfo) => {
    const q = proxy.parseDnsQuestion(msg)!;
    seen.push({ name: q.name, qtype: q.qtype });
    sock.send(dnsAnswer(msg, [93, 184, 216, 34]), rinfo.port, rinfo.address);
  });
  await new Promise<void>((r) => sock.bind(0, '127.0.0.1', () => r()));
  return { seen, port: sock.address().port, close: () => sock.close() };
}

// ---------- ECH ----------
describe('transparent-proxy: TLS ECH (0xfe0d) rejection', () => {
  it('parser refuses a ClientHello carrying ECH and reports the outer SNI', () => {
    expect(proxy.TLS_EXT_ECH).toBe(0xfe0d);
    expect(proxy.extractTlsSni(clientHello('api.example.com'))).toEqual({ status: 'ok', host: 'api.example.com' });
    expect(proxy.extractTlsSni(clientHello('api.example.com', [echExt()]))).toEqual({ status: 'invalid', reason: 'tls_ech_rejected', host: 'api.example.com' });
    expect(proxy.extractTlsSni(clientHello('api.example.com', [echExt(Buffer.alloc(0))]))).toMatchObject({ status: 'invalid', reason: 'tls_ech_rejected' });
    // Malformed ECH framing still fails on the structural check first.
    const bad = clientHello('api.example.com', [Buffer.concat([u16(0xfe0d), u16(500)])]);
    expect(proxy.extractTlsSni(bad)).toMatchObject({ status: 'invalid', reason: 'truncated-extension' });
  });

  it('live: an allowlisted outer SNI with ECH is destroyed and logged as tls_ech_rejected, never forwarded', async () => {
    let upstreamHits = 0;
    const upstream = net.createServer((s) => {
      upstreamHits++;
      s.destroy();
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    const logFile = path.join(tmp(), 'egress.ndjson');
    const srv = await proxy.createTransparentCaptureServer({
      allowHosts: ['api.example.com'],
      logFile,
      lookup: async () => [{ address: '127.0.0.1', family: 4 }],
      allowPrivateUpstream: true,
      upstreamPortOverride: (upstream.address() as net.AddressInfo).port,
    });
    try {
      const r = await connectAndSend(srv.tcpPort, clientHello('api.example.com', [echExt()]));
      expect(r.received.length).toBe(0);
      await waitFor(() => srv.events.length >= 1);
    } finally {
      await srv.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
    expect(upstreamHits).toBe(0);
    expect(srv.events).toHaveLength(1);
    expect(srv.events[0]).toMatchObject({ method: 'TLS', host: 'api.example.com', port: 443, allowed: false, reason: 'EGRESS_BLOCKED:tls_ech_rejected' });
    const logged = parseEgressLog(readFileSync(logFile, 'utf8'));
    expect(logged[0]).toMatchObject({ host: 'api.example.com', allowed: false, reason: 'EGRESS_BLOCKED:tls_ech_rejected' });
  });
});

// ---------- original destination port ----------
describe('transparent-proxy: original destination port forensics', () => {
  it('parses the conntrack original tuple of a redirected flow', () => {
    const table = [
      'ipv4     2 udp      17 20 src=172.17.0.2 dst=8.8.8.8 sport=40000 dport=53 src=127.0.0.1 dst=172.17.0.2 sport=15053 dport=40000 mark=0 zone=0 use=2',
      'ipv4     2 tcp      6 431999 ESTABLISHED src=172.17.0.2 dst=93.184.216.34 sport=40001 dport=443 src=127.0.0.1 dst=172.17.0.2 sport=15001 dport=40001 [ASSURED] mark=0 use=1',
      'ipv4     2 tcp      6 431999 ESTABLISHED src=172.17.0.2 dst=93.184.216.34 sport=40000 dport=8443 src=127.0.0.1 dst=172.17.0.2 sport=15001 dport=40000 [ASSURED] mark=0 use=1',
    ].join('\n');
    expect(proxy.parseConntrackOriginalDstPort(table, { srcAddress: '172.17.0.2', srcPort: 40000, listenPort: 15001 })).toBe(8443);
    expect(proxy.parseConntrackOriginalDstPort(table, { srcAddress: '::ffff:172.17.0.2', srcPort: 40001, listenPort: 15001 })).toBe(443);
    expect(proxy.parseConntrackOriginalDstPort(table, { srcAddress: '172.17.0.2', srcPort: 40000, listenPort: 15999 })).toBeNull();
    expect(proxy.parseConntrackOriginalDstPort(table, { srcAddress: '172.17.0.9', srcPort: 40000, listenPort: 15001 })).toBeNull();
    expect(proxy.parseConntrackOriginalDstPort('', { srcAddress: '172.17.0.2', srcPort: 1, listenPort: 2 })).toBeNull();
  });

  it('real default resolver on a real accepted socket: a local port that is not a listener port is tproxy_local_port', async () => {
    // Under TPROXY the accepted socket keeps the original destination as its local address: model that with a real
    // socket accepted on a port that is neither the catch-all nor a mapped listener. No fake lookup is injected.
    let accepted: net.Socket | null = null;
    const srv = net.createServer((s) => {
      accepted = s;
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const origPort = (srv.address() as net.AddressInfo).port;
    const c = net.connect({ host: '127.0.0.1', port: origPort });
    try {
      await waitFor(() => accepted !== null);
      const sock = accepted!;
      expect(proxy.resolveOriginalDstPort(sock, { catchAllPort: 15001, portMap: new Map([[15443, 443]]) }))
        .toEqual({ port: origPort, source: 'tproxy_local_port', nonStandardDstPort: true });
      // The same socket on the catch-all with no readable conntrack entry for it falls back (or, where conntrack is
      // readable, reports the conntrack tuple of this very flow).
      const r = proxy.resolveOriginalDstPort(sock, { catchAllPort: origPort, portMap: new Map() });
      if (r.source === 'nf_conntrack') expect(r.port).toBe(origPort);
      else expect(r).toEqual({ port: null, source: 'listener_fallback', nonStandardDstPort: null });
      expect(proxy.resolveOriginalDstPort(sock, { catchAllPort: 15001, portMap: new Map([[origPort, 443]]) }))
        .toEqual({ port: 443, source: 'nft_port_map', nonStandardDstPort: false });
    } finally {
      c.destroy();
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it('live, default path: dedicated per-port listeners log nft_port_map; the catch-all flags nonStandardDstPort', async () => {
    const logFile = path.join(tmp(), 'egress.ndjson');
    const srv = await proxy.createTransparentCaptureServer({
      allowHosts: [],
      logFile,
      portMap: [{ port: 0, originalPort: 443 }, { port: 0, originalPort: 80 }],
    });
    try {
      expect(Object.keys(srv.portMapPorts).sort()).toEqual(['443', '80']);
      await connectAndSend(srv.portMapPorts[443]!, clientHello('blocked.example.org'));
      await waitFor(() => srv.events.length >= 1);
      await connectAndSend(srv.portMapPorts[80]!, Buffer.from('GET / HTTP/1.1\r\nHost: plain.example.org:8080\r\n\r\n'));
      await waitFor(() => srv.events.length >= 2);
      await connectAndSend(srv.tcpPort, clientHello('blocked.example.org'));
      await waitFor(() => srv.events.length >= 3);
    } finally {
      await srv.close();
    }
    expect(srv.events[0]).toMatchObject({ host: 'blocked.example.org', port: 443, originalDstPort: 443, originalDstPortSource: 'nft_port_map', nonStandardDstPort: false });
    // Host header names 8080, but the flow was redirected from dport 80: the listener proves the real port.
    expect(srv.events[1]).toMatchObject({ host: 'plain.example.org', port: 8080, originalDstPort: 80, originalDstPortSource: 'nft_port_map', nonStandardDstPort: false });
    const ca = srv.events[2]!;
    expect(ca.nonStandardDstPort).toBe(true);
    if (ca.originalDstPortSource === 'nf_conntrack') expect(ca.originalDstPort).toBe(srv.tcpPort);
    else expect(ca).toMatchObject({ originalDstPort: 443, originalDstPortSource: 'listener_fallback' });
    const raw = readFileSync(logFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l) as CaptureEvent);
    expect(raw[0]).toMatchObject({ originalDstPort: 443, originalDstPortSource: 'nft_port_map', nonStandardDstPort: false });
  });

  it('live, default path without a port map: the forwarded target port is the fallback', async () => {
    const srv = await proxy.createTransparentCaptureServer({ allowHosts: [] });
    try {
      await connectAndSend(srv.tcpPort, clientHello('blocked.example.org'));
      await connectAndSend(srv.tcpPort, Buffer.from('GET / HTTP/1.1\r\nHost: plain.example.org:8080\r\n\r\n'));
      await connectAndSend(srv.tcpPort, Buffer.from([0x00, 0x01]));
      await waitFor(() => srv.events.length >= 3);
    } finally {
      await srv.close();
    }
    expect(srv.portMapPorts).toEqual({});
    for (const [e, fallbackPort] of [[srv.events[0]!, 443], [srv.events[1]!, 8080], [srv.events[2]!, null]] as const) {
      if (e.originalDstPortSource === 'nf_conntrack') expect(e.originalDstPort).toBe(srv.tcpPort);
      else expect(e).toMatchObject({ originalDstPort: fallbackPort, originalDstPortSource: 'listener_fallback', nonStandardDstPort: null });
    }
  });

  it('conntrack layer: used on the catch-all when readable; throwing or out-of-range readers fall back', () => {
    const sock = { localPort: 15001, remoteAddress: '127.0.0.1', remotePort: 40000 };
    const map = new Map([[15443, 443]]);
    expect(proxy.resolveOriginalDstPort(sock, { catchAllPort: 15001, portMap: map, readConntrack: () => 8443 }))
      .toEqual({ port: 8443, source: 'nf_conntrack', nonStandardDstPort: true });
    expect(proxy.resolveOriginalDstPort(sock, { catchAllPort: 15001, portMap: new Map(), readConntrack: () => 443 }))
      .toEqual({ port: 443, source: 'nf_conntrack', nonStandardDstPort: false });
    for (const readConntrack of [() => { throw new Error('EACCES'); }, () => 70000, () => null]) {
      expect(proxy.resolveOriginalDstPort(sock, { catchAllPort: 15001, portMap: map, readConntrack }))
        .toEqual({ port: null, source: 'listener_fallback', nonStandardDstPort: true });
    }
  });

  it('EGRESS_PORT_MAP parsing is strict', () => {
    expect(proxy.parsePortMap('15443:443, 15080:80')).toEqual([{ port: 15443, originalPort: 443 }, { port: 15080, originalPort: 80 }]);
    expect(proxy.parsePortMap(undefined)).toEqual([]);
    expect(proxy.parsePortMap('')).toEqual([]);
    for (const bad of ['15443', '15443:0', '99999:443', 'a:b', '15443:443:1']) expect(() => proxy.parsePortMap(bad), bad).toThrow(/EGRESS_PORT_MAP/);
  });
});

// ---------- DNS QTYPE allowlist ----------
describe('transparent-proxy: DNS QTYPE allowlist', () => {
  it('permits only A, CNAME, AAAA and HTTPS', () => {
    expect([...proxy.DNS_ALLOWED_QTYPES].sort((a, b) => a - b)).toEqual([1, 5, 28, 65]);
    for (const t of [1, 5, 28, 65]) expect(proxy.isDnsQtypeAllowed(t)).toBe(true);
    for (const t of [16, 255, 15, 33, 10, 12, 2, 6, 99, 64, 252]) expect(proxy.isDnsQtypeAllowed(t)).toBe(false);
  });

  it('live: forwards A/AAAA/CNAME/HTTPS, REFUSES TXT/ANY/MX/SRV without contacting upstream', async () => {
    const up = await fakeUpstream();
    const srv = await proxy.createTransparentCaptureServer({ allowHosts: ['*.example.com'], upstreamDns: { host: '127.0.0.1', port: up.port } });
    try {
      let id = 1;
      for (const t of [1, 28, 5, 65]) {
        const r = (await ask(srv.dnsPort, dnsQuery('ok.example.com', t, id++)))!;
        expect(r.readUInt16BE(2) & 0xf, `qtype ${t}`).toBe(0);
      }
      for (const t of [16, 255, 15, 33]) {
        const qid = id++;
        const r = (await ask(srv.dnsPort, dnsQuery('ok.example.com', t, qid)))!;
        expect(r.readUInt16BE(0)).toBe(qid);
        expect(r.readUInt16BE(2) & 0x800f, `qtype ${t}`).toBe(0x8005);
        expect(r.readUInt16BE(6)).toBe(0);
      }
    } finally {
      await srv.close();
      up.close();
    }
    expect(up.seen.map((s) => s.qtype)).toEqual([1, 28, 5, 65]);
    const denied = srv.events.filter((e) => e.reason === 'EGRESS_BLOCKED:dns_qtype_denied');
    expect(denied.map((e) => [e.host, e.qtype, e.allowed])).toEqual([
      ['ok.example.com', 16, false],
      ['ok.example.com', 255, false],
      ['ok.example.com', 15, false],
      ['ok.example.com', 33, false],
    ]);
  });
});

// ---------- DNS per-client rate limit ----------
describe('transparent-proxy: DNS per-client token bucket', () => {
  it('spends and refills tokens per client, samples drop logs with a suppressed count', () => {
    let t = 0;
    const rl = proxy.createDnsRateLimiter({ capacity: 3, refillPerSec: 2, logIntervalMs: 1000, now: () => t });
    expect([1, 2, 3].map(() => rl.take('a').allowed)).toEqual([true, true, true]);
    expect(rl.take('a')).toEqual({ allowed: false, log: true, suppressed: 0 });
    expect(rl.take('a')).toEqual({ allowed: false, log: false, suppressed: 0 });
    expect(rl.take('a')).toEqual({ allowed: false, log: false, suppressed: 0 });
    // Another client has its own bucket.
    expect(rl.take('b').allowed).toBe(true);
    t = 400; // 0.8 token: still empty
    expect(rl.take('a')).toEqual({ allowed: false, log: false, suppressed: 0 });
    t = 1000; // 0.8 + 1.2 refilled = 2 tokens
    expect([1, 2].map(() => rl.take('a').allowed)).toEqual([true, true]);
    expect(rl.take('a')).toEqual({ allowed: false, log: true, suppressed: 3 });
    t = 100_000;
    expect([1, 2, 3, 4].map(() => rl.take('a').allowed)).toEqual([true, true, true, false]);
  });

  it('bounds the client map, evicting the least recently seen client', () => {
    const rl = proxy.createDnsRateLimiter({ capacity: 1, refillPerSec: 0, maxClients: 3, now: () => 0 });
    for (const k of ['a', 'b', 'c']) expect(rl.take(k).allowed).toBe(true);
    expect(rl.take('a').allowed).toBe(false); // a is now most recent
    expect(rl.take('d').allowed).toBe(true); // evicts b
    expect(rl.size).toBe(3);
    expect(rl.take('b').allowed).toBe(true); // b was evicted: fresh bucket (evicts c)
    expect(rl.take('a').allowed).toBe(false); // a survived
    for (let i = 0; i < 10_000; i++) rl.take(`spray-${i}`);
    expect(rl.size).toBe(3);
  });

  it('live: over-budget queries get REFUSED, upstream is not contacted, and only one drop line is logged', async () => {
    const up = await fakeUpstream();
    const logFile = path.join(tmp(), 'egress.ndjson');
    const srv = await proxy.createTransparentCaptureServer({
      allowHosts: ['*.example.com'],
      logFile,
      upstreamDns: { host: '127.0.0.1', port: up.port },
      dnsRateLimit: { capacity: 2, refillPerSec: 0, logIntervalMs: 60_000 },
    });
    const rcodes: number[] = [];
    try {
      for (let i = 0; i < 8; i++) {
        const r = (await ask(srv.dnsPort, dnsQuery('ok.example.com', 1, 100 + i)))!;
        rcodes.push(r.readUInt16BE(2) & 0xf);
      }
      // Garbage over budget is dropped silently (no reply) and not logged again.
      expect(await ask(srv.dnsPort, Buffer.from([1, 2, 3]), 300)).toBeNull();
    } finally {
      await srv.close();
      up.close();
    }
    expect(rcodes).toEqual([0, 0, 5, 5, 5, 5, 5, 5]);
    expect(up.seen).toHaveLength(2);
    const limited = srv.events.filter((e) => e.reason === 'EGRESS_BLOCKED:dns_rate_limited');
    expect(limited).toHaveLength(1);
    expect(limited[0]).toMatchObject({ method: 'DNS', host: 'ok.example.com', allowed: false, suppressed: 0 });
    const lines = readFileSync(logFile, 'utf8').trim().split('\n');
    expect(lines).toHaveLength(3); // 2 allowed + 1 sampled drop
  });
});

// ---------- unified entrypoint.sh capture startup ----------
describe('docker.ts: capture container uses entrypoint.sh capture', () => {
  const persona = generateCleanRoomPersona('e624');
  const writeRules = (egress: TransparentEgressSpec) => {
    const f = path.join(tmp(), 'r.nft');
    writeFileSync(f, egress.nftablesRules);
    return f;
  };

  it('redirect mode: entrypoint pinned, capture role, rules file env, no inline setpriv or sh -c chain', () => {
    const egress = buildTransparentEgressSpec({ captureContainer: 'gw', captureUid: 10002 });
    const rulesFile = writeRules(egress);
    const cap = buildCaptureContainerArgs({ name: 'gw', image: 'img', persona, egress, network: 'n', rulesFile, allowHosts: ['a.com'] });
    expect(CAPTURE_ENTRYPOINT).toBe('/usr/local/libexec/netd/entrypoint.sh');
    expect(DEFAULT_CAPTURE_COMMAND).toBe(`${CAPTURE_ENTRYPOINT} capture`);
    expect(cap[cap.indexOf('--entrypoint') + 1]).toBe(CAPTURE_ENTRYPOINT);
    expect(cap.slice(-2)).toEqual(['img', 'capture']);
    expect(cap).toContain('NETD_RULES_FILE=/etc/nftables.d/egress.nft');
    expect(cap).toContain(`${rulesFile}:/etc/nftables.d/egress.nft:ro`);
    expect(cap).toContain('EGRESS_ALLOW_HOSTS=a.com');
    expect(cap.join(' ')).not.toMatch(/setpriv|sh -c|nft -f/);
  });

  it('nft port map: 443 -> 15443 and 80 -> 15080 ahead of the catch-all, loopback accepts, EGRESS_PORT_MAP from the rules', () => {
    expect(CAPTURE_PORT_MAP).toEqual([{ port: 15443, originalPort: 443 }, { port: 15080, originalPort: 80 }]);
    const base = buildTransparentEgressSpec({ captureContainer: 'gw', guestUid: 10001, captureUid: 10002 });
    const egress = withNftPortMap(base, 10001);
    const r = egress.nftablesRules;
    const i443 = r.indexOf('meta skuid 10001 tcp dport 443 redirect to :15443');
    const i80 = r.indexOf('meta skuid 10001 tcp dport 80 redirect to :15080');
    const iAll = r.indexOf('meta skuid 10001 meta l4proto tcp redirect to :15001');
    expect(i443).toBeGreaterThan(r.indexOf('meta skuid 10001 tcp dport 53 redirect to :15053'));
    expect(i443).toBeLessThan(iAll);
    expect(i80).toBeLessThan(iAll);
    expect(r).toContain('meta skuid 10001 oifname "lo" tcp dport 15443 accept');
    expect(r).toContain('meta skuid 10001 oifname "lo" tcp dport 15080 accept');
    expect(r.indexOf('oifname "lo" tcp dport 15080 accept')).toBeLessThan(r.indexOf('meta skuid 10001 oifname "lo" drop'));
    // Everything else in the ruleset is untouched.
    expect(r.split('\n').filter((l) => !/1544[3]|15080/.test(l))).toEqual(base.nftablesRules.split('\n'));
    const cap = buildCaptureContainerArgs({ name: 'gw', image: 'img', persona, egress, network: 'n', rulesFile: writeRules(egress), allowHosts: [] });
    expect(cap).toEqual(expect.arrayContaining(['-e', 'EGRESS_PORT_MAP=15443:443,15080:80']));
    const plain = buildCaptureContainerArgs({ name: 'gw', image: 'img', persona, egress: base, network: 'n', rulesFile: writeRules(base), allowHosts: [] });
    expect(plain.some((a) => a.startsWith('EGRESS_PORT_MAP='))).toBe(false);
    // tproxy specs are left alone (the local port already carries the original destination).
    const tp = buildTransparentEgressSpec({ mode: 'tproxy', captureContainer: 'gw', internalNetwork: 'inner' });
    expect(withNftPortMap(tp)).toBe(tp);
  });

  it('provider: default capture gets the port-mapped ruleset, a custom capture command keeps the plain one', async () => {
    for (const captureCommand of [undefined, 'my-capture']) {
      const calls: string[][] = [];
      const run: DockerRunFn = (args) => {
        calls.push([...args]);
        return { pid: 1, status: 0, signal: null, stdout: '', stderr: '', output: [null, '', ''] };
      };
      const p = new DockerCleanRoomV2Provider({ probe: () => ({ ok: true }), run, tmpRoot: tmp(), transparentEgress: true, personaSeed: 'pm', ...(captureCommand ? { captureCommand } : {}) });
      const s = await p.create({ allowHosts: [] });
      try {
        const rules = readFileSync(path.join(s.paths.root, 'egress.nft'), 'utf8');
        const cap = calls.find((c) => c[0] === 'run' && c.includes('-d'))!;
        expect(rules).toContain('redirect to :15001');
        if (captureCommand) {
          expect(rules).not.toContain('15443');
          expect(cap.some((a) => a.startsWith('EGRESS_PORT_MAP='))).toBe(false);
        } else {
          expect(rules).toContain('meta skuid 10001 tcp dport 443 redirect to :15443');
          expect(cap).toContain('EGRESS_PORT_MAP=15443:443,15080:80');
        }
      } finally {
        await s.dispose();
      }
    }
  });

  it('tproxy mode: routing becomes NETD_TPROXY_MARK / NETD_TPROXY_TABLE for entrypoint.sh', () => {
    const egress = buildTransparentEgressSpec({ mode: 'tproxy', captureContainer: 'gw', internalNetwork: 'inner', captureUid: 10002 });
    const cap = buildCaptureContainerArgs({ name: 'gw', image: 'img', persona, egress, network: 'n', rulesFile: writeRules(egress), allowHosts: [] });
    expect(cap).toEqual(expect.arrayContaining(['-e', 'NETD_TPROXY_MARK=1', '-e', 'NETD_TPROXY_TABLE=100']));
    expect(cap.join(' ')).not.toMatch(/ip rule|ip route/);
  });

  it('refuses routing commands it cannot hand to entrypoint.sh', () => {
    const egress = { ...buildTransparentEgressSpec({ captureContainer: 'gw' }), routingCommands: ['ip link set lo down'] };
    expect(() => buildCaptureContainerArgs({ name: 'gw', image: 'img', persona, egress, network: 'n', rulesFile: writeRules(egress), allowHosts: [] }))
      .toThrow(/unsupported capture routing commands/);
  });

  it('entrypoint.sh capture honours NETD_RULES_FILE and NETD_TPROXY_*, and keeps LF line endings', () => {
    const raw = readFileSync(path.join(IMAGE_DIR, 'entrypoint.sh'), 'utf8');
    expect(raw.includes('\r')).toBe(false);
    expect(raw).toContain('rules="${NETD_RULES_FILE:-/run/netd/rules.nft}"');
    expect(raw).toContain('NETD_TPROXY_MARK');
    expect(raw).toContain('NETD_TPROXY_TABLE');
    expect(raw).toMatch(/capture\) shift; capture "\$@" ;;/);
  });
});
