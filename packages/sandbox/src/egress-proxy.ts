/**
 * Strict egress-allowlist forward proxy (HTTP forward + HTTPS `CONNECT`), productionized from the
 * Gate 1 spike (`spike/clean-room/egress-proxy.mjs`). Node built-ins only, so `dist/egress-proxy.js`
 * also runs standalone as the Docker sidecar (`node egress-proxy.mjs`, env-configured).
 *
 * A request is allowed ONLY when its host is an exact allowlist entry or matches an explicit
 * subdomain-suffix entry `*.example.com` (subdomains only, never the apex), on port 443/80.
 * Everything else gets `403 Forbidden` + `X-Egress-Blocked: EGRESS_BLOCKED`: IP literals (even when
 * listed, e.g. `169.254.169.254`), `localhost` names, non-allowlisted names, lookalikes, other ports,
 * and DNS rebinding (an allowlisted name resolving to a private / loopback / link-local / CGNAT /
 * multicast address). The proxy connects to the vetted address, never re-resolving.
 */
import { appendFileSync, mkdirSync } from 'node:fs';
import dns from 'node:dns';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import type { Duplex } from 'node:stream';
import { fileURLToPath } from 'node:url';

export const BLOCK_CODE = 'EGRESS_BLOCKED';
export const DEFAULT_ALLOW_PORTS: readonly number[] = [443, 80];
const HOP_BY_HOP = ['connection', 'keep-alive', 'proxy-authorization', 'proxy-authenticate', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade'];

export type EgressBlockReason =
  | 'bad-request'
  | 'ip-literal'
  | 'loopback-name'
  | 'port-not-allowed'
  | 'not-allowlisted'
  | `resolved-private:${string}`
  | `dns-failure:${string}`;

/** One proxy decision (one NDJSON log line). */
export interface EgressEvent {
  ts: string;
  method: string;
  host: string;
  port: number | null;
  allowed: boolean;
  /** `ALLOWLISTED:<entry>` or `EGRESS_BLOCKED:<EgressBlockReason>`. */
  reason: string;
}

export type EgressVerdict =
  | { allowed: true; reason: `ALLOWLISTED:${string}`; address?: string }
  | { allowed: false; reason: `${typeof BLOCK_CODE}:${EgressBlockReason}` };

export interface EgressSummary {
  allowedCount: number;
  blockedEgressCount: number;
  allowedHosts: string[];
  blockedHosts: string[];
}

export interface EgressProxyOptions {
  /** Exact hosts or `*.suffix` entries. Empty = deny everything. */
  allowHosts: readonly string[];
  /** NDJSON decision log; events are always kept in memory too. */
  logFile?: string | null;
  /** Listen port (default 0 = ephemeral). */
  port?: number;
  /** Listen address (default 127.0.0.1). */
  host?: string;
  allowPorts?: readonly number[];
  /** Permit allowlisted names resolving to private IPs. Tests only. */
  allowPrivateUpstream?: boolean;
  /** DNS override (tests). Default: `dns.promises.lookup`. */
  lookup?: (host: string) => Promise<string>;
}

export interface EgressProxy {
  readonly port: number;
  /** `http://127.0.0.1:<port>` — what `HTTP(S)_PROXY` should point at. */
  readonly url: string;
  readonly events: readonly EgressEvent[];
  summary(): EgressSummary;
  close(): Promise<void>;
}

/** Lowercases, strips IPv6 brackets and a trailing root dot. */
export function normalizeHost(host: string | null | undefined): string {
  return String(host ?? '').trim().toLowerCase().replace(/^\[(.*)\]$/, '$1').replace(/\.$/, '');
}

/** Blocked IPv4 ranges: 0/8, 10/8, 100.64/10 (CGNAT), 127/8, 169.254/16 (IMDS), 172.16/12, 192.0.0/24, 192.168/16, 198.18/15, 224/4, 240/4. */
function isPrivateIpv4(addr: string): boolean {
  const [a = 0, b = 0, c = 0] = addr.split('.').map(Number);
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

/** Expands an IPv6 literal (`::` compression, optional dotted-quad tail) into 8 16-bit groups, or null. */
function ipv6Groups(ip: string): readonly number[] | null {
  let s = ip.toLowerCase();
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (dotted?.[1]) {
    if (!net.isIPv4(dotted[1])) return null;
    const [a = 0, b = 0, c = 0, d = 0] = dotted[1].split('.').map(Number);
    const n = (((a << 8) | b) << 8 | c) << 8 | d;
    s = `${s.slice(0, -dotted[1].length)}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const parts = s.split('::');
  if (parts.length > 2) return null;
  const h = parts[0] ? parts[0].split(':') : [];
  const t = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - h.length - t.length;
  if (parts.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...h, ...Array<string>(parts.length === 2 ? missing : 0).fill('0'), ...t];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}

/** Classifies the fully expanded 8 hextets, extracting the embedded IPv4 of every transition encoding. */
function isPrivateIpv6Groups(g: readonly number[]): boolean {
  const zero = (from: number, to: number): boolean => g.slice(from, to).every((x) => x === 0);
  const ipv4Of = (hi: number, lo: number): boolean =>
    isPrivateIpv4(`${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`);
  if (zero(0, 6)) {
    // :: (unspecified), ::1 (loopback), and IPv4-compatible ::a.b.c.d — vet the embedded IPv4.
    if (g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
    return ipv4Of(g[6]!, g[7]!);
  }
  if (zero(0, 5) && g[5] === 0xffff) return ipv4Of(g[6]!, g[7]!); // IPv4-mapped ::ffff:0:0/96 (RFC 4291/6052)
  if (zero(0, 4) && g[4] === 0xffff && g[5] === 0) return ipv4Of(g[6]!, g[7]!); // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
  if (g[0] === 0x0064 && g[1] === 0xff9b) {
    // NAT64 well-known 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48 — embedded IPv4 in hextets 6..7.
    if (zero(2, 6) || (g[2] === 1 && zero(3, 6))) return ipv4Of(g[6]!, g[7]!);
    return false;
  }
  if (g[0] === 0x2002) return ipv4Of(g[1]!, g[2]!); // 6to4 2002::/16 — embedded IPv4 in hextets 1..2 (RFC 3056)
  if (g[0] === 0x2001 && g[1] === 0) return ipv4Of(g[6]! ^ 0xffff, g[7]! ^ 0xffff); // Teredo 2001:0000::/32 — obfuscated client IPv4 (RFC 4380)
  if (g[0] === 0x0100 && zero(1, 4)) return true; // discard-only 100::/64 (RFC 6666)
  if ((g[0]! & 0xfe00) === 0xfc00) return true; // ULA fc00::/7 (incl. AWS IPv6 IMDS fd00:ec2::254)
  if ((g[0]! & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((g[0]! & 0xffc0) === 0xfec0) return true; // site-local (deprecated) fec0::/10
  if ((g[0]! & 0xff00) === 0xff00) return true; // multicast ff00::/8
  return false;
}

/**
 * True unless the address is a vetted public unicast destination: loopback, unspecified, RFC1918, CGNAT,
 * link-local / cloud IMDS, IETF protocol / benchmarking / multicast / reserved, and every IPv6 form that
 * can embed or tunnel to IPv4 (mapped, translated, compatible, NAT64, 6to4, Teredo), ULA, discard-only.
 * IPv6 is compared on its fully expanded 8 groups, so compressed and uncompressed renderings classify
 * identically. Zone-scoped and unparseable input is never treated as a vetted public address.
 */
export function isPrivateAddress(ip: string): boolean {
  const addr = normalizeHost(ip);
  if (addr.includes('%')) return true; // zone ID (%eth0): link-local scope
  if (net.isIPv4(addr)) return isPrivateIpv4(addr);
  const g = ipv6Groups(addr);
  return g !== null ? isPrivateIpv6Groups(g) : true;
}

/** True when `host` is an exact entry or a strict subdomain of a `*.suffix` entry. */
export function matchesAllowEntry(host: string, entry: string): boolean {
  const h = normalizeHost(host);
  const e = normalizeHost(entry);
  if (e.startsWith('*.')) {
    const suffix = e.slice(1); // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return h === e;
}

/** Pure allowlist decision (no DNS). */
export function checkTarget(
  host: string,
  port: number,
  allowHosts: readonly string[],
  allowPorts: readonly number[] = DEFAULT_ALLOW_PORTS,
): EgressVerdict {
  const h = normalizeHost(host);
  if (!h) return { allowed: false, reason: `${BLOCK_CODE}:bad-request` };
  if (net.isIP(h)) return { allowed: false, reason: `${BLOCK_CODE}:ip-literal` };
  if (h === 'localhost' || h.endsWith('.localhost')) return { allowed: false, reason: `${BLOCK_CODE}:loopback-name` };
  if (!allowPorts.includes(Number(port))) return { allowed: false, reason: `${BLOCK_CODE}:port-not-allowed` };
  for (const raw of allowHosts) {
    if (matchesAllowEntry(h, raw)) return { allowed: true, reason: `ALLOWLISTED:${normalizeHost(raw)}` };
  }
  return { allowed: false, reason: `${BLOCK_CODE}:not-allowlisted` };
}

/** Splits a CONNECT authority (`host:443`, `[::1]:443`). */
export function splitAuthority(authority: string | undefined): { host: string; port: number } {
  const s = String(authority ?? '');
  const m = s.match(/^\[([^\]]+)\]:(\d+)$/) ?? s.match(/^([^:]+):(\d+)$/);
  return m?.[1] && m[2] ? { host: m[1], port: Number(m[2]) } : { host: '', port: 0 };
}

/** Parses an NDJSON egress log back into events (skips malformed lines). */
export function parseEgressLog(ndjson: string): EgressEvent[] {
  const out: EgressEvent[] = [];
  for (const line of ndjson.split(/\r?\n/)) {
    if (!line.trim().startsWith('{')) continue;
    try {
      const e = JSON.parse(line) as Partial<EgressEvent>;
      if (typeof e.host === 'string' && typeof e.allowed === 'boolean') {
        out.push({ ts: String(e.ts ?? ''), method: String(e.method ?? ''), host: e.host, port: e.port ?? null, allowed: e.allowed, reason: String(e.reason ?? '') });
      }
    } catch {
      /* skip */
    }
  }
  return out;
}

export function summarizeEgress(events: readonly EgressEvent[]): EgressSummary {
  const blocked = events.filter((r) => !r.allowed);
  return {
    allowedCount: events.length - blocked.length,
    blockedEgressCount: blocked.length,
    allowedHosts: [...new Set(events.filter((r) => r.allowed).map((r) => r.host))],
    blockedHosts: [...new Set(blocked.map((r) => `${r.host}:${r.port}`))],
  };
}

const errCode = (e: unknown): string => {
  const x = e as { code?: string; message?: string };
  return String(x?.code ?? x?.message ?? 'unknown');
};

export async function startEgressProxy(opts: EgressProxyOptions): Promise<EgressProxy> {
  const {
    allowHosts,
    logFile = null,
    port = 0,
    host = '127.0.0.1',
    allowPorts = DEFAULT_ALLOW_PORTS,
    allowPrivateUpstream = false,
    lookup = async (h: string) => (await dns.promises.lookup(h)).address,
  } = opts;
  if (logFile) mkdirSync(path.dirname(path.resolve(logFile)), { recursive: true });
  const events: EgressEvent[] = [];
  const sockets = new Set<Duplex>();

  const record = (method: string, targetHost: string, targetPort: number, verdict: EgressVerdict): void => {
    const ev: EgressEvent = {
      ts: new Date().toISOString(),
      method,
      host: normalizeHost(targetHost),
      port: Number(targetPort) || null,
      allowed: verdict.allowed,
      reason: verdict.reason,
    };
    events.push(ev);
    if (logFile) appendFileSync(logFile, JSON.stringify(ev) + '\n');
  };

  /** Allowlist → DNS → post-resolution private-address check (DNS-rebinding defence). */
  const decide = async (targetHost: string, targetPort: number): Promise<EgressVerdict> => {
    const verdict = checkTarget(targetHost, targetPort, allowHosts, allowPorts);
    if (!verdict.allowed) return verdict;
    let address: string;
    try {
      address = await lookup(normalizeHost(targetHost));
    } catch (e) {
      return { allowed: false, reason: `${BLOCK_CODE}:dns-failure:${errCode(e)}` };
    }
    if (!allowPrivateUpstream && isPrivateAddress(address)) {
      return { allowed: false, reason: `${BLOCK_CODE}:resolved-private:${address}` };
    }
    return { ...verdict, address };
  };

  const server = http.createServer((req, res) => {
    void (async () => {
      let url: URL | null = null;
      try {
        url = new URL(req.url ?? '');
      } catch {
        url = null;
      }
      if (!url || url.protocol !== 'http:') {
        record(req.method ?? '?', url?.hostname ?? '', Number(url?.port ?? 0), { allowed: false, reason: `${BLOCK_CODE}:bad-request` });
        res.writeHead(403, { 'content-type': 'text/plain', 'x-egress-blocked': BLOCK_CODE }).end(`${BLOCK_CODE}: absolute http:// URL required\n`);
        return;
      }
      const targetPort = Number(url.port || 80);
      const verdict = await decide(url.hostname, targetPort);
      record(req.method ?? '?', url.hostname, targetPort, verdict);
      if (!verdict.allowed) {
        res.writeHead(403, { 'content-type': 'text/plain', 'x-egress-blocked': BLOCK_CODE }).end(`${BLOCK_CODE}: ${verdict.reason}\n`);
        return;
      }
      const headers: http.OutgoingHttpHeaders = { ...req.headers, host: url.host };
      for (const h of HOP_BY_HOP) delete headers[h];
      const upstream = http.request(
        { host: verdict.address, port: targetPort, method: req.method, path: url.pathname + url.search, headers },
        (up) => {
          res.writeHead(up.statusCode ?? 502, up.headers);
          up.pipe(res);
        },
      );
      upstream.on('error', (e) => {
        if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' });
        res.end(`upstream error: ${errCode(e)}\n`);
      });
      req.pipe(upstream);
    })();
  });

  server.on('connect', (req: http.IncomingMessage, clientSocket: Duplex, head: Buffer) => {
    sockets.add(clientSocket);
    clientSocket.on('close', () => sockets.delete(clientSocket));
    clientSocket.on('error', () => {});
    void (async () => {
      const { host: targetHost, port: targetPort } = splitAuthority(req.url);
      const verdict: EgressVerdict = targetHost
        ? await decide(targetHost, targetPort)
        : { allowed: false, reason: `${BLOCK_CODE}:bad-request` };
      record('CONNECT', targetHost, targetPort, verdict);
      if (!verdict.allowed) {
        const body = `${BLOCK_CODE}: ${verdict.reason}\n`;
        clientSocket.end(
          `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nX-Egress-Blocked: ${BLOCK_CODE}\r\n` +
            `Content-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
        );
        return;
      }
      const upstream = net.connect(targetPort, verdict.address ?? normalizeHost(targetHost), () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head?.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      sockets.add(upstream);
      upstream.on('close', () => sockets.delete(upstream));
      upstream.on('error', () => clientSocket.destroy());
    })();
  });
  server.on('connection', (s: net.Socket) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const connectHost = host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host;
  return {
    port: actualPort,
    url: `http://${connectHost}:${actualPort}`,
    events,
    summary: () => summarizeEgress(events),
    close() {
      for (const s of sockets) s.destroy();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/** Standalone sidecar entrypoint (Docker): configured via EGRESS_ALLOW_HOSTS / EGRESS_LOG_FILE / EGRESS_PORT / EGRESS_LISTEN_HOST. */
async function main(): Promise<void> {
  const allowHosts = (process.env.EGRESS_ALLOW_HOSTS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const listenHost = process.env.EGRESS_LISTEN_HOST ?? '127.0.0.1';
  const proxy = await startEgressProxy({
    allowHosts,
    logFile: process.env.EGRESS_LOG_FILE || null,
    port: Number(process.env.EGRESS_PORT ?? 3128),
    host: listenHost,
  });
  console.log(`egress-proxy listening on ${listenHost}:${proxy.port} allow=[${allowHosts.join(', ')}]`);
  const stop = (): void => {
    void proxy.close().then(() => process.exit(0));
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) void main();
