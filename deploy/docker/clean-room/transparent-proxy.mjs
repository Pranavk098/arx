// Transparent L4 egress gateway: TCP (TLS SNI / HTTP Host peek, zero TLS interception) + UDP DNS.
//
// Runs inside the gateway network namespace as the unprivileged `netd` user, after nftables has
// redirected the workload's TCP to EGRESS_TRANSPARENT_PORT and its DNS to EGRESS_DNS_PORT. Every
// connection is decided on the destination NAME it announces (TLS ClientHello SNI or HTTP/1.x Host):
// anything unparseable, ambiguous or not on the allowlist is destroyed immediately and logged as one
// NDJSON line `{ ts, method, host, port, allowed, reason }`. Allowed names are re-resolved here, every
// resolved address is vetted (no private / loopback / link-local / metadata / CGNAT / ULA / mapped
// private), and the buffered bytes are replayed verbatim to the vetted public address.
//
// Node built-ins only. Exports pure helpers for unit tests; runs as a service when executed directly
// (`node transparent-proxy.mjs`) or fed on stdin (`node --input-type=module - < transparent-proxy.mjs`).
import dgram from 'node:dgram';
import dns from 'node:dns';
import { appendFileSync, mkdirSync, readFileSync, realpathSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PEEK_LIMIT_BYTES = 16 * 1024;
export const PEEK_TIMEOUT_MS = 5_000;
export const MAX_DNS_NAME = 253;
const BLOCK = 'EGRESS_BLOCKED';
const DEFAULT_ALLOW_PORTS = [443, 80];

/** Lowercases, strips IPv6 brackets and one trailing root dot. */
export function normalizeHost(host) {
  return String(host ?? '').trim().toLowerCase().replace(/^\[(.*)\]$/, '$1').replace(/\.$/, '');
}

const ipv4ToInt = (ip) => ip.split('.').reduce((acc, o) => ((acc << 8) + Number(o)) >>> 0, 0);

/** Blocked IPv4 ranges `[base, prefixBits]`. */
const V4_BLOCKED = [
  ['0.0.0.0', 8], // "this" network / unspecified
  ['10.0.0.0', 8], // RFC 1918
  ['100.64.0.0', 10], // CGNAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local / cloud IMDS
  ['172.16.0.0', 12], // RFC 1918
  ['192.0.0.0', 24], // IETF protocol assignments (incl. 192.0.0.170/171 NAT64 discovery)
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.88.99.0', 24], // 6to4 relay anycast
  ['192.168.0.0', 16], // RFC 1918
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved + broadcast
].map(([base, bits]) => [ipv4ToInt(base), bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0]);

function isBlockedIpv4(ip) {
  const n = ipv4ToInt(ip);
  return V4_BLOCKED.some(([base, mask]) => ((n & mask) >>> 0) === ((base & mask) >>> 0));
}

/** Expands an IPv6 literal (compressed, uncompressed or with a trailing dotted quad) to 8 16-bit groups, or null. */
export function ipv6Groups(ip) {
  let s = ip.toLowerCase();
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (dotted) {
    if (!net.isIPv4(dotted[1])) return null;
    const n = ipv4ToInt(dotted[1]);
    s = `${s.slice(0, -dotted[1].length)}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const parts = s.split('::');
  if (parts.length > 2) return null;
  const h = parts[0] ? parts[0].split(':') : [];
  const t = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - h.length - t.length;
  if (parts.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...h, ...new Array(parts.length === 2 ? missing : 0).fill('0'), ...t];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}

function isBlockedIpv6(ip) {
  if (ip.includes('%')) return true; // zone-scoped: always link-local
  const g = ipv6Groups(ip);
  if (!g) return true;
  const [a, b] = g;
  const zero = (from, to) => g.slice(from, to).every((x) => x === 0);
  if (zero(0, 6)) return true; // ::, ::1 and IPv4-compatible ::0.0.0.0/96 (any rendering)
  if (zero(0, 5) && g[5] === 0xffff) return true; // IPv4-mapped ::ffff:0:0/96
  if (zero(0, 4) && g[4] === 0xffff && g[5] === 0) return true; // IPv4-translated ::ffff:0:0:0/96
  if (a === 0x0064 && b === 0xff9b) return true; // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
  if (a === 0x0100 && zero(1, 4)) return true; // discard-only 100::/64
  if (a === 0x2002) return true; // 6to4 2002::/16
  if (a === 0x2001 && b === 0x0000) return true; // Teredo 2001:0000::/32
  if (a === 0x2001 && b === 0x0002 && g[2] === 0) return true; // benchmarking 2001:2::/48
  if (a === 0x2001 && b === 0x0db8) return true; // documentation 2001:db8::/32
  if ((a & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
  if ((a & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((a & 0xffc0) === 0xfec0) return true; // site-local (deprecated) fec0::/10
  if ((a & 0xff00) === 0xff00) return true; // multicast ff00::/8
  return false;
}

/**
 * True for any address that is not a vetted public unicast destination: loopback, unspecified, RFC1918, CGNAT,
 * link-local / IMDS, IETF / benchmarking / documentation / reserved / multicast, and every IPv6 form that can
 * embed or tunnel to IPv4 (mapped, translated, compatible, NAT64, 6to4, Teredo), ULA, discard. IPv6 is compared on
 * its fully expanded 8 groups, so compressed and uncompressed renderings classify identically.
 */
export function isPrivateAddress(ip) {
  const addr = normalizeHost(ip);
  if (net.isIPv4(addr)) return isBlockedIpv4(addr);
  if (net.isIPv6(addr.split('%')[0])) return isBlockedIpv6(addr);
  return true; // not an IP at all: never treat as a vetted public address
}

/** Strict DNS host name: LDH labels, 1..63 each, total <= 253, not an IP literal, no NUL. */
export function isValidHostName(host) {
  if (typeof host !== 'string' || host.length === 0 || host.length > MAX_DNS_NAME) return false;
  if (host.includes('\0') || net.isIP(host) || net.isIP(host.replace(/^\[(.*)\]$/, '$1'))) return false;
  return host.split('.').every((l) => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(l));
}

/** The matching allowlist entry (exact, or strict subdomain of `*.suffix`), or null. */
export function matchAllowEntry(host, allowHosts) {
  const h = normalizeHost(host);
  if (!isValidHostName(h) || h === 'localhost' || h.endsWith('.localhost')) return null;
  for (const raw of allowHosts) {
    const e = normalizeHost(raw);
    if (e.startsWith('*.')) {
      const suffix = e.slice(1);
      if (h.endsWith(suffix) && h.length > suffix.length) return e;
    } else if (e && h === e) return e;
  }
  return null;
}

export function isHostAllowed(host, allowHosts) {
  return matchAllowEntry(host, allowHosts) !== null;
}

const invalid = (reason) => ({ status: 'invalid', reason });
const INCOMPLETE = Object.freeze({ status: 'incomplete' });

/** TLS Encrypted Client Hello extension (draft-ietf-tls-esni). */
export const TLS_EXT_ECH = 0xfe0d;

/**
 * Bounds-checked TLS ClientHello SNI extraction. Returns `{ status: 'ok', host }`, `{ status: 'incomplete' }`
 * (need more bytes) or `{ status: 'invalid', reason }`. The ClientHello must fit one record and fill it exactly.
 *
 * A ClientHello carrying ECH (0xfe0d) is refused (`tls_ech_rejected`, with the outer SNI as `host` for the log):
 * the outer SNI would be an allowlisted cover name while the real destination rides encrypted in the inner hello.
 * Residual limits (no TLS interception): the SNI is not bound to the HTTP Host inside the tunnel, so domain fronting
 * through a CDN that serves an allowlisted name stays possible; on plaintext HTTP only the first request head of a
 * keep-alive connection is inspected, so later requests may name another Host served by the same vetted address.
 */
export function extractTlsSni(buf) {
  if (!Buffer.isBuffer(buf)) return invalid('not-a-buffer');
  if (buf.length < 1) return INCOMPLETE;
  if (buf[0] !== 0x16) return invalid('not-tls-handshake');
  if (buf.length < 5) return INCOMPLETE;
  if (buf[1] !== 0x03 || buf[2] > 0x04) return invalid('bad-record-version');
  const recLen = buf.readUInt16BE(3);
  if (recLen < 4 || recLen > PEEK_LIMIT_BYTES) return invalid('bad-record-length');
  if (buf.length < 5 + recLen) return INCOMPLETE;
  if (buf.length > 5 + recLen) return invalid('trailing-bytes');
  const hs = buf.subarray(5, 5 + recLen);
  if (hs[0] !== 0x01) return invalid('not-client-hello');
  const hsLen = (hs[1] << 16) | (hs[2] << 8) | hs[3];
  if (hsLen + 4 !== hs.length) return invalid('handshake-length-mismatch');
  let o = 4;
  const need = (n) => o + n <= hs.length;
  if (!need(2 + 32 + 1)) return invalid('truncated-hello');
  o += 2 + 32;
  const sidLen = hs[o];
  o += 1;
  if (sidLen > 32 || !need(sidLen)) return invalid('bad-session-id');
  o += sidLen;
  if (!need(2)) return invalid('truncated-hello');
  const csLen = hs.readUInt16BE(o);
  o += 2;
  if (csLen < 2 || csLen % 2 !== 0 || !need(csLen)) return invalid('bad-cipher-suites');
  o += csLen;
  if (!need(1)) return invalid('truncated-hello');
  const cmLen = hs[o];
  o += 1;
  if (cmLen < 1 || !need(cmLen)) return invalid('bad-compression');
  o += cmLen;
  if (o === hs.length) return invalid('no-extensions');
  if (!need(2)) return invalid('truncated-hello');
  const extTotal = hs.readUInt16BE(o);
  o += 2;
  if (o + extTotal !== hs.length) return invalid('extensions-length-mismatch');
  let host = null;
  let ech = false;
  const seen = new Set();
  while (o < hs.length) {
    if (!need(4)) return invalid('truncated-extension');
    const type = hs.readUInt16BE(o);
    const len = hs.readUInt16BE(o + 2);
    o += 4;
    if (!need(len)) return invalid('truncated-extension');
    if (seen.has(type)) return invalid('duplicate-extension');
    seen.add(type);
    if (type === TLS_EXT_ECH) ech = true;
    if (type === 0x0000) {
      const ext = hs.subarray(o, o + len);
      if (ext.length < 2 || ext.readUInt16BE(0) + 2 !== ext.length) return invalid('bad-sni-list');
      let p = 2;
      while (p < ext.length) {
        if (p + 3 > ext.length) return invalid('truncated-sni');
        const nameType = ext[p];
        const nameLen = ext.readUInt16BE(p + 1);
        p += 3;
        if (p + nameLen > ext.length) return invalid('truncated-sni');
        if (nameType !== 0x00) return invalid('unsupported-sni-type');
        if (host !== null) return invalid('duplicate-sni');
        const raw = ext.subarray(p, p + nameLen);
        if (raw.includes(0)) return invalid('sni-nul-byte');
        const name = raw.toString('latin1');
        if (net.isIP(name)) return invalid('ip-literal');
        if (!isValidHostName(name.replace(/\.$/, ''))) return invalid('bad-sni-name');
        host = normalizeHost(name);
        p += nameLen;
      }
    }
    o += len;
  }
  if (ech) return { status: 'invalid', reason: 'tls_ech_rejected', host: host ?? '' };
  return host === null ? invalid('no-sni') : { status: 'ok', host };
}

const HTTP_METHOD_RE = /^(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH|TRACE)$/;
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

function parseAuthority(value) {
  const m = value.match(/^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?$/) ?? value.match(/^([^:[\]@/?#\s]+)(?::(\d{1,5}))?$/);
  if (!m?.[1]) return null;
  const port = m[2] === undefined ? 80 : Number(m[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host: m[1], port, bracketed: value.startsWith('[') };
}

/**
 * Strict HTTP/1.x request-head parser. Returns `{ status: 'ok', host, port, method }`, `{ status: 'incomplete' }` or
 * `{ status: 'invalid', reason }`. Exactly one `Host` header; an absolute-form target must name the same authority.
 */
export function extractHttpHost(buf) {
  if (!Buffer.isBuffer(buf)) return invalid('not-a-buffer');
  const end = buf.indexOf('\r\n\r\n');
  if (end === -1) return buf.length >= PEEK_LIMIT_BYTES ? invalid('head-too-large') : INCOMPLETE;
  const head = buf.subarray(0, end).toString('latin1');
  if (head.includes('\0')) return invalid('nul-byte');
  // A bare LF or a stray CR is a line ending to some upstream parsers: refuse it so no second Host can hide.
  if (/(^|[^\r])\n|\r(?!\n)/.test(head)) return invalid('bare-lf');
  const lines = head.split('\r\n');
  if (lines.some((l) => /[\x00-\x08\x0a-\x1f\x7f]/.test(l))) return invalid('ctl-in-header');
  const reqLine = lines[0].match(/^([A-Z]+) (\S+) HTTP\/1\.[01]$/);
  if (!reqLine || !HTTP_METHOD_RE.test(reqLine[1])) return invalid('bad-request-line');
  const [, method, target] = reqLine;
  const hosts = [];
  for (const line of lines.slice(1)) {
    if (/^[ \t]/.test(line)) return invalid('obsolete-line-folding');
    const i = line.indexOf(':');
    if (i <= 0) return invalid('bad-header');
    const name = line.slice(0, i);
    if (!HEADER_NAME_RE.test(name)) return invalid('bad-header');
    if (name.toLowerCase() === 'host') hosts.push(line.slice(i + 1).trim());
  }
  if (hosts.length === 0) return invalid('missing-host');
  if (hosts.length > 1) return invalid('multiple-host-headers');
  const auth = parseAuthority(hosts[0]);
  if (!auth) return invalid('bad-host-header');
  if (auth.bracketed || net.isIP(auth.host)) return invalid('ip-literal');
  if (!isValidHostName(auth.host.replace(/\.$/, ''))) return invalid('bad-host-header');
  if (!target.startsWith('/') && target !== '*') {
    const abs = target.match(/^http:\/\/([^/?#]+)(?:[/?#].*)?$/i);
    if (!abs?.[1]) return invalid('bad-request-target');
    const t = parseAuthority(abs[1]);
    if (!t || normalizeHost(t.host) !== normalizeHost(auth.host) || t.port !== auth.port) return invalid('host-target-mismatch');
  }
  return { status: 'ok', host: normalizeHost(auth.host), port: auth.port, method };
}

/** Reads a (possibly compressed) DNS name at `off`. Returns `{ name, next }` or null (bounds / loop guard). */
function readDnsName(buf, off) {
  const labels = [];
  let total = 0;
  let next = -1;
  let jumps = 0;
  let o = off;
  for (;;) {
    if (o >= buf.length) return null;
    const len = buf[o];
    if ((len & 0xc0) === 0xc0) {
      if (o + 1 >= buf.length) return null;
      const ptr = ((len & 0x3f) << 8) | buf[o + 1];
      if (next === -1) next = o + 2;
      if (++jumps > 32 || ptr >= o) return null; // only strictly-backward pointers: no loops
      o = ptr;
      continue;
    }
    if ((len & 0xc0) !== 0) return null;
    if (len === 0) {
      if (next === -1) next = o + 1;
      break;
    }
    if (o + 1 + len > buf.length) return null;
    total += len + 1;
    if (total > MAX_DNS_NAME + 1) return null;
    labels.push(buf.subarray(o + 1, o + 1 + len).toString('latin1'));
    o += 1 + len;
  }
  return { name: labels.join('.'), next };
}

/** RFC 1035 single-question parser. Returns `{ id, flags, name, qtype, qclass, questionEnd }` or null. */
export function parseDnsQuestion(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12 || buf.length > 4096) return null;
  const flags = buf.readUInt16BE(2);
  if (flags & 0x8000) return null; // a response, not a query
  if (buf.readUInt16BE(4) !== 1) return null;
  const q = readDnsName(buf, 12);
  if (!q || q.next + 4 > buf.length) return null;
  if (q.name.includes('\0')) return null;
  return { id: buf.readUInt16BE(0), flags, name: normalizeHost(q.name), qtype: buf.readUInt16BE(q.next), qclass: buf.readUInt16BE(q.next + 2), questionEnd: q.next + 4 };
}

/** Header + question echo with the given RCODE and no answers. */
export function buildDnsErrorResponse(query, q, rcode) {
  const out = Buffer.alloc(q.questionEnd);
  query.copy(out, 0, 0, q.questionEnd);
  out.writeUInt16BE(0x8000 | (q.flags & 0x7900) | 0x0080 | (rcode & 0xf), 2);
  out.writeUInt16BE(1, 4);
  out.writeUInt16BE(0, 6);
  out.writeUInt16BE(0, 8);
  out.writeUInt16BE(0, 10);
  return out;
}

/** Extracts A/AAAA addresses from a DNS response's answer section. Returns null when malformed. */
export function dnsAnswerAddresses(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  let o = 12;
  for (let i = 0; i < qd; i++) {
    const n = readDnsName(buf, o);
    if (!n || n.next + 4 > buf.length) return null;
    o = n.next + 4;
  }
  const out = [];
  for (let i = 0; i < an; i++) {
    const n = readDnsName(buf, o);
    if (!n || n.next + 10 > buf.length) return null;
    const type = buf.readUInt16BE(n.next);
    const rdlen = buf.readUInt16BE(n.next + 8);
    const rd = n.next + 10;
    if (rd + rdlen > buf.length) return null;
    if (type === 1) {
      if (rdlen !== 4) return null;
      out.push([...buf.subarray(rd, rd + 4)].join('.'));
    } else if (type === 28) {
      if (rdlen !== 16) return null;
      const parts = [];
      for (let k = 0; k < 16; k += 2) parts.push(buf.readUInt16BE(rd + k).toString(16));
      out.push(parts.join(':'));
    }
    o = rd + rdlen;
  }
  return out;
}

/** DNS QTYPEs the gateway forwards: A, CNAME, AAAA, HTTPS. Everything else (TXT, ANY, MX, SRV, NULL, ...) is REFUSED. */
export const DNS_ALLOWED_QTYPES = Object.freeze([1, 5, 28, 65]);

export function isDnsQtypeAllowed(qtype) {
  return DNS_ALLOWED_QTYPES.includes(qtype);
}

/**
 * Per-client token bucket for the DNS listener. The client map is bounded (`maxClients`, oldest evicted first) so a
 * spray of source addresses cannot grow memory. `take(key)` returns `{ allowed, log, suppressed }`: a client's
 * rejections are logged at most once per `logIntervalMs`, and the logged one carries how many were suppressed since.
 */
export function createDnsRateLimiter(opts = {}) {
  const capacity = opts.capacity ?? 50;
  const refillPerSec = opts.refillPerSec ?? 20;
  const maxClients = opts.maxClients ?? 1024;
  const logIntervalMs = opts.logIntervalMs ?? 5_000;
  const now = opts.now ?? Date.now;
  const clients = new Map();
  return {
    get size() {
      return clients.size;
    },
    take(key) {
      const t = now();
      let b = clients.get(key);
      if (b) clients.delete(key);
      else {
        if (clients.size >= maxClients) clients.delete(clients.keys().next().value);
        b = { tokens: capacity, at: t, lastLog: -Infinity, suppressed: 0 };
      }
      clients.set(key, b); // re-insert: Map order doubles as least-recently-seen eviction order
      b.tokens = Math.min(capacity, b.tokens + ((t - b.at) / 1000) * refillPerSec);
      b.at = t;
      if (b.tokens >= 1) {
        b.tokens -= 1;
        return { allowed: true, log: false, suppressed: 0 };
      }
      if (t - b.lastLog >= logIntervalMs) {
        const suppressed = b.suppressed;
        b.lastLog = t;
        b.suppressed = 0;
        return { allowed: false, log: true, suppressed };
      }
      b.suppressed += 1;
      return { allowed: false, log: false, suppressed: 0 };
    },
  };
}

/**
 * Original destination port of a redirected TCP flow from `/proc/net/nf_conntrack` text: the entry whose original
 * tuple starts at `srcAddress:srcPort` and whose reply tuple comes from the capture listener port. This is the same
 * conntrack tuple the kernel returns for `getsockopt(SO_ORIGINAL_DST)`, which Node does not expose. Null if absent.
 */
export function parseConntrackOriginalDstPort(text, { srcAddress, srcPort, listenPort }) {
  const src = normalizeHost(String(srcAddress ?? '')).replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, '$1');
  for (const line of String(text ?? '').split('\n')) {
    if (!/\btcp\b/.test(line)) continue;
    const srcs = [...line.matchAll(/\bsrc=(\S+)/g)].map((m) => m[1]);
    const sports = [...line.matchAll(/\bsport=(\d+)/g)].map((m) => Number(m[1]));
    const dports = [...line.matchAll(/\bdport=(\d+)/g)].map((m) => Number(m[1]));
    if (srcs.length < 2 || sports.length < 2 || dports.length < 1) continue;
    if (normalizeHost(srcs[0]) === src && sports[0] === srcPort && sports[1] === listenPort) return dports[0];
  }
  return null;
}

/**
 * Conntrack lookup for a redirected socket. Only an extra fallback: the gateway runs as uid 10002 with zero
 * capabilities and `/proc/net/nf_conntrack` is normally root-only, so this usually returns null.
 */
export function readConntrackOriginalDstPort(socket) {
  if (process.platform !== 'linux') return null;
  try {
    return parseConntrackOriginalDstPort(readFileSync('/proc/net/nf_conntrack', 'utf8'), {
      srcAddress: socket.remoteAddress,
      srcPort: socket.remotePort,
      listenPort: socket.localPort,
    });
  } catch {
    return null;
  }
}

const STANDARD_DST_PORTS = new Set(DEFAULT_ALLOW_PORTS);
const validPort = (p) => (Number.isInteger(p) && p > 0 && p <= 65535 ? p : null);

/**
 * Parses `EGRESS_PORT_MAP` (`listenPort:originalPort,...`, e.g. `15443:443,15080:80`): the nftables redirect sends
 * each original destination port to its own dedicated listener. Throws on malformed input (fail closed at startup).
 */
export function parsePortMap(text) {
  const out = [];
  for (const raw of String(text ?? '').split(',').map((x) => x.trim()).filter(Boolean)) {
    const m = /^(\d{1,5}):(\d{1,5})$/.exec(raw);
    const port = m ? validPort(Number(m[1])) : null;
    const originalPort = m ? validPort(Number(m[2])) : null;
    if (port === null || originalPort === null) throw new Error(`invalid EGRESS_PORT_MAP entry: ${raw}`);
    out.push({ port, originalPort });
  }
  return out;
}

/**
 * Original destination port of an accepted TCP flow, without any capability. Returns
 * `{ port, source, nonStandardDstPort }` (`port` null when unknown), checked in order:
 *   1. `tproxy_local_port`: the socket's local port is none of our listener ports. TPROXY delivers the flow with its
 *      original destination intact, so `socket.localPort` IS the original destination port.
 *   2. `nft_port_map`: the flow arrived on a dedicated listener that nftables redirects exactly one original port to
 *      (`portMap`: listen port -> original port), so the listener port proves the original port.
 *   3. catch-all listener: when a port map is active, nftables only sends the remaining (non-standard) ports here, so
 *      `nonStandardDstPort` is true; the exact port comes from `nf_conntrack` when readable, else `listener_fallback`.
 */
export function resolveOriginalDstPort(socket, { catchAllPort, portMap = new Map(), readConntrack = readConntrackOriginalDstPort } = {}) {
  const lp = validPort(socket?.localPort);
  if (lp !== null && lp !== catchAllPort && !portMap.has(lp)) {
    return { port: lp, source: 'tproxy_local_port', nonStandardDstPort: !STANDARD_DST_PORTS.has(lp) };
  }
  if (lp !== null && portMap.has(lp)) {
    const port = portMap.get(lp);
    return { port, source: 'nft_port_map', nonStandardDstPort: !STANDARD_DST_PORTS.has(port) };
  }
  const mapped = portMap.size > 0;
  let ct = null;
  try {
    ct = validPort(readConntrack(socket));
  } catch {
    /* forensic only */
  }
  if (ct !== null) return { port: ct, source: 'nf_conntrack', nonStandardDstPort: mapped || !STANDARD_DST_PORTS.has(ct) };
  return { port: null, source: 'listener_fallback', nonStandardDstPort: mapped ? true : null };
}

function readResolvConfNameserver() {
  try {
    const m = readFileSync('/etc/resolv.conf', 'utf8').match(/^\s*nameserver\s+(\S+)/m);
    return m?.[1] ?? null;
  } catch {
    return null;
  }
}

/**
 * Starts the TCP + UDP DNS capture listeners. Resolves to `{ tcpPort, dnsPort, portMapPorts, events, close() }`
 * (`portMapPorts`: original port -> bound port of its dedicated listener).
 *
 * opts: allowHosts, host ('127.0.0.1'), tcpPort (0), dnsPort (0), logFile (null), allowPorts ([443, 80]),
 *       lookup (host => Promise<{address,family}[]>, default dns.promises.lookup all:true),
 *       upstreamDns ({ host, port }), peekTimeoutMs (5000), onEvent,
 *       portMap ([{ port, originalPort }]: extra TCP listeners nftables redirects one original port to; port 0 = ephemeral),
 *       readConntrack (socket => number | null, default: /proc/net/nf_conntrack when readable),
 *       dnsRateLimit (createDnsRateLimiter options),
 *       allowPrivateUpstream / upstreamPortOverride (tests only).
 *
 * TCP events also carry `originalDstPort`, `originalDstPortSource` (`tproxy_local_port` | `nft_port_map` |
 * `nf_conntrack` | `listener_fallback`, see {@link resolveOriginalDstPort}) and `nonStandardDstPort`. With
 * `listener_fallback` the port is the one the gateway forwards to (443 for TLS, the Host header port for HTTP).
 * The port is recorded for forensics; the forwarding decision itself is unchanged.
 */
export async function createTransparentCaptureServer(opts = {}) {
  const allowHosts = [...(opts.allowHosts ?? [])];
  const allowPorts = opts.allowPorts ?? DEFAULT_ALLOW_PORTS;
  const listenHost = opts.host ?? '127.0.0.1';
  const peekTimeoutMs = opts.peekTimeoutMs ?? PEEK_TIMEOUT_MS;
  const lookup = opts.lookup ?? ((h) => dns.promises.lookup(h, { all: true, verbatim: true }));
  const events = [];
  const sockets = new Set();
  if (opts.logFile) mkdirSync(path.dirname(opts.logFile), { recursive: true });

  const readConntrack = opts.readConntrack ?? readConntrackOriginalDstPort;
  const portMapSpec = opts.portMap ?? [];
  const portMap = new Map(); // bound listen port -> original destination port (filled once listening)
  const dnsLimiter = createDnsRateLimiter(opts.dnsRateLimit);

  const record = (method, host, port, allowed, reason, extra) => {
    const e = { ts: new Date().toISOString(), method, host: String(host ?? ''), port: port ?? null, allowed, reason, ...extra };
    events.push(e);
    if (opts.logFile) {
      try {
        appendFileSync(opts.logFile, `${JSON.stringify(e)}\n`);
      } catch {
        /* logging must never open the gate */
      }
    }
    opts.onEvent?.(e);
  };

  /** Resolves and vets every address; returns the first vetted address or a block reason. */
  const vet = async (host) => {
    let addrs;
    try {
      addrs = await lookup(host);
    } catch (err) {
      return { reason: `dns-failure:${err?.code ?? 'error'}` };
    }
    const list = (Array.isArray(addrs) ? addrs : [addrs]).map((a) => (typeof a === 'string' ? a : a?.address)).filter(Boolean);
    if (list.length === 0) return { reason: 'dns-failure:empty' };
    if (!opts.allowPrivateUpstream) {
      const bad = list.find((a) => isPrivateAddress(a));
      if (bad) return { reason: `resolved-private:${bad}` };
    }
    return { address: list[0] };
  };

  let catchAllPort = null;
  const tcp = net.createServer({ pauseOnConnect: false }, (client) => {
    sockets.add(client);
    client.on('close', () => sockets.delete(client));
    client.on('error', () => {});
    let odst = { port: null, source: 'listener_fallback', nonStandardDstPort: null };
    try {
      odst = resolveOriginalDstPort(client, { catchAllPort, portMap, readConntrack });
    } catch {
      /* forensic only: never affects the decision */
    }
    const tcpRecord = (method, host, port, allowed, reason) =>
      record(method, host, port, allowed, reason, {
        originalDstPort: odst.port ?? port ?? null,
        originalDstPortSource: odst.source,
        nonStandardDstPort: odst.nonStandardDstPort,
      });
    let buf = Buffer.alloc(0);
    let decided = false;
    const block = (method, host, port, reason) => {
      decided = true;
      clearTimeout(timer);
      tcpRecord(method, host, port, false, `${BLOCK}:${reason}`);
      client.destroy();
    };
    const timer = setTimeout(() => {
      if (!decided) block('TCP', '', null, 'peek-timeout');
    }, peekTimeoutMs);

    const onData = (chunk) => {
      if (decided) return;
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > PEEK_LIMIT_BYTES) return block('TCP', '', null, 'peek-overflow');
      const tls = buf[0] === 0x16;
      const r = tls ? extractTlsSni(buf) : /^[A-Z]/.test(String.fromCharCode(buf[0])) ? extractHttpHost(buf) : invalid('unrecognized-protocol');
      if (r.status === 'incomplete') {
        if (buf.length >= PEEK_LIMIT_BYTES) block(tls ? 'TLS' : 'HTTP', '', null, 'peek-overflow');
        return;
      }
      const method = tls ? 'TLS' : (r.method ?? 'HTTP');
      if (r.status === 'invalid' && r.reason === 'tls_ech_rejected') return block('TLS', r.host, 443, 'tls_ech_rejected');
      if (r.status === 'invalid') return block(tls ? 'TLS' : 'TCP', '', null, `bad-request:${r.reason}`);
      const port = tls ? 443 : r.port;
      decided = true;
      clearTimeout(timer);
      client.pause();
      client.off('data', onData);
      void forward(method, r.host, port);
    };

    const forward = async (method, host, port) => {
      const blocked = (reason) => {
        tcpRecord(method, host, port, false, `${BLOCK}:${reason}`);
        client.destroy();
      };
      if (!allowPorts.includes(port)) return blocked('port-not-allowed');
      const entry = matchAllowEntry(host, allowHosts);
      if (!entry) return blocked('not-allowlisted');
      const v = await vet(host);
      if (!v.address) return blocked(v.reason);
      if (client.destroyed) return;
      const upstream = net.connect({ host: v.address, port: opts.upstreamPortOverride ?? port });
      sockets.add(upstream);
      upstream.on('close', () => sockets.delete(upstream));
      let connected = false;
      const connectTimer = setTimeout(() => upstream.destroy(Object.assign(new Error('connect timeout'), { code: 'ETIMEDOUT' })), peekTimeoutMs);
      upstream.once('connect', () => {
        connected = true;
        clearTimeout(connectTimer);
        tcpRecord(method, host, port, true, `ALLOWLISTED:${entry}`);
        upstream.write(buf);
        client.pipe(upstream);
        upstream.pipe(client);
        client.resume();
      });
      upstream.on('error', (err) => {
        clearTimeout(connectTimer);
        if (!connected) tcpRecord(method, host, port, false, `${BLOCK}:upstream-error:${err?.code ?? err?.message ?? 'error'}`);
        client.destroy();
      });
      client.on('close', () => upstream.destroy());
      upstream.on('close', () => client.destroy());
    };
    client.on('data', onData);
  });

  const udp = dgram.createSocket(net.isIPv6(listenHost) ? 'udp6' : 'udp4');
  const upstreamDns = opts.upstreamDns ?? { host: readResolvConfNameserver() ?? '127.0.0.11', port: 53 };
  udp.on('message', (msg, rinfo) => {
    const reply = (b) => udp.send(b, rinfo.port, rinfo.address, () => {});
    // Rate limit before any parsing, logging or upstream socket: a query flood (valid or garbage) cannot exhaust
    // UDP sockets or the log disk. Over budget: REFUSED when parseable, else silently dropped; logs are sampled.
    const rl = dnsLimiter.take(rinfo.address);
    if (!rl.allowed) {
      const rq = parseDnsQuestion(msg);
      if (rl.log) record('DNS', rq?.name ?? '', 53, false, `${BLOCK}:dns_rate_limited`, { client: rinfo.address, suppressed: rl.suppressed });
      if (rq) reply(buildDnsErrorResponse(msg, rq, 5));
      return;
    }
    const q = parseDnsQuestion(msg);
    if (!q) {
      record('DNS', '', 53, false, `${BLOCK}:bad-request:dns-parse`);
      return;
    }
    if (!isDnsQtypeAllowed(q.qtype)) {
      record('DNS', q.name, 53, false, `${BLOCK}:dns_qtype_denied`, { qtype: q.qtype });
      reply(buildDnsErrorResponse(msg, q, 5));
      return;
    }
    const entry = matchAllowEntry(q.name, allowHosts);
    if (!entry) {
      record('DNS', q.name, 53, false, `${BLOCK}:not-allowlisted`);
      reply(buildDnsErrorResponse(msg, q, 3));
      return;
    }
    const fwd = dgram.createSocket(net.isIPv6(upstreamDns.host) ? 'udp6' : 'udp4');
    const done = () => {
      clearTimeout(t);
      try {
        fwd.close();
      } catch {
        /* already closed */
      }
    };
    const t = setTimeout(() => {
      done();
      record('DNS', q.name, 53, false, `${BLOCK}:dns-failure:timeout`);
      reply(buildDnsErrorResponse(msg, q, 2));
    }, peekTimeoutMs);
    fwd.on('error', () => {
      done();
      record('DNS', q.name, 53, false, `${BLOCK}:dns-failure:upstream`);
      reply(buildDnsErrorResponse(msg, q, 2));
    });
    fwd.on('message', (resp) => {
      if (resp.length < 12 || resp.readUInt16BE(0) !== q.id) return; // ignore spoofed / stray replies
      done();
      const addrs = dnsAnswerAddresses(resp);
      if (addrs === null) {
        record('DNS', q.name, 53, false, `${BLOCK}:dns-failure:malformed-answer`);
        reply(buildDnsErrorResponse(msg, q, 2));
        return;
      }
      const bad = opts.allowPrivateUpstream ? undefined : addrs.find((a) => isPrivateAddress(a));
      if (bad) {
        record('DNS', q.name, 53, false, `${BLOCK}:resolved-private:${bad}`);
        reply(buildDnsErrorResponse(msg, q, 3));
        return;
      }
      record('DNS', q.name, 53, true, `ALLOWLISTED:${entry}`);
      reply(resp);
    });
    fwd.send(msg, upstreamDns.port, upstreamDns.host);
  });

  await new Promise((resolve, reject) => {
    tcp.once('error', reject);
    tcp.listen(opts.tcpPort ?? 0, listenHost, () => resolve());
  });
  catchAllPort = tcp.address().port;
  // Dedicated listeners share the same connection handler; only the accepting port differs.
  const extraListeners = [];
  const portMapPorts = {};
  try {
    for (const { port, originalPort } of portMapSpec) {
      const l = net.createServer({ pauseOnConnect: false }, (c) => tcp.emit('connection', c));
      await new Promise((resolve, reject) => {
        l.once('error', reject);
        l.listen(port, listenHost, () => resolve());
      });
      extraListeners.push(l);
      portMap.set(l.address().port, originalPort);
      portMapPorts[originalPort] = l.address().port;
    }
  } catch (err) {
    for (const l of extraListeners) l.close();
    tcp.close();
    throw err;
  }
  await new Promise((resolve, reject) => {
    udp.once('error', reject);
    udp.bind(opts.dnsPort ?? 0, listenHost, () => resolve());
  });

  return {
    tcpPort: catchAllPort,
    dnsPort: udp.address().port,
    portMapPorts,
    events,
    close: () =>
      new Promise((resolve) => {
        for (const s of sockets) s.destroy();
        for (const l of extraListeners) l.close();
        udp.close();
        tcp.close(() => resolve());
      }),
  };
}

function isMain() {
  // Fed on stdin (`node --input-type=module -`): the module has no file URL of its own.
  if (/\/\[eval\d*\]$/.test(import.meta.url)) return true;
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  const env = process.env;
  const allowHosts = (env.EGRESS_ALLOW_HOSTS ?? '').split(',').map((h) => h.trim()).filter(Boolean);
  const dnsUp = env.EGRESS_UPSTREAM_DNS;
  let portMap;
  try {
    portMap = parsePortMap(env.EGRESS_PORT_MAP);
  } catch (err) {
    process.stderr.write(`netd: failed to start: ${err?.message ?? err}\n`);
    process.exit(70);
  }
  createTransparentCaptureServer({
    allowHosts,
    host: env.EGRESS_LISTEN_HOST ?? '127.0.0.1',
    tcpPort: Number(env.EGRESS_TRANSPARENT_PORT ?? 15001),
    portMap,
    dnsPort: Number(env.EGRESS_DNS_PORT ?? 15053),
    logFile: env.EGRESS_LOG_FILE ?? '/run/netd/egress.ndjson',
    ...(dnsUp ? { upstreamDns: { host: dnsUp, port: 53 } } : {}),
  }).then(
    (s) => process.stderr.write(`netd: listening tcp ${s.tcpPort} ${JSON.stringify(s.portMapPorts)} dns ${s.dnsPort} (${allowHosts.length} allowed names)\n`),
    (err) => {
      process.stderr.write(`netd: failed to start: ${err?.message ?? err}\n`);
      process.exit(70);
    },
  );
}
