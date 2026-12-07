#!/usr/bin/env node
// Gate 1 strict egress-allowlist forward proxy (HTTP + HTTPS CONNECT). Zero dependencies: Node 24 built-ins only.
//
// Allows a request ONLY when the target host is an exact allowlist entry, or matches an explicit
// subdomain-suffix entry written as "*.example.com" (subdomains only, never the apex). Everything else,
// including IP literals (169.254.169.254, 127.0.0.1, [::1]), localhost names, non-allowlisted domains, and
// allowlisted names whose DNS answer is a private/loopback/link-local address (DNS rebinding), gets
// 403 Forbidden + "EGRESS_BLOCKED". Every decision is appended to an NDJSON log:
//   { ts, method, host, port, allowed, reason }
//
// Module:  const proxy = await startEgressProxy({ allowHosts, logFile, port });  ...  await proxy.close();
// CLI:     node egress-proxy.mjs --allow api.anthropic.com,*.googleapis.com --log egress.ndjson --port 3128 [--host 0.0.0.0]
import { appendFileSync, mkdirSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

export const BLOCK_CODE = 'EGRESS_BLOCKED';
const DEFAULT_PORTS = [443, 80];
const HOP_BY_HOP = ['connection', 'keep-alive', 'proxy-authorization', 'proxy-authenticate', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade'];

/** Lowercases, strips IPv6 brackets and a trailing root dot. */
export function normalizeHost(host) {
  return String(host ?? '').trim().toLowerCase().replace(/^\[(.*)\]$/, '$1').replace(/\.$/, '');
}

/** True for loopback, private, link-local (incl. cloud metadata 169.254.169.254), CGNAT, multicast, unspecified. */
export function isPrivateAddress(ip) {
  const addr = normalizeHost(ip);
  if (net.isIPv4(addr)) {
    const [a, b] = addr.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  if (net.isIPv6(addr)) {
    const mapped = addr.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateAddress(mapped[1]);
    return addr === '::' || addr === '::1' || /^f[cd]/.test(addr) || /^fe[89ab]/.test(addr) || /^ff/.test(addr);
  }
  return false;
}

/** Pure allowlist decision (no DNS). Returns { allowed, reason }. */
export function checkTarget(host, port, allowHosts, allowPorts = DEFAULT_PORTS) {
  const h = normalizeHost(host);
  if (!h) return { allowed: false, reason: `${BLOCK_CODE}:bad-request` };
  if (net.isIP(h)) return { allowed: false, reason: `${BLOCK_CODE}:ip-literal` };
  if (h === 'localhost' || h.endsWith('.localhost')) return { allowed: false, reason: `${BLOCK_CODE}:loopback-name` };
  if (!allowPorts.includes(Number(port))) return { allowed: false, reason: `${BLOCK_CODE}:port-not-allowed` };
  for (const raw of allowHosts) {
    const entry = normalizeHost(raw);
    if (entry.startsWith('*.') ? h.endsWith(entry.slice(1)) && h.length > entry.length - 1 : h === entry) {
      return { allowed: true, reason: `ALLOWLISTED:${entry}` };
    }
  }
  return { allowed: false, reason: `${BLOCK_CODE}:not-allowlisted` };
}

/** Splits a CONNECT authority ("host:443", "[::1]:443"). */
function splitAuthority(authority) {
  const m = String(authority ?? '').match(/^\[([^\]]+)\]:(\d+)$/) ?? String(authority ?? '').match(/^([^:]+):(\d+)$/);
  return m ? { host: m[1], port: Number(m[2]) } : { host: '', port: 0 };
}

/**
 * Starts the proxy. Options:
 *   allowHosts          string[]  exact hosts or "*.suffix" entries (required, may be empty = block everything)
 *   logFile             string    NDJSON decision log (optional; records are always kept in memory too)
 *   port, host          listen address (default 0 = ephemeral, 127.0.0.1)
 *   allowPorts          number[]  destination ports (default [443, 80])
 *   allowPrivateUpstream boolean  permit allowlisted names resolving to private IPs (tests only; default false)
 *   lookup              (host) => Promise<string>  DNS override (tests); default dns.promises.lookup
 */
export async function startEgressProxy({
  allowHosts = [], logFile = null, port = 0, host = '127.0.0.1', allowPorts = DEFAULT_PORTS,
  allowPrivateUpstream = false, lookup = async (h) => (await dns.promises.lookup(h)).address,
} = {}) {
  if (logFile) mkdirSync(path.dirname(path.resolve(logFile)), { recursive: true });
  const records = [];
  const sockets = new Set();

  const record = (method, targetHost, targetPort, allowed, reason) => {
    const rec = { ts: new Date().toISOString(), method, host: normalizeHost(targetHost), port: Number(targetPort) || null, allowed, reason };
    records.push(rec);
    if (logFile) appendFileSync(logFile, JSON.stringify(rec) + '\n');
    return rec;
  };

  /** Allowlist check + DNS resolution + post-resolution private-address check. */
  const decide = async (targetHost, targetPort) => {
    const verdict = checkTarget(targetHost, targetPort, allowHosts, allowPorts);
    if (!verdict.allowed) return verdict;
    let address;
    try { address = await lookup(normalizeHost(targetHost)); } catch (e) { return { allowed: false, reason: `${BLOCK_CODE}:dns-failure:${e.code ?? e.message}` }; }
    if (!allowPrivateUpstream && isPrivateAddress(address)) return { allowed: false, reason: `${BLOCK_CODE}:resolved-private:${address}` };
    return { ...verdict, address };
  };

  const server = http.createServer(async (req, res) => {
    // Plain HTTP forward proxying requires absolute-form request targets ("GET http://host/path").
    let url;
    try { url = new URL(req.url); } catch { url = null; }
    if (!url || url.protocol !== 'http:') {
      record(req.method, url?.hostname ?? '', url?.port ?? 0, false, `${BLOCK_CODE}:bad-request`);
      res.writeHead(403, { 'content-type': 'text/plain', 'x-egress-blocked': BLOCK_CODE }).end(`${BLOCK_CODE}: absolute http:// URL required\n`);
      return;
    }
    const targetPort = Number(url.port || 80);
    const verdict = await decide(url.hostname, targetPort);
    record(req.method, url.hostname, targetPort, verdict.allowed, verdict.reason);
    if (!verdict.allowed) {
      res.writeHead(403, { 'content-type': 'text/plain', 'x-egress-blocked': BLOCK_CODE }).end(`${BLOCK_CODE}: ${verdict.reason}\n`);
      return;
    }
    const headers = { ...req.headers, host: url.host };
    for (const h of HOP_BY_HOP) delete headers[h];
    const upstream = http.request({ host: verdict.address, port: targetPort, method: req.method, path: url.pathname + url.search, headers }, (up) => {
      res.writeHead(up.statusCode ?? 502, up.headers);
      up.pipe(res);
    });
    upstream.on('error', (e) => { if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' }); res.end(`upstream error: ${e.code ?? e.message}\n`); });
    req.pipe(upstream);
  });

  server.on('connect', async (req, clientSocket, head) => {
    sockets.add(clientSocket);
    clientSocket.on('close', () => sockets.delete(clientSocket));
    clientSocket.on('error', () => {});
    const { host: targetHost, port: targetPort } = splitAuthority(req.url);
    const verdict = targetHost ? await decide(targetHost, targetPort) : { allowed: false, reason: `${BLOCK_CODE}:bad-request` };
    record('CONNECT', targetHost, targetPort, verdict.allowed, verdict.reason);
    if (!verdict.allowed) {
      const body = `${BLOCK_CODE}: ${verdict.reason}\n`;
      clientSocket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nX-Egress-Blocked: ${BLOCK_CODE}\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`);
      return;
    }
    const upstream = net.connect(targetPort, verdict.address, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head?.length) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    sockets.add(upstream);
    upstream.on('close', () => sockets.delete(upstream));
    upstream.on('error', () => clientSocket.destroy());
  });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });

  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
  const actualPort = server.address().port;
  return {
    server, port: actualPort, url: `http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${actualPort}`, records,
    summary() {
      const blocked = records.filter((r) => !r.allowed);
      return {
        allowedCount: records.length - blocked.length, blockedEgressCount: blocked.length,
        allowedHosts: [...new Set(records.filter((r) => r.allowed).map((r) => r.host))],
        blockedHosts: [...new Set(blocked.map((r) => `${r.host}:${r.port}`))],
      };
    },
    close() {
      for (const s of sockets) s.destroy();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

// ---------- CLI ----------
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({
    options: {
      allow: { type: 'string', default: process.env.EGRESS_ALLOW_HOSTS ?? '' },
      log: { type: 'string', default: process.env.EGRESS_LOG_FILE ?? '' },
      port: { type: 'string', default: process.env.EGRESS_PORT ?? '3128' },
      host: { type: 'string', default: process.env.EGRESS_LISTEN_HOST ?? '127.0.0.1' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (values.help) {
    console.log('Usage: node egress-proxy.mjs --allow <host,*.suffix,...> [--log egress.ndjson] [--port 3128] [--host 127.0.0.1]\n'
      + 'Env fallbacks: EGRESS_ALLOW_HOSTS, EGRESS_LOG_FILE, EGRESS_PORT, EGRESS_LISTEN_HOST');
  } else {
    const allowHosts = values.allow.split(',').map((s) => s.trim()).filter(Boolean);
    const proxy = await startEgressProxy({ allowHosts, logFile: values.log || null, port: Number(values.port), host: values.host });
    console.log(`egress-proxy listening on ${values.host}:${proxy.port} allow=[${allowHosts.join(', ')}]${values.log ? ` log=${values.log}` : ''}`);
    const stop = () => proxy.close().then(() => process.exit(0));
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  }
}
