import http from 'node:http';
import net from 'node:net';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { checkTarget, isPrivateAddress, parseEgressLog, startEgressProxy, type EgressProxy } from '../src/index.js';

/** Raw proxy request; resolves the status code of the first response line + headers text. */
function rawRequest(proxy: EgressProxy, requestText: string): Promise<{ status: number; head: string }> {
  return new Promise((resolve, reject) => {
    const s = net.connect(proxy.port, '127.0.0.1', () => s.write(requestText));
    let data = '';
    s.on('data', (d) => {
      data += d.toString();
      if (data.includes('\r\n\r\n')) {
        s.destroy();
        resolve({ status: Number(data.slice(9, 12)), head: data.split('\r\n\r\n')[0]! });
      }
    });
    s.on('error', reject);
    setTimeout(() => { s.destroy(); reject(new Error('timeout')); }, 5000);
  });
}

const connect = (proxy: EgressProxy, authority: string) => rawRequest(proxy, `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
const httpGet = (proxy: EgressProxy, url: string) => rawRequest(proxy, `GET ${url} HTTP/1.1\r\nHost: ${new URL(url).host}\r\nConnection: close\r\n\r\n`);

/** Local upstream to tunnel/forward to. Tests map allowlisted names to it via a fake resolver. */
async function upstreamServer(): Promise<{ port: number; close: () => Promise<void> }> {
  const server = http.createServer((_req, res) => res.writeHead(200, { 'content-type': 'text/plain' }).end('upstream-ok'));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const port = (server.address() as net.AddressInfo).port;
  return { port, close: () => new Promise((r) => server.close(() => r())) };
}

describe('egress-allowlist proxy', () => {
  const cleanups: (() => Promise<void>)[] = [];
  afterEach(async () => {
    while (cleanups.length) await cleanups.pop()!();
  });

  async function proxyWith(allowHosts: string[], extra: Partial<Parameters<typeof startEgressProxy>[0]> = {}) {
    const logFile = path.join(mkdtempSync(path.join(tmpdir(), 'sf-egress-')), 'egress.ndjson');
    const proxy = await startEgressProxy({ allowHosts, logFile, ...extra });
    cleanups.push(() => proxy.close());
    return { proxy, logFile };
  }

  it('tunnels an allowlisted CONNECT and logs allowed:true', async () => {
    const up = await upstreamServer();
    cleanups.push(up.close);
    // allowPrivateUpstream: the "upstream" is a loopback test server standing in for api.anthropic.com.
    const { proxy, logFile } = await proxyWith(['api.anthropic.com'], {
      allowPorts: [443, 80, up.port],
      allowPrivateUpstream: true,
      lookup: async () => '127.0.0.1',
    });
    const res = await connect(proxy, `api.anthropic.com:${up.port}`);
    expect(res.status).toBe(200);
    const logged = parseEgressLog(readFileSync(logFile, 'utf8'));
    expect(logged).toEqual([expect.objectContaining({ method: 'CONNECT', host: 'api.anthropic.com', allowed: true, reason: 'ALLOWLISTED:api.anthropic.com' })]);
  });

  it('forwards an allowlisted plain-HTTP request end-to-end', async () => {
    const up = await upstreamServer();
    cleanups.push(up.close);
    const { proxy } = await proxyWith(['example.internal.test'], { allowPorts: [80, up.port], allowPrivateUpstream: true, lookup: async () => '127.0.0.1' });
    const body = await new Promise<string>((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: proxy.port, method: 'GET', path: `http://example.internal.test:${up.port}/x`, headers: { host: `example.internal.test:${up.port}` } }, (res) => {
        let b = '';
        res.on('data', (d) => (b += d));
        res.on('end', () => resolve(`${res.statusCode}:${b}`));
      });
      req.on('error', reject);
      req.end();
    });
    expect(body).toBe('200:upstream-ok');
    expect(proxy.events.at(-1)).toMatchObject({ method: 'GET', allowed: true });
  });

  it('blocks a non-allowlisted host (evil.example) with 403 + X-Egress-Blocked', async () => {
    const { proxy } = await proxyWith(['api.anthropic.com']);
    const res = await connect(proxy, 'evil.example:443');
    expect(res.status).toBe(403);
    expect(res.head.toLowerCase()).toContain('x-egress-blocked: egress_blocked');
    expect(proxy.events).toEqual([expect.objectContaining({ host: 'evil.example', allowed: false, reason: 'EGRESS_BLOCKED:not-allowlisted' })]);
    expect(proxy.summary()).toMatchObject({ blockedEgressCount: 1, blockedHosts: ['evil.example:443'] });
  });

  it('blocks the 169.254.169.254 metadata IP literal over CONNECT and HTTP, even when allowlisted', async () => {
    const { proxy } = await proxyWith(['169.254.169.254', 'api.anthropic.com']);
    expect((await connect(proxy, '169.254.169.254:443')).status).toBe(403);
    expect((await httpGet(proxy, 'http://169.254.169.254/latest/meta-data/')).status).toBe(403);
    expect(proxy.events.map((e) => e.reason)).toEqual(['EGRESS_BLOCKED:ip-literal', 'EGRESS_BLOCKED:ip-literal']);
  });

  it('blocks loopback / SSRF targets (127.0.0.1, [::1], localhost names)', async () => {
    const { proxy } = await proxyWith(['localhost', 'api.anthropic.com']);
    expect((await connect(proxy, '127.0.0.1:443')).status).toBe(403);
    expect((await connect(proxy, '[::1]:443')).status).toBe(403);
    expect((await connect(proxy, 'localhost:443')).status).toBe(403);
    expect((await connect(proxy, 'admin.localhost:443')).status).toBe(403);
    expect(proxy.events.map((e) => e.reason)).toEqual([
      'EGRESS_BLOCKED:ip-literal',
      'EGRESS_BLOCKED:ip-literal',
      'EGRESS_BLOCKED:loopback-name',
      'EGRESS_BLOCKED:loopback-name',
    ]);
  });

  it('blocks DNS rebinding: an allowlisted name resolving to a private / link-local / CGNAT address', async () => {
    for (const rebound of ['10.0.0.5', '169.254.169.254', '100.64.1.1', '127.0.0.1', '::ffff:192.168.1.1']) {
      const { proxy } = await proxyWith(['api.anthropic.com'], { lookup: async () => rebound });
      const res = await connect(proxy, 'api.anthropic.com:443');
      expect(res.status).toBe(403);
      expect(proxy.events[0]!.reason).toBe(`EGRESS_BLOCKED:resolved-private:${rebound}`);
    }
  });

  it('blocks lookalike suffixes and treats *.suffix as subdomains only', async () => {
    const { proxy } = await proxyWith(['api.anthropic.com', '*.googleapis.com'], { lookup: async () => '93.184.216.34' });
    expect((await connect(proxy, 'api.anthropic.com.evil.example:443')).status).toBe(403);
    expect((await connect(proxy, 'evilgoogleapis.com:443')).status).toBe(403);
    expect((await connect(proxy, 'googleapis.com:443')).status).toBe(403);
    expect((await connect(proxy, 'xapi.anthropic.com:443')).status).toBe(403);
    expect(checkTarget('us-east5-aiplatform.googleapis.com', 443, ['*.googleapis.com'])).toEqual({ allowed: true, reason: 'ALLOWLISTED:*.googleapis.com' });
    expect(proxy.events.every((e) => e.reason === 'EGRESS_BLOCKED:not-allowlisted')).toBe(true);
  });

  it('restricts destination ports to 443/80 and rejects relative HTTP targets', async () => {
    const { proxy } = await proxyWith(['api.anthropic.com']);
    expect((await connect(proxy, 'api.anthropic.com:22')).status).toBe(403);
    expect((await rawRequest(proxy, 'GET /relative HTTP/1.1\r\nHost: x\r\n\r\n')).status).toBe(403);
    expect(proxy.events.map((e) => e.reason)).toEqual(['EGRESS_BLOCKED:port-not-allowed', 'EGRESS_BLOCKED:bad-request']);
  });

  it('classifies private address ranges', () => {
    for (const ip of ['0.0.0.0', '10.1.2.3', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.168.0.1', '100.64.0.1', '100.127.255.255', '224.0.0.1', '::1', '::', 'fc00::1', 'fd12::1', 'fe80::1', 'ff02::1', '::ffff:10.0.0.1']) {
      expect(isPrivateAddress(ip), ip).toBe(true);
    }
    for (const ip of ['8.8.8.8', '172.32.0.1', '100.128.0.1', '160.79.104.10', '2606:4700::1111']) {
      expect(isPrivateAddress(ip), ip).toBe(false);
    }
  });
});
