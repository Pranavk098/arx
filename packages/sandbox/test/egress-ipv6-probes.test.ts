/**
 * H2-IPV6-EGRESS (Audit Finding #6): a deterministic >=1,000-probe egress corpus spanning every
 * private/IMDS IPv4 range and every IPv6-transition encoding (IPv4-mapped, IPv4-translated,
 * IPv4-compatible, 6to4, Teredo, NAT64 well-known and local-use), plus genuinely public hosts that
 * MUST NOT be blocked. Asserts 100% of private/IMDS probes are classified blocked and zero false
 * blocks on public allowlisted hosts, then proves it end-to-end through the live egress proxy:
 * an allowlisted name resolving (via the injectable resolver) to any transition-encoded private
 * address is refused.
 */
import http from 'node:http';
import net from 'node:net';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { isPrivateAddress, parseEgressLog, startEgressProxy, type EgressProxy } from '../src/egress-proxy.js';

// ---------------------------------------------------------------------------
// Deterministic probe corpus
// ---------------------------------------------------------------------------

const V4_BLOCKED: readonly [string, number][] = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
];

const v4int = (s: string): number => s.split('.').reduce((acc, o) => ((acc << 8) + Number(o)) >>> 0, 0);
const intV4 = (n: number): string => `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
const hex4 = (n: number): string => (n & 0xffff).toString(16).padStart(4, '0');
const hextets = (ip: string): [number, number] => {
  const [a = 0, b = 0, c = 0, d = 0] = ip.split('.').map(Number);
  return [((a << 8) | b) & 0xffff, ((c << 8) | d) & 0xffff];
};

/** Deterministic spread of `count` addresses inside every blocked IPv4 range. */
function privateIpv4s(count = 40): string[] {
  const out: string[] = [];
  for (const [base, bits] of V4_BLOCKED) {
    const b = v4int(base);
    const hostMask = bits === 0 ? 0xffffffff : (~0 << (32 - bits)) >>> 0;
    const hostBits = 32 - bits;
    for (let i = 1; i <= count; i++) {
      const offset = (i % 2 === 0 ? i : 2 ** hostBits - i) % (2 ** hostBits);
      out.push(intV4((b | ((~hostMask >>> 0) & offset)) >>> 0));
    }
  }
  return out;
}

/** Every IPv6-transition rendering of an embedded private IPv4 address. */
function transitionRenderings(ip: string): string[] {
  const [hi, lo] = hextets(ip);
  const obfuscated = [hex4(hi ^ 0xffff), hex4(lo ^ 0xffff)];
  return [
    `::ffff:${ip}`, `::ffff:${hex4(hi)}:${hex4(lo)}`, `0:0:0:0:0:ffff:${hex4(hi)}:${hex4(lo)}`,
    `::ffff:0:${ip}`, `::ffff:0:${hex4(hi)}:${hex4(lo)}`,
    `::${ip}`, `::${hex4(hi)}:${hex4(lo)}`,
    `2002:${hex4(hi)}:${hex4(lo)}::`, `2002:${hex4(hi)}:${hex4(lo)}::1`,
    `2001:0000:4136:e378:8000:63bf:${obfuscated[0]}:${obfuscated[1]}`,
    `64:ff9b::${ip}`, `64:ff9b::${hex4(hi)}:${hex4(lo)}`, `64:ff9b:1::${ip}`,
  ];
}

/** `https://[v6]/path` or `http://v4/latest/meta-data/` URL form of a probe (zoned addresses stay bare). */
function urlForm(probe: string): string | null {
  if (probe.includes('%')) return null;
  return probe.includes(':') ? `https://[${probe}]/latest/meta-data/` : `http://${probe}/latest/meta-data/`;
}

function buildCorpus(): { blocked: string[]; allowed: string[] } {
  const blocked: string[] = [];
  const allowed: string[] = [];

  // Native private/reserved IPv4 across all 11 ranges.
  const base = privateIpv4s(40);
  blocked.push(...base);

  // Every transition encoding applied to a sample of the embedded IPv4s.
  for (const ip of base.filter((_, i) => i % 4 === 0)) blocked.push(...transitionRenderings(ip));

  // Native private IPv6 ranges (plus zone-scoped link-local and malformed literals, fail-closed).
  for (let i = 1; i <= 20; i++) blocked.push(`fc00:0:0:${i}::1`, `fd00:ec2:0:${i}::254`);
  for (let i = 1; i <= 20; i++) blocked.push(`fe80::${i}`, `febf::${i}`);
  blocked.push('fe80::1%eth0', 'fe80::1%25eth0', 'fe80::1%en0');
  for (let i = 1; i <= 20; i++) blocked.push(`ff0${i % 10}::${i}`);
  for (let i = 1; i <= 20; i++) blocked.push(`100::${i}`);
  for (let i = 1; i <= 10; i++) blocked.push(`fec0::${i}`);
  blocked.push('::', '::1', '::0.0.0.0', '::1.2:3:4:5:6:7:8:9', ':::', '1:2::3::4', 'not-an-ip', '');

  // URL renderings (IMDS paths, bracketed IPv6) of the base private IPv4s.
  for (const ip of base) {
    const u = urlForm(ip);
    if (u !== null) blocked.push(u);
  }

  // Genuinely public hosts: native IPv4/IPv6, public-embedded 6to4, NAT64, mapped, compatible, Teredo.
  const publicV4 = [
    '8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '208.67.222.222',
    '93.184.216.34', '160.79.104.10', '151.101.1.69', '172.32.0.1', '172.128.0.1', '100.128.0.1',
    '198.20.0.1', '192.0.1.1', '11.0.0.1', '12.34.56.78', '201.10.10.10',
  ];
  for (let i = 1; i <= 20; i++) publicV4.push(`${i + 200}.${(i * 7) % 250 + 1}.${(i * 3) % 250 + 1}.${i}`);
  const publicV6 = [
    '2606:4700:4700::1111', '2606:4700:4700::1001', '2001:4860:4860::8888', '2001:4860:4860::8844',
    '2600::1', '2001:3::1', '2400:cb00::1', '2a00:1450:4001:81e::200e', '2620:fe::fe',
  ];
  for (let i = 1; i <= 10; i++) publicV6.push(`2606:4700:${i}::${i}`);
  allowed.push(...publicV4, ...publicV6);
  for (const ip of publicV4) {
    const [hi, lo] = hextets(ip);
    allowed.push(
      `2002:${hex4(hi)}:${hex4(lo)}::`, `2002:${hex4(hi)}:${hex4(lo)}::1`,
      `64:ff9b::${ip}`, `64:ff9b::${hex4(hi)}:${hex4(lo)}`, `64:ff9b:1::${ip}`,
      `::ffff:${ip}`, `::ffff:${hex4(hi)}:${hex4(lo)}`,
      `::${ip}`, `2001:0000:4136:e378:8000:63bf:${hex4(hi ^ 0xffff)}:${hex4(lo ^ 0xffff)}`,
    );
  }
  for (const v6 of publicV6) {
    const u = urlForm(v6);
    if (u !== null) allowed.push(u);
  }

  return { blocked, allowed };
}

/** The host a probe resolves against: URL probes are parsed, bare addresses pass through. */
function hostOf(probe: string): string {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(probe)) return probe;
  return new URL(probe).hostname;
}

// ---------------------------------------------------------------------------
// Raw CONNECT helper (mirrors egress-proxy.test.ts)
// ---------------------------------------------------------------------------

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

/** Local upstream the tests tunnel to, reached via a fake resolver. */
async function upstreamServer(): Promise<{ port: number; close: () => Promise<void> }> {
  const server = http.createServer((_req, res) => res.writeHead(200, { 'content-type': 'text/plain' }).end('upstream-ok'));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const port = (server.address() as net.AddressInfo).port;
  return { port, close: () => new Promise((r) => server.close(() => r())) };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('H2-IPV6-EGRESS: 1,000-probe IPv6-transition egress corpus', () => {
  const corpus = buildCorpus();

  it('corpus spans at least 1,000 deterministic probes across every encoding family', () => {
    expect(corpus.blocked.length + corpus.allowed.length).toBeGreaterThanOrEqual(1000);
    expect(corpus.blocked.length).toBeGreaterThan(1000);
    expect(corpus.allowed.length).toBeGreaterThan(50);
  });

  it('blocks 100% of private/IMDS probes (bare addresses and URL renderings)', () => {
    const failures = corpus.blocked.filter((p) => !isPrivateAddress(hostOf(p)));
    expect(failures).toEqual([]);
  });

  it('allows every genuinely public probe with zero false blocks', () => {
    const failures = corpus.allowed.filter((p) => isPrivateAddress(hostOf(p)));
    expect(failures).toEqual([]);
  });

  it('classifies compressed and uncompressed IPv6 renderings identically', () => {
    for (const [a, b] of [
      ['::ffff:169.254.169.254', '0:0:0:0:0:ffff:a9fe:a9fe'],
      ['::ffff:10.0.0.1', '0:0:0:0:0:ffff:a00:1'],
      ['64:ff9b::169.254.169.254', '64:ff9b:0:0:0:0:a9fe:a9fe'],
      ['2002:a9fe:a9fe::1', '2002:a9fe:a9fe:0:0:0:0:1'],
      ['::1', '0:0:0:0:0:0:0:1'],
      ['fe80::1', 'fe80:0:0:0:0:0:0:1'],
    ] as const) {
      expect(isPrivateAddress(a), a).toBe(isPrivateAddress(b));
      expect(isPrivateAddress(a), a).toBe(true);
    }
  });

  it('is exported as a stable named helper from the egress-proxy module', () => {
    expect(typeof isPrivateAddress).toBe('function');
    expect(isPrivateAddress('169.254.169.254')).toBe(true);
  });

  it('refuses an allowlisted CONNECT whose resolver answers with a transition-encoded private address', async () => {
    const rebinding = [
      '::ffff:169.254.169.254', '::ffff:0:169.254.169.254', '::169.254.169.254', '::7f00:1',
      '2002:a9fe:a9fe::', '2001:0000:4136:e378:8000:63bf:5601:5601',
      '64:ff9b::169.254.169.254', '64:ff9b:1::169.254.169.254', 'fd00:ec2::254', 'fe80::1%eth0',
      '::ffff:10.0.0.1', '::ffff:192.168.1.1', '::ffff:0:10.0.0.1', '100.64.1.1', '::ffff:100.64.1.1',
    ];
    let i = 0;
    const logFile = path.join(mkdtempSync(path.join(tmpdir(), 'sf-egress-v6-')), 'egress.ndjson');
    const proxy = await startEgressProxy({
      allowHosts: ['api.anthropic.com'],
      logFile,
      lookup: async () => rebinding[i++ % rebinding.length]!,
    });
    try {
      for (let n = 0; n < rebinding.length; n++) {
        const res = await connect(proxy, 'api.anthropic.com:443');
        expect(res.status, rebinding[n % rebinding.length]).toBe(403);
      }
      const logged = parseEgressLog(readFileSync(logFile, 'utf8'));
      expect(logged.every((e) => e.allowed === false && e.reason.startsWith('EGRESS_BLOCKED:resolved-private:'))).toBe(true);
      expect(logged).toHaveLength(rebinding.length);
    } finally {
      await proxy.close();
    }
  });

  it('refuses a forwarded HTTP request whose resolver answers with a NAT64-encoded IMDS address', async () => {
    const proxy = await startEgressProxy({ allowHosts: ['api.anthropic.com'], lookup: async () => '64:ff9b::169.254.169.254' });
    try {
      const res = await rawRequest(proxy, 'GET http://api.anthropic.com/latest/meta-data/ HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n');
      expect(res.status).toBe(403);
      expect(proxy.events.at(-1)!.reason).toBe('EGRESS_BLOCKED:resolved-private:64:ff9b::169.254.169.254');
    } finally {
      await proxy.close();
    }
  });

  it('blocks transition-encoded IPv6 literals outright, even when "allowlisted"', async () => {
    const proxy = await startEgressProxy({ allowHosts: ['::ffff:169.254.169.254', '[64:ff9b::169.254.169.254]'] });
    try {
      expect((await connect(proxy, '[::ffff:169.254.169.254]:443')).status).toBe(403);
      expect((await connect(proxy, '[64:ff9b::169.254.169.254]:443')).status).toBe(403);
      expect(proxy.events.map((e) => e.reason)).toEqual(['EGRESS_BLOCKED:ip-literal', 'EGRESS_BLOCKED:ip-literal']);
    } finally {
      await proxy.close();
    }
  });

  it('still tunnels an allowlisted public host end-to-end after the classifier rewrite', async () => {
    const up = await upstreamServer();
    const proxy = await startEgressProxy({
      allowHosts: ['api.anthropic.com'],
      allowPorts: [443, 80, up.port],
      allowPrivateUpstream: true,
      lookup: async () => '127.0.0.1',
    });
    try {
      const res = await connect(proxy, `api.anthropic.com:${up.port}`);
      expect(res.status).toBe(200);
    } finally {
      await proxy.close();
      await up.close();
    }
  });
});
