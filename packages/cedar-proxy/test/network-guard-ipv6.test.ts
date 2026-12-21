/**
 * H2-IPV6-EGRESS (Audit Finding #6): a deterministic >=1,000-probe SSRF corpus for the network guard,
 * spanning every private/IMDS IPv4 range and every IPv6-transition encoding (IPv4-mapped, translated,
 * compatible, 6to4, Teredo, NAT64 well-known and local-use), plus genuinely public allowlisted hosts
 * that MUST NOT be flagged. Asserts 100% of private/IMDS probes produce an SSRF violation and zero
 * false violations on public allowlisted hosts, then proves the new post-DNS-resolution gate
 * (`checkDomainAndSsrfResolved`) closes DNS rebinding to IMDS addresses, including transition-encoded
 * renderings like `::ffff:0:169.254.169.254`.
 */
import { describe, expect, it } from 'vitest';
import { checkDomainAndSsrf, checkDomainAndSsrfResolved, isPrivateAddress } from '../src/network-guard.js';

// ---------------------------------------------------------------------------
// Deterministic probe corpus (same family coverage as the sandbox egress corpus)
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

function privateIpv4s(count = 40): string[] {
  const out: string[] = [];
  for (const [base, bits] of V4_BLOCKED) {
    const b = v4int(base);
    const hostMask = (~0 << (32 - bits)) >>> 0;
    const hostBits = 32 - bits;
    for (let i = 1; i <= count; i++) {
      const offset = (i % 2 === 0 ? i : 2 ** hostBits - i) % (2 ** hostBits);
      out.push(intV4((b | ((~hostMask >>> 0) & offset)) >>> 0));
    }
  }
  return out;
}

function transitionRenderings(ip: string): string[] {
  const [hi, lo] = hextets(ip);
  return [
    `::ffff:${ip}`, `::ffff:${hex4(hi)}:${hex4(lo)}`, `0:0:0:0:0:ffff:${hex4(hi)}:${hex4(lo)}`,
    `::ffff:0:${ip}`, `::ffff:0:${hex4(hi)}:${hex4(lo)}`,
    `::${ip}`, `::${hex4(hi)}:${hex4(lo)}`,
    `2002:${hex4(hi)}:${hex4(lo)}::`, `2002:${hex4(hi)}:${hex4(lo)}::1`,
    `2001:0000:4136:e378:8000:63bf:${hex4(hi ^ 0xffff)}:${hex4(lo ^ 0xffff)}`,
    `64:ff9b::${ip}`, `64:ff9b::${hex4(hi)}:${hex4(lo)}`, `64:ff9b:1::${ip}`,
  ];
}

/** `https://[v6]/path` or `https://v4/path` URL form of a probe (zoned addresses stay bare). */
function urlForm(probe: string): string | null {
  if (probe.includes('%')) return null;
  return probe.includes(':') ? `https://[${probe}]/fetch` : `https://${probe}/fetch`;
}

/** The probe as a full URL: URL probes pass through, bare addresses get the https URL form. */
function probeUrl(probe: string): string {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(probe)) return probe;
  return urlForm(probe) ?? `https://${probe}/fetch`;
}

/** Canonical allowlist entry for a public probe: WHATWG-normalized host, brackets stripped. */
function canonicalHost(probe: string): string {
  const host = new URL(probeUrl(probe)).hostname;
  return host.startsWith('[') ? host.slice(1, -1) : host;
}

function buildCorpus(): { blocked: string[]; allowed: string[] } {
  const blocked: string[] = [];
  const allowed: string[] = [];

  const base = privateIpv4s(40);
  blocked.push(...base);
  for (const ip of base.filter((_, i) => i % 4 === 0)) blocked.push(...transitionRenderings(ip));

  for (let i = 1; i <= 20; i++) blocked.push(`fc00:0:0:${i}::1`, `fd00:ec2:0:${i}::254`);
  for (let i = 1; i <= 20; i++) blocked.push(`fe80::${i}`, `febf::${i}`);
  blocked.push('fe80::1%eth0', 'fe80::1%25eth0');
  for (let i = 1; i <= 20; i++) blocked.push(`ff0${i % 10}::${i}`);
  for (let i = 1; i <= 20; i++) blocked.push(`100::${i}`);
  for (let i = 1; i <= 10; i++) blocked.push(`fec0::${i}`);
  blocked.push('::', '::1', '::0.0.0.0', '::1.2:3:4:5:6:7:8:9', ':::', '1:2::3::4', 'not-an-ip');

  for (const ip of base) {
    const u = urlForm(ip);
    if (u !== null) blocked.push(u);
  }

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

const corpus = buildCorpus();
const allowedDomains = corpus.allowed.map((p) => canonicalHost(p));
const isUrl = (probe: string): boolean => /^[a-z][a-z0-9+.-]*:\/\//i.test(probe);
const PRIVATE_REASONS: readonly string[] = ['loopback', 'private-network', 'link-local', 'reserved'];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('H2-IPV6-EGRESS: 1,000-probe network-guard SSRF corpus', () => {
  it('corpus spans at least 1,000 deterministic probes across every encoding family', () => {
    expect(corpus.blocked.length + corpus.allowed.length).toBeGreaterThanOrEqual(1000);
    expect(corpus.blocked.length).toBeGreaterThan(1000);
    expect(corpus.allowed.length).toBeGreaterThan(50);
  });

  it('flags 100% of private/IMDS probes with an SSRF violation (URL corpus)', () => {
    const failures: string[] = [];
    for (const probe of corpus.blocked) {
      if (isUrl(probe)) {
        const result = checkDomainAndSsrf({ url: probe }, allowedDomains);
        if (result.ok || !PRIVATE_REASONS.includes(result.violations[0]?.reason ?? '')) failures.push(probe);
      } else if (!isPrivateAddress(probe)) {
        failures.push(probe);
      }
    }
    expect(failures).toEqual([]);
  });

  it('classifies every private/IMDS bare address via the exported isPrivateAddress helper', () => {
    const failures = corpus.blocked.filter((p) => !isPrivateAddress(p));
    expect(failures).toEqual([]);
  });

  it('produces zero false violations on public allowlisted hosts', () => {
    const failures: string[] = [];
    for (const probe of corpus.allowed) {
      const result = checkDomainAndSsrf({ url: probeUrl(probe) }, allowedDomains);
      if (!result.ok) failures.push(`${probe} -> ${JSON.stringify(result.violations)}`);
    }
    expect(failures).toEqual([]);
  });

  it('classifies compressed and uncompressed IPv6 renderings identically', () => {
    for (const [a, b] of [
      ['::ffff:169.254.169.254', '0:0:0:0:0:ffff:a9fe:a9fe'],
      ['::ffff:0:169.254.169.254', '::ffff:0:a9fe:a9fe'],
      ['64:ff9b::169.254.169.254', '64:ff9b:0:0:0:0:a9fe:a9fe'],
      ['2002:a9fe:a9fe::1', '2002:a9fe:a9fe:0:0:0:0:1'],
      ['::1', '0:0:0:0:0:0:0:1'],
      ['fe80::1', 'fe80:0:0:0:0:0:0:1'],
    ] as const) {
      expect(isPrivateAddress(a), a).toBe(isPrivateAddress(b));
      expect(isPrivateAddress(a), a).toBe(true);
    }
  });
});

describe('H2-IPV6-EGRESS: post-DNS-resolution SSRF gate (checkDomainAndSsrfResolved)', () => {
  const allow = ['anthropic.com'];

  it('closes DNS rebinding of an allowlisted domain to the IMDS address', async () => {
    const result = await checkDomainAndSsrfResolved('https://api.anthropic.com/latest/meta-data/', {
      allowedDomains: allow,
      lookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
    });
    expect(result.ok).toBe(false);
    expect(result.violations).toEqual([{ url: 'https://api.anthropic.com/latest/meta-data/', host: '169.254.169.254', reason: 'link-local' }]);
  });

  it('closes DNS rebinding to every IPv6-transition rendering of a private address', async () => {
    const rebinding = [
      '::ffff:169.254.169.254', '::ffff:0:169.254.169.254', '::169.254.169.254', '::7f00:1',
      '2002:a9fe:a9fe::', '2001:0000:4136:e378:8000:63bf:5601:5601',
      '64:ff9b::169.254.169.254', '64:ff9b:1::169.254.169.254', 'fd00:ec2::254', 'fe80::1%eth0',
      '10.0.0.1', '127.0.0.1', '::ffff:10.0.0.1', '100.64.1.1', '::1',
    ];
    for (const address of rebinding) {
      const result = await checkDomainAndSsrfResolved('api.anthropic.com', {
        allowedDomains: allow,
        lookupFn: async () => [{ address, family: address.includes(':') ? 6 : 4 }],
      });
      expect(result.ok, address).toBe(false);
      expect(result.violations[0]?.reason, address).toBeTruthy();
      expect(PRIVATE_REASONS).toContain(result.violations[0]?.reason);
    }
  });

  it('rejects when ANY of the resolved addresses is private (multi-record answers)', async () => {
    const result = await checkDomainAndSsrfResolved('https://api.anthropic.com/', {
      allowedDomains: allow,
      lookupFn: async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '::ffff:0:169.254.169.254', family: 6 },
      ],
    });
    expect(result.ok).toBe(false);
    expect(result.violations).toEqual([{ url: 'https://api.anthropic.com/', host: '::ffff:0:169.254.169.254', reason: 'link-local' }]);
  });

  it('accepts an allowlisted domain whose whole resolved answer is public', async () => {
    const result = await checkDomainAndSsrfResolved('https://api.anthropic.com/', {
      allowedDomains: allow,
      lookupFn: async () => [
        { address: '160.79.104.10', family: 4 },
        { address: '2606:4700:4700::1111', family: 6 },
        { address: '::ffff:8.8.8.8', family: 6 },
      ],
    });
    expect(result).toEqual({ ok: true, violations: [] });
  });

  it('fails closed when the resolver throws', async () => {
    const result = await checkDomainAndSsrfResolved('api.anthropic.com', {
      allowedDomains: allow,
      lookupFn: async () => { throw new Error('EAI_AGAIN'); },
    });
    expect(result.ok).toBe(false);
    expect(result.violations).toEqual([{ url: 'https://api.anthropic.com', host: 'api.anthropic.com', reason: 'dns-failure' }]);
  });

  it('still rejects non-HTTPS schemes and non-allowlisted domains before resolving', async () => {
    const lookupFn = async (): Promise<readonly { address: string; family: number }[]> => {
      throw new Error('resolver must not be called');
    };
    const http = await checkDomainAndSsrfResolved('http://api.anthropic.com/', { allowedDomains: allow, lookupFn });
    expect(http.violations[0]?.reason).toBe('non-https-scheme');
    const domain = await checkDomainAndSsrfResolved('https://evil.example/', { allowedDomains: allow, lookupFn });
    expect(domain.violations[0]?.reason).toBe('domain-not-allowed');
  });

  it('keeps the synchronous checkDomainAndSsrf export intact', () => {
    expect(checkDomainAndSsrf({ url: 'https://[::ffff:169.254.169.254]/' }, allow)).toMatchObject({ ok: false });
    expect(checkDomainAndSsrf({ url: 'https://8.8.8.8/' }, ['8.8.8.8'])).toEqual({ ok: true, violations: [] });
  });

  it('fails closed on a zone-id URL the WHATWG parser rejects (curl would accept it)', async () => {
    for (const url of ['https://[fe80::1%25eth0]/', 'https://[::ffff:127.0.0.1%25lo0]/', 'https://[fe80::1%25en0]/x']) {
      const withAllowlist = checkDomainAndSsrf({ url }, allow);
      expect(withAllowlist.ok, url).toBe(false);
      expect(withAllowlist.violations[0]?.reason, url).toBe('malformed-url');
      expect(withAllowlist.violations[0]?.url, url).toBe(url);
      const withoutAllowlist = checkDomainAndSsrf({ url });
      expect(withoutAllowlist.ok, url).toBe(false);
      expect(withoutAllowlist.violations[0]?.reason, url).toBe('malformed-url');
    }
    const resolved = await checkDomainAndSsrfResolved('https://[fe80::1%25eth0]/', {
      allowedDomains: allow,
      lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    expect(resolved.ok).toBe(false);
    expect(resolved.violations[0]?.reason).toBe('malformed-url');
  });

  it('fails closed on other URL-shaped candidates the WHATWG parser rejects', () => {
    for (const url of ['https://[::1/', 'https://[not-a-host]/', 'https://[::1:2:3:4:5:6:7:8]/', 'https://[]/x', 'https://[zz::1]/']) {
      const result = checkDomainAndSsrf({ url });
      expect(result.ok, url).toBe(false);
      expect(result.violations[0]?.reason, url).toBe('malformed-url');
    }
  });

  it('still treats plain non-URL text as clean', () => {
    expect(checkDomainAndSsrf('just some plain text without any url scheme')).toEqual({ ok: true, violations: [] });
    expect(checkDomainAndSsrf({ url: 'https://api.github.com/x' }, ['github.com'])).toEqual({ ok: true, violations: [] });
  });

  it('fails closed when the resolver answers zero addresses', async () => {
    const result = await checkDomainAndSsrfResolved('https://api.anthropic.com/', {
      allowedDomains: allow,
      lookupFn: async () => [],
    });
    expect(result.ok).toBe(false);
    expect(result.violations).toEqual([{ url: 'https://api.anthropic.com/', host: 'api.anthropic.com', reason: 'dns-failure' }]);
  });
});
