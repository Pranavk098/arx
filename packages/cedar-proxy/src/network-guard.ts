/**
 * URL extraction and SSRF / BAA domain-allowlist gating for tool arguments.
 *
 * Only `https://` is permitted. Loopback, private, link-local, reserved and IPv6 ULA
 * literals are blocked outright (including IPv4-mapped IPv6), and any remaining host
 * must match the `allowedDomains` allowlist exactly or as a subdomain.
 */
import dns from 'node:dns';
import { isIP } from 'node:net';

const URL_RE = /(?:https?|file|ftp|gopher):\/\/[^\s"'<>\\]+/gi;

export type SsrfViolationReason =
  | 'non-https-scheme'
  | 'loopback'
  | 'private-network'
  | 'link-local'
  | 'reserved'
  | 'domain-not-allowed'
  | 'malformed-url'
  | 'dns-failure';

export interface SsrfViolation {
  url: string;
  host: string;
  reason: SsrfViolationReason;
}

export interface SsrfCheckResult {
  ok: boolean;
  violations: SsrfViolation[];
}

export function extractUrlsFromArgs(args: unknown): string[] {
  const out: string[] = [];
  const visit = (v: unknown): void => {
    if (typeof v === 'string') {
      for (const m of v.matchAll(URL_RE)) out.push(m[0]);
    } else if (Array.isArray(v)) {
      for (const item of v) visit(item);
    } else if (v !== null && typeof v === 'object') {
      for (const value of Object.values(v as Record<string, unknown>)) visit(value);
    }
  };
  visit(args);
  return out;
}

export function checkDomainAndSsrf(args: unknown, allowedDomains?: Iterable<string>): SsrfCheckResult {
  const allowed = new Set<string>();
  if (allowedDomains !== undefined) {
    for (const d of allowedDomains) allowed.add(d.toLowerCase().replace(/\.$/, ''));
  }
  const violations: SsrfViolation[] = [];
  for (const url of extractUrlsFromArgs(args)) {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      // Fail closed: a URL-shaped candidate that one client cannot parse may still be fetchable
      // by another (e.g. WHATWG rejects zone ids that curl accepts).
      violations.push({ url, host: '', reason: 'malformed-url' });
      continue;
    }
    let host = parsed.hostname.toLowerCase().replace(/\.$/, '');
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
    const reason = checkHost(host, parsed.protocol, allowed);
    if (reason !== null) violations.push({ url, host, reason });
  }
  return { ok: violations.length === 0, violations };
}

export type DnsLookupFn = (host: string) => Promise<ReadonlyArray<{ address: string; family: number }>>;

const defaultLookupFn: DnsLookupFn = (host) => dns.promises.lookup(host, { all: true });

export interface ResolvedSsrfOptions {
  /** HTTPS domain allowlist, as in `checkDomainAndSsrf`. */
  allowedDomains?: Iterable<string>;
  /** Injectable resolver (tests). Default: `dns.promises.lookup(host, { all: true })`. */
  lookupFn?: DnsLookupFn;
}

/**
 * Post-DNS-resolution SSRF gate (DNS-rebinding defence): runs the synchronous `checkDomainAndSsrf`
 * checks first, then resolves the hostname and rejects when ANY resolved IPv4/IPv6 address (including
 * every IPv6-transition encoding) is not a vetted public address. Accepts a full `https://` URL or a
 * bare host; a bare host is checked under the `https:` scheme.
 */
export async function checkDomainAndSsrfResolved(
  urlOrHost: string,
  opts: ResolvedSsrfOptions = {},
): Promise<SsrfCheckResult> {
  const url = /^[a-z][a-z0-9+.-]*:\/\//i.test(urlOrHost) ? urlOrHost : `https://${urlOrHost}`;
  const sync = checkDomainAndSsrf({ url }, opts.allowedDomains);
  if (!sync.ok) return sync;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, violations: [{ url: urlOrHost, host: urlOrHost, reason: 'domain-not-allowed' }] };
  }
  let host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  let resolved: ReadonlyArray<{ address: string; family: number }>;
  try {
    resolved = await (opts.lookupFn ?? defaultLookupFn)(host);
  } catch {
    return { ok: false, violations: [{ url, host, reason: 'dns-failure' }] };
  }
  // Fail closed: a resolver that answers nothing vetted no address.
  if (!resolved || resolved.length === 0) {
    return { ok: false, violations: [{ url, host, reason: 'dns-failure' }] };
  }
  const violations: SsrfViolation[] = [];
  for (const { address } of resolved) {
    if (!isPrivateAddress(address)) continue;
    violations.push({ url, host: address, reason: classifyResolved(address) });
  }
  return { ok: violations.length === 0, violations };
}

/** Maps a resolved address to its violation reason (fail-closed on unparseable input). */
function classifyResolved(address: string): SsrfViolationReason {
  const g = ipv6Groups(address);
  if (isIP(address) === 4) return checkIpv4(address) ?? 'private-network';
  if (g !== null) return classifyIpv6Groups(g) ?? 'private-network';
  return 'private-network';
}

function checkHost(host: string, protocol: string, allowed: ReadonlySet<string>): SsrfViolationReason | null {
  if (protocol !== 'https:') return 'non-https-scheme';
  if (host === '') return 'domain-not-allowed';
  if (host === 'localhost') return 'loopback';
  if (host.endsWith('.local')) return 'link-local';
  if (host.endsWith('.internal')) return 'private-network';

  const ipVersion = isIP(host);
  if (ipVersion === 4) {
    const r = checkIpv4(host);
    if (r !== null) return r;
  } else if (ipVersion === 6) {
    const r = checkIpv6(host);
    if (r !== null) return r;
  }

  return isAllowedDomain(host, allowed) ? null : 'domain-not-allowed';
}

function checkIpv4(host: string): SsrfViolationReason | null {
  const parts = host.split('.').map((p) => Number(p));
  const a = parts[0]!;
  const b = parts[1]!;
  const c = parts[2]!;
  if (a === 0) return 'reserved'; // 0.0.0.0/8
  if (a === 10) return 'private-network'; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return 'private-network'; // 100.64.0.0/10 CGNAT (incl. Alibaba IMDS)
  if (a === 127) return 'loopback';
  if (a === 169 && b === 254) return 'link-local'; // IMDS / link-local
  if (a === 172 && b >= 16 && b <= 31) return 'private-network';
  if (a === 192 && b === 0 && c === 0) return 'reserved'; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 168) return 'private-network';
  if (a === 198 && (b === 18 || b === 19)) return 'reserved'; // 198.18.0.0/15 benchmarking
  if (a >= 224) return 'reserved'; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return null;
}

function checkIpv6(host: string): SsrfViolationReason | null {
  if (host.includes('%')) return 'link-local'; // zone ID (%eth0): link-local scope
  const groups = ipv6Groups(host);
  if (groups === null) return 'reserved';
  return classifyIpv6Groups(groups);
}

/** Expands an IPv6 literal (`::` compression, optional dotted-quad tail) into 8 16-bit groups, or null. */
function ipv6Groups(ip: string): readonly number[] | null {
  let s = ip.toLowerCase();
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (dotted?.[1]) {
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(dotted[1])) return null;
    const [a = 0, b = 0, c = 0, d = 0] = dotted[1].split('.').map(Number);
    if (a > 255 || b > 255 || c > 255 || d > 255) return null;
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
function classifyIpv6Groups(g: readonly number[]): SsrfViolationReason | null {
  const zero = (from: number, to: number): boolean => g.slice(from, to).every((x) => x === 0);
  const ipv4Of = (hi: number, lo: number): string => `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  if (zero(0, 6)) {
    // :: (unspecified), ::1 (loopback), and IPv4-compatible ::a.b.c.d — vet the embedded IPv4.
    if (g[6] === 0 && (g[7] === 0 || g[7] === 1)) return 'loopback';
    return checkIpv4(ipv4Of(g[6]!, g[7]!));
  }
  if (zero(0, 5) && g[5] === 0xffff) return checkIpv4(ipv4Of(g[6]!, g[7]!)); // IPv4-mapped ::ffff:0:0/96 (RFC 4291/6052)
  if (zero(0, 4) && g[4] === 0xffff && g[5] === 0) return checkIpv4(ipv4Of(g[6]!, g[7]!)); // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
  if (g[0] === 0x0064 && g[1] === 0xff9b) {
    // NAT64 well-known 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48 — embedded IPv4 in hextets 6..7.
    if (zero(2, 6) || (g[2] === 1 && zero(3, 6))) return checkIpv4(ipv4Of(g[6]!, g[7]!));
    return null;
  }
  if (g[0] === 0x2002) return checkIpv4(ipv4Of(g[1]!, g[2]!)); // 6to4 2002::/16 — embedded IPv4 in hextets 1..2 (RFC 3056)
  if (g[0] === 0x2001 && g[1] === 0) return checkIpv4(ipv4Of(g[6]! ^ 0xffff, g[7]! ^ 0xffff)); // Teredo 2001:0000::/32 — obfuscated client IPv4 (RFC 4380)
  if (g[0] === 0x0100 && zero(1, 4)) return 'reserved'; // discard-only 100::/64 (RFC 6666)
  if ((g[0]! & 0xfe00) === 0xfc00) return 'private-network'; // ULA fc00::/7 (incl. AWS IPv6 IMDS fd00:ec2::254)
  if ((g[0]! & 0xffc0) === 0xfe80) return 'link-local'; // fe80::/10
  if ((g[0]! & 0xffc0) === 0xfec0) return 'link-local'; // site-local (deprecated) fec0::/10
  if ((g[0]! & 0xff00) === 0xff00) return 'reserved'; // multicast ff00::/8
  return null;
}

/**
 * True for any address that is not a vetted public unicast destination: loopback, unspecified, RFC1918,
 * CGNAT, link-local / cloud IMDS, IETF protocol / benchmarking / multicast / reserved, and every IPv6
 * form that can embed or tunnel to IPv4 (mapped, translated, compatible, NAT64, 6to4, Teredo), ULA,
 * discard-only. Zone-scoped and unparseable input is never treated as a vetted public address.
 */
export function isPrivateAddress(ip: string): boolean {
  let addr = ip.toLowerCase().replace(/\.$/, '');
  if (addr.startsWith('[') && addr.endsWith(']')) addr = addr.slice(1, -1);
  if (addr.includes('%')) return true; // zone ID: link-local scope
  if (isIP(addr) === 4) return checkIpv4(addr) !== null;
  const g = ipv6Groups(addr);
  return g !== null ? classifyIpv6Groups(g) !== null : true;
}

function isAllowedDomain(host: string, allowed: ReadonlySet<string>): boolean {
  if (allowed.has(host)) return true;
  for (const d of allowed) {
    if (host.endsWith('.' + d)) return true;
  }
  return false;
}
