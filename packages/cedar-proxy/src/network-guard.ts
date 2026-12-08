/**
 * URL extraction and SSRF / BAA domain-allowlist gating for tool arguments.
 *
 * Only `https://` is permitted. Loopback, private, link-local, reserved and IPv6 ULA
 * literals are blocked outright (including IPv4-mapped IPv6), and any remaining host
 * must match the `allowedDomains` allowlist exactly or as a subdomain.
 */
import { isIP } from 'node:net';

const URL_RE = /(?:https?|file|ftp|gopher):\/\/[^\s"'<>\\]+/gi;

export type SsrfViolationReason =
  | 'non-https-scheme'
  | 'loopback'
  | 'private-network'
  | 'link-local'
  | 'reserved'
  | 'domain-not-allowed';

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
      continue; // regex candidate that is not a valid URL; nothing to gate
    }
    let host = parsed.hostname.toLowerCase().replace(/\.$/, '');
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
    const reason = checkHost(host, parsed.protocol, allowed);
    if (reason !== null) violations.push({ url, host, reason });
  }
  return { ok: violations.length === 0, violations };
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
  if (a === 0) return 'reserved';
  if (a === 10) return 'private-network';
  if (a === 127) return 'loopback';
  if (a === 169 && b === 254) return 'link-local';
  if (a === 172 && b >= 16 && b <= 31) return 'private-network';
  if (a === 192 && b === 168) return 'private-network';
  return null;
}

function checkIpv6(host: string): SsrfViolationReason | null {
  const groups = expandIpv6(host);
  if (groups.length !== 8) return 'reserved';
  if (groups.every((g, i) => g === (i === 7 ? 1 : 0))) return 'loopback'; // ::1
  const first = groups[0]!;
  if ((first & 0xfe00) === 0xfc00) return 'private-network'; // fc00::/7 ULA
  if ((first & 0xffc0) === 0xfe80) return 'link-local'; // fe80::/10
  const mapped = ipv4Mapped(groups);
  if (mapped !== null) return checkIpv4(mapped);
  return null;
}

function expandIpv6(host: string): number[] {
  const zone = host.indexOf('%');
  const addr = zone >= 0 ? host.slice(0, zone) : host;
  const halves = addr.split('::');
  if (halves.length > 2) return [];
  const left = halves[0] === '' ? [] : halves[0]!.split(':');
  const right = halves.length === 2 ? (halves[1] === '' ? [] : halves[1]!.split(':')) : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0) return [];
  const groups: number[] = [];
  for (const g of left) groups.push(parseInt(g, 16));
  for (let i = 0; i < missing; i++) groups.push(0);
  for (const g of right) groups.push(parseInt(g, 16));
  return groups.length === 8 ? groups : [];
}

function ipv4Mapped(groups: number[]): string | null {
  for (let i = 0; i < 5; i++) if (groups[i] !== 0) return null;
  if (groups[5] !== 0xffff) return null;
  const hi = groups[6]!;
  const lo = groups[7]!;
  return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
}

function isAllowedDomain(host: string, allowed: ReadonlySet<string>): boolean {
  if (allowed.has(host)) return true;
  for (const d of allowed) {
    if (host.endsWith('.' + d)) return true;
  }
  return false;
}
