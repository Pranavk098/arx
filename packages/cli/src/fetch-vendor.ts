/**
 * Safe live fetching of OP-3 vendor snapshots (`skillforge harden --fetch-urls`).
 *
 * Every URL is checked before any byte is requested, and every redirect hop is re-checked:
 *   - `https:` only; URLs carrying credentials are refused.
 *   - SSRF guard: hostnames `localhost`, `*.localhost`, `*.local`, `*.internal` are refused, and the
 *     host's resolved addresses (or the IP literal itself) must not fall in loopback, private,
 *     link-local / cloud-metadata, CGNAT, unspecified, multicast or IPv6 ULA / link-local ranges.
 *   - `timeoutMs` (default 10 s) and `maxBytes` (default 1 MiB) bound every fetch; content must be
 *     valid UTF-8 text with no NUL bytes and a non-binary content type.
 *
 * Residual risk (documented, not hidden): `fetch` re-resolves DNS after our check, so a hostile DNS
 * server could rebind between check and connect. Fetched bytes are still pinned by SHA-256 and pass
 * the mandatory M6 post-harden audit before any patch is emitted.
 */
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export const DEFAULT_FETCH_TIMEOUT_MS = 10_000;
export const DEFAULT_FETCH_MAX_BYTES = 1_048_576;
const MAX_REDIRECTS = 3;

export type FetchImpl = (input: string, init?: RequestInit) => Promise<Response>;
export type ResolveHost = (hostname: string) => Promise<string[]>;

export interface FetchVendorOptions {
  fetchImpl?: FetchImpl;
  resolveHost?: ResolveHost;
  timeoutMs?: number;
  maxBytes?: number;
}

export class VendorFetchError extends Error {
  constructor(
    readonly url: string,
    message: string,
  ) {
    super(`${url}: ${message}`);
    this.name = 'VendorFetchError';
  }
}

export const defaultResolveHost: ResolveHost = async (hostname) => (await lookup(hostname, { all: true, verbatim: true })).map((a) => a.address);

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
}

const V4_BLOCKED: [string, number][] = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
  ['224.0.0.0', 3], // multicast + reserved + broadcast
];

function v4Blocked(ip: string): boolean {
  const n = ipv4ToInt(ip);
  return V4_BLOCKED.some(([base, bits]) => {
    const size = 2 ** (32 - bits);
    const start = ipv4ToInt(base);
    return n >= start && n < start + size;
  });
}

function v6Blocked(ip: string): boolean {
  const a = ip.toLowerCase();
  if (a === '::' || a === '::1') return true;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (mapped) return v4Blocked(mapped[1]!);
  if (a.startsWith('::ffff:')) return true; // hex-form IPv4-mapped: refuse rather than decode
  const first = parseInt(a.split(':')[0] || '0', 16);
  if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
  if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((first & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  return false;
}

/** True when `ip` is in a loopback / private / link-local / metadata / reserved range. */
export function isBlockedAddress(ip: string): boolean {
  const kind = isIP(ip);
  if (kind === 4) return v4Blocked(ip);
  if (kind === 6) return v6Blocked(ip);
  return true; // not an IP at all: refuse
}

function blockedHostname(host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  return h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal');
}

/** Throws VendorFetchError unless `raw` is an https URL whose host resolves only to public addresses. */
export async function assertSafeUrl(raw: string, resolveHost: ResolveHost = defaultResolveHost): Promise<URL> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new VendorFetchError(raw, 'not a valid URL');
  }
  if (url.protocol !== 'https:') throw new VendorFetchError(raw, `scheme "${url.protocol}" refused (https only)`);
  if (url.username || url.password) throw new VendorFetchError(raw, 'URLs with embedded credentials are refused');
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (blockedHostname(host)) throw new VendorFetchError(raw, `host "${host}" refused (local/internal name)`);

  const addresses = isIP(host) ? [host] : await resolveHost(host).catch((e: unknown) => {
    throw new VendorFetchError(raw, `DNS resolution failed: ${e instanceof Error ? e.message : String(e)}`);
  });
  if (addresses.length === 0) throw new VendorFetchError(raw, 'host resolved to no addresses');
  const bad = addresses.find(isBlockedAddress);
  if (bad) throw new VendorFetchError(raw, `SSRF guard: ${host} resolves to blocked address ${bad}`);
  return url;
}

const BINARY_TYPE_RE = /^(?:image|audio|video|font)\/|^application\/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm|vnd\.)/i;

async function readCapped(url: string, res: Response, maxBytes: number): Promise<Uint8Array> {
  const declared = Number(res.headers.get('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > maxBytes) throw new VendorFetchError(url, `content-length ${declared} exceeds ${maxBytes} bytes`);
  if (!res.body) return new Uint8Array();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new VendorFetchError(url, `body exceeds ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/** Fetches one snapshot as UTF-8 text under every guard above. */
export async function fetchVendorSnapshot(rawUrl: string, opts: FetchVendorOptions = {}): Promise<string> {
  const fetchImpl = opts.fetchImpl ?? (globalThis.fetch as FetchImpl);
  const resolveHost = opts.resolveHost ?? defaultResolveHost;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const maxBytes = opts.maxBytes ?? DEFAULT_FETCH_MAX_BYTES;
  const signal = AbortSignal.timeout(timeoutMs);

  let current = rawUrl;
  for (let hop = 0; ; hop++) {
    const url = await assertSafeUrl(current, resolveHost);
    let res: Response;
    try {
      res = await fetchImpl(url.href, { redirect: 'manual', signal, headers: { accept: 'text/*, application/json;q=0.9' } });
    } catch (e) {
      const timedOut = signal.aborted;
      throw new VendorFetchError(rawUrl, timedOut ? `timed out after ${timeoutMs}ms` : `fetch failed: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) throw new VendorFetchError(rawUrl, `redirect ${res.status} without Location`);
      if (hop + 1 > MAX_REDIRECTS) throw new VendorFetchError(rawUrl, `more than ${MAX_REDIRECTS} redirects`);
      current = new URL(location, url).href;
      continue;
    }
    if (!res.ok) throw new VendorFetchError(rawUrl, `HTTP ${res.status}`);
    const type = res.headers.get('content-type') ?? '';
    if (BINARY_TYPE_RE.test(type)) throw new VendorFetchError(rawUrl, `binary content-type "${type}" refused`);

    let bytes: Uint8Array;
    try {
      bytes = await readCapped(rawUrl, res, maxBytes);
    } catch (e) {
      if (e instanceof VendorFetchError) throw e;
      throw new VendorFetchError(rawUrl, signal.aborted ? `timed out after ${timeoutMs}ms` : `read failed: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (bytes.includes(0)) throw new VendorFetchError(rawUrl, 'binary content (NUL byte) refused');
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      throw new VendorFetchError(rawUrl, 'content is not valid UTF-8');
    }
  }
}

/** Fetches every URL sequentially (deterministic order); any refusal aborts the whole batch. */
export async function fetchVendorSnapshots(urls: readonly string[], opts: FetchVendorOptions = {}): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const u of [...new Set(urls)].sort()) out[u] = await fetchVendorSnapshot(u, opts);
  return out;
}
