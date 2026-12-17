/**
 * Evidence delivery retry worker: drains `evidence-delivery` jobs from the durable queue and
 * POSTs signed, canonicalized evidence to tenant-allowlisted HTTPS sinks.
 *
 * SSRF posture: every attempt (including every retry after a backoff window) re-validates the
 * URL scheme and tenant host allowlist and performs a fresh DNS lookup, rejecting any private,
 * loopback, link-local/IMDS, CGNAT, ULA, multicast, documentation, IPv4-mapped/compatible,
 * 6to4, Teredo or NAT64 address. Redirects are never followed (`redirect: 'manual'`): any 3xx
 * is a terminal security failure, so an allowlisted host cannot pivot the request elsewhere.
 *
 * DNS-rebinding TOCTOU is closed by default: the vetted `{ address, family }` from the check is
 * pinned into the connect step (`node:http`/`node:https` `request()` with a custom `lookup`), so
 * the host is never re-resolved on connect. An injected `fetchImpl` (unit tests) skips the pin.
 */
import { sign } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { request as httpRequest, type ClientRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { randomUUID } from 'node:crypto';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import type { TenantKeyring } from './approvals.js';
import { SINK_KINDS, type DeliveryReceipt, type DeliveryStatus, type DurableJobQueue, type Job, type SinkKind } from './job-queue.js';

// ── URL / address safety ─────────────────────────────────────────────────────

export type LookupFn = (hostname: string) => Promise<ReadonlyArray<{ address: string; family: number }>>;

const defaultLookup: LookupFn = (host) => dnsLookup(host, { all: true, verbatim: true });

export class DeliveryUrlError extends Error {
  constructor(
    message: string,
    /** True only for transient resolution failures; policy violations are never retryable. */
    readonly retryable = false,
  ) {
    super(message);
  }
}

export interface SafeUrlOptions {
  /** Test-only escape hatch: permit `http:` URLs. */
  allowInsecureHttp?: boolean;
  lookup?: LookupFn;
  /** Destination-port allowlist; defaults to `[443]` (https) or `[80]` (http). */
  allowedPorts?: readonly number[];
}

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
}

const V4_BLOCKED: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8], // "this" network
  ['10.0.0.0', 8], // RFC 1918
  ['100.64.0.0', 10], // CGNAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local / cloud IMDS
  ['172.16.0.0', 12], // RFC 1918
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.88.99.0', 24], // 6to4 relay anycast
  ['192.168.0.0', 16], // RFC 1918
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved + broadcast
];

function isBlockedIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  return V4_BLOCKED.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (n & mask) >>> 0 === (ipv4ToInt(base) & mask) >>> 0;
  });
}

/** Expands an IPv6 literal (optionally with an embedded dotted quad) to 8 16-bit groups. */
function ipv6Groups(ip: string): number[] {
  let s = ip.toLowerCase();
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (dotted) {
    const n = ipv4ToInt(dotted[1]!);
    s = `${s.slice(0, -dotted[1]!.length)}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const [head, tail] = s.split('::') as [string, string | undefined];
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const fill = tail === undefined ? [] : new Array<string>(8 - h.length - t.length).fill('0');
  return [...h, ...fill, ...t].map((g) => parseInt(g, 16));
}

function isBlockedIpv6(ip: string): boolean {
  if (ip.includes('%')) return true; // zone-scoped addresses are always link-local
  const g = ipv6Groups(ip);
  if (g.length !== 8 || g.some((x) => Number.isNaN(x))) return true;
  const [a, b] = [g[0]!, g[1]!];
  const embeddedV4 = `${g[6]! >>> 8}.${g[6]! & 0xff}.${g[7]! >>> 8}.${g[7]! & 0xff}`;
  if (g.slice(0, 7).every((x) => x === 0)) return true; // :: and ::1
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return isBlockedIpv4(embeddedV4); // IPv4-mapped
  if (g.slice(0, 6).every((x) => x === 0)) return true; // deprecated IPv4-compatible
  if (a === 0x0064 && b === 0xff9b) return true; // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
  if (a === 0x2002) return true; // 6to4
  if (a === 0x2001 && b === 0x0000) return true; // Teredo
  if (a === 0x2001 && b === 0x0db8) return true; // documentation
  if (a === 0x0100 && b === 0 && g[2] === 0 && g[3] === 0) return true; // 100::/64 RFC 6666 discard-only
  if (a === 0x2001 && b === 0x0002 && g[2] === 0) return true; // 2001:2::/48 RFC 5180 benchmarking
  if ((a & 0xfe00) === 0xfc00) return true; // ULA fc00::/7 (incl. fd00:ec2::254 IMDS)
  if ((a & 0xffc0) === 0xfe80) return true; // link-local
  if ((a & 0xffc0) === 0xfec0) return true; // site-local (deprecated)
  if ((a & 0xff00) === 0xff00) return true; // multicast
  return false;
}

/** True when `ip` is not a public unicast address that evidence may be sent to. */
export function isBlockedAddress(ip: string): boolean {
  const v = isIP(ip.split('%')[0]!);
  if (v === 4) return isBlockedIpv4(ip);
  if (v === 6) return isBlockedIpv6(ip);
  return true;
}

function hostAllowed(host: string, allowedHosts: readonly string[]): boolean {
  return allowedHosts.some((raw) => {
    const entry = raw.trim().toLowerCase().replace(/\.$/, '');
    if (!entry) return false;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(1); // ".example.com" — subdomains only, dot-boundary
      return host.length > suffix.length && host.endsWith(suffix);
    }
    return host === entry;
  });
}

/**
 * Validates a delivery URL for one attempt: scheme, no embedded credentials, tenant host
 * allowlist (exact, or `*.example.com` for subdomains; empty allowlist denies all), and a fresh
 * DNS lookup whose every answer must be a public unicast address.
 */
export interface SafeDeliveryUrlResult {
  url: URL;
  /** Vetted addresses (backward-compatible string list). */
  addresses: string[];
  /** Vetted `{ address, family }` pairs to pin into the connect step (closes the DNS-rebinding TOCTOU). */
  resolved: ReadonlyArray<{ address: string; family: number }>;
}

export async function assertSafeDeliveryUrl(rawUrl: string, allowedHosts: readonly string[], opts: SafeUrlOptions = {}): Promise<SafeDeliveryUrlResult> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new DeliveryUrlError('invalid delivery URL');
  }
  if (url.protocol !== 'https:' && !(opts.allowInsecureHttp === true && url.protocol === 'http:')) throw new DeliveryUrlError(`scheme ${url.protocol} not allowed; https required`);
  if (url.username || url.password) throw new DeliveryUrlError('credentials in delivery URL are not allowed');
  const allowedPorts = opts.allowedPorts ?? (url.protocol === 'https:' ? [443] : [80]);
  const effectivePort = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
  if (!allowedPorts.includes(effectivePort)) throw new DeliveryUrlError(`port ${effectivePort} is not in the delivery allowlist`);
  if (allowedHosts.length === 0) throw new DeliveryUrlError('tenant has no allowed delivery hosts');
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!hostAllowed(host, allowedHosts)) throw new DeliveryUrlError(`host ${host} is not in the tenant delivery allowlist`);

  let answers: ReadonlyArray<{ address: string; family: number }>;
  if (isIP(host)) {
    answers = [{ address: host, family: isIP(host) }];
  } else {
    try {
      answers = await (opts.lookup ?? defaultLookup)(host);
    } catch (err) {
      throw new DeliveryUrlError(`DNS lookup failed for ${host}: ${err instanceof Error ? err.message : String(err)}`, true);
    }
  }
  if (answers.length === 0) throw new DeliveryUrlError(`DNS lookup returned no addresses for ${host}`, true);
  for (const a of answers) {
    if (isBlockedAddress(a.address)) throw new DeliveryUrlError(`host ${host} resolves to a disallowed address ${a.address}`);
  }
  return { url, addresses: answers.map((a) => a.address), resolved: answers };
}

export interface PinnedRequesterInput {
  url: URL;
  /** Vetted addresses from `assertSafeDeliveryUrl` — pinned into the connect step, never re-resolved. */
  resolved: ReadonlyArray<{ address: string; family: number }>;
  headers: Record<string, string>;
  body: string;
  timeoutMs: number;
}

export interface PinnedDeliveryResponse {
  status: number;
  requestId: string | null;
}

export type PinnedRequester = (input: PinnedRequesterInput) => Promise<PinnedDeliveryResponse>;

/**
 * Default delivery transport: `node:http`/`node:https` `request()` with a custom `lookup` that
 * returns the vetted address (no DNS re-resolution), `servername` for TLS SNI/cert verification,
 * no redirects and a fully drained response body. Only the status and `x-request-id` are consumed.
 */
export async function pinnedHttpRequest(input: PinnedRequesterInput): Promise<PinnedDeliveryResponse> {
  const { url, resolved, headers, body, timeoutMs } = input;
  const secure = url.protocol === 'https:';
  const port = url.port ? Number(url.port) : secure ? 443 : 80;
  const addr = resolved[0];
  if (!addr) throw new Error('no vetted address available to pin');
  const signal = AbortSignal.timeout(timeoutMs);
  const requestHeaders = { ...headers, Host: url.host, 'Content-Length': Buffer.byteLength(body) };
  // `node:http` requests with `all: true`, so the custom lookup returns the pinned address as a
  // one-element array; it never consults DNS, closing the DNS-rebinding TOCTOU on connect.
  const lookup = (_hostname: string, options: { all?: boolean }, callback: (err: Error | null, address: string | Array<{ address: string; family: number }>, family?: number) => void): void =>
    options.all ? callback(null, [{ address: addr.address, family: addr.family }]) : callback(null, addr.address, addr.family);
  const req: ClientRequest = secure
    ? httpsRequest({
        hostname: url.hostname,
        port,
        path: `${url.pathname}${url.search}`,
        method: 'POST',
        agent: false,
        headers: requestHeaders,
        servername: url.hostname,
        lookup,
        signal,
      })
    : httpRequest({
        hostname: url.hostname,
        port,
        path: `${url.pathname}${url.search}`,
        method: 'POST',
        agent: false,
        headers: requestHeaders,
        lookup,
        signal,
      });
  return new Promise<PinnedDeliveryResponse>((resolve, reject) => {
    let settled = false;
    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      req.destroy();
      reject(err);
    };
    signal.addEventListener('abort', () => fail(new Error(`delivery request timed out after ${timeoutMs}ms`)));
    req.on('response', (res) => {
      res.resume(); // drain the body; only the status + x-request-id are consumed
      res.on('end', () => {
        if (settled) return;
        settled = true;
        resolve({ status: res.statusCode ?? 0, requestId: typeof res.headers['x-request-id'] === 'string' ? res.headers['x-request-id'] : null });
      });
      res.on('error', fail);
    });
    req.on('error', fail);
    req.end(body);
  });
}

// ── worker ───────────────────────────────────────────────────────────────────

/**
 * Ed25519 domain-separation prefixes. Every signature this worker emits covers
 * `context + sha256Hex(canonical)`, never raw canonical JSON, so a delivery signature can never
 * verify as a `SignedPolicyBundle` or `ApprovalRecord` (both sign canonical JSON starting `{`)
 * even when the delivery key is the tenant's policy/approval key.
 */
export const DELIVERY_PAYLOAD_SIGNING_CONTEXT = 'arx.evidence-delivery.v1\0';
export const DELIVERY_RECEIPT_SIGNING_CONTEXT = 'arx.delivery-receipt.v1\0';
/** Value of the `X-ARX-Signature-Context` header (the payload context without its NUL terminator). */
export const DELIVERY_SIGNATURE_CONTEXT_HEADER = 'arx.evidence-delivery.v1';

/** The exact bytes signed for a delivery payload. */
export function deliveryPayloadSigningInput(payloadSha256: string): Buffer {
  return Buffer.from(DELIVERY_PAYLOAD_SIGNING_CONTEXT + payloadSha256, 'utf8');
}

/** The exact bytes signed for a delivery receipt. */
export function deliveryReceiptSigningInput(receiptSha256: string): Buffer {
  return Buffer.from(DELIVERY_RECEIPT_SIGNING_CONTEXT + receiptSha256, 'utf8');
}

export interface EvidenceDeliveryPayload {
  targetUrl: string;
  sinkKind: SinkKind;
  body: unknown;
}

export interface DeliveryAuditEvent {
  action: 'evidence.delivery.delivered' | 'evidence.delivery.failed' | 'evidence.delivery.dlq';
  resource: string;
  detail: Record<string, unknown>;
}

export interface EvidenceDeliveryWorkerOptions {
  queue: DurableJobQueue;
  /** Tenant egress allowlist; an empty list denies all delivery for that tenant. */
  allowedHosts: (tenantId: string) => readonly string[] | Promise<readonly string[]>;
  /** Ed25519 signing source: the tenant keyring, or an injected signer returning base64. */
  keyring?: TenantKeyring;
  /**
   * Dedicated delivery-signing keyring, isolated from the policy/approval keys in `keyring`.
   * Takes precedence over `keyring`. Signatures are domain-separated either way.
   */
  deliveryKeyring?: TenantKeyring;
  signer?: (tenantId: string, data: Buffer) => string;
  fetchImpl?: typeof fetch;
  /** Injects the pinned connect step; defaults to `pinnedHttpRequest`. */
  requester?: PinnedRequester;
  lookup?: LookupFn;
  allowInsecureHttp?: boolean;
  allowedPorts?: readonly number[];
  workerId?: string;
  requestTimeoutMs?: number;
  leaseMs?: number;
  batchSize?: number;
  now?: () => Date;
  onAudit?: (tenantId: string, event: DeliveryAuditEvent) => void | Promise<void>;
  /** Called with claim, storage and audit failures that would otherwise be swallowed by the poll loop. */
  onError?: (err: unknown) => void;
}

export interface ProcessSummary {
  claimed: number;
  delivered: number;
  retried: number;
  dlq: number;
  /** Jobs whose lease was lost mid-flight (another worker reclaimed them). */
  fenced: number;
}

export interface EvidenceDeliveryWorker {
  processOnce(limit?: number): Promise<ProcessSummary>;
  start(pollIntervalMs?: number): void;
  stop(drainTimeoutMs?: number): Promise<void>;
}

type Outcome =
  | { kind: 'delivered'; httpStatus: number; externalId: string | null }
  | { kind: 'error'; terminal: boolean; httpStatus: number | null; error: string; unsigned?: boolean };

/** Maps a plain HTTP status (no redirect-following) to the delivery outcome shared by both transports. */
function classifyDeliveryStatus(status: number, requestId: string | null): Outcome {
  if (status >= 200 && status < 300) return { kind: 'delivered', httpStatus: status, externalId: requestId };
  if (status >= 300 && status < 400) return { kind: 'error', terminal: true, httpStatus: status, error: 'redirect refused (security policy)' };
  const retryable = status >= 500 || status === 408 || status === 429;
  return { kind: 'error', terminal: !retryable, httpStatus: status, error: `HTTP ${status}` };
}

function parsePayload(p: unknown): EvidenceDeliveryPayload | null {
  if (typeof p !== 'object' || p === null) return null;
  const o = p as Record<string, unknown>;
  if (typeof o.targetUrl !== 'string' || !(SINK_KINDS as readonly string[]).includes(o.sinkKind as string) || !('body' in o)) return null;
  return { targetUrl: o.targetUrl, sinkKind: o.sinkKind as SinkKind, body: o.body };
}

export function createEvidenceDeliveryWorker(opts: EvidenceDeliveryWorkerOptions): EvidenceDeliveryWorker {
  const { queue } = opts;
  const keyring = opts.deliveryKeyring ?? opts.keyring;
  if (!opts.signer && !keyring) throw new Error('evidence delivery worker requires a keyring, deliveryKeyring or signer');
  const signB64 = opts.signer ?? ((tenantId: string, data: Buffer) => sign(null, data, keyring!.privateKeyPem(tenantId)).toString('base64'));
  const reportError = (err: unknown): void => {
    try {
      opts.onError?.(err);
    } catch {
      // A failing error sink must not break the poll loop.
    }
  };
  // When no mock `fetchImpl` is injected, the DNS-pinned transport is the default.
  const fetchImpl = opts.fetchImpl;
  const requester = opts.requester ?? pinnedHttpRequest;
  const clock = opts.now ?? (() => new Date());
  const workerId = opts.workerId ?? `delivery-${randomUUID()}`;
  const requestTimeoutMs = opts.requestTimeoutMs ?? 10_000;
  const leaseMs = opts.leaseMs ?? Math.max(30_000, requestTimeoutMs * 3);
  const batchSize = opts.batchSize ?? 10;

  async function attempt(job: Job, payload: EvidenceDeliveryPayload, canonical: string, payloadSha256: string): Promise<Outcome> {
    // Resolve the signer before any network I/O (DNS or fetch). A missing key is a terminal
    // configuration error, never a retryable "network error".
    let signatureB64: string;
    try {
      signatureB64 = signB64(job.tenantId, deliveryPayloadSigningInput(payloadSha256));
    } catch (err) {
      return { kind: 'error', terminal: true, unsigned: true, httpStatus: null, error: `signing key unavailable for tenant ${job.tenantId}: ${err instanceof Error ? err.message : String(err)}` };
    }
    let safe: SafeDeliveryUrlResult;
    try {
      safe = await assertSafeDeliveryUrl(payload.targetUrl, await opts.allowedHosts(job.tenantId), {
        ...(opts.lookup ? { lookup: opts.lookup } : {}),
        ...(opts.allowInsecureHttp ? { allowInsecureHttp: true } : {}),
        ...(opts.allowedPorts ? { allowedPorts: opts.allowedPorts } : {}),
      });
    } catch (err) {
      if (err instanceof DeliveryUrlError) return { kind: 'error', terminal: !err.retryable, httpStatus: null, error: `unsafe delivery target: ${err.message}` };
      throw err;
    }
    const headers = {
      'Content-Type': 'application/json',
      'X-ARX-Payload-SHA256': payloadSha256,
      'X-ARX-Signature': signatureB64,
      'X-ARX-Signature-Context': DELIVERY_SIGNATURE_CONTEXT_HEADER,
      'X-ARX-Tenant': job.tenantId,
      'Idempotency-Key': job.idempotencyKey ?? job.id,
    };
    if (fetchImpl) {
      let res: Response;
      try {
        res = await fetchImpl(payload.targetUrl, {
          method: 'POST',
          redirect: 'manual',
          signal: AbortSignal.timeout(requestTimeoutMs),
          headers,
          body: canonical,
        });
      } catch (err) {
        return { kind: 'error', terminal: false, httpStatus: null, error: `network error: ${err instanceof Error ? err.message : String(err)}` };
      }
      await res.body?.cancel().catch(() => undefined);
      // `redirect: 'manual'` surfaces 3xx (or an opaque redirect, status 0): never follow it.
      if (res.type === 'opaqueredirect') return { kind: 'error', terminal: true, httpStatus: res.status || null, error: 'redirect refused (security policy)' };
      return classifyDeliveryStatus(res.status, res.headers.get('x-request-id'));
    }
    // DNS-pinned transport: the vetted address from the check is handed directly to the connect step.
    let result: PinnedDeliveryResponse;
    try {
      result = await requester({ url: safe.url, resolved: safe.resolved, headers, body: canonical, timeoutMs: requestTimeoutMs });
    } catch (err) {
      return { kind: 'error', terminal: false, httpStatus: null, error: `network error: ${err instanceof Error ? err.message : String(err)}` };
    }
    return classifyDeliveryStatus(result.status, result.requestId);
  }

  async function persistReceipt(job: Job, payload: EvidenceDeliveryPayload | null, payloadSha256: string, status: DeliveryStatus, outcome: Outcome): Promise<DeliveryReceipt> {
    const unsigned = {
      id: randomUUID(),
      jobId: job.id,
      tenantId: job.tenantId,
      sinkKind: payload?.sinkKind ?? 'webhook',
      targetUrl: payload?.targetUrl ?? '',
      payloadSha256,
      status,
      httpStatus: outcome.httpStatus,
      externalId: outcome.kind === 'delivered' ? outcome.externalId : null,
      attempt: job.attempt,
      error: outcome.kind === 'error' ? outcome.error : null,
      deliveredAt: clock().toISOString(),
    } satisfies Omit<DeliveryReceipt, 'signatureBase64' | 'receiptSha256'>;
    const receiptSha256 = sha256Hex(canonicalJson(unsigned));
    // A signing-unavailable failure is recorded as an unsigned configuration-failure receipt.
    const signatureBase64 = outcome.kind === 'error' && outcome.unsigned === true ? '' : signB64(job.tenantId, deliveryReceiptSigningInput(receiptSha256));
    const receipt: DeliveryReceipt = { ...unsigned, receiptSha256, signatureBase64 };
    await queue.recordDeliveryReceipt(receipt);
    return receipt;
  }

  async function processJob(job: Job, summary: ProcessSummary): Promise<void> {
    const leaseToken = job.leaseToken!;
    const payload = parsePayload(job.payload);
    let payloadSha256 = sha256Hex('');
    let outcome: Outcome;
    if (!payload) {
      outcome = { kind: 'error', terminal: true, httpStatus: null, error: 'invalid evidence-delivery payload' };
    } else {
      const canonical = canonicalJson(payload.body);
      payloadSha256 = sha256Hex(canonical);
      outcome = await attempt(job, payload, canonical, payloadSha256);
    }

    // Same transition the queue applies in `fail`: terminal, or the final attempt, dead-letters.
    const status: DeliveryStatus =
      outcome.kind === 'delivered' ? 'DELIVERED' : outcome.terminal || job.attempt >= job.maxAttempts ? 'DLQ' : 'FAILED';

    // Evidence first, state second: the receipt and audit entry must exist before the job leaves
    // LEASED. If either write fails, the job stays LEASED and is reclaimed after lease expiry.
    const receipt = await persistReceipt(job, payload, payloadSha256, status, outcome);
    await opts.onAudit?.(job.tenantId, {
      action: status === 'DELIVERED' ? 'evidence.delivery.delivered' : status === 'DLQ' ? 'evidence.delivery.dlq' : 'evidence.delivery.failed',
      resource: `job/${job.id}`,
      detail: { receiptId: receipt.id, receiptSha256: receipt.receiptSha256, payloadSha256, sinkKind: receipt.sinkKind, attempt: job.attempt, httpStatus: receipt.httpStatus, error: receipt.error },
    });

    if (outcome.kind === 'delivered') {
      if (await queue.complete(job.tenantId, job.id, leaseToken)) summary.delivered++;
      else summary.fenced++;
    } else {
      const after = await queue.fail(job.tenantId, job.id, leaseToken, outcome.error, { terminal: outcome.terminal });
      if (!after) summary.fenced++;
      else if (after.status === 'DLQ') summary.dlq++;
      else summary.retried++;
    }
  }

  async function processOnce(limit = batchSize): Promise<ProcessSummary> {
    const jobs = await queue.claim({ workerId, kinds: ['evidence-delivery'], limit, leaseMs });
    const summary: ProcessSummary = { claimed: jobs.length, delivered: 0, retried: 0, dlq: 0, fenced: 0 };
    await Promise.all(
      jobs.map((job) =>
        processJob(job, summary).catch((err: unknown) => {
          // Receipt/audit are written before the state change, so a storage/audit failure leaves
          // the job LEASED; its lease expires and it is retried.
          reportError(err);
        }),
      ),
    );
    return summary;
  }

  let running = false;
  let timer: NodeJS.Timeout | undefined;
  let active: Promise<unknown> | undefined;

  return {
    processOnce,
    start(pollIntervalMs = 1000) {
      if (running) return;
      running = true;
      const tick = (): void => {
        timer = undefined;
        active = processOnce()
          .catch(reportError)
          .finally(() => {
            active = undefined;
            if (running) timer = setTimeout(tick, pollIntervalMs).unref();
          });
      };
      timer = setTimeout(tick, 0).unref();
    },
    async stop(drainTimeoutMs = 10_000) {
      running = false;
      if (timer) clearTimeout(timer);
      timer = undefined;
      if (!active) return;
      let guard: NodeJS.Timeout | undefined;
      await Promise.race([active, new Promise<void>((resolve) => (guard = setTimeout(resolve, drainTimeoutMs).unref()))]);
      clearTimeout(guard);
    },
  };
}
