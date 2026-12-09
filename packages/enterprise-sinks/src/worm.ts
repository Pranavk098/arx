/**
 * WORM immutable retention sinks (Sprint E2, W11b): SEC 17a-4 / FINRA 4511
 * evidence preservation. Three backends share one WormRetentionReceipt contract:
 *   - S3ObjectLockWormSink  (pure Node AWS SigV4 + Object Lock headers)
 *   - GcsRetentionWormSink  (GCS JSON API multipart upload with retention/hold)
 *   - LocalWormSink         (disk-backed, chmod 0444, .retention.json sidecar)
 * A WORM receipt is evidence of durable, retention-bound storage — not a legal
 * conclusion (I-5); the customer chooses the record format and retention policy.
 */
import { createHash, createHmac } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { sha256Hex } from '@arx-sec/ir';
import { defaultFetch, type FetchLike } from './fetch.js';

export type WormRetentionBackend = 's3-object-lock' | 'gcs-retention' | 'local-worm';
export type WormRetentionMode = 'COMPLIANCE' | 'GOVERNANCE';

export interface WormRetention {
  mode: WormRetentionMode;
  retainUntilDate: Date;
}

export interface WormRetentionReceipt {
  backend: WormRetentionBackend;
  objectKey: string;
  versionId: string;
  sha256: string;
  retentionMode: WormRetentionMode;
  retainUntilDate: string;
  storedAt: string;
}

export type WormRetentionErrorCode =
  | 'RETENTION_ACTIVE'
  | 'IMMUTABLE'
  | 'INVALID_RETENTION_DATE'
  | 'RETENTION_RECEIPT_MISSING';

export class WormRetentionError extends Error {
  readonly code: WormRetentionErrorCode;
  constructor(code: WormRetentionErrorCode, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = 'WormRetentionError';
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// AWS Signature Version 4 (pure node:crypto)
// ---------------------------------------------------------------------------

export interface AwsSigV4Input {
  method: string;
  host: string;
  /** Canonical URI; a leading slash is added when missing. */
  path?: string;
  /** Canonical query string (already URL-encoded). */
  query?: string;
  region: string;
  service: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  payload?: Uint8Array;
  /** Extra headers to sign (x-amz-object-lock-*, Content-MD5, content-type, ...). */
  headers?: Record<string, string>;
  /** Include `x-amz-content-sha256` as a signed header (default true; S3 uses it). */
  includeXAmzContentSha256?: boolean;
  amzDate?: Date;
}

function formatAmzDate(d: Date): string {
  return d.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
}

function normalizeHeaderValue(v: string): string {
  return v.trim().replace(/\s+/g, ' ');
}

function canonicalUri(p: string | undefined): string {
  if (!p || p === '') return '/';
  return p.startsWith('/') ? p : `/${p}`;
}

function hmac(key: string | Uint8Array, data: string | Uint8Array): Buffer {
  return createHmac('sha256', key).update(data).digest();
}

/** Computes AWS SigV4 request headers (including the Authorization header). */
export function buildAwsSigV4Headers(input: AwsSigV4Input): Record<string, string> {
  const amzDate = formatAmzDate(input.amzDate ?? new Date());
  const dateStamp = amzDate.slice(0, 8);
  const payload = input.payload ?? new Uint8Array(0);
  const payloadHash = sha256Hex(payload);

  const toSign: Record<string, string> = {
    host: input.host,
    'x-amz-date': amzDate,
  };
  if (input.includeXAmzContentSha256 !== false) toSign['x-amz-content-sha256'] = payloadHash;
  if (input.sessionToken) toSign['x-amz-security-token'] = input.sessionToken;
  for (const [k, v] of Object.entries(input.headers ?? {})) {
    const value = normalizeHeaderValue(v);
    if (value !== '') toSign[k.toLowerCase()] = value;
  }

  const signedNames = Object.keys(toSign).sort();
  const canonicalHeaders = signedNames.map((n) => `${n}:${toSign[n]}\n`).join('');
  const signedHeaders = signedNames.join(';');

  const canonicalRequest = [
    input.method,
    canonicalUri(input.path),
    input.query ?? '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const scope = `${dateStamp}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${sha256Hex(canonicalRequest)}`;

  const kDate = hmac(`AWS4${input.secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, input.region);
  const kService = hmac(kRegion, input.service);
  const kSigning = hmac(kService, 'aws4_request');
  const signature = hmac(kSigning, stringToSign).toString('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return { ...toSign, Authorization: authorization };
}

function encodeObjectKey(key: string): string {
  return key.split('/').map((seg) => encodeURIComponent(seg)).join('/');
}

function assertFutureRetention(now: Date, retainUntilDate: Date): void {
  if (retainUntilDate.getTime() <= now.getTime()) {
    throw new WormRetentionError(
      'INVALID_RETENTION_DATE',
      `retainUntilDate ${retainUntilDate.toISOString()} must be in the future`,
    );
  }
}

// ---------------------------------------------------------------------------
// S3 Object Lock
// ---------------------------------------------------------------------------

export interface S3ObjectLockSinkOptions {
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  /** Optional S3-compatible endpoint; defaults to the AWS virtual-hosted URL. */
  endpoint?: string;
  fetchImpl?: FetchLike;
  now?: () => Date;
}

export class S3ObjectLockWormSink {
  private readonly host: string;
  private readonly baseUrl: string;

  constructor(private readonly opts: S3ObjectLockSinkOptions) {
    this.host = opts.endpoint ? new URL(opts.endpoint).host : `${opts.bucket}.s3.${opts.region}.amazonaws.com`;
    this.baseUrl = (opts.endpoint ?? `https://${this.host}`).replace(/\/+$/, '');
  }

  async store(objectKey: string, data: Uint8Array, retention: WormRetention): Promise<WormRetentionReceipt> {
    const now = (this.opts.now ?? (() => new Date()))();
    assertFutureRetention(now, retention.retainUntilDate);
    const fetchImpl = this.opts.fetchImpl ?? defaultFetch;
    const body = Buffer.from(data);
    const contentMd5 = createHash('md5').update(body).digest('base64');
    const signed = buildAwsSigV4Headers({
      method: 'PUT',
      host: this.host,
      path: encodeObjectKey(objectKey),
      region: this.opts.region,
      service: 's3',
      accessKeyId: this.opts.accessKeyId,
      secretAccessKey: this.opts.secretAccessKey,
      sessionToken: this.opts.sessionToken,
      payload: body,
      headers: {
        'content-type': 'application/json',
        'content-md5': contentMd5,
        'x-amz-object-lock-mode': retention.mode,
        'x-amz-object-lock-retain-until-date': retention.retainUntilDate.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      },
    });

    const res = await fetchImpl(`${this.baseUrl}/${encodeObjectKey(objectKey)}`, {
      method: 'PUT',
      headers: signed,
      body,
    });
    if (!res.ok) throw new Error(`S3ObjectLockWormSink: upload failed with HTTP ${res.status}`);
    const versionId = res.headers.get('x-amz-version-id');
    if (!versionId) throw new WormRetentionError('RETENTION_RECEIPT_MISSING', 'S3 response missing x-amz-version-id');
    return {
      backend: 's3-object-lock',
      objectKey,
      versionId,
      sha256: sha256Hex(body),
      retentionMode: retention.mode,
      retainUntilDate: retention.retainUntilDate.toISOString(),
      storedAt: now.toISOString(),
    };
  }
}

// ---------------------------------------------------------------------------
// GCS retention lock
// ---------------------------------------------------------------------------

export interface GcsRetentionSinkOptions {
  bucket: string;
  /** OAuth2 bearer token supplied by the caller (no SDK). */
  accessToken: string;
  apiEndpoint?: string;
  fetchImpl?: FetchLike;
  now?: () => Date;
}

function buildGcsMultipart(metadata: unknown, data: Uint8Array, boundary: string): Uint8Array {
  const head = Buffer.from(
    `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n` +
      `--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`,
    'utf8',
  );
  const tail = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');
  return Buffer.concat([head, Buffer.from(data), tail]);
}

export class GcsRetentionWormSink {
  private readonly api: string;

  constructor(private readonly opts: GcsRetentionSinkOptions) {
    this.api = (opts.apiEndpoint ?? 'https://storage.googleapis.com').replace(/\/+$/, '');
  }

  async store(objectKey: string, data: Uint8Array, retention: WormRetention): Promise<WormRetentionReceipt> {
    const now = (this.opts.now ?? (() => new Date()))();
    assertFutureRetention(now, retention.retainUntilDate);
    const fetchImpl = this.opts.fetchImpl ?? defaultFetch;
    const metadata = {
      name: objectKey,
      temporaryHold: true,
      retention: {
        mode: retention.mode === 'COMPLIANCE' ? 'Locked' : 'Unlocked',
        retainUntilTime: retention.retainUntilDate.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      },
    };
    const boundary = `arx-${Date.now().toString(16)}`;
    const url = `${this.api}/upload/storage/v1/b/${encodeURIComponent(this.opts.bucket)}/o?uploadType=multipart&name=${encodeURIComponent(objectKey)}`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.opts.accessToken}`,
        'Content-Type': `multipart/related; boundary=${boundary}`,
      },
      body: buildGcsMultipart(metadata, data, boundary),
    });
    if (!res.ok) throw new Error(`GcsRetentionWormSink: upload failed with HTTP ${res.status}`);
    const obj = (await res.json()) as { generation?: string; name?: string };
    if (!obj.generation) throw new WormRetentionError('RETENTION_RECEIPT_MISSING', 'GCS response missing generation');
    return {
      backend: 'gcs-retention',
      objectKey,
      versionId: obj.generation,
      sha256: sha256Hex(data),
      retentionMode: retention.mode,
      retainUntilDate: retention.retainUntilDate.toISOString(),
      storedAt: now.toISOString(),
    };
  }
}

// ---------------------------------------------------------------------------
// Local disk-backed WORM (deterministic attempted-delete verification)
// ---------------------------------------------------------------------------

export interface LocalWormSinkOptions {
  rootDir: string;
  now?: () => Date;
}

interface LocalRetentionMetadata {
  objectKey: string;
  retainUntilDate: string;
  retentionMode: WormRetentionMode;
  sha256: string;
  versionId: string;
  storedAt: string;
}

export class LocalWormSink {
  private readonly rootDir: string;
  private readonly now: () => Date;

  constructor(opts: LocalWormSinkOptions) {
    this.rootDir = opts.rootDir;
    this.now = opts.now ?? (() => new Date());
    mkdirSync(this.rootDir, { recursive: true });
  }

  store(objectKey: string, data: Uint8Array, retention: WormRetention): WormRetentionReceipt {
    const now = this.now();
    assertFutureRetention(now, retention.retainUntilDate);
    const objectPath = this.resolve(objectKey);
    if (existsSync(objectPath)) {
      throw new WormRetentionError('IMMUTABLE', `object ${objectKey} is already stored; WORM storage is append-only`);
    }
    mkdirSync(path.dirname(objectPath), { recursive: true });
    const body = Buffer.from(data);
    writeFileSync(objectPath, body);
    chmodSync(objectPath, 0o444);
    const meta: LocalRetentionMetadata = {
      objectKey,
      retainUntilDate: retention.retainUntilDate.toISOString(),
      retentionMode: retention.mode,
      sha256: sha256Hex(body),
      versionId: 'local',
      storedAt: now.toISOString(),
    };
    writeFileSync(this.sidecarPath(objectPath), JSON.stringify(meta, null, 2), 'utf8');
    return {
      backend: 'local-worm',
      objectKey,
      versionId: 'local',
      sha256: meta.sha256,
      retentionMode: retention.mode,
      retainUntilDate: meta.retainUntilDate,
      storedAt: meta.storedAt,
    };
  }

  delete(objectKey: string): void {
    const objectPath = this.resolve(objectKey);
    const meta = this.readMeta(objectPath);
    const retainUntil = new Date(meta.retainUntilDate);
    if (this.now().getTime() < retainUntil.getTime()) {
      throw new WormRetentionError('RETENTION_ACTIVE', `object ${objectKey} is under retention until ${meta.retainUntilDate}`);
    }
    chmodSync(objectPath, 0o666);
    rmSync(objectPath, { force: true });
    rmSync(this.sidecarPath(objectPath), { force: true });
  }

  private resolve(objectKey: string): string {
    const abs = path.resolve(this.rootDir, objectKey);
    if (abs !== this.rootDir && !abs.startsWith(this.rootDir + path.sep)) {
      throw new Error('LocalWormSink: objectKey must not escape the WORM root directory');
    }
    return abs;
  }

  private sidecarPath(objectPath: string): string {
    return `${objectPath}.retention.json`;
  }

  private readMeta(objectPath: string): LocalRetentionMetadata {
    const sidecar = this.sidecarPath(objectPath);
    if (!existsSync(sidecar)) throw new Error(`LocalWormSink: no retention metadata for ${objectPath}`);
    return JSON.parse(readFileSync(sidecar, 'utf8')) as LocalRetentionMetadata;
  }
}
