/**
 * Control-plane WORM evidence adapter over `@arx-sec/enterprise-sinks` (no cloud SDKs: S3 is
 * signed with pure-Node SigV4, GCS uses the JSON API with a caller-supplied bearer token).
 *
 * Objects are keyed deterministically as `tenants/<tenantId>/<kind>/<artifactId>.json` and
 * stored under COMPLIANCE-mode retention until `now + retentionDays`. A WORM receipt is
 * evidence of retention-bound storage, not a legal conclusion.
 *
 * Environment (read by `parseWormConfigFromEnv`):
 *   ARX_CP_WORM_MODE              off | local | s3 | gcs (default off)
 *   ARX_CP_WORM_RETENTION_DAYS    positive integer (default 365)
 *   ARX_CP_WORM_DIR               local store root (default /var/lib/arx/worm)
 *   ARX_CP_WORM_BUCKET            s3 / gcs bucket
 *   ARX_CP_WORM_REGION            s3 region
 *   ARX_CP_WORM_ENDPOINT          optional S3-compatible endpoint / GCS API endpoint
 *   ARX_CP_WORM_ACCESS_KEY_ID     s3 access key id
 *   ARX_CP_WORM_SECRET_ACCESS_KEY s3 secret access key
 *   ARX_CP_WORM_GCS_TOKEN         gcs OAuth2 bearer token
 */
import path from 'node:path';
import { canonicalJson } from '@arx-sec/ir';
import {
  GcsRetentionWormSink,
  LocalWormSink,
  S3ObjectLockWormSink,
  WormRetentionError,
  type FetchLike,
  type WormRetention,
  type WormRetentionReceipt,
} from '@arx-sec/enterprise-sinks';

export type WormMode = 'off' | 'local' | 's3' | 'gcs';
const MODES: readonly WormMode[] = ['off', 'local', 's3', 'gcs'];

export interface WormConfig {
  mode: WormMode;
  retentionDays: number;
  localDir?: string;
  bucket?: string;
  region?: string;
  endpoint?: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  gcsAccessToken?: string;
}

export class WormConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WormConfigError';
  }
}

export const DEFAULT_WORM_DIR = '/var/lib/arx/worm';
export const DEFAULT_WORM_RETENTION_DAYS = 365;

/** Reads the WORM configuration from the environment. Fails closed on any invalid or missing setting. */
export function parseWormConfigFromEnv(env: Record<string, string | undefined>): WormConfig {
  const opt = (name: string): string | undefined => {
    const v = env[name]?.trim();
    return v ? v : undefined;
  };
  const rawMode = (opt('ARX_CP_WORM_MODE') ?? 'off').toLowerCase();
  if (!(MODES as readonly string[]).includes(rawMode)) {
    throw new WormConfigError(`ARX_CP_WORM_MODE must be one of ${MODES.join(', ')} (got '${rawMode}')`);
  }
  const mode = rawMode as WormMode;

  const rawDays = opt('ARX_CP_WORM_RETENTION_DAYS');
  let retentionDays = DEFAULT_WORM_RETENTION_DAYS;
  if (rawDays !== undefined) {
    if (!/^\d+$/.test(rawDays) || Number(rawDays) <= 0 || !Number.isSafeInteger(Number(rawDays))) {
      throw new WormConfigError(`ARX_CP_WORM_RETENTION_DAYS must be a positive integer (got '${rawDays}')`);
    }
    retentionDays = Number(rawDays);
  }
  if (mode === 'off') return { mode, retentionDays };

  const required = (name: string): string => {
    const v = opt(name);
    if (!v) throw new WormConfigError(`${name} is required when ARX_CP_WORM_MODE=${mode}`);
    return v;
  };
  const endpoint = opt('ARX_CP_WORM_ENDPOINT');
  switch (mode) {
    case 'local':
      return { mode, retentionDays, localDir: opt('ARX_CP_WORM_DIR') ?? DEFAULT_WORM_DIR };
    case 's3':
      return {
        mode,
        retentionDays,
        bucket: required('ARX_CP_WORM_BUCKET'),
        region: required('ARX_CP_WORM_REGION'),
        accessKeyId: required('ARX_CP_WORM_ACCESS_KEY_ID'),
        secretAccessKey: required('ARX_CP_WORM_SECRET_ACCESS_KEY'),
        ...(endpoint ? { endpoint } : {}),
      };
    case 'gcs':
      return {
        mode,
        retentionDays,
        bucket: required('ARX_CP_WORM_BUCKET'),
        gcsAccessToken: required('ARX_CP_WORM_GCS_TOKEN'),
        ...(endpoint ? { endpoint } : {}),
      };
  }
}

export interface WormEvidenceInput {
  tenantId: string;
  kind: string;
  artifactId: string;
  payload: unknown;
  now?: Date;
}

export interface WormEvidenceReceipt {
  key: string;
  sha256: string;
  retainUntil: string;
  mode: WormMode;
}

export interface ControlPlaneWormAdapter {
  readonly mode: WormMode;
  readonly retentionDays: number;
  putEvidence(input: WormEvidenceInput): Promise<WormEvidenceReceipt>;
  /** Attempts a delete and reports whether retention refused it (local store only). */
  verifyDeleteRefused?(key: string): Promise<{ refused: boolean; code?: string }>;
}

export interface WormAdapterOptions {
  fetchImpl?: FetchLike;
  now?: () => Date;
}

const SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;

/** `tenants/<tenantId>/<kind>/<artifactId>.json`; every segment is validated so keys cannot escape their tenant prefix. */
export function wormObjectKey(tenantId: string, kind: string, artifactId: string): string {
  for (const [label, v] of [['tenantId', tenantId], ['kind', kind], ['artifactId', artifactId]] as const) {
    if (!SEGMENT_RE.test(v) || v.includes('..')) throw new WormConfigError(`invalid WORM key segment ${label}: '${v}'`);
  }
  return `tenants/${tenantId}/${kind}/${artifactId}.json`;
}

export function createControlPlaneWormAdapter(config: WormConfig, opts: WormAdapterOptions = {}): ControlPlaneWormAdapter {
  const { mode, retentionDays } = config;
  if (!Number.isSafeInteger(retentionDays) || retentionDays <= 0) throw new WormConfigError('retentionDays must be a positive integer');
  const sinkNow = opts.now ? { now: opts.now } : {};
  const fetchImpl = opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {};
  const need = (v: string | undefined, name: string): string => {
    if (!v) throw new WormConfigError(`${name} is required for WORM mode ${mode}`);
    return v;
  };

  let store: (key: string, data: Uint8Array, retention: WormRetention) => Promise<WormRetentionReceipt>;
  let local: LocalWormSink | undefined;
  switch (mode) {
    case 'off':
      store = () => Promise.reject(new WormConfigError('WORM evidence persistence is disabled'));
      break;
    case 'local': {
      const sink = new LocalWormSink({ rootDir: path.resolve(config.localDir ?? DEFAULT_WORM_DIR), ...sinkNow });
      local = sink;
      store = async (key, data, retention) => sink.store(key, data, retention);
      break;
    }
    case 's3': {
      const sink = new S3ObjectLockWormSink({
        bucket: need(config.bucket, 'bucket'),
        region: need(config.region, 'region'),
        accessKeyId: need(config.accessKeyId, 'accessKeyId'),
        secretAccessKey: need(config.secretAccessKey, 'secretAccessKey'),
        ...(config.endpoint ? { endpoint: config.endpoint } : {}),
        ...fetchImpl,
        ...sinkNow,
      });
      store = (key, data, retention) => sink.store(key, data, retention);
      break;
    }
    case 'gcs': {
      const sink = new GcsRetentionWormSink({
        bucket: need(config.bucket, 'bucket'),
        accessToken: need(config.gcsAccessToken, 'gcsAccessToken'),
        ...(config.endpoint ? { apiEndpoint: config.endpoint } : {}),
        ...fetchImpl,
        ...sinkNow,
      });
      store = (key, data, retention) => sink.store(key, data, retention);
      break;
    }
    default:
      throw new WormConfigError(`unknown WORM mode '${String(mode)}'`);
  }

  const adapter: ControlPlaneWormAdapter = {
    mode,
    retentionDays,
    async putEvidence(input) {
      const key = wormObjectKey(input.tenantId, input.kind, input.artifactId);
      const now = input.now ?? opts.now?.() ?? new Date();
      const retainUntilDate = new Date(now.getTime() + retentionDays * 86_400_000);
      const receipt = await store(key, Buffer.from(canonicalJson(input.payload), 'utf8'), { mode: 'COMPLIANCE', retainUntilDate });
      return { key, sha256: receipt.sha256, retainUntil: receipt.retainUntilDate, mode };
    },
  };
  if (local) {
    const sink = local;
    adapter.verifyDeleteRefused = async (key) => {
      try {
        sink.delete(key);
        return { refused: false };
      } catch (err) {
        if (err instanceof WormRetentionError) return { refused: true, code: err.code };
        throw err;
      }
    };
  }
  return adapter;
}
