/**
 * Durable, tenant-scoped job queue for the ARX control plane (SQLite + Postgres backends).
 *
 * Every tenant-facing read/write binds `tenant_id` into the SQL `WHERE` clause. Only `claim`
 * spans tenants: it is the system worker's entry point and never takes a tenant id from a request.
 *
 * Lease-token fencing: `claim` stamps each job with a fresh random `lease_token`. `heartbeat`,
 * `complete` and `fail` match `(tenant_id, id, lease_token)` and `status = 'LEASED'`, so a worker
 * whose lease expired and was reclaimed by another worker gets `false` / `null` and can never
 * double-complete a job or overwrite the new holder's state.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import type { PgQueryExecutor } from './pg-store.js';

export const JOB_KINDS = ['evidence-delivery', 'drift-scan', 'worm-flush', 'policy-sync', 'remediation-campaign'] as const;
export type JobKind = (typeof JOB_KINDS)[number];
export const JOB_STATUSES = ['PENDING', 'LEASED', 'SUCCEEDED', 'FAILED', 'DLQ'] as const;
export type JobStatus = (typeof JOB_STATUSES)[number];
export const SINK_KINDS = ['siem', 'webhook', 'auditor', 'worm'] as const;
export type SinkKind = (typeof SINK_KINDS)[number];
export type DeliveryStatus = 'DELIVERED' | 'FAILED' | 'DLQ';

export const isJobKind = (v: unknown): v is JobKind => typeof v === 'string' && (JOB_KINDS as readonly string[]).includes(v);
export const isJobStatus = (v: unknown): v is JobStatus => typeof v === 'string' && (JOB_STATUSES as readonly string[]).includes(v);

export interface Job {
  id: string;
  tenantId: string;
  kind: JobKind;
  status: JobStatus;
  payload: unknown;
  idempotencyKey: string | null;
  attempt: number;
  maxAttempts: number;
  runAfter: string;
  leaseOwner: string | null;
  leaseToken: string | null;
  leaseExpiresAt: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
  /** RBAC role of the actor that enqueued the job (null when enqueued without a role, e.g. by the worker). */
  enqueuedByRole: string | null;
  /** Number of times this job has been requeued from DLQ/FAILED. */
  requeueCount: number;
}

export interface DeliveryReceipt {
  id: string;
  jobId: string;
  tenantId: string;
  sinkKind: SinkKind;
  targetUrl: string;
  payloadSha256: string;
  status: DeliveryStatus;
  httpStatus: number | null;
  externalId: string | null;
  attempt: number;
  error: string | null;
  deliveredAt: string;
  signatureBase64: string;
  receiptSha256: string;
}

export interface EnqueueInput {
  kind: JobKind;
  payload: unknown;
  idempotencyKey?: string;
  maxAttempts?: number;
  runAfter?: Date;
  enqueuedByRole?: string;
}

export interface ClaimOptions {
  workerId: string;
  kinds?: readonly JobKind[];
  limit?: number;
  leaseMs?: number;
}

export interface FailOptions {
  /** Non-retryable failure: go straight to `DLQ`. */
  terminal?: boolean;
}

export interface ListJobsFilter {
  status?: JobStatus;
  kind?: JobKind;
  limit?: number;
}

export interface BackoffOptions {
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  jitterRatio?: number;
}

export interface JobQueueOptions {
  now?: () => Date;
  defaultMaxAttempts?: number;
  defaultLeaseMs?: number;
  backoff?: BackoffOptions;
  rng?: () => number;
  /** Max concurrently active (PENDING/LEASED) jobs a single tenant may hold. Defaults to 1000. */
  maxActiveJobsPerTenant?: number;
  /** Max times a job may be requeued from DLQ/FAILED. Defaults to 5. */
  maxRequeues?: number;
}

/** Thrown when a tenant's active (PENDING/LEASED) job count would exceed `maxActiveJobsPerTenant`. */
export class JobQuotaError extends Error {
  constructor(
    readonly tenantId: string,
    readonly active: number,
    readonly max: number,
  ) {
    super(`tenant ${tenantId} has ${active} active jobs, at or above the per-tenant quota of ${max}`);
    this.name = 'JobQuotaError';
  }
}

/** Thrown when `requeue` would replay a job beyond `maxRequeues`. */
export class JobRequeueLimitError extends Error {
  constructor(
    readonly tenantId: string,
    readonly jobId: string,
    readonly requeueCount: number,
    readonly max: number,
  ) {
    super(`job ${jobId} in tenant ${tenantId} has been requeued ${requeueCount} times (limit ${max})`);
    this.name = 'JobRequeueLimitError';
  }
}

export interface DurableJobQueue {
  initSchema(): Promise<void>;
  enqueue(tenantId: string, input: EnqueueInput): Promise<{ job: Job; deduplicated: boolean }>;
  /** Leases up to `limit` runnable jobs (PENDING and due, or LEASED with an expired lease) across tenants. */
  claim(opts: ClaimOptions): Promise<Job[]>;
  heartbeat(tenantId: string, jobId: string, leaseToken: string, leaseMs: number): Promise<boolean>;
  complete(tenantId: string, jobId: string, leaseToken: string): Promise<Job | null>;
  fail(tenantId: string, jobId: string, leaseToken: string, error: string, opts?: FailOptions): Promise<Job | null>;
  /** Replays a `DLQ` / `FAILED` job; returns null for any other status or an unknown id. */
  requeue(tenantId: string, jobId: string): Promise<Job | null>;
  getJob(tenantId: string, jobId: string): Promise<Job | null>;
  listJobs(tenantId: string, filter?: ListJobsFilter): Promise<Job[]>;
  jobCountsByStatus(tenantId: string): Promise<Record<JobStatus, number>>;
  recordDeliveryReceipt(receipt: DeliveryReceipt): Promise<DeliveryReceipt>;
  getDeliveryReceipt(tenantId: string, receiptId: string): Promise<DeliveryReceipt | null>;
  listDeliveryReceipts(tenantId: string, filter?: { jobId?: string; limit?: number }): Promise<DeliveryReceipt[]>;
}

const DEFAULT_MAX_ATTEMPTS = 8;
const DEFAULT_LEASE_MS = 30_000;
const DEFAULT_MAX_ACTIVE_JOBS_PER_TENANT = 1000;
const DEFAULT_MAX_REQUEUES = 5;
const MAX_LIST_LIMIT = 500;
const DEFAULT_LIST_LIMIT = 100;

/** Exponential backoff `base * 2^(attempt-1)`, capped at `maxBackoffMs`, with ±`jitterRatio` jitter. */
export function computeBackoffMs(attempt: number, opts: BackoffOptions = {}, rng: () => number = Math.random): number {
  const { baseBackoffMs = 1000, maxBackoffMs = 300_000, jitterRatio = 0.2 } = opts;
  const exp = Math.min(maxBackoffMs, baseBackoffMs * 2 ** Math.max(0, attempt - 1));
  const jittered = exp * (1 + jitterRatio * (2 * rng() - 1));
  return Math.round(Math.min(maxBackoffMs, Math.max(0, jittered)));
}

/** Non-finite, missing or non-positive limits fall back to `dflt` (never `NaN` into SQL). */
const clampLimit = (n: number | undefined, dflt = DEFAULT_LIST_LIMIT): number =>
  typeof n === 'number' && Number.isFinite(n) && n >= 1 ? Math.min(MAX_LIST_LIMIT, Math.floor(n)) : dflt;

export const MIN_LEASE_MS = 1_000;
export const MAX_LEASE_MS = 3_600_000;
export const MAX_JOB_ATTEMPTS = 100;

/** Rejects negative/`NaN`/huge leases: a non-positive lease is already expired (lease theft). */
function assertLeaseMs(leaseMs: number): number {
  if (!Number.isSafeInteger(leaseMs) || leaseMs < MIN_LEASE_MS || leaseMs > MAX_LEASE_MS) {
    throw new RangeError(`leaseMs must be an integer in [${MIN_LEASE_MS}, ${MAX_LEASE_MS}], got ${String(leaseMs)}`);
  }
  return leaseMs;
}

const newLeaseToken = (): string => randomBytes(24).toString('base64url');

function emptyCounts(): Record<JobStatus, number> {
  return { PENDING: 0, LEASED: 0, SUCCEEDED: 0, FAILED: 0, DLQ: 0 };
}

// ── DDL ──────────────────────────────────────────────────────────────────────

const KIND_CHECK = JOB_KINDS.map((k) => `'${k}'`).join(',');
const STATUS_CHECK = JOB_STATUSES.map((s) => `'${s}'`).join(',');
const SINK_CHECK = SINK_KINDS.map((s) => `'${s}'`).join(',');

const INDEX_DDL = [
  `CREATE UNIQUE INDEX IF NOT EXISTS cp_jobs_idempotency_uq ON cp_jobs (tenant_id, kind, idempotency_key) WHERE idempotency_key IS NOT NULL`,
  `CREATE INDEX IF NOT EXISTS cp_jobs_claim_idx ON cp_jobs (status, run_after, lease_expires_at)`,
  `CREATE INDEX IF NOT EXISTS cp_delivery_receipts_job_idx ON cp_delivery_receipts (tenant_id, job_id)`,
];

export const SQLITE_JOB_QUEUE_DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS cp_jobs (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN (${KIND_CHECK})),
    status TEXT NOT NULL CHECK (status IN (${STATUS_CHECK})),
    payload_json TEXT NOT NULL,
    idempotency_key TEXT,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL,
    run_after TEXT NOT NULL,
    lease_owner TEXT,
    lease_token TEXT,
    lease_expires_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    enqueued_by_role TEXT,
    requeue_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  )`,
  `CREATE TABLE IF NOT EXISTS cp_delivery_receipts (
    id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    sink_kind TEXT NOT NULL CHECK (sink_kind IN (${SINK_CHECK})),
    target_url TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('DELIVERED','FAILED','DLQ')),
    http_status INTEGER,
    external_id TEXT,
    attempt INTEGER NOT NULL,
    error TEXT,
    delivered_at TEXT NOT NULL,
    signature_base64 TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
  )`,
  ...INDEX_DDL,
];

export const POSTGRES_JOB_QUEUE_DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS cp_jobs (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN (${KIND_CHECK})),
    status TEXT NOT NULL CHECK (status IN (${STATUS_CHECK})),
    payload_json TEXT NOT NULL,
    idempotency_key TEXT,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL,
    run_after TIMESTAMPTZ NOT NULL,
    lease_owner TEXT,
    lease_token TEXT,
    lease_expires_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    enqueued_by_role TEXT,
    requeue_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  )`,
  `CREATE TABLE IF NOT EXISTS cp_delivery_receipts (
    id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    sink_kind TEXT NOT NULL CHECK (sink_kind IN (${SINK_CHECK})),
    target_url TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('DELIVERED','FAILED','DLQ')),
    http_status INTEGER,
    external_id TEXT,
    attempt INTEGER NOT NULL,
    error TEXT,
    delivered_at TIMESTAMPTZ NOT NULL,
    signature_base64 TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
  )`,
  ...INDEX_DDL,
];

// ── row mapping ──────────────────────────────────────────────────────────────

type Row = Record<string, unknown>;
const iso = (v: unknown): string => (v instanceof Date ? v.toISOString() : String(v));
const isoOrNull = (v: unknown): string | null => (v === null || v === undefined ? null : iso(v));
const strOrNull = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));

function toJob(r: Row): Job {
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    kind: r.kind as JobKind,
    status: r.status as JobStatus,
    payload: JSON.parse(String(r.payload_json)) as unknown,
    idempotencyKey: strOrNull(r.idempotency_key),
    attempt: Number(r.attempt),
    maxAttempts: Number(r.max_attempts),
    runAfter: iso(r.run_after),
    leaseOwner: strOrNull(r.lease_owner),
    leaseToken: strOrNull(r.lease_token),
    leaseExpiresAt: isoOrNull(r.lease_expires_at),
    lastError: strOrNull(r.last_error),
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
    completedAt: isoOrNull(r.completed_at),
    enqueuedByRole: strOrNull(r.enqueued_by_role),
    requeueCount: Number(r.requeue_count ?? 0),
  };
}

function toReceipt(r: Row): DeliveryReceipt {
  return {
    id: String(r.id),
    jobId: String(r.job_id),
    tenantId: String(r.tenant_id),
    sinkKind: r.sink_kind as SinkKind,
    targetUrl: String(r.target_url),
    payloadSha256: String(r.payload_sha256),
    status: r.status as DeliveryStatus,
    httpStatus: r.http_status === null || r.http_status === undefined ? null : Number(r.http_status),
    externalId: strOrNull(r.external_id),
    attempt: Number(r.attempt),
    error: strOrNull(r.error),
    deliveredAt: iso(r.delivered_at),
    signatureBase64: String(r.signature_base64),
    receiptSha256: String(r.receipt_sha256),
  };
}

const RECEIPT_COLUMNS = 'id, job_id, tenant_id, sink_kind, target_url, payload_sha256, status, http_status, external_id, attempt, error, delivered_at, signature_base64, receipt_sha256';
const receiptParams = (r: DeliveryReceipt): unknown[] => [
  r.id, r.jobId, r.tenantId, r.sinkKind, r.targetUrl, r.payloadSha256, r.status, r.httpStatus, r.externalId, r.attempt, r.error, r.deliveredAt, r.signatureBase64, r.receiptSha256,
];

/** Decides the post-failure transition shared by both backends. */
function failureTransition(job: Job, opts: FailOptions | undefined, now: Date, backoff: BackoffOptions | undefined, rng: () => number): { status: JobStatus; runAfter: string; completedAt: string | null } {
  if (opts?.terminal === true || job.attempt >= job.maxAttempts) return { status: 'DLQ', runAfter: job.runAfter, completedAt: now.toISOString() };
  return { status: 'PENDING', runAfter: new Date(now.getTime() + computeBackoffMs(job.attempt, backoff, rng)).toISOString(), completedAt: null };
}

function validateEnqueue(input: EnqueueInput, defaultMax: number): number {
  if (!isJobKind(input.kind)) throw new Error(`invalid job kind: ${String(input.kind)}`);
  const max = input.maxAttempts ?? defaultMax;
  if (!Number.isInteger(max) || max < 1 || max > MAX_JOB_ATTEMPTS) throw new Error(`maxAttempts must be an integer in [1, ${MAX_JOB_ATTEMPTS}]`);
  return max;
}

// ── SQLite backend ───────────────────────────────────────────────────────────

/**
 * SQLite backend. Accepts a `ControlPlaneStore` (shares its `db` connection), a `node:sqlite`
 * `DatabaseSync`, or a database path.
 */
export function createSqliteJobQueue(source: { db: DatabaseSync } | DatabaseSync | string, opts: JobQueueOptions = {}): DurableJobQueue {
  const db = typeof source === 'string' ? new DatabaseSync(source) : source instanceof DatabaseSync ? source : source.db;
  const clock = opts.now ?? (() => new Date());
  const rng = opts.rng ?? Math.random;
  const defaultMax = opts.defaultMaxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const defaultLeaseMs = opts.defaultLeaseMs ?? DEFAULT_LEASE_MS;
  const maxActive = opts.maxActiveJobsPerTenant ?? DEFAULT_MAX_ACTIVE_JOBS_PER_TENANT;
  const maxRequeues = opts.maxRequeues ?? DEFAULT_MAX_REQUEUES;

  function tx<T>(fn: () => T): T {
    if (db.isTransaction) return fn();
    db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      db.exec('COMMIT');
      return out;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  const get = (tenantId: string, jobId: string): Job | null => {
    const r = db.prepare('SELECT * FROM cp_jobs WHERE tenant_id = ? AND id = ?').get(tenantId, jobId) as Row | undefined;
    return r ? toJob(r) : null;
  };
  const getLeased = (tenantId: string, jobId: string, leaseToken: string): Job | null => {
    const r = db.prepare("SELECT * FROM cp_jobs WHERE tenant_id = ? AND id = ? AND lease_token = ? AND status = 'LEASED'").get(tenantId, jobId, leaseToken) as Row | undefined;
    return r ? toJob(r) : null;
  };

  return {
    async initSchema() {
      for (const ddl of SQLITE_JOB_QUEUE_DDL) db.exec(ddl);
      // Migration-safe for a pre-existing table created before these columns existed.
      const cols = new Set((db.prepare('PRAGMA table_info(cp_jobs)').all() as Row[]).map((r) => String(r.name)));
      if (!cols.has('enqueued_by_role')) db.exec('ALTER TABLE cp_jobs ADD COLUMN enqueued_by_role TEXT');
      if (!cols.has('requeue_count')) db.exec('ALTER TABLE cp_jobs ADD COLUMN requeue_count INTEGER NOT NULL DEFAULT 0');
    },

    async enqueue(tenantId, input) {
      const max = validateEnqueue(input, defaultMax);
      const now = clock().toISOString();
      return tx(() => {
        // Idempotent retries deduplicate before the quota check: a replay must never fail quota.
        if (input.idempotencyKey != null) {
          const existing = db.prepare('SELECT * FROM cp_jobs WHERE tenant_id = ? AND kind = ? AND idempotency_key = ?').get(tenantId, input.kind, input.idempotencyKey) as Row | undefined;
          if (existing) return { job: toJob(existing), deduplicated: true };
        }
        const activeRow = db.prepare("SELECT COUNT(*) AS n FROM cp_jobs WHERE tenant_id = ? AND status IN ('PENDING','LEASED')").get(tenantId) as Row;
        const active = Number(activeRow.n ?? 0);
        if (active >= maxActive) throw new JobQuotaError(tenantId, active, maxActive);
        const id = randomUUID();
        const res = db
          .prepare(
            `INSERT INTO cp_jobs (id, tenant_id, kind, status, payload_json, idempotency_key, enqueued_by_role, attempt, max_attempts, run_after, created_at, updated_at)
             VALUES (?, ?, ?, 'PENDING', ?, ?, ?, 0, ?, ?, ?, ?)
             ON CONFLICT (tenant_id, kind, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
          )
          .run(id, tenantId, input.kind, JSON.stringify(input.payload ?? null), input.idempotencyKey ?? null, input.enqueuedByRole ?? null, max, (input.runAfter ?? clock()).toISOString(), now, now);
        if (Number(res.changes) > 0) return { job: get(tenantId, id)!, deduplicated: false };
        const existing = db.prepare('SELECT * FROM cp_jobs WHERE tenant_id = ? AND kind = ? AND idempotency_key = ?').get(tenantId, input.kind, input.idempotencyKey ?? null) as Row;
        return { job: toJob(existing), deduplicated: true };
      });
    },

    async claim(c) {
      const now = clock();
      const nowIso = now.toISOString();
      const leaseExpires = new Date(now.getTime() + assertLeaseMs(c.leaseMs ?? defaultLeaseMs)).toISOString();
      const limit = clampLimit(c.limit, 10);
      const kinds = c.kinds && c.kinds.length > 0 ? [...c.kinds] : null;
      const kindSql = kinds ? ` AND kind IN (${kinds.map(() => '?').join(',')})` : '';
      return tx(() => {
        // A lease that expired after the final attempt (crashed worker / poison job) goes to DLQ.
        db.prepare(
          `UPDATE cp_jobs SET status = 'DLQ', lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL,
             last_error = COALESCE(last_error, 'lease expired after final attempt'), completed_at = ?, updated_at = ?
           WHERE status = 'LEASED' AND lease_expires_at <= ? AND attempt >= max_attempts`,
        ).run(nowIso, nowIso, nowIso);
        const candidates = db
          .prepare(
            `SELECT tenant_id, id FROM cp_jobs
             WHERE ((status = 'PENDING' AND run_after <= ?) OR (status = 'LEASED' AND lease_expires_at <= ?))${kindSql}
             ORDER BY run_after ASC, created_at ASC LIMIT ?`,
          )
          .all(nowIso, nowIso, ...(kinds ?? []), limit) as Row[];
        const claimed: Job[] = [];
        const upd = db.prepare(
          `UPDATE cp_jobs SET status = 'LEASED', lease_owner = ?, lease_token = ?, lease_expires_at = ?, attempt = attempt + 1, updated_at = ?
           WHERE tenant_id = ? AND id = ?`,
        );
        for (const r of candidates) {
          upd.run(c.workerId, newLeaseToken(), leaseExpires, nowIso, String(r.tenant_id), String(r.id));
          claimed.push(get(String(r.tenant_id), String(r.id))!);
        }
        return claimed;
      });
    },

    async heartbeat(tenantId, jobId, leaseToken, leaseMs) {
      assertLeaseMs(leaseMs);
      const now = clock();
      const res = db
        .prepare("UPDATE cp_jobs SET lease_expires_at = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND lease_token = ? AND status = 'LEASED'")
        .run(new Date(now.getTime() + leaseMs).toISOString(), now.toISOString(), tenantId, jobId, leaseToken);
      return Number(res.changes) > 0;
    },

    async complete(tenantId, jobId, leaseToken) {
      const now = clock().toISOString();
      return tx(() => {
        const res = db
          .prepare(
            `UPDATE cp_jobs SET status = 'SUCCEEDED', lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, completed_at = ?, updated_at = ?
             WHERE tenant_id = ? AND id = ? AND lease_token = ? AND status = 'LEASED'`,
          )
          .run(now, now, tenantId, jobId, leaseToken);
        return Number(res.changes) > 0 ? get(tenantId, jobId) : null;
      });
    },

    async fail(tenantId, jobId, leaseToken, error, failOpts) {
      const now = clock();
      return tx(() => {
        const job = getLeased(tenantId, jobId, leaseToken);
        if (!job) return null;
        const t = failureTransition(job, failOpts, now, opts.backoff, rng);
        const res = db
          .prepare(
            `UPDATE cp_jobs SET status = ?, run_after = ?, completed_at = ?, last_error = ?, lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, updated_at = ?
             WHERE tenant_id = ? AND id = ? AND lease_token = ? AND status = 'LEASED'`,
          )
          .run(t.status, t.runAfter, t.completedAt, error, now.toISOString(), tenantId, jobId, leaseToken);
        return Number(res.changes) > 0 ? get(tenantId, jobId) : null;
      });
    },

    async requeue(tenantId, jobId) {
      const now = clock().toISOString();
      return tx(() => {
        // `requeue_count < ?` is enforced atomically in the UPDATE so a concurrent requeue
        // cannot exceed `maxRequeues` between a read and the increment.
        const res = db
          .prepare(
            `UPDATE cp_jobs SET status = 'PENDING', attempt = 0, requeue_count = requeue_count + 1, lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, run_after = ?, completed_at = NULL, updated_at = ?
             WHERE tenant_id = ? AND id = ? AND status IN ('DLQ','FAILED') AND requeue_count < ?`,
          )
          .run(now, now, tenantId, jobId, maxRequeues);
        if (Number(res.changes) > 0) return get(tenantId, jobId);
        const after = get(tenantId, jobId);
        if (after && (after.status === 'DLQ' || after.status === 'FAILED') && after.requeueCount >= maxRequeues) {
          throw new JobRequeueLimitError(tenantId, jobId, after.requeueCount, maxRequeues);
        }
        return null;
      });
    },

    async getJob(tenantId, jobId) {
      return get(tenantId, jobId);
    },

    async listJobs(tenantId, filter = {}) {
      const where = ['tenant_id = ?'];
      const params: (string | number)[] = [tenantId];
      if (filter.status) (where.push('status = ?'), params.push(filter.status));
      if (filter.kind) (where.push('kind = ?'), params.push(filter.kind));
      params.push(clampLimit(filter.limit));
      return (db.prepare(`SELECT * FROM cp_jobs WHERE ${where.join(' AND ')} ORDER BY created_at DESC, id LIMIT ?`).all(...params) as Row[]).map(toJob);
    },

    async jobCountsByStatus(tenantId) {
      const counts = emptyCounts();
      for (const r of db.prepare('SELECT status, COUNT(*) AS n FROM cp_jobs WHERE tenant_id = ? GROUP BY status').all(tenantId) as Row[]) {
        counts[r.status as JobStatus] = Number(r.n);
      }
      return counts;
    },

    async recordDeliveryReceipt(receipt) {
      db.prepare(`INSERT INTO cp_delivery_receipts (${RECEIPT_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(...(receiptParams(receipt) as (string | number | null)[]));
      return receipt;
    },

    async getDeliveryReceipt(tenantId, receiptId) {
      const r = db.prepare('SELECT * FROM cp_delivery_receipts WHERE tenant_id = ? AND id = ?').get(tenantId, receiptId) as Row | undefined;
      return r ? toReceipt(r) : null;
    },

    async listDeliveryReceipts(tenantId, filter = {}) {
      const limit = clampLimit(filter.limit);
      const rows = filter.jobId
        ? db.prepare('SELECT * FROM cp_delivery_receipts WHERE tenant_id = ? AND job_id = ? ORDER BY delivered_at DESC, attempt DESC LIMIT ?').all(tenantId, filter.jobId, limit)
        : db.prepare('SELECT * FROM cp_delivery_receipts WHERE tenant_id = ? ORDER BY delivered_at DESC, attempt DESC LIMIT ?').all(tenantId, limit);
      return (rows as Row[]).map(toReceipt);
    },
  };
}

// ── Postgres backend ─────────────────────────────────────────────────────────

/**
 * Postgres backend. `claim` is a single atomic `FOR UPDATE SKIP LOCKED` CTE, so concurrent
 * replicas never lease the same job. All values are bound parameters.
 */
export function createPostgresJobQueue(exec: PgQueryExecutor, opts: JobQueueOptions = {}): DurableJobQueue {
  const clock = opts.now ?? (() => new Date());
  const rng = opts.rng ?? Math.random;
  const defaultMax = opts.defaultMaxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const defaultLeaseMs = opts.defaultLeaseMs ?? DEFAULT_LEASE_MS;
  const maxActive = opts.maxActiveJobsPerTenant ?? DEFAULT_MAX_ACTIVE_JOBS_PER_TENANT;
  const maxRequeues = opts.maxRequeues ?? DEFAULT_MAX_REQUEUES;

  const one = (q: PgQueryExecutor, sql: string, params: readonly unknown[]): Promise<Row | null> =>
    q.query<Row>(sql, params).then((r) => r.rows[0] ?? null);
  const get = async (tenantId: string, jobId: string): Promise<Job | null> => {
    const r = await one(exec, 'SELECT * FROM cp_jobs WHERE tenant_id = $1 AND id = $2', [tenantId, jobId]);
    return r ? toJob(r) : null;
  };

  return {
    async initSchema() {
      for (const ddl of POSTGRES_JOB_QUEUE_DDL) await exec.query(ddl);
      // Migration-safe for a pre-existing table created before these columns existed.
      await exec.query('ALTER TABLE cp_jobs ADD COLUMN IF NOT EXISTS enqueued_by_role TEXT');
      await exec.query('ALTER TABLE cp_jobs ADD COLUMN IF NOT EXISTS requeue_count INTEGER NOT NULL DEFAULT 0');
    },

    async enqueue(tenantId, input) {
      const max = validateEnqueue(input, defaultMax);
      const now = clock().toISOString();
      const run = async (q: PgQueryExecutor): Promise<{ job: Job; deduplicated: boolean }> => {
        // Idempotent retries deduplicate before the quota check: a replay must never fail quota.
        if (input.idempotencyKey != null) {
          const existing = await one(q, 'SELECT * FROM cp_jobs WHERE tenant_id = $1 AND kind = $2 AND idempotency_key = $3', [tenantId, input.kind, input.idempotencyKey]);
          if (existing) return { job: toJob(existing), deduplicated: true };
        }
        const activeRow = await one(q, "SELECT COUNT(*) AS n FROM cp_jobs WHERE tenant_id = $1 AND status IN ('PENDING','LEASED')", [tenantId]);
        const active = Number(activeRow?.n ?? 0);
        if (active >= maxActive) throw new JobQuotaError(tenantId, active, maxActive);
        const inserted = await one(
          q,
          `INSERT INTO cp_jobs (id, tenant_id, kind, status, payload_json, idempotency_key, enqueued_by_role, attempt, max_attempts, run_after, created_at, updated_at)
           VALUES ($1, $2, $3, 'PENDING', $4, $5, $6, 0, $7, $8, $9, $10)
           ON CONFLICT (tenant_id, kind, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
           RETURNING *`,
          [randomUUID(), tenantId, input.kind, JSON.stringify(input.payload ?? null), input.idempotencyKey ?? null, input.enqueuedByRole ?? null, max, (input.runAfter ?? clock()).toISOString(), now, now],
        );
        if (inserted) return { job: toJob(inserted), deduplicated: false };
        const existing = await one(q, 'SELECT * FROM cp_jobs WHERE tenant_id = $1 AND kind = $2 AND idempotency_key = $3', [tenantId, input.kind, input.idempotencyKey ?? null]);
        if (!existing) throw new Error('enqueue conflict without an existing job');
        return { job: toJob(existing), deduplicated: true };
      };
      if (exec.transaction) {
        return exec.transaction(async (tx) => {
          // Serialize the per-tenant quota check so concurrent enqueues cannot exceed the limit.
          await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`cp_jobs:${tenantId}`]);
          return run(tx);
        });
      }
      return run(exec);
    },

    async claim(c) {
      const now = clock();
      const nowIso = now.toISOString();
      const leaseExpires = new Date(now.getTime() + assertLeaseMs(c.leaseMs ?? defaultLeaseMs)).toISOString();
      const kinds = c.kinds && c.kinds.length > 0 ? [...c.kinds] : null;
      await exec.query(
        `UPDATE cp_jobs SET status = 'DLQ', lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL,
           last_error = COALESCE(last_error, 'lease expired after final attempt'), completed_at = $1, updated_at = $1
         WHERE status = 'LEASED' AND lease_expires_at <= $1 AND attempt >= max_attempts`,
        [nowIso],
      );
      // Per-job lease token: a random batch prefix plus a fresh `gen_random_uuid()` per row.
      const { rows } = await exec.query<Row>(
        `WITH next_jobs AS (
           SELECT tenant_id, id FROM cp_jobs
           WHERE ((status = 'PENDING' AND run_after <= $1) OR (status = 'LEASED' AND lease_expires_at <= $1))
             AND ($2::text[] IS NULL OR kind = ANY($2::text[]))
           ORDER BY run_after ASC, created_at ASC
           FOR UPDATE SKIP LOCKED
           LIMIT $3
         )
         UPDATE cp_jobs j SET status = 'LEASED', lease_owner = $4, lease_token = $5 || '.' || gen_random_uuid()::text, lease_expires_at = $6, attempt = j.attempt + 1, updated_at = $1
         FROM next_jobs WHERE j.tenant_id = next_jobs.tenant_id AND j.id = next_jobs.id
         RETURNING j.*`,
        [nowIso, kinds, clampLimit(c.limit, 10), c.workerId, newLeaseToken(), leaseExpires],
      );
      return rows.map(toJob);
    },

    async heartbeat(tenantId, jobId, leaseToken, leaseMs) {
      assertLeaseMs(leaseMs);
      const now = clock();
      const res = await exec.query(
        "UPDATE cp_jobs SET lease_expires_at = $1, updated_at = $2 WHERE tenant_id = $3 AND id = $4 AND lease_token = $5 AND status = 'LEASED'",
        [new Date(now.getTime() + leaseMs).toISOString(), now.toISOString(), tenantId, jobId, leaseToken],
      );
      return (res.rowCount ?? 0) > 0;
    },

    async complete(tenantId, jobId, leaseToken) {
      const now = clock().toISOString();
      const r = await one(
        exec,
        `UPDATE cp_jobs SET status = 'SUCCEEDED', lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, completed_at = $1, updated_at = $1
         WHERE tenant_id = $2 AND id = $3 AND lease_token = $4 AND status = 'LEASED' RETURNING *`,
        [now, tenantId, jobId, leaseToken],
      );
      return r ? toJob(r) : null;
    },

    async fail(tenantId, jobId, leaseToken, error, failOpts) {
      const now = clock();
      const cur = await one(exec, "SELECT * FROM cp_jobs WHERE tenant_id = $1 AND id = $2 AND lease_token = $3 AND status = 'LEASED'", [tenantId, jobId, leaseToken]);
      if (!cur) return null;
      const t = failureTransition(toJob(cur), failOpts, now, opts.backoff, rng);
      const r = await one(
        exec,
        `UPDATE cp_jobs SET status = $1, run_after = $2, completed_at = $3, last_error = $4, lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, updated_at = $5
         WHERE tenant_id = $6 AND id = $7 AND lease_token = $8 AND status = 'LEASED' RETURNING *`,
        [t.status, t.runAfter, t.completedAt, error, now.toISOString(), tenantId, jobId, leaseToken],
      );
      return r ? toJob(r) : null;
    },

    async requeue(tenantId, jobId) {
      const now = clock().toISOString();
      // `requeue_count < $4` is enforced atomically in the UPDATE so a concurrent requeue
      // cannot exceed `maxRequeues` between a read and the increment.
      const r = await one(
        exec,
        `UPDATE cp_jobs SET status = 'PENDING', attempt = 0, requeue_count = requeue_count + 1, lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, run_after = $1, completed_at = NULL, updated_at = $1
         WHERE tenant_id = $2 AND id = $3 AND status IN ('DLQ','FAILED') AND requeue_count < $4 RETURNING *`,
        [now, tenantId, jobId, maxRequeues],
      );
      if (r) return toJob(r);
      const after = await one(exec, 'SELECT * FROM cp_jobs WHERE tenant_id = $1 AND id = $2', [tenantId, jobId]);
      if (after && (after.status === 'DLQ' || after.status === 'FAILED') && Number(after.requeue_count ?? 0) >= maxRequeues) {
        throw new JobRequeueLimitError(tenantId, jobId, Number(after.requeue_count ?? 0), maxRequeues);
      }
      return null;
    },

    getJob: get,

    async listJobs(tenantId, filter = {}) {
      const { rows } = await exec.query<Row>(
        `SELECT * FROM cp_jobs WHERE tenant_id = $1 AND ($2::text IS NULL OR status = $2) AND ($3::text IS NULL OR kind = $3)
         ORDER BY created_at DESC, id LIMIT $4`,
        [tenantId, filter.status ?? null, filter.kind ?? null, clampLimit(filter.limit)],
      );
      return rows.map(toJob);
    },

    async jobCountsByStatus(tenantId) {
      const counts = emptyCounts();
      const { rows } = await exec.query<Row>('SELECT status, COUNT(*) AS n FROM cp_jobs WHERE tenant_id = $1 GROUP BY status', [tenantId]);
      for (const r of rows) counts[r.status as JobStatus] = Number(r.n);
      return counts;
    },

    async recordDeliveryReceipt(receipt) {
      await exec.query(
        `INSERT INTO cp_delivery_receipts (${RECEIPT_COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
        receiptParams(receipt),
      );
      return receipt;
    },

    async getDeliveryReceipt(tenantId, receiptId) {
      const r = await one(exec, 'SELECT * FROM cp_delivery_receipts WHERE tenant_id = $1 AND id = $2', [tenantId, receiptId]);
      return r ? toReceipt(r) : null;
    },

    async listDeliveryReceipts(tenantId, filter = {}) {
      const { rows } = await exec.query<Row>(
        `SELECT * FROM cp_delivery_receipts WHERE tenant_id = $1 AND ($2::text IS NULL OR job_id = $2)
         ORDER BY delivered_at DESC, attempt DESC LIMIT $3`,
        [tenantId, filter.jobId ?? null, clampLimit(filter.limit)],
      );
      return rows.map(toReceipt);
    },
  };
}
