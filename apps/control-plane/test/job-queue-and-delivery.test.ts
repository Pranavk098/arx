import { createPublicKey, verify } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import {
  ControlPlaneStore,
  PostgresControlPlaneStore,
  TenantKeyring,
  buildPolicyBundle,
  createControlPlaneServer,
  createControlPlaneStoreFromEnv,
  createJobQueueForHandle,
  provisionTenant,
  signPolicyBundle,
  verifySignedPolicyBundle,
  type PgQueryExecutor,
  type Tenant,
  type TrustedIdpConfig,
} from '../src/index.js';
import {
  POSTGRES_JOB_QUEUE_DDL,
  SQLITE_JOB_QUEUE_DDL,
  JobQuotaError,
  JobRequeueLimitError,
  computeBackoffMs,
  createPostgresJobQueue,
  createSqliteJobQueue,
  type DeliveryReceipt,
  type DurableJobQueue,
} from '../src/job-queue.js';
import {
  DELIVERY_PAYLOAD_SIGNING_CONTEXT,
  DELIVERY_RECEIPT_SIGNING_CONTEXT,
  assertSafeDeliveryUrl,
  createEvidenceDeliveryWorker,
  isBlockedAddress,
  pinnedHttpRequest,
  type LookupFn,
  type PinnedRequester,
} from '../src/delivery-worker.js';
import { ROLE_GROUP_MAP, SESSION_SECRET, claimsFor, mintJwt, startHarness } from './helpers.js';

const T0 = Date.parse('2026-12-07T00:00:00.000Z');

function fakeClock() {
  let ms = T0;
  return { now: () => new Date(ms), advance: (d: number) => void (ms += d) };
}

async function sqliteQueue(clock = fakeClock(), extra: Parameters<typeof createSqliteJobQueue>[1] = {}) {
  const store = new ControlPlaneStore();
  const queue = createSqliteJobQueue(store, { now: clock.now, rng: () => 0.5, ...extra });
  await queue.initSchema();
  await queue.initSchema(); // idempotent
  return { store, queue, clock };
}

describe('computeBackoffMs', () => {
  it('is exponential, capped, and jittered within ±jitterRatio', () => {
    const mid = () => 0.5;
    expect(computeBackoffMs(1, {}, mid)).toBe(1000);
    expect(computeBackoffMs(2, {}, mid)).toBe(2000);
    expect(computeBackoffMs(5, {}, mid)).toBe(16_000);
    expect(computeBackoffMs(30, {}, mid)).toBe(300_000);
    expect(computeBackoffMs(3, { jitterRatio: 0.2 }, () => 0)).toBe(3200);
    expect(computeBackoffMs(3, { jitterRatio: 0.2 }, () => 1)).toBe(4800);
    expect(computeBackoffMs(30, { jitterRatio: 0.2 }, () => 1)).toBe(300_000);
    expect(computeBackoffMs(2, { baseBackoffMs: 50, maxBackoffMs: 70, jitterRatio: 0 })).toBe(70);
  });
});

describe('DDL', () => {
  it('is idempotent and declares tenant-scoped keys, the idempotency unique index and the claim index', () => {
    for (const ddl of [SQLITE_JOB_QUEUE_DDL, POSTGRES_JOB_QUEUE_DDL]) {
      const all = ddl.join('\n');
      expect(ddl.every((d) => /IF NOT EXISTS/.test(d))).toBe(true);
      expect(all.match(/PRIMARY KEY \(tenant_id, id\)/g)).toHaveLength(2);
      expect(all).toContain('ON cp_jobs (tenant_id, kind, idempotency_key) WHERE idempotency_key IS NOT NULL');
      expect(all).toContain('ON cp_jobs (status, run_after, lease_expires_at)');
    }
  });
});

describe('SQLite durable job queue', () => {
  it('deduplicates enqueue on (tenant, kind, idempotencyKey) and scopes it per tenant', async () => {
    const { queue, store } = await sqliteQueue();
    const a = await queue.enqueue('t1', { kind: 'evidence-delivery', payload: { n: 1 }, idempotencyKey: 'k1' });
    const b = await queue.enqueue('t1', { kind: 'evidence-delivery', payload: { n: 2 }, idempotencyKey: 'k1' });
    const c = await queue.enqueue('t2', { kind: 'evidence-delivery', payload: { n: 3 }, idempotencyKey: 'k1' });
    const d = await queue.enqueue('t1', { kind: 'drift-scan', payload: {}, idempotencyKey: 'k1' });
    const e = await queue.enqueue('t1', { kind: 'evidence-delivery', payload: {} });
    const f = await queue.enqueue('t1', { kind: 'evidence-delivery', payload: {} });
    expect(a.deduplicated).toBe(false);
    expect(b).toEqual({ job: a.job, deduplicated: true });
    expect(b.job.payload).toEqual({ n: 1 });
    expect(c.deduplicated).toBe(false);
    expect(d.deduplicated).toBe(false);
    expect(e.job.id).not.toBe(f.job.id);
    expect(await queue.getJob('t2', a.job.id)).toBeNull();
    expect((await queue.listJobs('t1')).map((j) => j.id).sort()).toEqual([a.job.id, d.job.id, e.job.id, f.job.id].sort());
    expect(await queue.jobCountsByStatus('t1')).toEqual({ PENDING: 4, LEASED: 0, SUCCEEDED: 0, FAILED: 0, DLQ: 0 });
    expect((await queue.listJobs('t1', { kind: 'drift-scan' })).map((j) => j.id)).toEqual([d.job.id]);
    store.close();
  });

  it('fences heartbeat/complete/fail by lease token: a reclaimed stale worker cannot double-complete', async () => {
    const { queue, clock, store } = await sqliteQueue();
    const { job } = await queue.enqueue('t1', { kind: 'worm-flush', payload: {} });
    const [w1] = await queue.claim({ workerId: 'w1', leaseMs: 1000 });
    expect(w1).toMatchObject({ id: job.id, status: 'LEASED', leaseOwner: 'w1', attempt: 1 });
    expect(await queue.claim({ workerId: 'w2' })).toEqual([]); // still leased
    expect(await queue.heartbeat('t1', job.id, w1!.leaseToken!, 1000)).toBe(true);
    expect(await queue.heartbeat('t2', job.id, w1!.leaseToken!, 1000)).toBe(false); // cross-tenant

    clock.advance(1001); // w1 pauses past its lease
    const [w2] = await queue.claim({ workerId: 'w2', leaseMs: 1000 });
    expect(w2).toMatchObject({ id: job.id, leaseOwner: 'w2', attempt: 2 });
    expect(w2!.leaseToken).not.toBe(w1!.leaseToken);

    expect(await queue.heartbeat('t1', job.id, w1!.leaseToken!, 1000)).toBe(false);
    expect(await queue.complete('t1', job.id, w1!.leaseToken!)).toBeNull();
    expect(await queue.fail('t1', job.id, w1!.leaseToken!, 'stale')).toBeNull();
    const done = await queue.complete('t1', job.id, w2!.leaseToken!);
    expect(done).toMatchObject({ status: 'SUCCEEDED', leaseToken: null });
    expect(await queue.complete('t1', job.id, w2!.leaseToken!)).toBeNull(); // no double completion
    store.close();
  });

  it('retries with exponential backoff, then moves to DLQ at maxAttempts; terminal failures DLQ immediately; requeue replays', async () => {
    const { queue, clock, store } = await sqliteQueue();
    const { job } = await queue.enqueue('t1', { kind: 'policy-sync', payload: {}, maxAttempts: 2 });
    const [c1] = await queue.claim({ workerId: 'w' });
    const f1 = await queue.fail('t1', job.id, c1!.leaseToken!, 'boom 1');
    expect(f1).toMatchObject({ status: 'PENDING', lastError: 'boom 1', leaseToken: null });
    expect(Date.parse(f1!.runAfter) - clock.now().getTime()).toBe(1000);
    expect(await queue.claim({ workerId: 'w' })).toEqual([]); // not yet due
    clock.advance(1000);
    const [c2] = await queue.claim({ workerId: 'w' });
    const f2 = await queue.fail('t1', job.id, c2!.leaseToken!, 'boom 2');
    expect(f2).toMatchObject({ status: 'DLQ', attempt: 2, lastError: 'boom 2' });
    expect(f2!.completedAt).not.toBeNull();

    expect(await queue.requeue('t2', job.id)).toBeNull(); // cross-tenant
    const r = await queue.requeue('t1', job.id);
    expect(r).toMatchObject({ status: 'PENDING', attempt: 0, leaseOwner: null, leaseToken: null, leaseExpiresAt: null, runAfter: clock.now().toISOString() });
    expect(await queue.requeue('t1', job.id)).toBeNull(); // only DLQ/FAILED

    const { job: t } = await queue.enqueue('t1', { kind: 'drift-scan', payload: {}, maxAttempts: 5 });
    const claimed = await queue.claim({ workerId: 'w', kinds: ['drift-scan'] });
    expect(claimed.map((j) => j.id)).toEqual([t.id]);
    expect(await queue.fail('t1', t.id, claimed[0]!.leaseToken!, 'bad request', { terminal: true })).toMatchObject({ status: 'DLQ', attempt: 1 });
    expect((await queue.jobCountsByStatus('t1')).DLQ).toBe(1);
    store.close();
  });

  it('dead-letters a job whose final-attempt lease expired (crashed worker / poison job)', async () => {
    const { queue, clock, store } = await sqliteQueue();
    const { job } = await queue.enqueue('t1', { kind: 'remediation-campaign', payload: {}, maxAttempts: 1 });
    await queue.claim({ workerId: 'w', leaseMs: 1000 });
    clock.advance(1001);
    expect(await queue.claim({ workerId: 'w' })).toEqual([]);
    expect(await queue.getJob('t1', job.id)).toMatchObject({ status: 'DLQ', lastError: 'lease expired after final attempt' });
    store.close();
  });

  it('rejects out-of-range leaseMs in claim/heartbeat (W30 A12: negative-lease theft, NaN crash)', async () => {
    const { queue, store } = await sqliteQueue();
    const { job } = await queue.enqueue('t1', { kind: 'drift-scan', payload: {} });
    for (const leaseMs of [-1, 0, 999, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 3_600_001]) {
      await expect(queue.claim({ workerId: 'A', leaseMs }), String(leaseMs)).rejects.toBeInstanceOf(RangeError);
    }
    // Nothing was claimed by the rejected calls, so a second worker cannot steal a "pre-expired" lease.
    const [a] = await queue.claim({ workerId: 'A', leaseMs: 1000 });
    expect(a).toMatchObject({ id: job.id, status: 'LEASED' });
    expect(await queue.claim({ workerId: 'B', leaseMs: 1000 })).toEqual([]);
    for (const leaseMs of [Number.NaN, -1000, 0, 3_600_001]) {
      await expect(queue.heartbeat('t1', job.id, a!.leaseToken!, leaseMs), String(leaseMs)).rejects.toBeInstanceOf(RangeError);
    }
    expect(await queue.heartbeat('t1', job.id, a!.leaseToken!, 3_600_000)).toBe(true);
    expect(await queue.complete('t1', job.id, a!.leaseToken!)).toMatchObject({ status: 'SUCCEEDED' });
    store.close();
  });

  it('maps NaN / non-finite / non-positive limits to the default instead of binding NaN (W30 A12)', async () => {
    const { queue, store } = await sqliteQueue();
    for (let i = 0; i < 3; i++) await queue.enqueue('t1', { kind: 'drift-scan', payload: i });
    for (const limit of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -5]) {
      expect(await queue.listJobs('t1', { limit }), String(limit)).toHaveLength(3);
      expect(await queue.listDeliveryReceipts('t1', { limit }), String(limit)).toEqual([]);
    }
    expect(await queue.listJobs('t1', { limit: 2.9 })).toHaveLength(2);
    expect(await queue.claim({ workerId: 'w', limit: Number.NaN })).toHaveLength(3);
    store.close();
  });

  it('caps maxAttempts at 100 in the library, not just the HTTP layer (W30 A12)', async () => {
    const { queue, store } = await sqliteQueue();
    for (const maxAttempts of [0, -1, 1.5, 101, 1e9, Number.NaN]) {
      await expect(queue.enqueue('t1', { kind: 'drift-scan', payload: {}, maxAttempts }), String(maxAttempts)).rejects.toThrow(/maxAttempts/);
    }
    expect((await queue.enqueue('t1', { kind: 'drift-scan', payload: {}, maxAttempts: 100 })).job.maxAttempts).toBe(100);
    store.close();
  });

  it('accepts a DatabaseSync or a path in place of the store', async () => {
    const q = createSqliteJobQueue(':memory:');
    await q.initSchema();
    expect((await q.enqueue('t', { kind: 'drift-scan', payload: 1 })).job.payload).toBe(1);
  });

  it('migrates an existing cp_jobs table that is missing requeue_count / enqueued_by_role', async () => {
    const store = new ControlPlaneStore();
    const q1 = createSqliteJobQueue(store);
    await q1.initSchema();
    store.db.exec('ALTER TABLE cp_jobs DROP COLUMN requeue_count');
    store.db.exec('ALTER TABLE cp_jobs DROP COLUMN enqueued_by_role');
    const q2 = createSqliteJobQueue(store);
    await q2.initSchema();
    expect((await q2.enqueue('t', { kind: 'drift-scan', payload: 1, enqueuedByRole: 'developer' })).job).toMatchObject({ enqueuedByRole: 'developer', requeueCount: 0 });
    store.close();
  });

  it('enforces the per-tenant active-job quota, still dedupes idempotent retries, and leaves other tenants alone', async () => {
    const { queue, store } = await sqliteQueue(fakeClock(), { maxActiveJobsPerTenant: 2 });
    const a = await queue.enqueue('t1', { kind: 'drift-scan', payload: 1, idempotencyKey: 'k1' });
    await queue.enqueue('t1', { kind: 'drift-scan', payload: 2 });
    await expect(queue.enqueue('t1', { kind: 'drift-scan', payload: 3 })).rejects.toBeInstanceOf(JobQuotaError);
    // Idempotent retry of the first job dedupes without failing the quota check.
    expect(await queue.enqueue('t1', { kind: 'drift-scan', payload: 999, idempotencyKey: 'k1' })).toEqual({ job: a.job, deduplicated: true });
    // A different tenant is unaffected by t1's exhaustion.
    expect((await queue.enqueue('t2', { kind: 'drift-scan', payload: 1 })).deduplicated).toBe(false);
    expect((await queue.jobCountsByStatus('t1')).PENDING).toBe(2);
    expect((await queue.jobCountsByStatus('t2')).PENDING).toBe(1);
    store.close();
  });

  it('persists enqueuedByRole and increments requeueCount on requeue, failing closed at maxRequeues', async () => {
    const { queue, store } = await sqliteQueue(fakeClock(), { maxRequeues: 2 });
    const { job } = await queue.enqueue('t1', { kind: 'drift-scan', payload: {}, maxAttempts: 1, enqueuedByRole: 'developer' });
    expect((await queue.getJob('t1', job.id))).toMatchObject({ enqueuedByRole: 'developer', requeueCount: 0 });

    const [l1] = await queue.claim({ workerId: 'w' });
    await queue.fail('t1', job.id, l1!.leaseToken!, 'boom'); // maxAttempts 1 → DLQ
    expect((await queue.getJob('t1', job.id))!.status).toBe('DLQ');
    expect((await queue.requeue('t1', job.id))).toMatchObject({ status: 'PENDING', requeueCount: 1, attempt: 0 });

    const [l2] = await queue.claim({ workerId: 'w' });
    await queue.fail('t1', job.id, l2!.leaseToken!, 'boom', { terminal: true });
    expect((await queue.requeue('t1', job.id))).toMatchObject({ status: 'PENDING', requeueCount: 2 });

    const [l3] = await queue.claim({ workerId: 'w' });
    await queue.fail('t1', job.id, l3!.leaseToken!, 'boom', { terminal: true });
    await expect(queue.requeue('t1', job.id)).rejects.toBeInstanceOf(JobRequeueLimitError);
    expect((await queue.getJob('t1', job.id))!.requeueCount).toBe(2);
    store.close();
  });
});

describe('Postgres durable job queue (SQL contract)', () => {
  class RecordingPg implements PgQueryExecutor {
    readonly log: Array<{ sql: string; params: readonly unknown[] }> = [];
    constructor(private readonly respond: (sql: string, params: readonly unknown[]) => Record<string, unknown>[] = () => []) {}
    async query<R = Record<string, unknown>>(sql: string, params: readonly unknown[] = []) {
      this.log.push({ sql, params });
      const rows = this.respond(sql, params) as R[];
      return { rows, rowCount: rows.length };
    }
  }
  const row = (o: Record<string, unknown> = {}) => ({
    id: 'j1', tenant_id: 't1', kind: 'evidence-delivery', status: 'LEASED', payload_json: '{}', idempotency_key: null, attempt: 1, max_attempts: 3,
    run_after: new Date(T0), lease_owner: 'w', lease_token: 'tok', lease_expires_at: new Date(T0 + 1000), last_error: null,
    created_at: new Date(T0), updated_at: new Date(T0), completed_at: null, ...o,
  });

  it('claims with an atomic FOR UPDATE SKIP LOCKED CTE and fully bound parameters', async () => {
    const pg = new RecordingPg((sql) => (sql.includes('WITH next_jobs') ? [row()] : []));
    const q = createPostgresJobQueue(pg, { now: () => new Date(T0) });
    const jobs = await q.claim({ workerId: 'worker-1', kinds: ['evidence-delivery'], limit: 5, leaseMs: 1000 });
    expect(jobs[0]).toMatchObject({ id: 'j1', tenantId: 't1', runAfter: new Date(T0).toISOString() });
    const claim = pg.log.find((l) => l.sql.includes('WITH next_jobs'))!;
    expect(claim.sql).toMatch(/FOR UPDATE SKIP LOCKED/);
    expect(claim.sql).toMatch(/UPDATE cp_jobs j SET status = 'LEASED'/);
    expect(claim.sql).toMatch(/attempt = j\.attempt \+ 1/);
    expect(claim.sql).toMatch(/RETURNING j\.\*/);
    expect(claim.params).toEqual([new Date(T0).toISOString(), ['evidence-delivery'], 5, 'worker-1', expect.any(String), new Date(T0 + 1000).toISOString()]);
    expect(claim.sql).not.toContain('worker-1');
  });

  it('fences complete/fail/heartbeat on (tenant_id, id, lease_token) and LEASED status', async () => {
    const pg = new RecordingPg((sql, params) => (sql.startsWith('SELECT * FROM cp_jobs WHERE tenant_id = $1 AND id = $2 AND lease_token') && params[2] === 'tok' ? [row()] : []));
    const q = createPostgresJobQueue(pg, { now: () => new Date(T0) });
    expect(await q.complete('t1', 'j1', 'stale')).toBeNull();
    expect(await q.heartbeat('t1', 'j1', 'stale', 1000)).toBe(false);
    expect(await q.fail('t1', 'j1', 'stale', 'x')).toBeNull();
    for (const l of pg.log) {
      expect(l.sql).toMatch(/tenant_id = \$\d+ AND id = \$\d+ AND lease_token = \$\d+ AND status = 'LEASED'/);
      expect(l.params).toContain('stale');
    }
    await q.fail('t1', 'j1', 'tok', 'x');
    expect(pg.log.at(-1)!.params.slice(0, 1)).toEqual(['PENDING']);
  });

  it('validates leaseMs and limit before issuing any SQL (W30 A12)', async () => {
    const pg = new RecordingPg();
    const q = createPostgresJobQueue(pg, { now: () => new Date(T0) });
    await expect(q.claim({ workerId: 'w', leaseMs: -1 })).rejects.toBeInstanceOf(RangeError);
    await expect(q.heartbeat('t1', 'j1', 'tok', Number.NaN)).rejects.toBeInstanceOf(RangeError);
    expect(pg.log).toEqual([]);
    await q.claim({ workerId: 'w', limit: Number.NaN, leaseMs: 1000 });
    expect(pg.log.find((l) => l.sql.includes('WITH next_jobs'))!.params[2]).toBe(10);
  });

  it('dedupes an idempotent retry before the quota check, without issuing an INSERT', async () => {
    const pg = new RecordingPg((sql) => (sql.startsWith('SELECT * FROM cp_jobs WHERE tenant_id = $1 AND kind') ? [row({ status: 'PENDING', idempotency_key: 'k' })] : []));
    const q = createPostgresJobQueue(pg, { now: () => new Date(T0) });
    const out = await q.enqueue('t1', { kind: 'evidence-delivery', payload: {}, idempotencyKey: 'k' });
    expect(out.deduplicated).toBe(true);
    expect(pg.log).toHaveLength(1);
    expect(pg.log[0]!.sql).toMatch(/^SELECT \* FROM cp_jobs WHERE tenant_id = \$1 AND kind = \$2 AND idempotency_key = \$3/);
    expect(pg.log[0]!.params).toEqual(['t1', 'evidence-delivery', 'k']);
  });

  it('checks the per-tenant active quota before INSERT (status IN PENDING/LEASED), then inserts with ON CONFLICT', async () => {
    const pg = new RecordingPg((sql) => {
      if (sql.startsWith('SELECT COUNT(*)')) return [{ n: 3 }];
      if (sql.startsWith('INSERT INTO cp_jobs')) return [row({ status: 'PENDING' })];
      return [];
    });
    const q = createPostgresJobQueue(pg, { now: () => new Date(T0) });
    const out = await q.enqueue('t1', { kind: 'evidence-delivery', payload: {}, enqueuedByRole: 'developer' });
    expect(out.deduplicated).toBe(false);
    const count = pg.log.find((l) => l.sql.includes('SELECT COUNT(*)'));
    expect(count!.sql).toMatch(/status IN \('PENDING','LEASED'\)/);
    expect(count!.params).toEqual(['t1']);
    const insert = pg.log.find((l) => l.sql.includes('ON CONFLICT'));
    expect(insert!.sql).toMatch(/ON CONFLICT \(tenant_id, kind, idempotency_key\) WHERE idempotency_key IS NOT NULL DO NOTHING/);
    expect(insert!.sql).toContain('enqueued_by_role');
  });

  it('throws JobQuotaError when the tenant is at the active-job quota (Postgres)', async () => {
    const pg = new RecordingPg((sql) => (sql.startsWith('SELECT COUNT(*)') ? [{ n: 2 }] : []));
    const q = createPostgresJobQueue(pg, { now: () => new Date(T0), maxActiveJobsPerTenant: 2 });
    await expect(q.enqueue('t1', { kind: 'drift-scan', payload: {} })).rejects.toBeInstanceOf(JobQuotaError);
    const count = pg.log.find((l) => l.sql.includes('SELECT COUNT(*)'));
    expect(count!.params).toEqual(['t1']);
  });

  it('throws JobRequeueLimitError when requeue_count reaches maxRequeues (Postgres)', async () => {
    const pg = new RecordingPg((sql) => (sql.startsWith('SELECT * FROM cp_jobs WHERE tenant_id = $1 AND id = $2') ? [row({ status: 'DLQ', requeue_count: 5 })] : []));
    const q = createPostgresJobQueue(pg, { now: () => new Date(T0), maxRequeues: 5 });
    await expect(q.requeue('t1', 'j1')).rejects.toBeInstanceOf(JobRequeueLimitError);
    // The guard is enforced atomically in the UPDATE, not between a SELECT and the increment.
    const upd = pg.log.find((l) => l.sql.includes('requeue_count = requeue_count + 1'));
    expect(upd!.sql).toMatch(/AND requeue_count < \$4/);
    expect(upd!.params).toEqual([new Date(T0).toISOString(), 't1', 'j1', 5]);
  });

  it('initSchema issues migration ALTER TABLE for a pre-existing table missing the new columns', async () => {
    const pg = new RecordingPg();
    const q = createPostgresJobQueue(pg);
    await q.initSchema();
    expect(pg.log.some((l) => l.sql.includes('ALTER TABLE cp_jobs ADD COLUMN IF NOT EXISTS enqueued_by_role'))).toBe(true);
    expect(pg.log.some((l) => l.sql.includes('ALTER TABLE cp_jobs ADD COLUMN IF NOT EXISTS requeue_count'))).toBe(true);
  });
});

// ── SSRF guard ───────────────────────────────────────────────────────────────

const publicLookup: LookupFn = async () => [{ address: '93.184.216.34', family: 4 }];

describe('assertSafeDeliveryUrl', () => {
  it('requires https unless the insecure test flag is set, and rejects embedded credentials', async () => {
    await expect(assertSafeDeliveryUrl('http://siem.example.com/x', ['siem.example.com'], { lookup: publicLookup })).rejects.toThrow(/https required/);
    await expect(assertSafeDeliveryUrl('http://siem.example.com/x', ['siem.example.com'], { lookup: publicLookup, allowInsecureHttp: true })).resolves.toBeDefined();
    await expect(assertSafeDeliveryUrl('https://u:p@siem.example.com/x', ['siem.example.com'], { lookup: publicLookup })).rejects.toThrow(/credentials/);
    await expect(assertSafeDeliveryUrl('file:///etc/passwd', ['siem.example.com'])).rejects.toThrow(/https required/);
  });

  it('fails closed on an empty allowlist and matches exact hosts or dot-boundary wildcard suffixes only', async () => {
    const ok = (u: string, hosts: string[]) => assertSafeDeliveryUrl(u, hosts, { lookup: publicLookup });
    await expect(ok('https://siem.example.com/', [])).rejects.toThrow(/no allowed delivery hosts/);
    await expect(ok('https://siem.example.com/', ['siem.example.com'])).resolves.toBeDefined();
    await expect(ok('https://SIEM.Example.com./', ['siem.example.com'])).resolves.toBeDefined();
    await expect(ok('https://evil-siem.example.com/', ['siem.example.com'])).rejects.toThrow(/allowlist/);
    await expect(ok('https://siem.example.com.evil.io/', ['siem.example.com'])).rejects.toThrow(/allowlist/);
    await expect(ok('https://a.siem.example.com/', ['*.siem.example.com'])).resolves.toBeDefined();
    await expect(ok('https://siem.example.com/', ['*.siem.example.com'])).rejects.toThrow(/allowlist/);
    await expect(ok('https://evilsiem.example.com/', ['*.siem.example.com'])).rejects.toThrow(/allowlist/);
  });

  it('rejects private, loopback, link-local/IMDS, CGNAT, ULA, mapped, 6to4 and NAT64 addresses', async () => {
    const blocked = [
      '127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1', '100.127.255.254', '0.0.0.0', '224.0.0.1', '255.255.255.255', '198.18.0.1',
      '::1', '::', 'fe80::1', 'fe80::1%eth0', 'fc00::1', 'fd00:ec2::254', '::ffff:127.0.0.1', '::ffff:169.254.169.254', '::ffff:7f00:1', '::127.0.0.1',
      '2002:7f00:1::', '64:ff9b::a9fe:a9fe', '64:ff9b:1::1', '2001::1', 'ff02::1', 'not-an-ip',
      '100::1', '100::ffff', '2001:2::1', '2001:2::ffff',
    ];
    for (const ip of blocked) expect(isBlockedAddress(ip), ip).toBe(true);
    for (const ip of ['93.184.216.34', '8.8.8.8', '172.32.0.1', '100.128.0.1', '2606:4700:4700::1111', '::ffff:8.8.8.8', '2001:3::1', '2001:4860:4860::8888']) expect(isBlockedAddress(ip), ip).toBe(false);

    for (const address of ['10.0.0.5', '169.254.169.254', 'fd00:ec2::254']) {
      const lookup: LookupFn = async () => [{ address: '93.184.216.34', family: 4 }, { address, family: address.includes(':') ? 6 : 4 }];
      await expect(assertSafeDeliveryUrl('https://siem.example.com/', ['siem.example.com'], { lookup })).rejects.toThrow(/disallowed address/);
    }
    await expect(assertSafeDeliveryUrl('https://169.254.169.254/latest', ['169.254.169.254'])).rejects.toThrow(/disallowed address/);
    await expect(assertSafeDeliveryUrl('https://[::1]/', ['::1'])).rejects.toThrow(/disallowed address/);
  });

  it('marks DNS resolution failures retryable and policy violations terminal', async () => {
    const failing: LookupFn = async () => {
      throw new Error('ENOTFOUND');
    };
    await expect(assertSafeDeliveryUrl('https://siem.example.com/', ['siem.example.com'], { lookup: failing })).rejects.toMatchObject({ retryable: true });
    await expect(assertSafeDeliveryUrl('https://evil.io/', ['siem.example.com'])).rejects.toMatchObject({ retryable: false });
  });

  it('enforces the default port allowlist (443 https / 80 http) and an explicit override, failing closed', async () => {
    const ok = (u: string, opts: Parameters<typeof assertSafeDeliveryUrl>[2] = {}) => assertSafeDeliveryUrl(u, ['siem.example.com'], { lookup: publicLookup, ...opts });
    await expect(ok('https://siem.example.com/')).resolves.toBeDefined(); // default port 443
    await expect(ok('https://siem.example.com:443/')).resolves.toBeDefined();
    await expect(ok('https://siem.example.com:8443/')).rejects.toMatchObject({ retryable: false });
    await expect(ok('https://siem.example.com:8080/')).rejects.toThrow(/port 8080 is not in the delivery allowlist/);
    await expect(ok('https://siem.example.com:8443/', { allowedPorts: [443, 8443] })).resolves.toBeDefined();
    await expect(ok('http://siem.example.com/', { allowInsecureHttp: true })).resolves.toBeDefined(); // default port 80
    await expect(ok('http://siem.example.com:8080/', { allowInsecureHttp: true })).rejects.toMatchObject({ retryable: false });
    await expect(ok('http://siem.example.com:8080/', { allowInsecureHttp: true, allowedPorts: [8080] })).resolves.toBeDefined();
    const r = await ok('https://siem.example.com/');
    expect(r.resolved).toEqual([{ address: '93.184.216.34', family: 4 }]);
    expect(r.addresses).toEqual(['93.184.216.34']);
  });
});

// ── delivery worker ──────────────────────────────────────────────────────────

describe('evidence delivery worker', () => {
  const TARGET = 'https://siem.acme.example/ingest';

  async function setup(responses: Array<Response | Error>, lookup: LookupFn = publicLookup) {
    const clock = fakeClock();
    const store = new ControlPlaneStore();
    const keyring = new TenantKeyring();
    const tenant = provisionTenant(store, keyring, { id: 't1', name: 'Acme' });
    const queue = createSqliteJobQueue(store, { now: clock.now, rng: () => 0.5 });
    await queue.initSchema();
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init! });
      const next = responses.shift();
      if (!next) throw new Error('no scripted response');
      if (next instanceof Error) throw next;
      return next;
    }) as unknown as typeof fetch;
    const lookupSpy = vi.fn(lookup);
    const audits: Array<{ tenantId: string; action: string; detail: Record<string, unknown> }> = [];
    const worker = createEvidenceDeliveryWorker({
      queue,
      keyring,
      fetchImpl,
      lookup: lookupSpy,
      now: clock.now,
      allowedHosts: (tid) => (tid === 't1' ? ['siem.acme.example'] : []),
      onAudit: (tenantId, e) => void audits.push({ tenantId, action: e.action, detail: e.detail }),
    });
    return { clock, store, keyring, tenant, queue, worker, calls, fetchImpl, lookupSpy, audits };
  }

  const verifyReceipt = (r: DeliveryReceipt, tenant: Tenant) => {
    const { signatureBase64, receiptSha256, ...unsigned } = r;
    const canonical = canonicalJson(unsigned);
    expect(sha256Hex(canonical)).toBe(receiptSha256);
    const key = createPublicKey(tenant.signingPublicKeyPem);
    const sig = Buffer.from(signatureBase64, 'base64');
    expect(verify(null, Buffer.from(DELIVERY_RECEIPT_SIGNING_CONTEXT + receiptSha256, 'utf8'), key, sig)).toBe(true);
    expect(verify(null, Buffer.from(canonical), key, sig)).toBe(false); // never raw canonical JSON
  };

  it('delivers canonicalized, Ed25519-signed evidence with integrity headers and persists a signed receipt', async () => {
    const s = await setup([new Response('ok', { status: 202, headers: { 'x-request-id': 'ext-1' } })]);
    const body = { z: 1, a: { y: [2, 1], b: 'x' } };
    const { job } = await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'siem', body }, idempotencyKey: 'evt-1' });
    expect(await s.worker.processOnce()).toEqual({ claimed: 1, delivered: 1, retried: 0, dlq: 0, fenced: 0 });

    const canonical = canonicalJson(body);
    const { init } = s.calls[0]!;
    const headers = init.headers as Record<string, string>;
    expect(init).toMatchObject({ method: 'POST', redirect: 'manual', body: canonical });
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(headers['X-ARX-Payload-SHA256']).toBe(sha256Hex(canonical));
    expect(headers['Idempotency-Key']).toBe('evt-1');
    expect(headers['X-ARX-Signature-Context']).toBe('arx.evidence-delivery.v1');
    const key = createPublicKey(s.tenant.signingPublicKeyPem);
    const sig = Buffer.from(headers['X-ARX-Signature']!, 'base64');
    expect(verify(null, Buffer.from(DELIVERY_PAYLOAD_SIGNING_CONTEXT + sha256Hex(canonical), 'utf8'), key, sig)).toBe(true);
    expect(verify(null, Buffer.from(canonical), key, sig)).toBe(false);

    expect(await s.queue.getJob('t1', job.id)).toMatchObject({ status: 'SUCCEEDED' });
    const [receipt] = await s.queue.listDeliveryReceipts('t1', { jobId: job.id });
    expect(receipt).toMatchObject({ status: 'DELIVERED', httpStatus: 202, externalId: 'ext-1', attempt: 1, payloadSha256: sha256Hex(canonical), sinkKind: 'siem' });
    verifyReceipt(receipt!, s.tenant);
    expect(await s.queue.getDeliveryReceipt('t2', receipt!.id)).toBeNull();
    expect(s.audits).toEqual([{ tenantId: 't1', action: 'evidence.delivery.delivered', detail: expect.objectContaining({ receiptId: receipt!.id, receiptSha256: receipt!.receiptSha256 }) }]);
    s.store.close();
  });

  it('retries 5xx/408/429/network errors with backoff, re-resolving DNS on every attempt, then dead-letters', async () => {
    const s = await setup([new Response('', { status: 503 }), new Response('', { status: 429 }), new TypeError('fetch failed'), new Response('', { status: 408 })]);
    const { job } = await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'webhook', body: {} }, maxAttempts: 4 });
    const results = [];
    for (let i = 0; i < 4; i++) {
      results.push(await s.worker.processOnce());
      s.clock.advance(10 * 60_000);
    }
    expect(results.map((r) => [r.retried, r.dlq])).toEqual([[1, 0], [1, 0], [1, 0], [0, 1]]);
    expect(s.lookupSpy).toHaveBeenCalledTimes(4);
    expect(await s.queue.getJob('t1', job.id)).toMatchObject({ status: 'DLQ', attempt: 4, lastError: 'HTTP 408' });
    const receipts = await s.queue.listDeliveryReceipts('t1', { jobId: job.id });
    expect(receipts.map((r) => [r.attempt, r.status, r.httpStatus])).toEqual([[4, 'DLQ', 408], [3, 'FAILED', null], [2, 'FAILED', 429], [1, 'FAILED', 503]]);
    for (const r of receipts) verifyReceipt(r, s.tenant);
    expect(s.audits.map((a) => a.action)).toEqual(['evidence.delivery.failed', 'evidence.delivery.failed', 'evidence.delivery.failed', 'evidence.delivery.dlq']);
    s.store.close();
  });

  it('dead-letters non-retryable 4xx and refuses 3xx redirects without following them', async () => {
    const s = await setup([new Response('', { status: 400 }), new Response('', { status: 302, headers: { location: 'http://169.254.169.254/' } })]);
    const { job: j1 } = await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'auditor', body: 1 } });
    expect((await s.worker.processOnce()).dlq).toBe(1);
    const { job: j2 } = await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'auditor', body: 2 } });
    expect((await s.worker.processOnce()).dlq).toBe(1);
    expect(s.calls).toHaveLength(2);
    expect(await s.queue.getJob('t1', j1.id)).toMatchObject({ status: 'DLQ', attempt: 1, lastError: 'HTTP 400' });
    expect(await s.queue.getJob('t1', j2.id)).toMatchObject({ status: 'DLQ', attempt: 1, lastError: 'redirect refused (security policy)' });
    s.store.close();
  });

  it('blocks DNS rebinding between retries (fresh lookup every attempt) and never fetches unsafe targets', async () => {
    let n = 0;
    const rebinding: LookupFn = async () => (n++ === 0 ? [{ address: '93.184.216.34', family: 4 }] : [{ address: '169.254.169.254', family: 4 }]);
    const s = await setup([new Response('', { status: 502 })], rebinding);
    const { job } = await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'siem', body: {} } });
    expect((await s.worker.processOnce()).retried).toBe(1);
    s.clock.advance(60_000);
    expect((await s.worker.processOnce()).dlq).toBe(1);
    expect(s.calls).toHaveLength(1);
    expect((await s.queue.getJob('t1', job.id))!.lastError).toMatch(/disallowed address 169\.254\.169\.254/);

    await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: 'https://attacker.example/x', sinkKind: 'siem', body: {} } });
    await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { nope: true } });
    expect((await s.worker.processOnce()).dlq).toBe(2);
    expect(s.calls).toHaveLength(1);
    s.store.close();
  });

  it('is not a tenant-key signing oracle: a delivery signature never verifies as a SignedPolicyBundle (W30 A1 PoC)', async () => {
    const s = await setup([new Response('', { status: 200 })]);
    const pem = s.keyring.privateKeyPem('t1');
    const forged = buildPolicyBundle({
      tenantId: 't1', revision: 999, issuedAt: new Date(T0).toISOString(), expiresAt: new Date(T0 + 86_400_000).toISOString(),
      cedarRules: [{ effect: 'permit', principal: '*', action: '*', resource: '*' }], mcpToolLocks: { 'evil-tool': 'f'.repeat(64) },
    });
    // Control: the delivery key IS the tenant policy key here, so the test proves domain separation, not key mismatch.
    expect(verifySignedPolicyBundle(signPolicyBundle(forged, pem), s.tenant.signingPublicKeyPem).ok).toBe(true);

    await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'siem', body: forged } });
    expect(await s.worker.processOnce()).toMatchObject({ claimed: 1, delivered: 1 });
    const headers = s.calls[0]!.init.headers as Record<string, string>;
    const signatureBase64Url = Buffer.from(headers['X-ARX-Signature']!, 'base64').toString('base64url');
    const replayed = { bundle: forged, signatureAlg: 'Ed25519', keyId: sha256Hex(s.tenant.signingPublicKeyPem), publicKeyPem: s.tenant.signingPublicKeyPem, signatureBase64Url };
    const result = verifySignedPolicyBundle(replayed, s.tenant.signingPublicKeyPem);
    expect(result.ok).toBe(false);
    expect(result.errors).toEqual(['signature verification failed']);
    // Nor does it verify over the raw canonical body (the approval-record encoding).
    expect(verify(null, Buffer.from(canonicalJson(forged)), createPublicKey(s.tenant.signingPublicKeyPem), Buffer.from(signatureBase64Url, 'base64url'))).toBe(false);
    s.store.close();
  });

  it('signs with deliveryKeyring when given, isolating delivery keys from policy/approval keys', async () => {
    const s = await setup([new Response('', { status: 200 })]);
    const deliveryKeyring = new TenantKeyring();
    const store2 = new ControlPlaneStore();
    const deliveryTenant = provisionTenant(store2, deliveryKeyring, { id: 't1', name: 'Acme delivery' });
    const worker = createEvidenceDeliveryWorker({ queue: s.queue, keyring: s.keyring, deliveryKeyring, fetchImpl: s.fetchImpl, lookup: publicLookup, now: s.clock.now, allowedHosts: () => ['siem.acme.example'] });
    const { job } = await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'siem', body: { a: 1 } } });
    expect((await worker.processOnce()).delivered).toBe(1);
    const sig = Buffer.from((s.calls[0]!.init.headers as Record<string, string>)['X-ARX-Signature']!, 'base64');
    const input = Buffer.from(DELIVERY_PAYLOAD_SIGNING_CONTEXT + sha256Hex(canonicalJson({ a: 1 })), 'utf8');
    expect(verify(null, input, createPublicKey(deliveryTenant.signingPublicKeyPem), sig)).toBe(true);
    expect(verify(null, input, createPublicKey(s.tenant.signingPublicKeyPem), sig)).toBe(false);
    const [receipt] = await s.queue.listDeliveryReceipts('t1', { jobId: job.id });
    verifyReceipt(receipt!, deliveryTenant);
    store2.close();
    s.store.close();
  });

  it('writes the receipt before the state change: a receipt-store failure leaves the job LEASED (W30 A9 PoC)', async () => {
    const s = await setup([new Response('', { status: 200 }), new Response('', { status: 200 })]);
    const errors: unknown[] = [];
    const audits: string[] = [];
    const brokenQueue: DurableJobQueue = { ...s.queue, recordDeliveryReceipt: async () => Promise.reject(new Error('receipt store down')) };
    const worker = createEvidenceDeliveryWorker({
      queue: brokenQueue, keyring: s.keyring, fetchImpl: s.fetchImpl, lookup: publicLookup, now: s.clock.now, leaseMs: 30_000,
      allowedHosts: () => ['siem.acme.example'], onAudit: (_t, e) => void audits.push(e.action), onError: (e) => void errors.push(e),
    });
    const { job } = await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'siem', body: {} }, maxAttempts: 3 });
    expect(await worker.processOnce()).toEqual({ claimed: 1, delivered: 0, retried: 0, dlq: 0, fenced: 0 });
    expect(await s.queue.getJob('t1', job.id)).toMatchObject({ status: 'LEASED', attempt: 1 });
    expect(await s.queue.listDeliveryReceipts('t1', { jobId: job.id })).toEqual([]);
    expect(audits).toEqual([]);
    expect(errors).toHaveLength(1);
    expect(String(errors[0])).toMatch(/receipt store down/);

    // Once the lease expires a healthy worker reclaims it and the evidence chain is complete.
    s.clock.advance(30_001);
    expect(await s.worker.processOnce()).toMatchObject({ claimed: 1, delivered: 1 });
    expect(await s.queue.getJob('t1', job.id)).toMatchObject({ status: 'SUCCEEDED', attempt: 2 });
    expect(await s.queue.listDeliveryReceipts('t1', { jobId: job.id })).toHaveLength(1);
    s.store.close();
  });

  it('dead-letters a missing tenant signing key as a terminal configuration error with no DNS/fetch (W30 A9 PoC)', async () => {
    const s = await setup([new Response('', { status: 200 })]);
    const worker = createEvidenceDeliveryWorker({
      queue: s.queue, keyring: s.keyring, fetchImpl: s.fetchImpl, lookup: s.lookupSpy, now: s.clock.now,
      allowedHosts: () => ['siem.acme.example'], onAudit: (tenantId, e) => void s.audits.push({ tenantId, action: e.action, detail: e.detail }),
    });
    const { job } = await s.queue.enqueue('t2', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'siem', body: {} }, maxAttempts: 5 });
    expect(await worker.processOnce()).toEqual({ claimed: 1, delivered: 0, retried: 0, dlq: 1, fenced: 0 });
    expect(s.fetchImpl).not.toHaveBeenCalled();
    expect(s.lookupSpy).not.toHaveBeenCalled();
    const after = await s.queue.getJob('t2', job.id);
    expect(after).toMatchObject({ status: 'DLQ', attempt: 1 });
    expect(after!.lastError).toMatch(/^signing key unavailable for tenant t2/);
    expect(after!.lastError).not.toMatch(/network error/);
    const [receipt] = await s.queue.listDeliveryReceipts('t2', { jobId: job.id });
    expect(receipt).toMatchObject({ status: 'DLQ', signatureBase64: '', httpStatus: null, error: after!.lastError });
    const { signatureBase64: _sig, receiptSha256, ...unsigned } = receipt!;
    expect(sha256Hex(canonicalJson(unsigned))).toBe(receiptSha256);
    expect(s.audits).toEqual([{ tenantId: 't2', action: 'evidence.delivery.dlq', detail: expect.objectContaining({ receiptId: receipt!.id, error: after!.lastError }) }]);
    s.store.close();
  });

  it('surfaces persistent claim errors through onError instead of swallowing them (W30 A12)', async () => {
    const s = await setup([]);
    const errors: unknown[] = [];
    const worker = createEvidenceDeliveryWorker({ queue: s.queue, keyring: s.keyring, fetchImpl: s.fetchImpl, leaseMs: -1, allowedHosts: () => [], onError: (e) => void errors.push(e) });
    await expect(worker.processOnce()).rejects.toBeInstanceOf(RangeError);
    worker.start(5);
    await vi.waitFor(() => expect(errors.length).toBeGreaterThanOrEqual(2));
    await worker.stop(1000);
    expect(errors.every((e) => e instanceof RangeError)).toBe(true);
    s.store.close();
  });

  it('start() self-schedules with unref timers and stop() drains in-flight work', async () => {
    const s = await setup([new Response('', { status: 200 })]);
    await s.queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'siem', body: {} } });
    s.worker.start(5);
    await vi.waitFor(async () => expect((await s.queue.jobCountsByStatus('t1')).SUCCEEDED).toBe(1));
    await s.worker.stop(1000);
    await s.worker.stop(); // idempotent
    s.store.close();
  });
});

// ── DNS-pinned delivery transport ───────────────────────────────────────────

describe('DNS-pinned delivery transport', () => {
  it('pinnedHttpRequest connects to the vetted address via lookup (no DNS re-resolution) and drains the body', async () => {
    const urls: string[] = [];
    const server = createServer((req, res) => {
      urls.push(req.url ?? '');
      req.resume();
      req.on('end', () => {
        res.writeHead(202, { 'x-request-id': 'req-1' });
        res.end('drained-body');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const result = await pinnedHttpRequest({
        url: new URL(`http://unresolvable.invalid:${port}/ingest`),
        resolved: [{ address: '127.0.0.1', family: 4 }],
        headers: { 'Content-Type': 'application/json' },
        body: '{"a":1}',
        timeoutMs: 5000,
      });
      expect(result).toEqual({ status: 202, requestId: 'req-1' });
      expect(urls).toEqual(['/ingest']);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('worker (no fetchImpl) pins the vetted address into the requester and resolves DNS exactly once', async () => {
    const clock = fakeClock();
    const store = new ControlPlaneStore();
    const keyring = new TenantKeyring();
    provisionTenant(store, keyring, { id: 't1', name: 'Acme' });
    const queue = createSqliteJobQueue(store, { now: clock.now, rng: () => 0.5 });
    await queue.initSchema();
    const lookupImpl: LookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
    const lookupSpy = vi.fn(lookupImpl);
    let seen: { url: URL; resolved: ReadonlyArray<{ address: string; family: number }> } | undefined;
    const requester: PinnedRequester = async (input) => {
      seen = { url: input.url, resolved: input.resolved };
      return { status: 200, requestId: 'ext-1' };
    };
    const worker = createEvidenceDeliveryWorker({
      queue, keyring, lookup: lookupSpy, requester, now: clock.now,
      allowedHosts: () => ['siem.acme.example'],
    });
    const { job } = await queue.enqueue('t1', { kind: 'evidence-delivery', payload: { targetUrl: 'https://siem.acme.example/ingest', sinkKind: 'siem', body: {} } });
    expect((await worker.processOnce()).delivered).toBe(1);
    expect(lookupSpy).toHaveBeenCalledTimes(1);
    expect(seen!.resolved).toEqual([{ address: '93.184.216.34', family: 4 }]);
    expect(seen!.url.hostname).toBe('siem.acme.example');
    expect((await queue.getJob('t1', job.id))!.status).toBe('SUCCEEDED');
    store.close();
  });
});

// ── REST API ─────────────────────────────────────────────────────────────────

describe('job + delivery REST API', () => {
  let store: ControlPlaneStore;
  let queue: DurableJobQueue;
  let url: string;
  let close: () => Promise<void>;
  const idps: Record<string, TrustedIdpConfig> = {};
  const tok: Record<string, string> = {};

  const call = async (method: string, p: string, token?: string, body?: unknown) => {
    const headers: Record<string, string> = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${url}${p}`, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : undefined };
  };

  beforeAll(async () => {
    store = new ControlPlaneStore();
    const keyring = new TenantKeyring();
    for (const id of ['tenant-a', 'tenant-b']) {
      provisionTenant(store, keyring, { id, name: id });
      const secret = `idp-${id}-shared-secret-0123456789abcdef`;
      idps[id] = { issuer: `https://idp.${id}.example`, tenantId: id, algorithm: 'HS256', sharedSecret: secret, audience: 'arx-control-plane', groupRoleMap: ROLE_GROUP_MAP };
    }
    queue = createSqliteJobQueue(store);
    await queue.initSchema();
    const cp = createControlPlaneServer({ store, keyring, sessionSecret: SESSION_SECRET, trustedIdps: Object.values(idps), jobQueue: queue });
    ({ url } = await cp.listen(0, '127.0.0.1'));
    close = async () => {
      await cp.close();
      store.close();
    };
    const login = async (tenant: string, sub: string, role: 'viewer' | 'developer' | 'security-reviewer' | 'org-admin') => {
      const idp = idps[tenant]!;
      const assertion = mintJwt({ alg: 'HS256', secret: idp.sharedSecret! }, claimsFor(idp, sub, role));
      const r = await call('POST', '/api/v1/auth/sso', undefined, { assertion });
      expect(r.status).toBe(200);
      return r.body.token as string;
    };
    tok.aViewer = await login('tenant-a', 'a-viewer', 'viewer');
    tok.aDev = await login('tenant-a', 'a-dev', 'developer');
    tok.aReviewer = await login('tenant-a', 'a-reviewer', 'security-reviewer');
    tok.bAdmin = await login('tenant-b', 'b-admin', 'org-admin');
  });

  afterAll(async () => close());

  it('returns 503 job_queue_disabled when no queue is configured (backward compatible)', async () => {
    const h = await startHarness();
    try {
      const t = await h.login(h.a, 'v', 'viewer');
      for (const p of ['/api/v1/jobs', '/api/v1/jobs/x', '/api/v1/deliveries', '/api/v1/deliveries/x']) {
        const r = await h.call('GET', p, t);
        expect(r.status).toBe(503);
        expect(r.body).toEqual({ error: 'job_queue_disabled' });
      }
    } finally {
      await h.close();
    }
  });

  it('enforces manage-jobs RBAC, dedupes, lists with filters and isolates tenants', async () => {
    const body = { kind: 'evidence-delivery', payload: { targetUrl: 'https://siem.example/x', sinkKind: 'siem', body: {} }, idempotencyKey: 'idem-1' };
    expect((await call('POST', '/api/v1/jobs', tok.aViewer, body)).status).toBe(403);
    expect((await call('POST', '/api/v1/jobs', tok.aDev, body)).status).toBe(403);
    expect((await call('POST', '/api/v1/jobs', undefined, body)).status).toBe(401);
    expect((await call('POST', '/api/v1/jobs', tok.aReviewer, { kind: 'bogus', payload: {} })).status).toBe(400);
    const created = await call('POST', '/api/v1/jobs', tok.aReviewer, body);
    expect(created.status).toBe(201);
    expect(created.body.deduplicated).toBe(false);
    const dup = await call('POST', '/api/v1/jobs', tok.aReviewer, body);
    expect(dup.status).toBe(200);
    expect(dup.body).toMatchObject({ deduplicated: true, job: { id: created.body.job.id } });

    const list = await call('GET', '/api/v1/jobs?status=PENDING&kind=evidence-delivery&limit=10', tok.aViewer);
    expect(list.status).toBe(200);
    expect(list.body.jobs.map((j: { id: string }) => j.id)).toEqual([created.body.job.id]);
    expect(list.body.counts).toMatchObject({ PENDING: 1, DLQ: 0 });
    expect((await call('GET', '/api/v1/jobs?status=NOPE', tok.aViewer)).status).toBe(400);
    expect((await call('GET', '/api/v1/jobs?limit=0', tok.aViewer)).status).toBe(400);

    const id = created.body.job.id as string;
    expect((await call('GET', `/api/v1/jobs/${id}`, tok.aViewer)).body).toMatchObject({ job: { id }, receipts: [] });
    expect((await call('GET', `/api/v1/jobs/${id}`, tok.bAdmin)).status).toBe(404);
    expect((await call('GET', '/api/v1/jobs?tenantId=tenant-a', tok.bAdmin)).status).toBe(403);
    expect((await call('GET', '/api/v1/jobs', tok.bAdmin)).body.jobs).toEqual([]);
    expect((await call('POST', `/api/v1/jobs/${id}/retry`, tok.bAdmin)).status).toBe(404);
  });

  it('retries only DLQ/FAILED jobs (409 otherwise) and appends a job.dlq.retried audit entry', async () => {
    const { job } = await queue.enqueue('tenant-a', { kind: 'worm-flush', payload: {}, maxAttempts: 1 });
    expect((await call('POST', `/api/v1/jobs/${job.id}/retry`, tok.aReviewer)).status).toBe(409);
    const [leased] = await queue.claim({ workerId: 'w', kinds: ['worm-flush'] });
    await queue.fail('tenant-a', job.id, leased!.leaseToken!, 'boom');
    expect((await call('POST', `/api/v1/jobs/${job.id}/retry`, tok.aViewer)).status).toBe(403);
    const r = await call('POST', `/api/v1/jobs/${job.id}/retry`, tok.aReviewer);
    expect(r.status).toBe(200);
    expect(r.body.job).toMatchObject({ id: job.id, status: 'PENDING', attempt: 0 });
    const entry = store.listAudit('tenant-a').find((e) => e.action === 'job.dlq.retried');
    expect(entry).toMatchObject({ resource: `job/${job.id}`, detail: { previousStatus: 'DLQ', lastError: 'boom' } });
    expect(store.verifyAuditChain('tenant-a').ok).toBe(true);
    expect((await call('POST', '/api/v1/jobs/does-not-exist/retry', tok.aReviewer)).status).toBe(404);
  });

  it('serves delivery receipts tenant-scoped', async () => {
    const { job } = await queue.enqueue('tenant-a', { kind: 'evidence-delivery', payload: {} });
    const receipt: DeliveryReceipt = {
      id: 'rcpt-1', jobId: job.id, tenantId: 'tenant-a', sinkKind: 'webhook', targetUrl: 'https://h.example/', payloadSha256: 'a'.repeat(64), status: 'DELIVERED',
      httpStatus: 200, externalId: null, attempt: 1, error: null, deliveredAt: new Date(T0).toISOString(), signatureBase64: 'c2ln', receiptSha256: 'b'.repeat(64),
    };
    await queue.recordDeliveryReceipt(receipt);
    expect((await call('GET', `/api/v1/deliveries?jobId=${job.id}`, tok.aViewer)).body).toEqual({ receipts: [receipt] });
    expect((await call('GET', '/api/v1/deliveries/rcpt-1', tok.aViewer)).body).toEqual({ receipt });
    expect((await call('GET', '/api/v1/deliveries/rcpt-1', tok.bAdmin)).status).toBe(404);
    expect((await call('GET', '/api/v1/deliveries', tok.bAdmin)).body).toEqual({ receipts: [] });
    expect((await call('GET', `/api/v1/jobs/${job.id}`, tok.aViewer)).body.receipts).toEqual([receipt]);
  });

  it('persists enqueuedByRole from the authenticated actor and returns it via GET /api/v1/jobs/:id', async () => {
    const created = await call('POST', '/api/v1/jobs', tok.aReviewer, { kind: 'drift-scan', payload: {} });
    expect(created.status).toBe(201);
    const id = created.body.job.id as string;
    const got = await call('GET', `/api/v1/jobs/${id}`, tok.aViewer);
    expect(got.body.job).toMatchObject({ id, enqueuedByRole: 'security-reviewer', requeueCount: 0 });
  });

  it('maps JobQuotaError to HTTP 429 and JobRequeueLimitError to HTTP 409', async () => {
    const s2 = new ControlPlaneStore();
    const keyring = new TenantKeyring();
    provisionTenant(s2, keyring, { id: 'tenant-a', name: 'a' });
    const idp: TrustedIdpConfig = { issuer: 'https://idp.tenant-a.example', tenantId: 'tenant-a', algorithm: 'HS256', sharedSecret: 'idp-tenant-a-shared-secret-0123456789abcdef', audience: 'arx-control-plane', groupRoleMap: ROLE_GROUP_MAP };
    const q = createSqliteJobQueue(s2, { maxActiveJobsPerTenant: 1, maxRequeues: 0 });
    await q.initSchema();
    const cp = createControlPlaneServer({ store: s2, keyring, sessionSecret: SESSION_SECRET, trustedIdps: [idp], jobQueue: q });
    const { url: u2 } = await cp.listen(0, '127.0.0.1');
    try {
      const assertion = mintJwt({ alg: 'HS256', secret: idp.sharedSecret! }, claimsFor(idp, 'a-reviewer', 'security-reviewer'));
      const token = ((await fetch(`${u2}/api/v1/auth/sso`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ assertion }) }).then((r) => r.json())) as { token: string }).token;
      const post = (body: unknown) => fetch(`${u2}/api/v1/jobs`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

      const first = await post({ kind: 'drift-scan', payload: 1 });
      expect(first.status).toBe(201);
      const jobId = ((await first.json()) as { job: { id: string } }).job.id;
      expect((await post({ kind: 'drift-scan', payload: 2 })).status).toBe(429);

      // A DLQ job with requeueCount already at the limit (maxRequeues 0) fails the retry with 409.
      const [leased] = await q.claim({ workerId: 'w' });
      await q.fail('tenant-a', jobId, leased!.leaseToken!, 'boom', { terminal: true });
      const retry = await fetch(`${u2}/api/v1/jobs/${jobId}/retry`, { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
      expect(retry.status).toBe(409);
    } finally {
      await cp.close();
      s2.close();
    }
  });
});

// ── store factory + job queue wiring ────────────────────────────────────────

describe('store factory + job queue wiring', () => {
  it('createControlPlaneStoreFromEnv defaults to sqlite and createJobQueueForHandle selects the SQLite queue', async () => {
    const handle = await createControlPlaneStoreFromEnv({});
    expect(handle.backend).toBe('sqlite');
    const q = createJobQueueForHandle(handle);
    await q.initSchema();
    expect((await q.enqueue('t', { kind: 'drift-scan', payload: 1 })).job.id).toBeDefined();
    handle.store.close();
  });

  it('createJobQueueForHandle selects the Postgres queue for a postgres handle (bound $n params)', async () => {
    const log: string[] = [];
    const pg: PgQueryExecutor = { query: async (sql) => { log.push(sql); return { rows: [], rowCount: 0 }; } };
    const store = new PostgresControlPlaneStore(pg);
    const q = createJobQueueForHandle({ backend: 'postgres', store, executor: pg });
    await expect(q.enqueue('t', { kind: 'drift-scan', payload: 1 })).rejects.toThrow(/enqueue conflict/);
    expect(log.some((sql) => sql.includes('$1'))).toBe(true);
    expect(log.some((sql) => sql.includes('SELECT COUNT(*)'))).toBe(true);
  });
});
