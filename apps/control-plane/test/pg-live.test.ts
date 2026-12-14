/**
 * Live Postgres integration suite for the zero-dependency wire executor and the Postgres store.
 *
 *   ARX_TEST_POSTGRES_URL=postgres://arx:arx@127.0.0.1:5432/arx_test   runs the suite
 *   ARX_TEST_POSTGRES_REQUIRED=1                                        fails loudly when the URL is missing
 *
 * Without the URL (and without REQUIRED) the suite is skipped, so local runs stay green.
 * Every run uses fresh random tenant ids, so it can be repeated against the same database.
 */
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { CapabilityIR } from '@arx-sec/ir';
import { PostgresControlPlaneStore, type ApprovalRecord, type SignedPolicyBundle } from '../src/index.js';
import { createPostgresJobQueue, type Job } from '../src/job-queue.js';
import { PgWirePool, createPgWireExecutor } from '../src/pg-wire.js';

const PG_URL = process.env.ARX_TEST_POSTGRES_URL;
const REQUIRED = process.env.ARX_TEST_POSTGRES_REQUIRED === '1';

if (REQUIRED && !PG_URL) {
  describe('live Postgres', () => {
    it('ARX_TEST_POSTGRES_URL must be set when ARX_TEST_POSTGRES_REQUIRED=1', () => {
      throw new Error('ARX_TEST_POSTGRES_REQUIRED=1 but ARX_TEST_POSTGRES_URL is not set: refusing to pass the live Postgres gate silently');
    });
  });
}

const run = randomUUID().slice(0, 8);
const TENANT_A = `live-a-${run}`;
const TENANT_B = `live-b-${run}`;
const TENANT_RACE = `live-race-${run}`;
const NOW = new Date('2026-12-14T10:11:12.345Z');

const fakeIr = (slug: string, extra: Record<string, unknown> = {}): CapabilityIR =>
  ({ id: 'a'.repeat(64), kind: 'skill', identity: { slug, displayName: slug, nameMismatch: false }, ...extra }) as unknown as CapabilityIR;

const approval = (tenantId: string, id: string): ApprovalRecord => ({
  id,
  tenantId,
  subjectIrId: 'b'.repeat(64),
  patchDigestSha256: 'c'.repeat(64),
  capabilitySlug: 'mailer',
  environment: 'prod',
  status: 'PENDING',
  requestedBy: 'user-1',
  reviewerId: null,
  reviewerRole: null,
  policyPackId: 'pack-1',
  rationale: null,
  decidedAt: null,
  signatureBase64: null,
  canonicalSha256: null,
});

const signedBundle = (tenantId: string, revision: number): SignedPolicyBundle =>
  ({
    bundle: { bundleVersion: '0.1.0', tenantId, revision, issuedAt: NOW.toISOString(), expiresAt: NOW.toISOString(), cedarRules: [], mcpToolLocks: {}, bundleSha256: 'd'.repeat(64) },
    signatureAlg: 'Ed25519',
    keyId: 'k',
    publicKeyPem: 'pem',
    signatureBase64Url: 'sig',
  }) as unknown as SignedPolicyBundle;

describe.skipIf(!PG_URL)('live Postgres 16: wire executor + PostgresControlPlaneStore', () => {
  const pools: PgWirePool[] = [];
  const open = (): { pool: PgWirePool; store: PostgresControlPlaneStore } => {
    const pool = createPgWireExecutor(PG_URL!, { maxConnections: 4 });
    pools.push(pool);
    return { pool, store: new PostgresControlPlaneStore(pool) };
  };

  afterAll(async () => {
    await Promise.all(pools.map((p) => p.close()));
  });

  let primary: { pool: PgWirePool; store: PostgresControlPlaneStore };
  beforeAll(() => {
    primary = open();
  });
  let capabilityId = '';
  let userId = '';

  it('initSchema() is idempotent', async () => {
    await primary.store.initSchema();
    await primary.store.initSchema();
    const res = await primary.pool.query<{ table_name: string }>(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ANY($1::text[]) ORDER BY table_name",
      // A JS array is encoded as a Postgres array literal (W30-RT A6), not as JSON.
      [['tenants', 'users', 'capabilities', 'approvals', 'drift_events', 'policy_bundles', 'audit_log']],
    );
    expect(res.rows.map((r) => r.table_name)).toEqual(['approvals', 'audit_log', 'capabilities', 'drift_events', 'policy_bundles', 'tenants', 'users']);
  });

  it('round-trips every decoded OID through text and extended queries', async () => {
    const simple = await primary.pool.query(
      "SELECT true AS b, 42::int4 AS i, 7::int2 AS s, 9007199254740993::int8 AS big, 12::int8 AS small, 1.5::float8 AS f, '{\"a\":[1]}'::jsonb AS j, '2026-12-14 10:11:12.345+00'::timestamptz AS ts, '\\x01ff'::bytea AS bin, NULL::text AS n, 'txt'::varchar AS v",
    );
    expect(simple.rows[0]).toEqual({
      b: true,
      i: 42,
      s: 7,
      big: '9007199254740993',
      small: 12,
      f: 1.5,
      j: { a: [1] },
      ts: NOW,
      bin: Buffer.from([1, 255]),
      n: null,
      v: 'txt',
    });
    const evil = "o'brien\"; DROP TABLE tenants; --";
    const ext = await primary.pool.query(
      'SELECT $1::bool AS b, $2::int8 AS i, $3::jsonb AS j, $4::timestamptz AS ts, $5::bytea AS bin, $6::text AS n, $7::text AS t',
      [false, 123, { k: 'v', arr: [1, 2] }, NOW, Buffer.from('hi'), null, evil],
    );
    expect(ext.rows[0]).toEqual({ b: false, i: 123, j: { k: 'v', arr: [1, 2] }, ts: NOW, bin: Buffer.from('hi'), n: null, t: evil });
  });

  it('CRUD across all seven tables', async () => {
    const { store } = primary;
    const tenant = await store.createTenant({ id: TENANT_A, name: 'Tenant A', signingPublicKeyPem: 'pem-a', policyPackId: 'pack-a', now: NOW });
    expect(tenant).toEqual({ id: TENANT_A, name: 'Tenant A', createdAt: NOW.toISOString(), signingPublicKeyPem: 'pem-a', policyPackId: 'pack-a' });
    await store.createTenant({ id: TENANT_B, name: 'Tenant B', signingPublicKeyPem: 'pem-b', policyPackId: 'pack-b', now: NOW });
    expect(await store.getTenant(TENANT_A)).toEqual(tenant);
    expect((await store.listTenants()).map((t) => t.id)).toEqual(expect.arrayContaining([TENANT_A, TENANT_B]));

    const user = await store.upsertUser(TENANT_A, { email: 'alice@a.example', role: 'developer', groups: ['eng', 'sec'], now: NOW });
    userId = user.id;
    expect(user).toMatchObject({ tenantId: TENANT_A, email: 'alice@a.example', role: 'developer', active: true, groups: ['eng', 'sec'], createdAt: NOW.toISOString() });
    const updated = await store.upsertUser(TENANT_A, { id: user.id, email: 'alice@a.example', displayName: 'Alice', role: 'org-admin', groups: [], now: NOW });
    expect(updated).toMatchObject({ id: user.id, displayName: 'Alice', role: 'org-admin', groups: [] });
    expect(await store.getUserByEmail(TENANT_A, 'alice@a.example')).toEqual(updated);
    expect(await store.deactivateUser(TENANT_A, user.id)).toBe(true);
    expect((await store.getUser(TENANT_A, user.id))?.active).toBe(false);
    expect(await store.listUsers(TENANT_A)).toHaveLength(1);

    const ir = fakeIr('mailer', { nested: { unicode: 'héllo ✓', quote: "it's" } });
    const cap = await store.upsertCapability(TENANT_A, { ir, owner: 'alice', environment: 'prod', policyPackId: 'pack-a', verdict: 'allow', pinLock: null, now: NOW });
    capabilityId = cap.id;
    expect(cap).toMatchObject({ tenantId: TENANT_A, slug: 'mailer', ir, pinLock: null, updatedAt: NOW.toISOString() });
    const cap2 = await store.upsertCapability(TENANT_A, { ir, owner: 'bob', environment: 'prod', policyPackId: 'pack-a', verdict: 'block', pinLock: null, now: NOW });
    expect(cap2).toMatchObject({ id: cap.id, owner: 'bob', verdict: 'block' });
    expect(await store.listCapabilities(TENANT_A)).toHaveLength(1);
    expect(await store.getCapability(TENANT_A, cap.id)).toEqual(cap2);

    await store.createApproval(approval(TENANT_A, 'ap-1'));
    const decision = {
      status: 'APPROVED' as const,
      reviewerId: user.id,
      reviewerRole: 'security-reviewer' as const,
      rationale: 'ok',
      decidedAt: NOW.toISOString(),
      signatureBase64: 'c2ln',
      canonicalSha256: 'e'.repeat(64),
    };
    expect(await store.decideApproval(TENANT_A, 'ap-1', decision)).toBe(true);
    expect(await store.decideApproval(TENANT_A, 'ap-1', { ...decision, status: 'REJECTED' })).toBe(false);
    expect(await store.getApproval(TENANT_A, 'ap-1')).toMatchObject({ status: 'APPROVED', decidedAt: NOW.toISOString() });
    expect(await store.listApprovals(TENANT_A, 'PENDING')).toEqual([]);

    await store.recordDriftEvent(TENANT_A, { capabilitySlug: 'mailer', kind: 'modified-file', severity: 'high', detail: 'SKILL.md changed', detectedAt: NOW.toISOString() });
    expect(await store.listDriftEvents(TENANT_A, { unresolvedOnly: true })).toMatchObject([{ resolved: false, detectedAt: NOW.toISOString() }]);

    await store.savePolicyBundle(TENANT_A, { revision: 1, bundle: signedBundle(TENANT_A, 1), bundleSha256: '1'.repeat(64), updatedAt: NOW.toISOString(), updatedBy: 'alice' });
    await store.savePolicyBundle(TENANT_A, { revision: 2, bundle: signedBundle(TENANT_A, 2), bundleSha256: '2'.repeat(64), updatedAt: NOW.toISOString(), updatedBy: 'alice' });
    expect(await store.getPolicyBundle(TENANT_A)).toMatchObject({ revision: 2, bundleSha256: '2'.repeat(64), bundle: signedBundle(TENANT_A, 2) });

    for (let i = 0; i < 3; i++) await store.appendAudit(TENANT_A, { actorId: 'alice', action: `act-${i}`, resource: 'r', detail: { i }, now: NOW });
    expect(await store.verifyTenantAuditChain(TENANT_A)).toMatchObject({ ok: true, entries: 3 });
    expect(await store.healthCheck()).toMatchObject({ ok: true, backend: 'postgres' });
  });

  it('isolates Tenant A from Tenant B', async () => {
    const { store } = primary;
    await store.upsertCapability(TENANT_B, { ir: fakeIr('mailer'), owner: 'b', environment: 'prod', policyPackId: 'pack-b', verdict: 'allow', pinLock: null, now: NOW });
    await store.createApproval(approval(TENANT_B, 'ap-1'));
    expect(await store.getCapability(TENANT_B, capabilityId)).toBeUndefined();
    expect(await store.getUser(TENANT_B, userId)).toBeUndefined();
    expect(await store.getUserByEmail(TENANT_B, 'alice@a.example')).toBeUndefined();
    expect(await store.listUsers(TENANT_B)).toEqual([]);
    expect(await store.getApproval(TENANT_B, 'ap-1')).toMatchObject({ tenantId: TENANT_B, status: 'PENDING' });
    expect(await store.getApproval(TENANT_A, 'ap-1')).toMatchObject({ tenantId: TENANT_A, status: 'APPROVED' });
    expect(await store.deactivateUser(TENANT_B, userId)).toBe(false);
    expect(await store.listDriftEvents(TENANT_B)).toEqual([]);
    expect(await store.getPolicyBundle(TENANT_B)).toBeUndefined();
    expect(await store.listAudit(TENANT_B)).toEqual([]);
    expect((await store.listCapabilities(TENANT_B)).map((c) => c.owner)).toEqual(['b']);
  });

  it('keeps one unforked audit chain under concurrent appends from two independent replicas', async () => {
    await primary.store.createTenant({ id: TENANT_RACE, name: 'Race', signingPublicKeyPem: 'pem', policyPackId: 'pack', now: NOW });
    const replicaA = open();
    const replicaB = open();
    const appends = Array.from({ length: 20 }, (_, i) => [
      replicaA.store.appendAudit(TENANT_RACE, { actorId: 'replica-a', action: 'append', resource: `a-${i}`, detail: { i } }),
      replicaB.store.appendAudit(TENANT_RACE, { actorId: 'replica-b', action: 'append', resource: `b-${i}`, detail: { i } }),
    ]).flat();
    const entries = await Promise.all(appends);
    expect(new Set(entries.map((e) => e.seq)).size).toBe(40);
    expect(new Set(entries.map((e) => e.prevHash)).size).toBe(40);
    expect(await primary.store.verifyTenantAuditChain(TENANT_RACE)).toMatchObject({ ok: true, entries: 40 });
    await replicaA.pool.close();
    await replicaB.pool.close();
    expect(replicaA.pool.size + replicaB.pool.size).toBe(0);
  });

  it('binds JS arrays to text[] with quoting and NULLs, and JSONB arrays round-trip', async () => {
    const res = await primary.pool.query<{ a: string[]; n: number; j: unknown }>(
      "SELECT $1::text[]::text AS a, array_length($1::text[], 1) AS n, $2::jsonb AS j",
      [['plain', 'q"uote', 'back\\slash', 'com,ma', null, 'NULL'], JSON.stringify(['x', 'y'])],
    );
    expect(res.rows[0]).toEqual({ a: '{plain,"q\\"uote","back\\\\slash","com,ma",NULL,"NULL"}', n: 6, j: ['x', 'y'] });
  });

  it('rejects raw transaction control on the shared pool and never leaks a concurrent write into a rolled-back audit append', async () => {
    await expect(primary.pool.query('/* tx */ BEGIN')).rejects.toThrow(/pool\.transaction\(fn\)/);
    const table = `poc_t_${run}`;
    await primary.pool.query(`CREATE TABLE ${table} (v TEXT)`);
    try {
      const [a, b] = await Promise.allSettled([
        primary.pool.transaction(async (tx) => {
          await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [TENANT_A]);
          await new Promise((r) => setTimeout(r, 50));
          throw new Error('request A fails and rolls back');
        }),
        primary.pool.query(`INSERT INTO ${table} VALUES ($1)`, ['request-B']),
      ]);
      expect(a.status).toBe('rejected');
      expect(b.status).toBe('fulfilled');
      const rows = await primary.pool.query(`SELECT v FROM ${table}`);
      expect(rows.rows).toEqual([{ v: 'request-B' }]);
      // Every pooled connection is back at idle: no leaked transaction survives.
      const idle = await primary.pool.query<{ s: string }>('SELECT now() = statement_timestamp() AS s');
      expect(idle.rows[0]!.s).toBe(true);
    } finally {
      await primary.pool.query(`DROP TABLE ${table}`);
    }
  });

  it('job queue: enqueue -> claim({kinds}) -> complete', async () => {
    const queue = createPostgresJobQueue(primary.pool);
    await queue.initSchema();
    const tenant = `live-jq-${run}`;
    const { job } = await queue.enqueue(tenant, { kind: 'evidence-delivery', payload: { n: 1 } });
    const other = (await queue.enqueue(tenant, { kind: 'drift-scan', payload: null })).job;
    const mine = async (kinds: Job['kind'][]): Promise<Job[]> => {
      const out: Job[] = [];
      for (;;) {
        const batch = await queue.claim({ workerId: 'w1', kinds, limit: 50 });
        if (batch.length === 0) return out;
        out.push(...batch.filter((j) => j.tenantId === tenant));
      }
    };
    const claimed = await mine(['evidence-delivery']);
    expect(claimed.map((j) => j.id)).toEqual([job.id]);
    expect(claimed[0]).toMatchObject({ status: 'LEASED', kind: 'evidence-delivery', attempt: 1 });
    expect(await queue.complete(tenant, job.id, claimed[0]!.leaseToken!)).toMatchObject({ status: 'SUCCEEDED' });
    expect((await queue.getJob(tenant, other.id))?.status).toBe('PENDING');
    const drift = await mine(['drift-scan']);
    expect(drift.map((j) => j.id)).toEqual([other.id]);
    await queue.complete(tenant, other.id, drift[0]!.leaseToken!);
  });

  it('job queue: 3 workers racing claim({kinds}) lease every job exactly once (FOR UPDATE SKIP LOCKED)', async () => {
    const pools = [open(), open(), open()];
    const queues = pools.map((p) => createPostgresJobQueue(p.pool));
    await queues[0]!.initSchema();
    const tenant = `live-race-jq-${run}`;
    const ids = new Set<string>();
    for (let i = 0; i < 30; i++) ids.add((await queues[0]!.enqueue(tenant, { kind: 'evidence-delivery', payload: { i } })).job.id);
    // Connect every replica first, so the claims below genuinely race.
    await Promise.all(pools.map((p) => p.pool.query('SELECT 1')));
    const claims = await Promise.all(
      queues.map(async (q, w) => {
        const got: Job[] = [];
        for (;;) {
          const batch = await q.claim({ workerId: `worker-${w}`, kinds: ['evidence-delivery'], limit: 3 });
          if (batch.length === 0) return got;
          got.push(...batch.filter((j) => j.tenantId === tenant));
        }
      }),
    );
    const all = claims.flat();
    expect(all).toHaveLength(30);
    expect(new Set(all.map((j) => j.id))).toEqual(ids);
    expect(claims.filter((c) => c.length > 0).length).toBeGreaterThan(1);
    await Promise.all(all.map((j) => queues[0]!.complete(tenant, j.id, j.leaseToken!)));
    expect((await queues[0]!.jobCountsByStatus(tenant)).SUCCEEDED).toBe(30);
    await Promise.all(pools.map((p) => p.pool.close()));
  });

  it('survives a restart: fresh pool sees every record and an intact audit chain', async () => {
    const head = (await primary.store.verifyTenantAuditChain(TENANT_RACE)).headHash;
    await primary.pool.close();
    expect(primary.pool.size).toBe(0);

    const fresh = open();
    await fresh.store.initSchema();
    expect(await fresh.store.getTenant(TENANT_A)).toMatchObject({ name: 'Tenant A', createdAt: NOW.toISOString() });
    expect(await fresh.store.getUser(TENANT_A, userId)).toMatchObject({ displayName: 'Alice', active: false });
    expect(await fresh.store.getCapability(TENANT_A, capabilityId)).toMatchObject({ owner: 'bob', ir: fakeIr('mailer', { nested: { unicode: 'héllo ✓', quote: "it's" } }) });
    expect(await fresh.store.getApproval(TENANT_A, 'ap-1')).toMatchObject({ status: 'APPROVED' });
    expect(await fresh.store.listDriftEvents(TENANT_A)).toHaveLength(1);
    expect((await fresh.store.getPolicyBundle(TENANT_A))?.revision).toBe(2);
    expect(await fresh.store.verifyTenantAuditChain(TENANT_A)).toMatchObject({ ok: true, entries: 3 });
    expect(await fresh.store.verifyTenantAuditChain(TENANT_RACE)).toEqual({ ok: true, entries: 40, headHash: head });
  });
});
