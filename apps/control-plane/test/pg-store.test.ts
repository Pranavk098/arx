import { describe, expect, it } from 'vitest';
import {
  GENESIS_HASH,
  POSTGRES_SCHEMA_DDL,
  PostgresControlPlaneStore,
  createControlPlaneStore,
  resolveStoreConfigFromEnv,
  type ApprovalRecord,
  type PgQueryExecutor,
  type PgQueryResult,
  type SignedPolicyBundle,
} from '../src/index.js';
import type { CapabilityIR } from '@arx-sec/ir';

// ── in-memory Postgres wire driver stand-in ──────────────────────────────────
// Implements just enough SQL for the exact statements PostgresControlPlaneStore emits,
// and records every call so tests can assert parameterized bindings (no interpolation).

type Row = Record<string, unknown>;

function parseValue(token: string, params: readonly unknown[]): unknown {
  const t = token.trim();
  if (/^\$\d+$/.test(t)) return params[Number(t.slice(1)) - 1];
  if (t === 'true') return true;
  if (t === 'false') return false;
  if (t === 'null') return null;
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) return t.slice(1, -1);
  if (/^-?\d+(\.\d+)?$/.test(t)) return Number(t);
  return t;
}

function cmp(a: unknown, b: unknown): number {
  if (a === b) return 0;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  return String(a) < String(b) ? -1 : 1;
}

class MockPgExecutor implements PgQueryExecutor {
  readonly log: Array<{ sql: string; params: readonly unknown[] }> = [];
  readonly tables: Record<string, Row[]> = {
    tenants: [], users: [], capabilities: [], approvals: [], drift_events: [], policy_bundles: [], audit_log: [],
  };
  closed = false;
  private auditSeq = 0;

  async query<Row2 = Record<string, unknown>>(sql: string, params: readonly unknown[] = []): Promise<PgQueryResult<Row2>> {
    this.log.push({ sql, params });
    const s = sql.trim();
    if (/^(CREATE|BEGIN|COMMIT|ROLLBACK)\b/i.test(s)) return { rows: [], rowCount: 0 };
    if (/^SELECT\s+pg_advisory_xact_lock\(/i.test(s) || /^SELECT\s+1\s*$/i.test(s)) return { rows: [], rowCount: 1 };
    if (/^INSERT\s+INTO\s+\w+/i.test(s)) {
      const row = this.insert(s, params);
      return s.toUpperCase().includes('RETURNING') ? { rows: [row] as Row2[], rowCount: 1 } : { rows: [], rowCount: 1 };
    }
    if (/^UPDATE\s+\w+\s+SET/i.test(s)) {
      const updated = this.update(s, params);
      return s.toUpperCase().includes('RETURNING') ? { rows: updated as Row2[], rowCount: updated.length } : { rows: [], rowCount: updated.length };
    }
    if (/^DELETE\s+FROM\s+\w+/i.test(s)) {
      return { rows: [], rowCount: this.remove(s, params) };
    }
    if (/^SELECT\s+.+?\s+FROM\s+\w+/i.test(s)) {
      const rows = this.select(s, params);
      return { rows: rows as Row2[], rowCount: rows.length };
    }
    throw new Error(`MockPgExecutor: unsupported SQL: ${s}`);
  }

  async close(): Promise<void> {
    this.closed = true;
  }

  private insert(sql: string, params: readonly unknown[]): Row {
    const m = /^INSERT\s+INTO\s+(\w+)\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)/i.exec(sql)!;
    const table = m[1]!;
    const cols = m[2]!.split(',').map((c) => c.trim());
    const vals = m[3]!.split(',').map((c) => c.trim());
    const row: Row = {};
    cols.forEach((c, i) => { row[c] = parseValue(vals[i]!, params); });
    if (table === 'audit_log') row.seq = ++this.auditSeq;
    this.tables[table]!.push(row);
    return row;
  }

  private update(sql: string, params: readonly unknown[]): Row[] {
    const m = /^UPDATE\s+(\w+)\s+SET\s+(.+?)\s+WHERE\s+(.+?)(?:\s+RETURNING\s+\*)?$/i.exec(sql)!;
    const table = m[1]!;
    const assignments = m[2]!.split(',').map((a) => {
      const [col, val] = a.split('=');
      return { col: col!.trim(), val: parseValue(val!, params) };
    });
    const tbl = this.tables[table]!;
    const matched = tbl.filter((row) => this.matches(row, m[3]!, params));
    for (const row of matched) for (const { col, val } of assignments) row[col] = val;
    return matched;
  }

  private remove(sql: string, params: readonly unknown[]): number {
    const m = /^DELETE\s+FROM\s+(\w+)\s+WHERE\s+(.+)$/i.exec(sql)!;
    const table = m[1]!;
    const tbl = this.tables[table]!;
    const before = tbl.length;
    this.tables[table] = tbl.filter((row) => !this.matches(row, m[2]!, params));
    return before - this.tables[table]!.length;
  }

  private select(sql: string, params: readonly unknown[]): Row[] {
    const m = /^SELECT\s+(.+?)\s+FROM\s+(\w+)(?:\s+WHERE\s+(.+?))?(?:\s+ORDER\s+BY\s+(.+?))?(?:\s+LIMIT\s+(\d+))?(?:\s+FOR\s+UPDATE)?\s*$/i.exec(sql)!;
    const cols = m[1]!;
    const table = m[2]!;
    const where = m[3];
    const orderBy = m[4];
    const limit = m[5] ? Number(m[5]) : undefined;
    let rows = this.tables[table]!.slice();
    if (where) rows = rows.filter((row) => this.matches(row, where, params));
    if (orderBy) rows = this.sort(rows, orderBy);
    if (limit !== undefined) rows = rows.slice(0, limit);
    if (cols.trim() === '*') return rows;
    const proj = cols.split(',').map((c) => c.trim());
    return rows.map((row) => {
      const out: Row = {};
      for (const c of proj) out[c] = row[c];
      return out;
    });
  }

  private matches(row: Row, where: string, params: readonly unknown[]): boolean {
    return where.split(/\s+AND\s+/i).every((cond) => {
      const [col, val] = cond.split('=');
      return row[col!.trim()] === parseValue(val!, params);
    });
  }

  private sort(rows: Row[], orderBy: string): Row[] {
    const keys = orderBy.split(',').map((part) => {
      const [col, dir] = part.trim().split(/\s+/);
      return { col: col!, desc: dir === 'DESC' };
    });
    return [...rows].sort((a, b) => {
      for (const { col, desc } of keys) {
        const c = cmp(a[col], b[col]);
        if (c !== 0) return desc ? -c : c;
      }
      return 0;
    });
  }
}

// ── fixtures ─────────────────────────────────────────────────────────────────

const fakeIr = (slug: string): CapabilityIR =>
  ({ id: 'a'.repeat(64), kind: 'skill', identity: { slug, displayName: slug, nameMismatch: false } } as unknown as CapabilityIR);

function approval(tenantId: string, id: string): ApprovalRecord {
  return {
    id, tenantId, subjectIrId: 'b'.repeat(64), patchDigestSha256: 'c'.repeat(64), capabilitySlug: 'mailer',
    environment: 'prod', status: 'PENDING', requestedBy: 'user-1', reviewerId: null, reviewerRole: null,
    policyPackId: 'pack-1', rationale: null, decidedAt: null, signatureBase64: null, canonicalSha256: null,
  };
}

const signedBundle = (tenantId: string): SignedPolicyBundle =>
  ({
    bundle: { bundleVersion: '0.1.0', tenantId, revision: 1, issuedAt: '2026-12-07T00:00:00.000Z', expiresAt: '2026-12-08T00:00:00.000Z', cedarRules: [], mcpToolLocks: {}, bundleSha256: 'd'.repeat(64) },
    signatureAlg: 'Ed25519', keyId: 'k', publicKeyPem: 'pem', signatureBase64Url: 'sig',
  }) as unknown as SignedPolicyBundle;

async function seededStore(): Promise<{ store: PostgresControlPlaneStore; mock: MockPgExecutor }> {
  const mock = new MockPgExecutor();
  const store = new PostgresControlPlaneStore(mock);
  await store.initSchema();
  return { store, mock };
}

// ── tests ────────────────────────────────────────────────────────────────────

describe('PostgresControlPlaneStore', () => {
  it('initSchema runs all 7 table DDL statements idempotently', async () => {
    const mock = new MockPgExecutor();
    const store = new PostgresControlPlaneStore(mock);
    await store.initSchema();
    await store.initSchema();
    const creates = mock.log.filter((e) => /^CREATE TABLE/i.test(e.sql));
    expect(POSTGRES_SCHEMA_DDL.filter((d) => /^CREATE TABLE/i.test(d))).toHaveLength(7);
    // Two clean runs ⇒ 7 CREATE TABLE statements each, no error on re-run.
    expect(creates).toHaveLength(14);
    expect(creates.every((e) => /IF NOT EXISTS/i.test(e.sql))).toBe(true);
    expect(mock.log.some((e) => /^CREATE INDEX/i.test(e.sql))).toBe(true);
  });

  it('binds every user/tenant value as $n params and never interpolates them into SQL', async () => {
    const { store, mock } = await seededStore();
    await store.createTenant({ id: 'tenant-a', name: 'Acme Bank', signingPublicKeyPem: 'pk-a', policyPackId: 'pack-a' });
    await store.upsertUser('tenant-a', { id: 'u-1', email: 'alice@example.com', role: 'developer', groups: ['g1'] });
    await store.getUserByEmail('tenant-a', 'alice@example.com');
    await store.upsertCapability('tenant-a', { ir: fakeIr('mailer'), owner: 'alice@example.com', environment: 'prod', policyPackId: 'pack-a', verdict: 'allow', pinLock: null });
    await store.appendAudit('tenant-a', { actorId: 'alice@example.com', action: 'login', resource: 'session', detail: { ip: '1.2.3.4' } });

    const sentinel = ['tenant-a', 'Acme Bank', 'alice@example.com'];
    for (const e of mock.log) {
      for (const s of sentinel) expect(e.sql).not.toContain(s);
    }
    expect(mock.log.some((e) => e.sql.includes('$1'))).toBe(true);
  });

  it('isolates tenants across every resource type', async () => {
    const { store } = await seededStore();
    await store.createTenant({ id: 'tenant-a', name: 'A', signingPublicKeyPem: 'pk-a', policyPackId: 'pack-a' });
    await store.createTenant({ id: 'tenant-b', name: 'B', signingPublicKeyPem: 'pk-b', policyPackId: 'pack-b' });

    await store.upsertUser('tenant-a', { id: 'ua', email: 'a@x.com', role: 'viewer' });
    await store.upsertUser('tenant-b', { id: 'ub', email: 'b@x.com', role: 'viewer' });
    await store.upsertCapability('tenant-a', { ir: fakeIr('mailer'), owner: 'a', environment: 'prod', policyPackId: 'pack-a', verdict: 'allow', pinLock: null });
    await store.upsertCapability('tenant-b', { ir: fakeIr('mailer'), owner: 'b', environment: 'prod', policyPackId: 'pack-b', verdict: 'allow', pinLock: null });
    await store.createApproval(approval('tenant-a', 'ap-a'));
    await store.createApproval(approval('tenant-b', 'ap-b'));
    await store.recordDriftEvent('tenant-a', { capabilitySlug: 'mailer', kind: 'modified-file', severity: 'high', detail: 'd', detectedAt: '2026-12-07T00:00:00.000Z' });
    await store.recordDriftEvent('tenant-b', { capabilitySlug: 'mailer', kind: 'modified-file', severity: 'high', detail: 'd', detectedAt: '2026-12-07T00:00:00.000Z' });
    await store.savePolicyBundle('tenant-a', { revision: 1, bundle: signedBundle('tenant-a'), bundleSha256: 'd'.repeat(64), updatedAt: '2026-12-07T00:00:00.000Z', updatedBy: 'ua' });
    await store.savePolicyBundle('tenant-b', { revision: 1, bundle: signedBundle('tenant-b'), bundleSha256: 'd'.repeat(64), updatedAt: '2026-12-07T00:00:00.000Z', updatedBy: 'ub' });
    await store.appendAudit('tenant-a', { actorId: 'ua', action: 'login', resource: 's' });
    await store.appendAudit('tenant-b', { actorId: 'ub', action: 'login', resource: 's' });

    expect((await store.listUsers('tenant-a')).map((u) => u.id)).toEqual(['ua']);
    expect(await store.getUser('tenant-a', 'ub')).toBeUndefined();
    expect(await store.getUserByEmail('tenant-a', 'b@x.com')).toBeUndefined();
    expect((await store.listCapabilities('tenant-a')).map((c) => c.owner)).toEqual(['a']);
    const capB = (await store.listCapabilities('tenant-b'))[0]!;
    expect(await store.getCapability('tenant-a', capB.id)).toBeUndefined();
    expect((await store.listApprovals('tenant-a')).map((a) => a.id)).toEqual(['ap-a']);
    expect(await store.getApproval('tenant-a', 'ap-b')).toBeUndefined();
    expect((await store.listDriftEvents('tenant-a')).map((d) => d.tenantId)).toEqual(['tenant-a']);
    expect((await store.listAudit('tenant-a')).map((a) => a.actorId)).toEqual(['ua']);
    expect((await store.getPolicyBundle('tenant-a'))!.tenantId).toBe('tenant-a');
  });

  it('appendAudit builds a linked SHA-256 chain and verifyTenantAuditChain detects a 1-byte tamper', async () => {
    const { store, mock } = await seededStore();
    await store.createTenant({ id: 'tenant-a', name: 'A', signingPublicKeyPem: 'pk-a', policyPackId: 'pack-a' });
    const first = await store.appendAudit('tenant-a', { actorId: 'u', action: 'login', resource: 's', detail: { n: 1 } });
    await store.appendAudit('tenant-a', { actorId: 'u', action: 'write', resource: 'r', detail: { n: 2 } });
    await store.appendAudit('tenant-a', { actorId: 'u', action: 'logout', resource: 's', detail: { n: 3 } });

    expect(first.prevHash).toBe(GENESIS_HASH);
    const ok = await store.verifyTenantAuditChain('tenant-a');
    expect(ok.ok).toBe(true);
    expect(ok.entries).toBe(3);
    expect(ok.headHash).toHaveLength(64);

    const rows = mock.tables.audit_log!;
    const mid = rows[1]!;
    const hash = mid.entry_hash as string;
    mid.entry_hash = hash.slice(0, 63) + (hash[63] === '0' ? '1' : '0');

    const bad = await store.verifyTenantAuditChain('tenant-a');
    expect(bad.ok).toBe(false);
    expect(bad.brokenAtSeq).toBe(2);
    expect(bad.reason).toContain('entry_hash');
  });

  it('decideApproval transitions PENDING once and refuses a second decision', async () => {
    const { store } = await seededStore();
    await store.createTenant({ id: 'tenant-a', name: 'A', signingPublicKeyPem: 'pk-a', policyPackId: 'pack-a' });
    await store.createApproval(approval('tenant-a', 'ap-a'));
    const ok = await store.decideApproval('tenant-a', 'ap-a', {
      status: 'APPROVED', reviewerId: 'r1', reviewerRole: 'org-admin', rationale: 'looks good',
      decidedAt: '2026-12-07T00:00:00.000Z', signatureBase64: 'sig', canonicalSha256: 'e'.repeat(64),
    });
    expect(ok).toBe(true);
    expect((await store.getApproval('tenant-a', 'ap-a'))!.status).toBe('APPROVED');
    const again = await store.decideApproval('tenant-a', 'ap-a', {
      status: 'REJECTED', reviewerId: 'r2', reviewerRole: 'org-admin', rationale: 'nope',
      decidedAt: '2026-12-07T00:00:00.000Z', signatureBase64: 'sig', canonicalSha256: 'f'.repeat(64),
    });
    expect(again).toBe(false);
  });

  it('deactivateUser flips active to false and returns true once', async () => {
    const { store } = await seededStore();
    await store.createTenant({ id: 'tenant-a', name: 'A', signingPublicKeyPem: 'pk-a', policyPackId: 'pack-a' });
    await store.upsertUser('tenant-a', { id: 'u-1', email: 'a@x.com', role: 'viewer' });
    expect(await store.deactivateUser('tenant-a', 'u-1')).toBe(true);
    expect((await store.getUser('tenant-a', 'u-1'))!.active).toBe(false);
  });

  it('healthCheck and close report postgres and shut the executor down', async () => {
    const mock = new MockPgExecutor();
    const store = new PostgresControlPlaneStore(mock);
    const health = await store.healthCheck();
    expect(health).toEqual({ ok: true, backend: 'postgres', latencyMs: expect.any(Number) });
    await store.close();
    expect(mock.closed).toBe(true);
  });
});

describe('store factory', () => {
  it('resolveStoreConfigFromEnv defaults to sqlite', () => {
    expect(resolveStoreConfigFromEnv({})).toEqual({ backend: 'sqlite', sqlitePath: undefined, postgresUrl: undefined });
    expect(resolveStoreConfigFromEnv({ ARX_CP_DB: '/data/cp.sqlite' }).backend).toBe('sqlite');
  });

  it('resolveStoreConfigFromEnv accepts a postgres:// URL', () => {
    const cfg = resolveStoreConfigFromEnv({ ARX_CP_DB_BACKEND: 'postgres', ARX_CP_POSTGRES_URL: 'postgresql://u:p@host/db' });
    expect(cfg).toEqual({ backend: 'postgres', sqlitePath: undefined, postgresUrl: 'postgresql://u:p@host/db' });
  });

  it('resolveStoreConfigFromEnv fails closed on an unknown backend and on a missing postgres URL', () => {
    expect(() => resolveStoreConfigFromEnv({ ARX_CP_DB_BACKEND: 'mysql' })).toThrow(/sqlite.*postgres/i);
    expect(() => resolveStoreConfigFromEnv({ ARX_CP_DB_BACKEND: 'postgres' })).toThrow(/ARX_CP_POSTGRES_URL/i);
    expect(() => resolveStoreConfigFromEnv({ ARX_CP_DB_BACKEND: 'postgres', ARX_CP_POSTGRES_URL: 'mysql://x' })).toThrow(/postgres:\/\//i);
  });

  it('createControlPlaneStore selects sqlite by default and postgres via a supplied executor', async () => {
    const sqlite = await createControlPlaneStore({});
    expect(sqlite.backend).toBe('sqlite');
    sqlite.store.close();

    const mock = new MockPgExecutor();
    const pg = await createControlPlaneStore({ backend: 'postgres', pgExecutor: mock });
    expect(pg.backend).toBe('postgres');
    expect(mock.log.filter((e) => /^CREATE TABLE/i.test(e.sql))).toHaveLength(7);
  });
});
