/**
 * Multi-tenant Postgres HA store for the ARX control plane.
 *
 * Drop-in, driver-agnostic async counterpart to `store.ts`: identical entity types, schema shape
 * and tenant-isolation invariants, backed by any Postgres wire driver through the minimal
 * `PgQueryExecutor` interface (compatible with `pg.Pool` / `pg.Client`). No native driver is
 * required to import this module, so air-gapped SQLite installs never pull in Postgres.
 *
 * Every tenant-scoped read/write binds `tenant_id = $1` and never interpolates user/tenant values
 * into SQL. The audit log is a SHA-256 hash chain serialized per tenant with a transaction-scoped
 * advisory lock and a `FOR UPDATE` tail read, so concurrent replicas cannot fork the chain.
 */
import { randomUUID } from 'node:crypto';
import type { CapabilityIR } from '@arx-sec/ir';
import type { McpPinLock } from '@arx-sec/mcp-ingest';
import type { SignedPolicyBundle } from './policy-sync.js';
import { GENESIS_HASH, auditEntryHash } from './store.js';
import type {
  ApprovalRecord,
  ApprovalStatus,
  AuditEntry,
  AuditVerifyResult,
  DriftEventRecord,
  PolicyBundleRecord,
  Role,
  Tenant,
  User,
} from './store.js';

export interface PgQueryResult<Row = Record<string, unknown>> {
  rows: Row[];
  rowCount?: number | null;
}

export interface PgQueryExecutor {
  query<Row = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<PgQueryResult<Row>>;
  /**
   * Runs `fn` inside BEGIN..COMMIT on one dedicated connection (ROLLBACK if it throws). Pooled
   * executors must provide it: raw BEGIN through a shared pool's `query()` is not isolated.
   */
  transaction?<T>(fn: (tx: PgQueryExecutor) => Promise<T>): Promise<T>;
  close?(): Promise<void>;
}

/** JSONB parameter: always serialized explicitly, so arrays are never sent as Postgres array literals. */
const jsonb = (v: unknown): string => JSON.stringify(v ?? null);
const optJsonb = (v: unknown): string | null => (v === null || v === undefined ? null : JSON.stringify(v));

/** Idempotent DDL for the seven tables plus the audit tenant index. */
export const POSTGRES_SCHEMA_DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    signing_public_key_pem TEXT NOT NULL,
    policy_pack_id TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    external_id TEXT,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer','developer','security-reviewer','compliance-officer','org-admin')),
    active BOOLEAN NOT NULL,
    groups_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, email)
  )`,
  `CREATE TABLE IF NOT EXISTS capabilities (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    kind TEXT NOT NULL,
    slug TEXT NOT NULL,
    ir_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    environment TEXT NOT NULL,
    policy_pack_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    ir_json JSONB NOT NULL,
    pin_lock_json JSONB,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, kind, slug, environment)
  )`,
  `CREATE TABLE IF NOT EXISTS approvals (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    subject_ir_id TEXT NOT NULL,
    patch_digest_sha256 TEXT NOT NULL,
    capability_slug TEXT NOT NULL,
    environment TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','REJECTED')),
    requested_by TEXT NOT NULL,
    reviewer_id TEXT,
    reviewer_role TEXT,
    policy_pack_id TEXT NOT NULL,
    rationale TEXT,
    decided_at TIMESTAMPTZ,
    signature_base64 TEXT,
    canonical_sha256 TEXT,
    PRIMARY KEY (tenant_id, id)
  )`,
  `CREATE TABLE IF NOT EXISTS drift_events (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    capability_slug TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL,
    resolved BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, id)
  )`,
  `CREATE TABLE IF NOT EXISTS policy_bundles (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    revision INTEGER NOT NULL,
    bundle_json JSONB NOT NULL,
    bundle_sha256 TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, revision)
  )`,
  `CREATE TABLE IF NOT EXISTS audit_log (
    seq BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    ts TIMESTAMPTZ NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    detail_json JSONB NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS audit_log_tenant ON audit_log (tenant_id, seq)`,
];

type Row = Record<string, unknown>;
const str = (v: unknown): string => String(v);
const optStr = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));
/** Postgres returns TIMESTAMPTZ as a Date; the mock may return an ISO string. Both normalize. */
const iso = (v: unknown): string => (v instanceof Date ? v.toISOString() : typeof v === 'string' ? v : String(v));
const optIso = (v: unknown): string | null => (v === null || v === undefined ? null : iso(v));
const bool = (v: unknown): boolean => v === true || v === 1;
const json = (v: unknown): unknown => (typeof v === 'string' ? JSON.parse(v) : v);

function toTenant(r: Row): Tenant {
  return {
    id: str(r.id),
    name: str(r.name),
    createdAt: iso(r.created_at),
    signingPublicKeyPem: str(r.signing_public_key_pem),
    policyPackId: str(r.policy_pack_id),
  };
}

function toUser(r: Row): User {
  return {
    id: str(r.id),
    tenantId: str(r.tenant_id),
    externalId: optStr(r.external_id),
    email: str(r.email),
    displayName: str(r.display_name),
    role: str(r.role) as Role,
    active: bool(r.active),
    groups: json(r.groups_json) as string[],
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
  };
}

function toCapability(r: Row) {
  return {
    id: str(r.id),
    tenantId: str(r.tenant_id),
    kind: str(r.kind) as CapabilityIR['kind'],
    slug: str(r.slug),
    irId: str(r.ir_id),
    owner: str(r.owner),
    environment: str(r.environment),
    policyPackId: str(r.policy_pack_id),
    verdict: str(r.verdict),
    ir: json(r.ir_json) as CapabilityIR,
    pinLock: r.pin_lock_json === null || r.pin_lock_json === undefined ? null : (json(r.pin_lock_json) as McpPinLock),
    updatedAt: iso(r.updated_at),
  };
}

function toApproval(r: Row): ApprovalRecord {
  return {
    id: str(r.id),
    tenantId: str(r.tenant_id),
    subjectIrId: str(r.subject_ir_id),
    patchDigestSha256: str(r.patch_digest_sha256),
    capabilitySlug: str(r.capability_slug),
    environment: str(r.environment),
    status: str(r.status) as ApprovalStatus,
    requestedBy: str(r.requested_by),
    reviewerId: optStr(r.reviewer_id),
    reviewerRole: optStr(r.reviewer_role) as Role | null,
    policyPackId: str(r.policy_pack_id),
    rationale: optStr(r.rationale),
    decidedAt: optIso(r.decided_at),
    signatureBase64: optStr(r.signature_base64),
    canonicalSha256: optStr(r.canonical_sha256),
  };
}

function toDrift(r: Row): DriftEventRecord {
  return {
    id: str(r.id),
    tenantId: str(r.tenant_id),
    capabilitySlug: str(r.capability_slug),
    kind: str(r.kind),
    severity: str(r.severity) as DriftEventRecord['severity'],
    detail: str(r.detail),
    detectedAt: iso(r.detected_at),
    resolved: bool(r.resolved),
  };
}

function toPolicyBundle(r: Row): PolicyBundleRecord {
  return {
    tenantId: str(r.tenant_id),
    revision: Number(r.revision),
    bundle: json(r.bundle_json) as SignedPolicyBundle,
    bundleSha256: str(r.bundle_sha256),
    updatedAt: iso(r.updated_at),
    updatedBy: str(r.updated_by),
  };
}

function toAudit(r: Row): AuditEntry {
  return {
    seq: Number(r.seq),
    tenantId: str(r.tenant_id),
    ts: iso(r.ts),
    actorId: str(r.actor_id),
    action: str(r.action),
    resource: str(r.resource),
    detail: json(r.detail_json),
    prevHash: str(r.prev_hash),
    entryHash: str(r.entry_hash),
  };
}

export class PostgresControlPlaneStore {
  private readonly exec: PgQueryExecutor;

  constructor(executor: PgQueryExecutor) {
    this.exec = executor;
  }

  /** Executes `POSTGRES_SCHEMA_DDL` idempotently. */
  async initSchema(): Promise<void> {
    for (const ddl of POSTGRES_SCHEMA_DDL) await this.exec.query(ddl);
  }

  // ── tenants ────────────────────────────────────────────────────────────────
  async createTenant(t: { id?: string; name: string; signingPublicKeyPem: string; policyPackId: string; now?: Date }): Promise<Tenant> {
    const tenant: Tenant = {
      id: t.id ?? randomUUID(),
      name: t.name,
      createdAt: (t.now ?? new Date()).toISOString(),
      signingPublicKeyPem: t.signingPublicKeyPem,
      policyPackId: t.policyPackId,
    };
    const res = await this.exec.query(
      'INSERT INTO tenants (id, name, created_at, signing_public_key_pem, policy_pack_id) VALUES ($1, $2, $3, $4, $5) RETURNING *',
      [tenant.id, tenant.name, tenant.createdAt, tenant.signingPublicKeyPem, tenant.policyPackId],
    );
    return toTenant(res.rows[0]!);
  }

  async getTenant(tenantId: string): Promise<Tenant | undefined> {
    const res = await this.exec.query('SELECT * FROM tenants WHERE id = $1', [tenantId]);
    return res.rows[0] ? toTenant(res.rows[0]) : undefined;
  }

  async listTenants(): Promise<Tenant[]> {
    const res = await this.exec.query('SELECT * FROM tenants ORDER BY id');
    return res.rows.map(toTenant);
  }

  // ── users ──────────────────────────────────────────────────────────────────
  async upsertUser(
    tenantId: string,
    u: { id?: string; externalId?: string | null; email: string; displayName?: string; role: Role; active?: boolean; groups?: string[]; now?: Date },
  ): Promise<User> {
    const ts = (u.now ?? new Date()).toISOString();
    const id = u.id ?? randomUUID();
    const externalId = u.externalId ?? null;
    const email = u.email;
    const displayName = u.displayName ?? u.email;
    const role = u.role;
    const active = u.active ?? true;
    const groups = u.groups ?? [];
    const existing = await this.exec.query('SELECT id FROM users WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
    let row: Row;
    if (existing.rows.length > 0) {
      const res = await this.exec.query(
        'UPDATE users SET external_id = $1, email = $2, display_name = $3, role = $4, active = $5, groups_json = $6, updated_at = $7 WHERE tenant_id = $8 AND id = $9 RETURNING *',
        [externalId, email, displayName, role, active, jsonb(groups), ts, tenantId, id],
      );
      row = res.rows[0]!;
    } else {
      const res = await this.exec.query(
        'INSERT INTO users (id, tenant_id, external_id, email, display_name, role, active, groups_json, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING *',
        [id, tenantId, externalId, email, displayName, role, active, jsonb(groups), ts, ts],
      );
      row = res.rows[0]!;
    }
    return toUser(row);
  }

  async getUser(tenantId: string, userId: string): Promise<User | undefined> {
    const res = await this.exec.query('SELECT * FROM users WHERE tenant_id = $1 AND id = $2', [tenantId, userId]);
    return res.rows[0] ? toUser(res.rows[0]) : undefined;
  }

  async getUserByEmail(tenantId: string, email: string): Promise<User | undefined> {
    const res = await this.exec.query('SELECT * FROM users WHERE tenant_id = $1 AND email = $2', [tenantId, email]);
    return res.rows[0] ? toUser(res.rows[0]) : undefined;
  }

  async listUsers(tenantId: string): Promise<User[]> {
    const res = await this.exec.query('SELECT * FROM users WHERE tenant_id = $1 ORDER BY created_at, id', [tenantId]);
    return res.rows.map(toUser);
  }

  async deactivateUser(tenantId: string, userId: string): Promise<boolean> {
    const res = await this.exec.query('UPDATE users SET active = false, updated_at = $1 WHERE tenant_id = $2 AND id = $3 RETURNING *', [
      new Date().toISOString(),
      tenantId,
      userId,
    ]);
    return res.rows.length === 1;
  }

  // ── capabilities (unified Agent Skill & MCP Server registry) ───────────────
  async upsertCapability(
    tenantId: string,
    c: { ir: CapabilityIR; owner: string; environment: string; policyPackId: string; verdict: string; pinLock: McpPinLock | null; now?: Date },
  ) {
    const ts = (c.now ?? new Date()).toISOString();
    const existing = await this.exec.query('SELECT id FROM capabilities WHERE tenant_id = $1 AND kind = $2 AND slug = $3 AND environment = $4', [
      tenantId,
      c.ir.kind,
      c.ir.identity.slug,
      c.environment,
    ]);
    const id = existing.rows[0] ? str(existing.rows[0].id) : randomUUID();
    let row: Row;
    if (existing.rows.length > 0) {
      const res = await this.exec.query(
        'UPDATE capabilities SET ir_id = $1, owner = $2, policy_pack_id = $3, verdict = $4, ir_json = $5, pin_lock_json = $6, updated_at = $7 WHERE tenant_id = $8 AND id = $9 RETURNING *',
        [c.ir.id, c.owner, c.policyPackId, c.verdict, jsonb(c.ir), optJsonb(c.pinLock), ts, tenantId, id],
      );
      row = res.rows[0]!;
    } else {
      const res = await this.exec.query(
        'INSERT INTO capabilities (id, tenant_id, kind, slug, ir_id, owner, environment, policy_pack_id, verdict, ir_json, pin_lock_json, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *',
        [id, tenantId, c.ir.kind, c.ir.identity.slug, c.ir.id, c.owner, c.environment, c.policyPackId, c.verdict, jsonb(c.ir), optJsonb(c.pinLock), ts],
      );
      row = res.rows[0]!;
    }
    return toCapability(row);
  }

  async getCapability(tenantId: string, id: string) {
    const res = await this.exec.query('SELECT * FROM capabilities WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
    return res.rows[0] ? toCapability(res.rows[0]) : undefined;
  }

  async listCapabilities(tenantId: string) {
    const res = await this.exec.query('SELECT * FROM capabilities WHERE tenant_id = $1 ORDER BY slug, environment, id', [tenantId]);
    return res.rows.map(toCapability);
  }

  // ── approvals ──────────────────────────────────────────────────────────────
  async createApproval(a: ApprovalRecord): Promise<ApprovalRecord> {
    const res = await this.exec.query(
      `INSERT INTO approvals (id, tenant_id, subject_ir_id, patch_digest_sha256, capability_slug, environment, status, requested_by,
        reviewer_id, reviewer_role, policy_pack_id, rationale, decided_at, signature_base64, canonical_sha256)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING *`,
      [
        a.id,
        a.tenantId,
        a.subjectIrId,
        a.patchDigestSha256,
        a.capabilitySlug,
        a.environment,
        a.status,
        a.requestedBy,
        a.reviewerId,
        a.reviewerRole,
        a.policyPackId,
        a.rationale,
        a.decidedAt,
        a.signatureBase64,
        a.canonicalSha256,
      ],
    );
    return toApproval(res.rows[0]!);
  }

  /** Records a decision only if the approval is still PENDING (no double decisions). */
  async decideApproval(
    tenantId: string,
    id: string,
    d: Pick<ApprovalRecord, 'status' | 'reviewerId' | 'reviewerRole' | 'rationale' | 'decidedAt' | 'signatureBase64' | 'canonicalSha256'>,
  ): Promise<boolean> {
    const res = await this.exec.query(
      `UPDATE approvals SET status = $1, reviewer_id = $2, reviewer_role = $3, rationale = $4, decided_at = $5, signature_base64 = $6, canonical_sha256 = $7
       WHERE tenant_id = $8 AND id = $9 AND status = 'PENDING' RETURNING *`,
      [d.status, d.reviewerId, d.reviewerRole, d.rationale, d.decidedAt, d.signatureBase64, d.canonicalSha256, tenantId, id],
    );
    return res.rows.length === 1;
  }

  async getApproval(tenantId: string, id: string): Promise<ApprovalRecord | undefined> {
    const res = await this.exec.query('SELECT * FROM approvals WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
    return res.rows[0] ? toApproval(res.rows[0]) : undefined;
  }

  async listApprovals(tenantId: string, status?: ApprovalStatus): Promise<ApprovalRecord[]> {
    const res =
      status === undefined
        ? await this.exec.query('SELECT * FROM approvals WHERE tenant_id = $1 ORDER BY id', [tenantId])
        : await this.exec.query('SELECT * FROM approvals WHERE tenant_id = $1 AND status = $2 ORDER BY id', [tenantId, status]);
    return res.rows.map(toApproval);
  }

  // ── drift events ───────────────────────────────────────────────────────────
  async recordDriftEvent(tenantId: string, e: Omit<DriftEventRecord, 'id' | 'tenantId' | 'resolved'>): Promise<DriftEventRecord> {
    const rec: DriftEventRecord = { id: randomUUID(), tenantId, resolved: false, ...e };
    const res = await this.exec.query(
      'INSERT INTO drift_events (id, tenant_id, capability_slug, kind, severity, detail, detected_at, resolved) VALUES ($1, $2, $3, $4, $5, $6, $7, false) RETURNING *',
      [rec.id, tenantId, rec.capabilitySlug, rec.kind, rec.severity, rec.detail, rec.detectedAt],
    );
    return toDrift(res.rows[0]!);
  }

  async listDriftEvents(tenantId: string, opts: { unresolvedOnly?: boolean } = {}): Promise<DriftEventRecord[]> {
    const res = opts.unresolvedOnly
      ? await this.exec.query('SELECT * FROM drift_events WHERE tenant_id = $1 AND resolved = false ORDER BY detected_at, id', [tenantId])
      : await this.exec.query('SELECT * FROM drift_events WHERE tenant_id = $1 ORDER BY detected_at, id', [tenantId]);
    return res.rows.map(toDrift);
  }

  // ── policy bundles (signed runtime policy distribution) ─────────────────────
  async savePolicyBundle(
    tenantId: string,
    b: { revision: number; bundle: SignedPolicyBundle; bundleSha256: string; updatedAt: string; updatedBy: string },
  ): Promise<void> {
    await this.exec.query('INSERT INTO policy_bundles (tenant_id, revision, bundle_json, bundle_sha256, updated_at, updated_by) VALUES ($1, $2, $3, $4, $5, $6)', [
      tenantId,
      b.revision,
      jsonb(b.bundle),
      b.bundleSha256,
      b.updatedAt,
      b.updatedBy,
    ]);
  }

  async getPolicyBundle(tenantId: string): Promise<PolicyBundleRecord | undefined> {
    const res = await this.exec.query('SELECT * FROM policy_bundles WHERE tenant_id = $1 ORDER BY revision DESC LIMIT 1', [tenantId]);
    return res.rows[0] ? toPolicyBundle(res.rows[0]) : undefined;
  }

  // ── hash-chained audit log ─────────────────────────────────────────────────
  async appendAudit(tenantId: string, e: { actorId: string; action: string; resource: string; detail?: unknown; now?: Date }): Promise<AuditEntry> {
    const append = async (tx: PgQueryExecutor): Promise<AuditEntry> => {
      // Serialize per-tenant appends so concurrent replicas never fork the SHA-256 chain.
      await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [tenantId]);
      const tail = await tx.query('SELECT entry_hash FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1 FOR UPDATE', [tenantId]);
      const prevHash = tail.rows[0] ? str(tail.rows[0].entry_hash) : GENESIS_HASH;
      const base = {
        tenantId,
        ts: (e.now ?? new Date()).toISOString(),
        actorId: e.actorId,
        action: e.action,
        resource: e.resource,
        detail: e.detail ?? null,
        prevHash,
      };
      const entryHash = auditEntryHash(base);
      const res = await tx.query(
        'INSERT INTO audit_log (tenant_id, ts, actor_id, action, resource, detail_json, prev_hash, entry_hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *',
        [tenantId, base.ts, base.actorId, base.action, base.resource, jsonb(base.detail), prevHash, entryHash],
      );
      return { seq: Number(res.rows[0]!.seq), ...base, entryHash };
    };
    // Pooled executors: a dedicated connection, so no concurrent request lands in this transaction.
    if (this.exec.transaction) return this.exec.transaction(append);
    // Minimal single-connection executors (tests, injected clients) without `transaction`.
    await this.exec.query('BEGIN');
    try {
      const entry = await append(this.exec);
      await this.exec.query('COMMIT');
      return entry;
    } catch (err) {
      await this.exec.query('ROLLBACK').catch(() => undefined);
      throw err;
    }
  }

  async listAudit(tenantId: string): Promise<AuditEntry[]> {
    const res = await this.exec.query('SELECT * FROM audit_log WHERE tenant_id = $1 ORDER BY seq', [tenantId]);
    return res.rows.map(toAudit);
  }

  /** Recomputes the tenant's hash chain from genesis; any edited, reordered or deleted row breaks it. */
  async verifyTenantAuditChain(tenantId: string): Promise<AuditVerifyResult> {
    let prev = GENESIS_HASH;
    const entries = await this.listAudit(tenantId);
    for (const e of entries) {
      if (e.prevHash !== prev) return { ok: false, entries: entries.length, headHash: prev, brokenAtSeq: e.seq, reason: 'prev_hash does not link to the previous entry' };
      if (auditEntryHash(e) !== e.entryHash) return { ok: false, entries: entries.length, headHash: prev, brokenAtSeq: e.seq, reason: 'entry_hash does not match entry content' };
      prev = e.entryHash;
    }
    return { ok: true, entries: entries.length, headHash: prev };
  }

  async healthCheck(): Promise<{ ok: boolean; backend: 'postgres'; latencyMs: number }> {
    const start = Date.now();
    try {
      await this.exec.query('SELECT 1');
      return { ok: true, backend: 'postgres', latencyMs: Date.now() - start };
    } catch {
      return { ok: false, backend: 'postgres', latencyMs: Date.now() - start };
    }
  }

  async close(): Promise<void> {
    await this.exec.close?.();
  }
}
