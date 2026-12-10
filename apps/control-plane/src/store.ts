/**
 * Multi-tenant SQLite store (`node:sqlite` `DatabaseSync`) for the ARX control plane.
 *
 * Every row carries `tenant_id`, and every read/write method takes the tenant id as a
 * mandatory argument that is bound into the SQL `WHERE` clause. There is no API that reads
 * across tenants, so a lookup of another tenant's resource id behaves exactly like a lookup
 * of an id that does not exist.
 *
 * Tenant signing *private* keys are never persisted here: only the public key is stored
 * (see `TenantKeyring` in `approvals.ts`).
 */
import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { canonicalJson, sha256Hex, type CapabilityIR } from '@arx-sec/ir';
import type { McpPinLock } from '@arx-sec/mcp-ingest';
import type { SignedPolicyBundle } from './policy-sync.js';

export const ROLES = ['viewer', 'developer', 'security-reviewer', 'compliance-officer', 'org-admin'] as const;
export type Role = (typeof ROLES)[number];

export const isRole = (value: unknown): value is Role => typeof value === 'string' && (ROLES as readonly string[]).includes(value);

export const GENESIS_HASH = '0'.repeat(64);

export interface Tenant {
  id: string;
  name: string;
  createdAt: string;
  signingPublicKeyPem: string;
  policyPackId: string;
}

export interface User {
  id: string;
  tenantId: string;
  externalId: string | null;
  email: string;
  displayName: string;
  role: Role;
  active: boolean;
  groups: string[];
  createdAt: string;
  updatedAt: string;
}

export interface CapabilityRecord {
  id: string;
  tenantId: string;
  kind: CapabilityIR['kind'];
  slug: string;
  irId: string;
  owner: string;
  environment: string;
  policyPackId: string;
  verdict: string;
  ir: CapabilityIR;
  pinLock: McpPinLock | null;
  updatedAt: string;
}

export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'REJECTED';

export interface ApprovalRecord {
  id: string;
  tenantId: string;
  subjectIrId: string;
  patchDigestSha256: string;
  capabilitySlug: string;
  environment: string;
  status: ApprovalStatus;
  requestedBy: string;
  reviewerId: string | null;
  reviewerRole: Role | null;
  policyPackId: string;
  rationale: string | null;
  decidedAt: string | null;
  signatureBase64: string | null;
  canonicalSha256: string | null;
}

export type DriftSeverity = 'critical' | 'high' | 'medium';

export interface DriftEventRecord {
  id: string;
  tenantId: string;
  capabilitySlug: string;
  kind: string;
  severity: DriftSeverity;
  detail: string;
  detectedAt: string;
  resolved: boolean;
}

export interface PolicyBundleRecord {
  tenantId: string;
  revision: number;
  bundle: SignedPolicyBundle;
  bundleSha256: string;
  updatedAt: string;
  updatedBy: string;
}

export interface AuditEntry {
  seq: number;
  tenantId: string;
  ts: string;
  actorId: string;
  action: string;
  resource: string;
  detail: unknown;
  prevHash: string;
  entryHash: string;
}

export interface AuditVerifyResult {
  ok: boolean;
  entries: number;
  headHash: string;
  /** First broken entry, when `ok` is false. */
  brokenAtSeq?: number;
  reason?: string;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  signing_public_key_pem TEXT NOT NULL,
  policy_pack_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  external_id TEXT,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer','developer','security-reviewer','compliance-officer','org-admin')),
  active INTEGER NOT NULL,
  groups_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, email)
);
CREATE TABLE IF NOT EXISTS capabilities (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  kind TEXT NOT NULL,
  slug TEXT NOT NULL,
  ir_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  environment TEXT NOT NULL,
  policy_pack_id TEXT NOT NULL,
  verdict TEXT NOT NULL,
  ir_json TEXT NOT NULL,
  pin_lock_json TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, kind, slug, environment)
);
CREATE TABLE IF NOT EXISTS approvals (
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
  decided_at TEXT,
  signature_base64 TEXT,
  canonical_sha256 TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS drift_events (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  capability_slug TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  detail TEXT NOT NULL,
  detected_at TEXT NOT NULL,
  resolved INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS policy_bundles (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  revision INTEGER NOT NULL,
  bundle_json TEXT NOT NULL,
  bundle_sha256 TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  PRIMARY KEY (tenant_id, revision)
);
CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  ts TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_tenant ON audit_log (tenant_id, seq);
`;

type Row = Record<string, unknown>;
const str = (v: unknown): string => String(v);
const optStr = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));

function toTenant(r: Row): Tenant {
  return {
    id: str(r.id),
    name: str(r.name),
    createdAt: str(r.created_at),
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
    active: Number(r.active) === 1,
    groups: JSON.parse(str(r.groups_json)) as string[],
    createdAt: str(r.created_at),
    updatedAt: str(r.updated_at),
  };
}

function toCapability(r: Row): CapabilityRecord {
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
    ir: JSON.parse(str(r.ir_json)) as CapabilityIR,
    pinLock: r.pin_lock_json === null ? null : (JSON.parse(str(r.pin_lock_json)) as McpPinLock),
    updatedAt: str(r.updated_at),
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
    decidedAt: optStr(r.decided_at),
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
    severity: str(r.severity) as DriftSeverity,
    detail: str(r.detail),
    detectedAt: str(r.detected_at),
    resolved: Number(r.resolved) === 1,
  };
}

function toPolicyBundle(r: Row): PolicyBundleRecord {
  return {
    tenantId: str(r.tenant_id),
    revision: Number(r.revision),
    bundle: JSON.parse(str(r.bundle_json)) as SignedPolicyBundle,
    bundleSha256: str(r.bundle_sha256),
    updatedAt: str(r.updated_at),
    updatedBy: str(r.updated_by),
  };
}

function toAudit(r: Row): AuditEntry {
  return {
    seq: Number(r.seq),
    tenantId: str(r.tenant_id),
    ts: str(r.ts),
    actorId: str(r.actor_id),
    action: str(r.action),
    resource: str(r.resource),
    detail: JSON.parse(str(r.detail_json)) as unknown,
    prevHash: str(r.prev_hash),
    entryHash: str(r.entry_hash),
  };
}

/** Hash of one audit entry; `seq` is excluded because it is a global (cross-tenant) counter. */
export function auditEntryHash(e: Omit<AuditEntry, 'seq' | 'entryHash'>): string {
  return sha256Hex(
    canonicalJson({ tenantId: e.tenantId, ts: e.ts, actorId: e.actorId, action: e.action, resource: e.resource, detail: e.detail ?? null, prevHash: e.prevHash }),
  );
}

export class ControlPlaneStore {
  readonly db: DatabaseSync;

  constructor(location = ':memory:') {
    this.db = new DatabaseSync(location);
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec(SCHEMA);
  }

  close(): void {
    this.db.close();
  }

  /** Runs `fn` inside a single SQLite transaction. */
  transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      this.db.exec('COMMIT');
      return out;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  // ── tenants ────────────────────────────────────────────────────────────────
  createTenant(t: { id?: string; name: string; signingPublicKeyPem: string; policyPackId: string; now?: Date }): Tenant {
    const tenant: Tenant = {
      id: t.id ?? randomUUID(),
      name: t.name,
      createdAt: (t.now ?? new Date()).toISOString(),
      signingPublicKeyPem: t.signingPublicKeyPem,
      policyPackId: t.policyPackId,
    };
    this.db
      .prepare('INSERT INTO tenants (id, name, created_at, signing_public_key_pem, policy_pack_id) VALUES (?, ?, ?, ?, ?)')
      .run(tenant.id, tenant.name, tenant.createdAt, tenant.signingPublicKeyPem, tenant.policyPackId);
    return tenant;
  }

  getTenant(tenantId: string): Tenant | undefined {
    const r = this.db.prepare('SELECT * FROM tenants WHERE id = ?').get(tenantId) as Row | undefined;
    return r ? toTenant(r) : undefined;
  }

  // ── users ──────────────────────────────────────────────────────────────────
  createUser(
    tenantId: string,
    u: { id?: string; externalId?: string | null; email: string; displayName?: string; role: Role; active?: boolean; groups?: string[]; now?: Date },
  ): User {
    const ts = (u.now ?? new Date()).toISOString();
    const user: User = {
      id: u.id ?? randomUUID(),
      tenantId,
      externalId: u.externalId ?? null,
      email: u.email,
      displayName: u.displayName ?? u.email,
      role: u.role,
      active: u.active ?? true,
      groups: u.groups ?? [],
      createdAt: ts,
      updatedAt: ts,
    };
    this.db
      .prepare(
        'INSERT INTO users (id, tenant_id, external_id, email, display_name, role, active, groups_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .run(user.id, tenantId, user.externalId, user.email, user.displayName, user.role, user.active ? 1 : 0, JSON.stringify(user.groups), ts, ts);
    return user;
  }

  getUser(tenantId: string, userId: string): User | undefined {
    const r = this.db.prepare('SELECT * FROM users WHERE tenant_id = ? AND id = ?').get(tenantId, userId) as Row | undefined;
    return r ? toUser(r) : undefined;
  }

  findUserByExternalId(tenantId: string, externalId: string): User | undefined {
    const r = this.db.prepare('SELECT * FROM users WHERE tenant_id = ? AND external_id = ?').get(tenantId, externalId) as Row | undefined;
    return r ? toUser(r) : undefined;
  }

  findUserByEmail(tenantId: string, email: string): User | undefined {
    const r = this.db.prepare('SELECT * FROM users WHERE tenant_id = ? AND email = ?').get(tenantId, email) as Row | undefined;
    return r ? toUser(r) : undefined;
  }

  listUsers(tenantId: string): User[] {
    return (this.db.prepare('SELECT * FROM users WHERE tenant_id = ? ORDER BY created_at, id').all(tenantId) as Row[]).map(toUser);
  }

  updateUser(
    tenantId: string,
    userId: string,
    patch: Partial<Pick<User, 'externalId' | 'email' | 'displayName' | 'role' | 'active' | 'groups'>>,
    now = new Date(),
  ): User | undefined {
    const cur = this.getUser(tenantId, userId);
    if (!cur) return undefined;
    const next: User = { ...cur, ...patch, updatedAt: now.toISOString() };
    this.db
      .prepare(
        'UPDATE users SET external_id = ?, email = ?, display_name = ?, role = ?, active = ?, groups_json = ?, updated_at = ? WHERE tenant_id = ? AND id = ?',
      )
      .run(next.externalId, next.email, next.displayName, next.role, next.active ? 1 : 0, JSON.stringify(next.groups), next.updatedAt, tenantId, userId);
    return next;
  }

  deleteUser(tenantId: string, userId: string): boolean {
    return Number(this.db.prepare('DELETE FROM users WHERE tenant_id = ? AND id = ?').run(tenantId, userId).changes) > 0;
  }

  // ── capabilities (unified Agent Skill & MCP Server registry) ───────────────
  upsertCapability(
    tenantId: string,
    c: { ir: CapabilityIR; owner: string; environment: string; policyPackId: string; verdict: string; pinLock: McpPinLock | null; now?: Date },
  ): CapabilityRecord {
    const ts = (c.now ?? new Date()).toISOString();
    const existing = this.db
      .prepare('SELECT id FROM capabilities WHERE tenant_id = ? AND kind = ? AND slug = ? AND environment = ?')
      .get(tenantId, c.ir.kind, c.ir.identity.slug, c.environment) as Row | undefined;
    const id = existing ? str(existing.id) : randomUUID();
    const pinJson = c.pinLock ? JSON.stringify(c.pinLock) : null;
    if (existing) {
      this.db
        .prepare(
          'UPDATE capabilities SET ir_id = ?, owner = ?, policy_pack_id = ?, verdict = ?, ir_json = ?, pin_lock_json = ?, updated_at = ? WHERE tenant_id = ? AND id = ?',
        )
        .run(c.ir.id, c.owner, c.policyPackId, c.verdict, JSON.stringify(c.ir), pinJson, ts, tenantId, id);
    } else {
      this.db
        .prepare(
          'INSERT INTO capabilities (id, tenant_id, kind, slug, ir_id, owner, environment, policy_pack_id, verdict, ir_json, pin_lock_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .run(id, tenantId, c.ir.kind, c.ir.identity.slug, c.ir.id, c.owner, c.environment, c.policyPackId, c.verdict, JSON.stringify(c.ir), pinJson, ts);
    }
    return this.getCapability(tenantId, id)!;
  }

  getCapability(tenantId: string, id: string): CapabilityRecord | undefined {
    const r = this.db.prepare('SELECT * FROM capabilities WHERE tenant_id = ? AND id = ?').get(tenantId, id) as Row | undefined;
    return r ? toCapability(r) : undefined;
  }

  findCapabilities(tenantId: string, slug: string, environment?: string): CapabilityRecord[] {
    const rows =
      environment === undefined
        ? this.db.prepare('SELECT * FROM capabilities WHERE tenant_id = ? AND slug = ? ORDER BY id').all(tenantId, slug)
        : this.db.prepare('SELECT * FROM capabilities WHERE tenant_id = ? AND slug = ? AND environment = ? ORDER BY id').all(tenantId, slug, environment);
    return (rows as Row[]).map(toCapability);
  }

  listCapabilities(tenantId: string): CapabilityRecord[] {
    return (this.db.prepare('SELECT * FROM capabilities WHERE tenant_id = ? ORDER BY slug, environment, id').all(tenantId) as Row[]).map(toCapability);
  }

  // ── approvals ──────────────────────────────────────────────────────────────
  insertApproval(a: ApprovalRecord): ApprovalRecord {
    this.db
      .prepare(
        `INSERT INTO approvals (id, tenant_id, subject_ir_id, patch_digest_sha256, capability_slug, environment, status, requested_by,
          reviewer_id, reviewer_role, policy_pack_id, rationale, decided_at, signature_base64, canonical_sha256)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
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
      );
    return a;
  }

  /** Records a decision only if the approval is still PENDING (no double decisions). */
  recordDecision(
    tenantId: string,
    id: string,
    d: Pick<ApprovalRecord, 'status' | 'reviewerId' | 'reviewerRole' | 'rationale' | 'decidedAt' | 'signatureBase64' | 'canonicalSha256'>,
  ): boolean {
    const res = this.db
      .prepare(
        `UPDATE approvals SET status = ?, reviewer_id = ?, reviewer_role = ?, rationale = ?, decided_at = ?, signature_base64 = ?, canonical_sha256 = ?
         WHERE tenant_id = ? AND id = ? AND status = 'PENDING'`,
      )
      .run(d.status, d.reviewerId, d.reviewerRole, d.rationale, d.decidedAt, d.signatureBase64, d.canonicalSha256, tenantId, id);
    return Number(res.changes) === 1;
  }

  getApproval(tenantId: string, id: string): ApprovalRecord | undefined {
    const r = this.db.prepare('SELECT * FROM approvals WHERE tenant_id = ? AND id = ?').get(tenantId, id) as Row | undefined;
    return r ? toApproval(r) : undefined;
  }

  listApprovals(tenantId: string, status?: ApprovalStatus): ApprovalRecord[] {
    const rows =
      status === undefined
        ? this.db.prepare('SELECT * FROM approvals WHERE tenant_id = ? ORDER BY rowid').all(tenantId)
        : this.db.prepare('SELECT * FROM approvals WHERE tenant_id = ? AND status = ? ORDER BY rowid').all(tenantId, status);
    return (rows as Row[]).map(toApproval);
  }

  // ── drift events ───────────────────────────────────────────────────────────
  insertDriftEvent(tenantId: string, e: Omit<DriftEventRecord, 'id' | 'tenantId' | 'resolved'>): DriftEventRecord {
    const rec: DriftEventRecord = { id: randomUUID(), tenantId, resolved: false, ...e };
    this.db
      .prepare('INSERT INTO drift_events (id, tenant_id, capability_slug, kind, severity, detail, detected_at, resolved) VALUES (?, ?, ?, ?, ?, ?, ?, 0)')
      .run(rec.id, tenantId, rec.capabilitySlug, rec.kind, rec.severity, rec.detail, rec.detectedAt);
    return rec;
  }

  listDriftEvents(tenantId: string, opts: { unresolvedOnly?: boolean } = {}): DriftEventRecord[] {
    const sql = `SELECT * FROM drift_events WHERE tenant_id = ?${opts.unresolvedOnly ? ' AND resolved = 0' : ''} ORDER BY rowid`;
    return (this.db.prepare(sql).all(tenantId) as Row[]).map(toDrift);
  }

  // ── policy bundles (signed runtime policy distribution) ─────────────────────
  putPolicyBundle(tenantId: string, b: { revision: number; bundle: SignedPolicyBundle; bundleSha256: string; updatedAt: string; updatedBy: string }): void {
    this.db
      .prepare('INSERT INTO policy_bundles (tenant_id, revision, bundle_json, bundle_sha256, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?)')
      .run(tenantId, b.revision, JSON.stringify(b.bundle), b.bundleSha256, b.updatedAt, b.updatedBy);
  }

  getPolicyBundle(tenantId: string): PolicyBundleRecord | undefined {
    const r = this.db.prepare('SELECT * FROM policy_bundles WHERE tenant_id = ? ORDER BY revision DESC LIMIT 1').get(tenantId) as Row | undefined;
    return r ? toPolicyBundle(r) : undefined;
  }

  // ── hash-chained audit log ─────────────────────────────────────────────────
  appendAudit(tenantId: string, e: { actorId: string; action: string; resource: string; detail?: unknown; now?: Date }): AuditEntry {
    const last = this.db.prepare('SELECT entry_hash FROM audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1').get(tenantId) as Row | undefined;
    const base = {
      tenantId,
      ts: (e.now ?? new Date()).toISOString(),
      actorId: e.actorId,
      action: e.action,
      resource: e.resource,
      detail: e.detail ?? null,
      prevHash: last ? str(last.entry_hash) : GENESIS_HASH,
    };
    const entryHash = auditEntryHash(base);
    const res = this.db
      .prepare('INSERT INTO audit_log (tenant_id, ts, actor_id, action, resource, detail_json, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(tenantId, base.ts, base.actorId, base.action, base.resource, canonicalJson(base.detail), base.prevHash, entryHash);
    return { seq: Number(res.lastInsertRowid), ...base, entryHash };
  }

  listAudit(tenantId: string): AuditEntry[] {
    return (this.db.prepare('SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq').all(tenantId) as Row[]).map(toAudit);
  }

  /** Recomputes the tenant's hash chain from genesis; any edited, reordered or deleted row breaks it. */
  verifyAuditChain(tenantId: string): AuditVerifyResult {
    let prev = GENESIS_HASH;
    const entries = this.listAudit(tenantId);
    for (const e of entries) {
      if (e.prevHash !== prev) return { ok: false, entries: entries.length, headHash: prev, brokenAtSeq: e.seq, reason: 'prev_hash does not link to the previous entry' };
      if (auditEntryHash(e) !== e.entryHash) return { ok: false, entries: entries.length, headHash: prev, brokenAtSeq: e.seq, reason: 'entry_hash does not match entry content' };
      prev = e.entryHash;
    }
    return { ok: true, entries: entries.length, headHash: prev };
  }
}
