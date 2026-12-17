/**
 * Pure `node:http` control-plane server. Every `/api/v1/*` and `/scim/v2/*` route requires a
 * Bearer session token; the user row is re-read on every request, so SCIM deactivation and
 * deletion revoke access immediately. All data access is scoped to the actor's tenant.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { CapabilityIRSchema, verifyIrIntegrity, type CapabilityIR } from '@arx-sec/ir';
import { createMcpPinLock, type McpPinLock } from '@arx-sec/mcp-ingest';
import { z } from 'zod';
import {
  assertTrustedIdpConfig,
  AuthError,
  issueSessionToken,
  peekAssertionIssuer,
  requirePermission,
  verifySessionToken,
  verifySsoAssertion,
  verifyConnectionAssertion,
  type Action,
  type Actor,
  type TrustedIdpConfig,
} from './auth.js';
import { ApprovalError, decideApproval, requestApproval, type TenantKeyring } from './approvals.js';
import { runFleetDriftScan } from './drift-monitor.js';
import { EvidenceError, exportTenantOscal } from './evidence.js';
import { handleScimUsers } from './scim.js';
import { buildPolicyBundle, DEFAULT_POLICY_BUNDLE_TTL_MS, signPolicyBundle } from './policy-sync.js';
import type { ApprovalRecord, ApprovalStatus, CapabilityRecord, ControlPlaneStore, Role } from './store.js';
import { dashboardCsp, renderDashboardHtml } from './ui.js';
import type { ControlPlaneWormAdapter, WormEvidenceInput, WormEvidenceReceipt } from './worm-sink.js';
import { JOB_KINDS, isJobKind, isJobStatus, JobQuotaError, JobRequeueLimitError, type DurableJobQueue } from './job-queue.js';

export interface ControlPlaneServerOptions {
  store: ControlPlaneStore;
  keyring: TenantKeyring;
  /** HMAC key for session tokens (≥ 32 chars). */
  sessionSecret: string;
  trustedIdps: TrustedIdpConfig[];
  sessionTtlSeconds?: number;
  maxBodyBytes?: number;
  /** Injectable clock for tests. */
  now?: () => Date;
  /** Immutable WORM evidence store; omitted or mode 'off' disables WORM persistence. */
  worm?: ControlPlaneWormAdapter;
  /** Durable job queue; omitted disables the `/api/v1/jobs` and `/api/v1/deliveries` routes (503). */
  jobQueue?: DurableJobQueue;
}

export interface ControlPlaneServer {
  readonly server: Server;
  listen(port?: number, host?: string): Promise<{ port: number; url: string }>;
  close(): Promise<void>;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

const BASE_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cache-Control': 'no-store',
};

function send(res: ServerResponse, status: number, body: unknown, contentType = 'application/json; charset=utf-8', extra: Record<string, string> = {}): void {
  const payload = body === undefined ? '' : typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, { ...BASE_HEADERS, ...(payload ? { 'Content-Type': contentType } : {}), ...extra });
  res.end(payload);
}

async function readJson(req: IncomingMessage, limit: number): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > limit) throw new HttpError(413, 'request body too large');
    chunks.push(chunk as Buffer);
  }
  if (size === 0) return undefined;
  const type = req.headers['content-type'] ?? '';
  if (!/^application\/(?:scim\+)?json\b/i.test(type)) throw new HttpError(415, 'content-type must be application/json');
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  } catch {
    throw new HttpError(400, 'invalid JSON body');
  }
}

/** True when the request's `If-None-Match` list contains the given strong `ETag`. */
function matchesIfNoneMatch(req: IncomingMessage, etag: string): boolean {
  return (req.headers['if-none-match'] ?? '').split(',').map((s) => s.trim()).includes(etag);
}

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const Name = z.string().min(1).max(200);

const RegisterBody = z.object({
  ir: z.unknown(),
  owner: Name,
  environment: Name,
  policyPackId: Name.optional(),
  verdict: Name.optional(),
  pinLock: z.unknown().optional(),
});
const RequestApprovalBody = z.object({
  subjectIrId: Sha256,
  patchDigestSha256: Sha256,
  capabilitySlug: Name,
  environment: Name,
  policyPackId: Name.optional(),
  rationale: z.string().max(4000).optional(),
});
const DecideBody = z.object({ decision: z.enum(['APPROVED', 'REJECTED']), rationale: z.string().min(1).max(4000) });
const ScanBody = z.object({ snapshots: z.array(z.unknown()), environment: Name.optional() });
const SsoBody = z.object({
  assertion: z.string().min(1),
});
const LinkUserBody = z.object({
  externalId: Name,
});
const EnqueueJobBody = z.object({
  kind: z.enum(JOB_KINDS),
  payload: z.unknown(),
  idempotencyKey: z.string().min(1).max(200).optional(),
  maxAttempts: z.number().int().min(1).max(100).optional(),
});
const PolicyBundlePutBody = z.object({
  cedarRules: z.array(z.unknown()),
  mcpToolLocks: z.record(z.string(), z.string()),
});

/** Parses an optional `limit` query parameter (1–500). */
function parseLimit(url: URL): number | undefined {
  const raw = url.searchParams.get('limit');
  if (raw === null) return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 500) throw new HttpError(400, 'limit must be an integer between 1 and 500');
  return n;
}

function parse<T>(schema: z.ZodType<T>, body: unknown): T {
  const r = schema.safeParse(body);
  if (!r.success) throw new HttpError(400, r.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '));
  return r.data;
}

async function parseIr(value: unknown, label: string): Promise<CapabilityIR> {
  const integrity = await verifyIrIntegrity(value);
  if (!integrity.ok) throw new HttpError(400, `${label}: ${integrity.errors.join('; ')}`);
  return CapabilityIRSchema.parse(value);
}

/** Roles allowed to flush tenant evidence to WORM storage (auditor / compliance / admin duties). */
const WORM_FLUSH_ROLES: readonly Role[] = ['security-reviewer', 'compliance-officer', 'org-admin'];
/** Roles allowed to publish signed policy bundles (same security / compliance / admin duties). */
const POLICY_BUNDLE_WRITE_ROLES: readonly Role[] = WORM_FLUSH_ROLES;
const WORM_RECENT_KEYS = 20;

function capabilitySummary(c: CapabilityRecord): Record<string, unknown> {
  return {
    id: c.id,
    kind: c.kind,
    slug: c.slug,
    irId: c.irId,
    owner: c.owner,
    environment: c.environment,
    policyPackId: c.policyPackId,
    verdict: c.verdict,
    pinned: c.pinLock !== null,
    updatedAt: c.updatedAt,
  };
}

export function createControlPlaneServer(opts: ControlPlaneServerOptions): ControlPlaneServer {
  const { store, keyring } = opts;
  if (opts.sessionSecret.length < 32) throw new Error('sessionSecret must be at least 32 characters');
  for (const idp of opts.trustedIdps) assertTrustedIdpConfig(idp);
  const connectionIds = opts.trustedIdps.flatMap((i) => (i.connectionId !== undefined ? [i.connectionId] : []));
  if (new Set(connectionIds).size !== connectionIds.length) throw new Error('trustedIdps connectionId values must be unique');
  const clock = opts.now ?? (() => new Date());
  const maxBody = opts.maxBodyBytes ?? 8 * 1024 * 1024;
  const worm = opts.worm && opts.worm.mode !== 'off' ? opts.worm : undefined;

  function authenticate(req: IncomingMessage): Actor {
    const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '');
    if (!m) throw new AuthError(401, 'missing bearer token');
    const claims = verifySessionToken(m[1]!, { secret: opts.sessionSecret, now: clock() });
    const user = store.getUser(claims.tenantId, claims.userId);
    if (!user || !user.active) throw new AuthError(401, 'session revoked');
    if (user.role !== claims.role) throw new AuthError(401, 'role changed; re-authenticate');
    return { userId: user.id, tenantId: user.tenantId, role: user.role };
  }

  /** Authorizes `action` against the requested tenant (query `tenantId`, default: the actor's own). */
  function authorize(actor: Actor, url: URL, action: Action): string {
    const target = url.searchParams.get('tenantId') ?? actor.tenantId;
    requirePermission(actor, action, target);
    return target;
  }

  function audit(actor: Actor, action: string, resource: string, detail?: unknown): void {
    store.appendAudit(actor.tenantId, { actorId: actor.userId, action, resource, detail, now: clock() });
  }

  /** Writes evidence to WORM and appends a hash-chained `worm.persisted` audit event. */
  async function persistToWorm(actor: Actor, w: ControlPlaneWormAdapter, input: WormEvidenceInput): Promise<WormEvidenceReceipt> {
    let receipt: WormEvidenceReceipt;
    try {
      receipt = await w.putEvidence(input);
    } catch (err) {
      audit(actor, 'worm.failed', `worm/tenants/${input.tenantId}/${input.kind}/${input.artifactId}`, { kind: input.kind, artifactId: input.artifactId, mode: w.mode, error: err instanceof Error ? err.message : String(err) });
      throw new HttpError(502, 'WORM evidence persistence failed');
    }
    audit(actor, 'worm.persisted', `worm/${receipt.key}`, { kind: input.kind, artifactId: input.artifactId, wormKey: receipt.key, sha256: receipt.sha256, retainUntil: receipt.retainUntil, mode: receipt.mode });
    return receipt;
  }

  function wormPersistedKeys(tenantId: string): string[] {
    return store
      .listAudit(tenantId)
      .filter((e) => e.action === 'worm.persisted')
      .map((e) => (e.detail as { wormKey: string }).wormKey);
  }

  async function ssoLogin(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const { assertion } = parse(SsoBody, await readJson(req, maxBody));
    const issuer = peekAssertionIssuer(assertion);
    // Legacy issuer-routed login only serves IdPs without a `connectionId`. A connection-scoped
    // IdP is reachable solely via `/v1/auth/sso/:connectionId`, so its strict v2 rules (JIT off by
    // default, ignored role claim) can never be bypassed through this route.
    const idp = opts.trustedIdps.find((i) => i.connectionId === undefined && i.issuer === issuer);
    if (!idp) throw new AuthError(401, 'untrusted issuer');
    const now = clock();
    const id = await verifySsoAssertion(assertion, idp, now);
    if (!store.getTenant(id.tenantId)) throw new AuthError(401, 'unknown tenant');

    // Match by externalId first. Email is only a fallback for accounts with no externalId yet
    // (e.g. SCIM-provisioned without one), and only for a verified email: an email match bound
    // to a different externalId is an account conflict, never a re-link.
    let user = store.findUserByExternalId(id.tenantId, id.subject);
    if (!user) {
      const byEmail = store.findUserByEmail(id.tenantId, id.email);
      if (byEmail && byEmail.externalId !== null && byEmail.externalId !== id.subject) {
        throw new AuthError(401, 'account_conflict: externalId mismatch');
      }
      if (!id.emailVerified) throw new AuthError(401, 'email_verified required to provision or link an account by email');
      user = byEmail;
    }
    if (user && !user.active) throw new AuthError(403, 'user is deactivated');
    if (!user) {
      // JIT provisioning: role comes from the IdP config's groupRoleMap (default viewer), never a raw claim.
      user = store.createUser(id.tenantId, { externalId: id.subject, email: id.email, displayName: id.displayName, role: id.role, groups: id.groups, now });
    } else if (user.externalId === null) {
      // Bind the verified identity; the stored (SCIM) role stays authoritative.
      user = store.updateUser(id.tenantId, user.id, { externalId: id.subject }, now)!;
    }
    store.appendAudit(id.tenantId, { actorId: user.id, action: 'auth.sso.login', resource: `user/${user.id}`, detail: { protocol: id.protocol, issuer: id.issuer, role: user.role }, now });
    const ttl = opts.sessionTtlSeconds;
    const token = issueSessionToken(user, { secret: opts.sessionSecret, now, ...(ttl !== undefined ? { ttlSeconds: ttl } : {}) });
    send(res, 200, { token, tokenType: 'Bearer', user: { id: user.id, tenantId: user.tenantId, email: user.email, role: user.role } });
  }

  /**
   * Per-connection SSO (`/v1/auth/sso/:connectionId`). The IdP is resolved strictly by
   * `connectionId` — never by the token's self-asserted `iss` or `tenantId` — so two tenants
   * sharing one OIDC issuer cannot cross-authenticate. JIT provisioning is off unless
   * `idp.jitEnabled === true`.
   */
  async function ssoLoginByConnection(req: IncomingMessage, res: ServerResponse, connectionId: string): Promise<void> {
    const { assertion } = parse(SsoBody, await readJson(req, maxBody));
    const idp = opts.trustedIdps.find((i) => i.connectionId === connectionId);
    if (!idp) throw new AuthError(401, 'unknown connection');
    const now = clock();
    const id = await verifyConnectionAssertion(assertion, idp, now);
    if (!store.getTenant(id.tenantId)) throw new AuthError(401, 'unknown tenant');

    // Match by externalId first; email is only a fallback for accounts with no externalId yet.
    let user = store.findUserByExternalId(id.tenantId, id.subject);
    if (!user) {
      const byEmail = store.findUserByEmail(id.tenantId, id.email);
      if (byEmail && byEmail.externalId !== null && byEmail.externalId !== id.subject) {
        throw new AuthError(401, 'account_conflict: externalId mismatch');
      }
      if (!id.emailVerified) throw new AuthError(401, 'email_verified required to provision or link an account by email');
      user = byEmail;
    }
    if (user && !user.active) throw new AuthError(403, 'user is deactivated');

    if (!user) {
      // JIT provisioning is OFF by default on the per-connection endpoint.
      if (idp.jitEnabled !== true) throw new AuthError(403, 'jit_provisioning_disabled');
      if (idp.allowedEmailDomains && idp.allowedEmailDomains.length > 0) {
        const domain = id.email.slice(id.email.lastIndexOf('@') + 1).toLowerCase();
        if (!idp.allowedEmailDomains.some((d) => d.toLowerCase() === domain)) {
          throw new AuthError(403, 'email domain not allowed for JIT provisioning');
        }
      }
      user = store.createUser(id.tenantId, { externalId: id.subject, email: id.email, displayName: id.displayName, role: id.role, groups: id.groups, now });
    } else {
      if (user.externalId === null) {
        // Bind the verified identity; the stored (SCIM) role stays authoritative by default.
        user = store.updateUser(id.tenantId, user.id, { externalId: id.subject }, now)!;
      }
      // SCIM owns roles unless the connection opts into group-to-role re-mapping.
      if (idp.roleAuthority === 'idp-groups' && id.role !== user.role) {
        user = store.updateUser(id.tenantId, user.id, { role: id.role }, now)!;
      }
    }
    store.appendAudit(id.tenantId, { actorId: user.id, action: 'auth.sso.login', resource: `user/${user.id}`, detail: { protocol: id.protocol, issuer: id.issuer, connectionId, role: user.role }, now });
    const ttl = opts.sessionTtlSeconds;
    const token = issueSessionToken(user, { secret: opts.sessionSecret, now, ...(ttl !== undefined ? { ttlSeconds: ttl } : {}) });
    send(res, 200, { token, tokenType: 'Bearer', user: { id: user.id, tenantId: user.tenantId, email: user.email, role: user.role } });
  }

  async function route(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://control-plane.local');
    const method = req.method ?? 'GET';
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (path === '/healthz' && method === 'GET') return send(res, 200, { status: 'ok' });
    if (path === '/' && method === 'GET') {
      const nonce = randomBytes(16).toString('base64');
      return send(res, 200, renderDashboardHtml(nonce), 'text/html; charset=utf-8', { 'Content-Security-Policy': dashboardCsp(nonce) });
    }
    if (path === '/api/v1/auth/sso' && method === 'POST') return ssoLogin(req, res);
    const ssoConnectionMatch = /^\/api\/v1\/auth\/sso\/([^/]+)$/.exec(path);
    if (ssoConnectionMatch && method === 'POST') return ssoLoginByConnection(req, res, decodeURIComponent(ssoConnectionMatch[1]!));

    if (path === '/scim/v2/Users' || path.startsWith('/scim/v2/Users/')) {
      const actor = authenticate(req);
      const segments = path.slice('/scim/v2/Users'.length).split('/').filter(Boolean).map(decodeURIComponent);
      const body = method === 'POST' || method === 'PATCH' ? await readJson(req, maxBody) : undefined;
      const out = handleScimUsers(store, { actor, method, segments, query: url.searchParams, body, baseUrl: `http://${req.headers.host ?? 'localhost'}`, now: clock() });
      return send(res, out.status, out.body, 'application/scim+json; charset=utf-8');
    }

    if (!path.startsWith('/api/v1/')) throw new HttpError(404, 'not found');
    const actor = authenticate(req);

    if (path === '/api/v1/me' && method === 'GET') {
      const tenantId = authorize(actor, url, 'list');
      const user = store.getUser(tenantId, actor.userId)!;
      const tenant = store.getTenant(tenantId)!;
      return send(res, 200, { userId: user.id, email: user.email, role: user.role, tenantId, tenantName: tenant.name, signingPublicKeyPem: tenant.signingPublicKeyPem });
    }

    const linkUserMatch = /^\/api\/v1\/admin\/users\/([^/]+)\/link$/.exec(path);
    if (linkUserMatch && method === 'POST') {
      // org-admin only, within the actor's own tenant (the target id is tenant-scoped below).
      requirePermission(actor, 'link-user', actor.tenantId);
      const userId = decodeURIComponent(linkUserMatch[1]!);
      const { externalId } = parse(LinkUserBody, await readJson(req, maxBody));
      const now = clock();
      const target = store.getUser(actor.tenantId, userId);
      if (!target) throw new HttpError(404, 'user not found');
      const holder = store.findUserByExternalId(actor.tenantId, externalId);
      if (holder && holder.id !== userId) throw new HttpError(409, 'externalId already bound to another user');
      const oldExternalId = target.externalId;
      const updated = store.updateUser(actor.tenantId, userId, { externalId }, now)!;
      store.appendAudit(actor.tenantId, {
        actorId: actor.userId,
        action: 'admin.user.link',
        resource: `user/${userId}`,
        detail: { actorId: actor.userId, targetUserId: userId, oldExternalId, newExternalId: externalId, timestamp: now.toISOString() },
        now,
      });
      return send(res, 200, { user: { id: updated.id, tenantId: updated.tenantId, externalId: updated.externalId, email: updated.email, role: updated.role } });
    }

    if (path === '/api/v1/capabilities') {
      if (method === 'GET') {
        const tenantId = authorize(actor, url, 'list');
        return send(res, 200, { capabilities: store.listCapabilities(tenantId).map(capabilitySummary) });
      }
      if (method === 'POST') {
        const tenantId = authorize(actor, url, 'register-capability');
        const body = parse(RegisterBody, await readJson(req, maxBody));
        const ir = await parseIr(body.ir, 'ir');
        let pinLock: McpPinLock | null = null;
        if (ir.kind === 'mcp-server') {
          pinLock = (body.pinLock as McpPinLock | undefined) ?? createMcpPinLock([ir]);
          if (typeof pinLock !== 'object' || pinLock === null || typeof pinLock.servers !== 'object' || !pinLock.servers?.[ir.identity.slug]) {
            throw new HttpError(400, `pinLock must pin server '${ir.identity.slug}'`);
          }
        }
        const tenant = store.getTenant(tenantId)!;
        const rec = store.transaction(() => {
          const r = store.upsertCapability(tenantId, {
            ir,
            owner: body.owner,
            environment: body.environment,
            policyPackId: body.policyPackId ?? tenant.policyPackId,
            verdict: body.verdict ?? 'UNASSESSED',
            pinLock,
            now: clock(),
          });
          audit(actor, 'capability.register', `capability/${r.id}`, { kind: r.kind, slug: r.slug, irId: r.irId, environment: r.environment, pinned: pinLock !== null });
          return r;
        });
        return send(res, 201, { capability: capabilitySummary(rec) });
      }
    }

    if (path === '/api/v1/approvals') {
      if (method === 'GET') {
        const tenantId = authorize(actor, url, 'list');
        const status = url.searchParams.get('status');
        if (status !== null && !['PENDING', 'APPROVED', 'REJECTED'].includes(status)) throw new HttpError(400, 'invalid status filter');
        const id = url.searchParams.get('id');
        const list = store.listApprovals(tenantId, (status ?? undefined) as ApprovalStatus | undefined).filter((a) => id === null || a.id === id);
        return send(res, 200, { approvals: list });
      }
      if (method === 'POST') {
        const tenantId = authorize(actor, url, 'request-approval');
        const body = parse(RequestApprovalBody, await readJson(req, maxBody));
        const rec = requestApproval(store, { actor, tenantId, ...body, now: clock() });
        return send(res, 201, rec);
      }
    }

    const decideMatch = /^\/api\/v1\/approvals\/([^/]+)\/decide$/.exec(path);
    if (decideMatch && method === 'POST') {
      const tenantId = authorize(actor, url, 'decide-approval');
      const body = parse(DecideBody, await readJson(req, maxBody));
      const now = clock();
      const rec: ApprovalRecord = decideApproval(store, keyring, { actor, tenantId, approvalId: decodeURIComponent(decideMatch[1]!), ...body, now });
      if (worm) await persistToWorm(actor, worm, { tenantId, kind: 'approval', artifactId: rec.id, payload: rec, now });
      return send(res, 200, rec);
    }

    if (path === '/api/v1/drift/scan' && method === 'POST') {
      const tenantId = authorize(actor, url, 'drift-scan');
      const body = parse(ScanBody, await readJson(req, maxBody));
      const snapshots: CapabilityIR[] = [];
      for (const [i, s] of body.snapshots.entries()) snapshots.push(await parseIr(s, `snapshots[${i}]`));
      const result = runFleetDriftScan(store, tenantId, snapshots, { actorId: actor.userId, now: clock(), ...(body.environment ? { environment: body.environment } : {}) });
      return send(res, 200, result);
    }

    if (path === '/api/v1/drift/events' && method === 'GET') {
      const tenantId = authorize(actor, url, 'list');
      return send(res, 200, { events: store.listDriftEvents(tenantId) });
    }

    if (path === '/api/v1/evidence/oscal' && method === 'GET') {
      const tenantId = authorize(actor, url, 'export-oscal');
      const doc = exportTenantOscal(store, tenantId, clock());
      audit(actor, 'evidence.oscal.export', `tenant/${tenantId}/oscal`, { uuid: doc['assessment-results'].uuid });
      return send(res, 200, doc, 'application/json; charset=utf-8', { 'Content-Disposition': 'attachment; filename="arx-oscal-assessment-results.json"' });
    }

    if (path === '/api/v1/audit/verify' && method === 'GET') {
      const tenantId = authorize(actor, url, 'verify-audit');
      return send(res, 200, store.verifyAuditChain(tenantId));
    }

    if (path === '/api/v1/audit/entries' && method === 'GET') {
      const tenantId = authorize(actor, url, 'verify-audit');
      return send(res, 200, { entries: store.listAudit(tenantId) });
    }

    const tenantRoute = /^\/api\/v1\/tenants\/([^/]+)\/(evidence\/flush|worm\/status)$/.exec(path);
    if (tenantRoute) {
      const tenantId = decodeURIComponent(tenantRoute[1]!);
      if (tenantRoute[2] === 'evidence/flush' && method === 'POST') {
        requirePermission(actor, 'export-oscal', tenantId);
        if (!WORM_FLUSH_ROLES.includes(actor.role)) throw new AuthError(403, `role ${actor.role} may not flush evidence`);
        if (!worm) return send(res, 503, { error: 'worm_disabled' });
        const now = clock();
        const oscal = exportTenantOscal(store, tenantId, now);
        const auditChain = store.verifyAuditChain(tenantId);
        const payload = { schema: 'arx.control-plane.evidence-bundle/v1', tenantId, generatedAt: now.toISOString(), oscal, auditChain };
        const artifactId = `${now.toISOString().replace(/[-:.]/g, '')}-${auditChain.headHash.slice(0, 16)}`;
        const r = await persistToWorm(actor, worm, { tenantId, kind: 'evidence-bundle', artifactId, payload, now });
        return send(res, 200, { ok: true, mode: r.mode, key: r.key, sha256: r.sha256, retainUntil: r.retainUntil });
      }
      if (tenantRoute[2] === 'worm/status' && method === 'GET') {
        requirePermission(actor, 'list', tenantId);
        const keys = wormPersistedKeys(tenantId);
        return send(res, 200, {
          enabled: worm !== undefined,
          mode: opts.worm?.mode ?? 'off',
          retentionDays: opts.worm?.retentionDays ?? null,
          persistedCount: keys.length,
          recentKeys: keys.slice(-WORM_RECENT_KEYS).reverse(),
        });
      }
    }

    const policyBundleRoute = /^\/api\/v1\/tenants\/([^/]+)\/policy-bundle$/.exec(path);
    if (policyBundleRoute) {
      const tenantId = decodeURIComponent(policyBundleRoute[1]!);
      if (method === 'GET') {
        requirePermission(actor, 'list', tenantId);
        const now = clock();
        const stored = store.getPolicyBundle(tenantId);
        const signed = stored
          ? stored.bundle
          : signPolicyBundle(
              buildPolicyBundle({ tenantId, revision: 0, issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + DEFAULT_POLICY_BUNDLE_TTL_MS).toISOString(), cedarRules: [], mcpToolLocks: {} }),
              keyring.privateKeyPem(tenantId),
            );
        const etag = `"${signed.bundle.bundleSha256}"`;
        const cache = { ETag: etag, 'Cache-Control': 'private, max-age=0, must-revalidate' };
        if (matchesIfNoneMatch(req, etag)) return send(res, 304, undefined, undefined, cache);
        return send(res, 200, signed, 'application/json; charset=utf-8', cache);
      }
      if (method === 'PUT') {
        requirePermission(actor, 'list', tenantId);
        if (!POLICY_BUNDLE_WRITE_ROLES.includes(actor.role)) throw new AuthError(403, `role ${actor.role} may not update policy bundle`);
        const body = parse(PolicyBundlePutBody, await readJson(req, maxBody));
        const now = clock();
        const revision = (store.getPolicyBundle(tenantId)?.revision ?? 0) + 1;
        const bundle = buildPolicyBundle({
          tenantId,
          revision,
          issuedAt: now.toISOString(),
          expiresAt: new Date(now.getTime() + DEFAULT_POLICY_BUNDLE_TTL_MS).toISOString(),
          cedarRules: body.cedarRules,
          mcpToolLocks: body.mcpToolLocks,
        });
        const signed = signPolicyBundle(bundle, keyring.privateKeyPem(tenantId));
        store.transaction(() => {
          store.putPolicyBundle(tenantId, { revision, bundle: signed, bundleSha256: bundle.bundleSha256, updatedAt: now.toISOString(), updatedBy: actor.userId });
          audit(actor, 'policy_bundle.updated', `tenant/${tenantId}/policy-bundle`, { revision, bundleSha256: bundle.bundleSha256, cedarRules: bundle.cedarRules.length, mcpToolLocks: Object.keys(bundle.mcpToolLocks).length });
        });
        if (worm) await persistToWorm(actor, worm, { tenantId, kind: 'policy-bundle', artifactId: `revision-${revision}`, payload: signed, now });
        return send(res, 200, signed, 'application/json; charset=utf-8', { ETag: `"${bundle.bundleSha256}"` });
      }
    }

    if (path === '/api/v1/jobs' || path.startsWith('/api/v1/jobs/') || path === '/api/v1/deliveries' || path.startsWith('/api/v1/deliveries/')) {
      return jobRoutes(req, res, url, path, method, actor);
    }

    throw new HttpError(404, 'not found');
  }

  /** Tenant-isolated job queue + delivery receipt routes; every lookup binds the actor's tenant. */
  async function jobRoutes(req: IncomingMessage, res: ServerResponse, url: URL, path: string, method: string, actor: Actor): Promise<void> {
    const q = opts.jobQueue;
    if (!q) return send(res, 503, { error: 'job_queue_disabled' });

    if (path === '/api/v1/jobs') {
      if (method === 'GET') {
        const tenantId = authorize(actor, url, 'list');
        const status = url.searchParams.get('status');
        const kind = url.searchParams.get('kind');
        if (status !== null && !isJobStatus(status)) throw new HttpError(400, 'invalid status filter');
        if (kind !== null && !isJobKind(kind)) throw new HttpError(400, 'invalid kind filter');
        const limit = parseLimit(url);
        const jobs = await q.listJobs(tenantId, { ...(status ? { status } : {}), ...(kind ? { kind } : {}), ...(limit !== undefined ? { limit } : {}) });
        return send(res, 200, { jobs, counts: await q.jobCountsByStatus(tenantId) });
      }
      if (method === 'POST') {
        const tenantId = authorize(actor, url, 'manage-jobs');
        const body = parse(EnqueueJobBody, await readJson(req, maxBody));
        const out = await q.enqueue(tenantId, {
          kind: body.kind,
          payload: body.payload,
          enqueuedByRole: actor.role,
          ...(body.idempotencyKey !== undefined ? { idempotencyKey: body.idempotencyKey } : {}),
          ...(body.maxAttempts !== undefined ? { maxAttempts: body.maxAttempts } : {}),
        });
        return send(res, out.deduplicated ? 200 : 201, out);
      }
    }

    const retryMatch = /^\/api\/v1\/jobs\/([^/]+)\/retry$/.exec(path);
    if (retryMatch && method === 'POST') {
      const tenantId = authorize(actor, url, 'manage-jobs');
      const jobId = decodeURIComponent(retryMatch[1]!);
      const before = await q.getJob(tenantId, jobId);
      if (!before) throw new HttpError(404, 'job not found');
      const job = await q.requeue(tenantId, jobId);
      if (!job) throw new HttpError(409, `job is ${before.status}; only DLQ or FAILED jobs can be retried`);
      audit(actor, 'job.dlq.retried', `job/${jobId}`, { kind: job.kind, previousStatus: before.status, previousAttempt: before.attempt, lastError: before.lastError });
      return send(res, 200, { job });
    }

    const jobMatch = /^\/api\/v1\/jobs\/([^/]+)$/.exec(path);
    if (jobMatch && method === 'GET') {
      const tenantId = authorize(actor, url, 'list');
      const jobId = decodeURIComponent(jobMatch[1]!);
      const job = await q.getJob(tenantId, jobId);
      if (!job) throw new HttpError(404, 'job not found');
      return send(res, 200, { job, receipts: await q.listDeliveryReceipts(tenantId, { jobId }) });
    }

    if (path === '/api/v1/deliveries' && method === 'GET') {
      const tenantId = authorize(actor, url, 'list');
      const jobId = url.searchParams.get('jobId');
      const limit = parseLimit(url);
      return send(res, 200, { receipts: await q.listDeliveryReceipts(tenantId, { ...(jobId ? { jobId } : {}), ...(limit !== undefined ? { limit } : {}) }) });
    }

    const deliveryMatch = /^\/api\/v1\/deliveries\/([^/]+)$/.exec(path);
    if (deliveryMatch && method === 'GET') {
      const tenantId = authorize(actor, url, 'list');
      const receipt = await q.getDeliveryReceipt(tenantId, decodeURIComponent(deliveryMatch[1]!));
      if (!receipt) throw new HttpError(404, 'delivery receipt not found');
      return send(res, 200, { receipt });
    }

    throw new HttpError(404, 'not found');
  }

  const server = createServer((req, res) => {
    route(req, res).catch((err: unknown) => {
      if (res.headersSent) return res.end();
      if (err instanceof AuthError || err instanceof HttpError || err instanceof ApprovalError || err instanceof EvidenceError) {
        return send(res, err.status, { error: err.message });
      }
      if (err instanceof JobQuotaError) return send(res, 429, { error: err.message });
      if (err instanceof JobRequeueLimitError) return send(res, 409, { error: err.message });
      return send(res, 500, { error: 'internal error' });
    });
  });

  return {
    server,
    listen(port = 0, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.off('error', reject);
          const addr = server.address() as AddressInfo;
          resolve({ port: addr.port, url: `http://${host}:${addr.port}` });
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
