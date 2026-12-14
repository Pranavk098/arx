import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { CapabilityIR } from '@arx-sec/ir';
import { ACTIONS, RBAC_MATRIX, ROLES, can, requirePermission, type Action, type Role } from '../src/index.js';
import { ingestFixture, mailerIr, startHarness, type Harness } from './helpers.js';

const DIGEST = 'b'.repeat(64);

describe('RBAC matrix (pure)', () => {
  const expected: Record<Role, Action[]> = {
    viewer: ['list', 'export-oscal', 'verify-audit'],
    developer: ['list', 'export-oscal', 'verify-audit', 'register-capability', 'request-approval'],
    'security-reviewer': ['list', 'export-oscal', 'verify-audit', 'decide-approval', 'drift-scan', 'manage-jobs'],
    'compliance-officer': ['list', 'export-oscal', 'verify-audit', 'decide-approval', 'drift-scan', 'manage-jobs'],
    'org-admin': [...ACTIONS],
  };

  it.each(ROLES.flatMap((role) => ACTIONS.map((action) => [role, action] as const)))('%s → %s', (role, action) => {
    const allowed = expected[role].includes(action);
    expect(RBAC_MATRIX[role].has(action)).toBe(allowed);
    expect(can({ userId: 'u', tenantId: 't1', role }, action, 't1')).toBe(allowed);
  });

  it('denies every cross-tenant action, even for org-admin, with an existence-neutral 403', () => {
    for (const action of ACTIONS) {
      expect(can({ userId: 'u', tenantId: 't1', role: 'org-admin' }, action, 't2')).toBe(false);
      expect(() => requirePermission({ userId: 'u', tenantId: 't1', role: 'org-admin' }, action, 't2')).toThrow(
        expect.objectContaining({ status: 403, message: 'forbidden' }),
      );
    }
  });
});

describe('multi-tenant isolation + RBAC over live HTTP', () => {
  let h: Harness;
  let deployIr: CapabilityIR;
  const tok: Record<string, string> = {};
  let approvalA: string;

  beforeAll(async () => {
    h = await startHarness();
    deployIr = await ingestFixture('deploy-to-vercel');
    for (const role of ['viewer', 'developer', 'security-reviewer', 'org-admin'] as const) {
      tok[`a-${role}`] = await h.login(h.a, `a-${role}`, role);
      tok[`b-${role}`] = await h.login(h.b, `b-${role}`, role);
    }
    const regA = await h.call('POST', '/api/v1/capabilities', tok['a-developer'], { ir: deployIr, owner: 'payments-team', environment: 'production' });
    expect(regA.status).toBe(201);
    const regB = await h.call('POST', '/api/v1/capabilities', tok['b-developer'], { ir: mailerIr(), owner: 'it-ops', environment: 'production' });
    expect(regB.status).toBe(201);
    const req = await h.call('POST', '/api/v1/approvals', tok['a-developer'], {
      subjectIrId: deployIr.id,
      patchDigestSha256: DIGEST,
      capabilitySlug: 'deploy-to-vercel',
      environment: 'production',
    });
    expect(req.status).toBe(201);
    approvalA = req.body.id;
  });

  afterAll(async () => {
    await h?.close();
  });

  it('each tenant lists only its own registry, approvals and drift events', async () => {
    const a = await h.call('GET', '/api/v1/capabilities', tok['a-viewer']);
    const b = await h.call('GET', '/api/v1/capabilities', tok['b-viewer']);
    expect(a.body.capabilities.map((c: { slug: string }) => c.slug)).toEqual(['deploy-to-vercel']);
    expect(b.body.capabilities.map((c: { slug: string }) => c.slug)).toEqual(['mailer']);
    expect((await h.call('GET', '/api/v1/approvals', tok['b-org-admin'])).body.approvals).toEqual([]);
    expect((await h.call('GET', '/api/v1/approvals', tok['a-viewer'])).body.approvals.map((x: { id: string }) => x.id)).toEqual([approvalA]);
  });

  it('rejects explicit cross-tenant targeting with 403, identical for existing and non-existent tenants', async () => {
    const routes: [string, string, unknown?][] = [
      ['GET', '/api/v1/capabilities'],
      ['POST', '/api/v1/capabilities', { ir: mailerIr(), owner: 'x', environment: 'production' }],
      ['GET', '/api/v1/approvals'],
      ['POST', `/api/v1/approvals/${approvalA}/decide`, { decision: 'APPROVED', rationale: 'x' }],
      ['GET', '/api/v1/drift/events'],
      ['POST', '/api/v1/drift/scan', { snapshots: [] }],
      ['GET', '/api/v1/evidence/oscal'],
      ['GET', '/api/v1/audit/verify'],
      ['GET', '/api/v1/audit/entries'],
    ];
    for (const [method, p, body] of routes) {
      const real = await h.call(method, `${p}?tenantId=tenant-a`, tok['b-org-admin'], body);
      const ghost = await h.call(method, `${p}?tenantId=tenant-does-not-exist`, tok['b-org-admin'], body);
      expect([p, real.status]).toEqual([p, 403]);
      expect(ghost.status).toBe(403);
      expect(real.body).toEqual(ghost.body);
    }
  });

  it("tenant B cannot approve tenant A's change: the id resolves exactly like a missing one (404)", async () => {
    const cross = await h.call('POST', `/api/v1/approvals/${approvalA}/decide`, tok['b-security-reviewer'], { decision: 'APPROVED', rationale: 'cross-tenant' });
    const missing = await h.call('POST', `/api/v1/approvals/00000000-0000-4000-8000-000000000000/decide`, tok['b-security-reviewer'], {
      decision: 'APPROVED',
      rationale: 'cross-tenant',
    });
    expect(cross.status).toBe(404);
    expect(cross.body).toEqual(missing.body);
    expect(h.store.getApproval('tenant-a', approvalA)?.status).toBe('PENDING');
  });

  it("tenant B cannot request approvals against tenant A's capabilities", async () => {
    const res = await h.call('POST', '/api/v1/approvals', tok['b-developer'], {
      subjectIrId: deployIr.id,
      patchDigestSha256: DIGEST,
      capabilitySlug: 'deploy-to-vercel',
      environment: 'production',
    });
    expect(res.status).toBe(404);
  });

  it('drift scans and audit logs stay inside the tenant', async () => {
    const scan = await h.call('POST', '/api/v1/drift/scan', tok['a-security-reviewer'], { snapshots: [] });
    expect(scan.status).toBe(200);
    expect(scan.body.events.map((e: { kind: string }) => e.kind)).toEqual(['capability-missing']);
    expect((await h.call('GET', '/api/v1/drift/events', tok['b-viewer'])).body.events).toEqual([]);
    expect((await h.call('GET', '/api/v1/drift/events', tok['a-viewer'])).body.events).toHaveLength(1);

    const entriesA = (await h.call('GET', '/api/v1/audit/entries', tok['a-viewer'])).body.entries as { tenantId: string; resource: string }[];
    const entriesB = (await h.call('GET', '/api/v1/audit/entries', tok['b-viewer'])).body.entries as { tenantId: string; resource: string }[];
    expect(entriesA.length).toBeGreaterThan(3);
    expect(entriesA.every((e) => e.tenantId === 'tenant-a')).toBe(true);
    expect(entriesB.every((e) => e.tenantId === 'tenant-b')).toBe(true);
    expect(entriesB.some((e) => e.resource.includes(approvalA))).toBe(false);
  });

  it('a tampered audit row breaks only that tenant’s chain', async () => {
    const before = (await h.call('GET', '/api/v1/audit/verify', tok['a-viewer'])).body;
    expect(before.ok).toBe(true);
    const row = h.store.db.prepare("SELECT seq, detail_json FROM audit_log WHERE tenant_id = 'tenant-a' AND action = 'approval.request'").get() as { seq: number; detail_json: string };
    h.store.db.prepare('UPDATE audit_log SET detail_json = ? WHERE seq = ?').run(row.detail_json.replace('production', 'staging'), row.seq);
    const broken = (await h.call('GET', '/api/v1/audit/verify', tok['a-viewer'])).body;
    expect(broken).toMatchObject({ ok: false, brokenAtSeq: row.seq });
    expect((await h.call('GET', '/api/v1/audit/verify', tok['b-viewer'])).body.ok).toBe(true);
    h.store.db.prepare('UPDATE audit_log SET detail_json = ? WHERE seq = ?').run(row.detail_json, row.seq);
    expect((await h.call('GET', '/api/v1/audit/verify', tok['a-viewer'])).body.ok).toBe(true);
  });

  describe('RBAC negative tests', () => {
    it('viewer: 403 on register, request, approve, drift scan and every SCIM route', async () => {
      expect((await h.call('POST', '/api/v1/capabilities', tok['a-viewer'], { ir: deployIr, owner: 'x', environment: 'dev' })).status).toBe(403);
      expect(
        (await h.call('POST', '/api/v1/approvals', tok['a-viewer'], { subjectIrId: deployIr.id, patchDigestSha256: DIGEST, capabilitySlug: 'deploy-to-vercel', environment: 'production' }))
          .status,
      ).toBe(403);
      expect((await h.call('POST', `/api/v1/approvals/${approvalA}/decide`, tok['a-viewer'], { decision: 'APPROVED', rationale: 'lgtm' })).status).toBe(403);
      expect((await h.call('POST', '/api/v1/drift/scan', tok['a-viewer'], { snapshots: [] })).status).toBe(403);
      expect((await h.call('GET', '/scim/v2/Users', tok['a-viewer'])).status).toBe(403);
      expect((await h.call('POST', '/scim/v2/Users', tok['a-viewer'], { userName: 'x@acme.example' })).status).toBe(403);
    });

    it('viewer may still read, export OSCAL and verify the audit chain', async () => {
      expect((await h.call('GET', '/api/v1/capabilities', tok['a-viewer'])).status).toBe(200);
      expect((await h.call('GET', '/api/v1/evidence/oscal', tok['a-viewer'])).status).toBe(200);
      expect((await h.call('GET', '/api/v1/audit/verify', tok['a-viewer'])).status).toBe(200);
    });

    it('developer: 403 on approve/reject, drift scan and SCIM', async () => {
      for (const decision of ['APPROVED', 'REJECTED']) {
        expect((await h.call('POST', `/api/v1/approvals/${approvalA}/decide`, tok['a-developer'], { decision, rationale: 'mine' })).status).toBe(403);
      }
      expect((await h.call('POST', '/api/v1/drift/scan', tok['a-developer'], { snapshots: [] })).status).toBe(403);
      expect((await h.call('GET', '/scim/v2/Users', tok['a-developer'])).status).toBe(403);
    });

    it('security-reviewer: 403 on register and SCIM', async () => {
      expect((await h.call('POST', '/api/v1/capabilities', tok['a-security-reviewer'], { ir: deployIr, owner: 'x', environment: 'dev' })).status).toBe(403);
      expect((await h.call('GET', '/scim/v2/Users', tok['a-security-reviewer'])).status).toBe(403);
    });

    it('separation of duties: the requester cannot self-approve, even as org-admin', async () => {
      const req = await h.call('POST', '/api/v1/approvals', tok['a-org-admin'], {
        subjectIrId: deployIr.id,
        patchDigestSha256: 'c'.repeat(64),
        capabilitySlug: 'deploy-to-vercel',
        environment: 'production',
      });
      expect(req.status).toBe(201);
      const self = await h.call('POST', `/api/v1/approvals/${req.body.id}/decide`, tok['a-org-admin'], { decision: 'APPROVED', rationale: 'self' });
      expect(self.status).toBe(403);
      expect(self.body.error).toMatch(/separation of duties/);
      expect(h.store.getApproval('tenant-a', req.body.id)?.status).toBe('PENDING');
    });

    it('unauthenticated and forged session tokens are rejected with 401', async () => {
      expect((await h.call('GET', '/api/v1/capabilities')).status).toBe(401);
      const [prefix, payload, mac] = tok['a-viewer']!.split('.') as [string, string, string];
      const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      const escalated = Buffer.from(JSON.stringify({ ...claims, role: 'org-admin' })).toString('base64url');
      const forged = `${prefix}.${escalated}.${mac}`;
      expect((await h.call('GET', '/scim/v2/Users', forged)).status).toBe(401);
    });
  });
});
