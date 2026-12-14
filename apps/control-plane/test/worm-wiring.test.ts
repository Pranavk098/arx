import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { sha256Hex, type CapabilityIR } from '@arx-sec/ir';
import { LocalWormSink, WormRetentionError } from '@arx-sec/enterprise-sinks';
import { createControlPlaneWormAdapter, parseWormConfigFromEnv, wormObjectKey, WormConfigError, type ControlPlaneWormAdapter } from '../src/index.js';
import { ingestFixture, startHarness, type Harness } from './helpers.js';

const APP_DIR = fileURLToPath(new URL('../', import.meta.url));

async function registerAndApprove(h: Harness, ir: CapabilityIR, dev: string, reviewer: string): Promise<{ id: string; status: number; body: any }> {
  const reg = await h.call('POST', '/api/v1/capabilities', dev, { ir, owner: 'payments-team', environment: 'production', verdict: 'PASS' });
  expect(reg.status).toBe(201);
  const req = await h.call('POST', '/api/v1/approvals', dev, {
    subjectIrId: ir.id,
    patchDigestSha256: sha256Hex('patch'),
    capabilitySlug: ir.identity.slug,
    environment: 'production',
  });
  expect(req.status).toBe(201);
  const decided = await h.call('POST', `/api/v1/approvals/${req.body.id}/decide`, reviewer, { decision: 'APPROVED', rationale: 'Reviewed.' });
  return { id: req.body.id as string, status: decided.status, body: decided.body };
}

describe('WORM evidence wiring (local WORM store)', () => {
  let h: Harness;
  let worm: ControlPlaneWormAdapter;
  let wormDir: string;
  let ir: CapabilityIR;
  let dev: string;
  let reviewer: string;
  let compliance: string;
  let viewer: string;
  let otherTenantAdmin: string;

  beforeAll(async () => {
    wormDir = mkdtempSync(path.join(tmpdir(), 'arx-cp-worm-'));
    worm = createControlPlaneWormAdapter({ mode: 'local', retentionDays: 30, localDir: wormDir });
    h = await startHarness({ worm });
    ir = await ingestFixture('deploy-to-vercel');
    dev = await h.login(h.a, 'dev-1', 'developer');
    reviewer = await h.login(h.a, 'sec-1', 'security-reviewer');
    compliance = await h.login(h.a, 'co-1', 'compliance-officer');
    viewer = await h.login(h.a, 'view-1', 'viewer');
    otherTenantAdmin = await h.login(h.b, 'admin-b', 'org-admin');
  });

  afterAll(async () => {
    await h?.close();
  });

  it('a signed approval decision is persisted to WORM and recorded as worm.persisted in the audit chain', async () => {
    const { id, status, body } = await registerAndApprove(h, ir, dev, reviewer);
    expect(status).toBe(200);
    expect(body.signatureBase64).toBeTruthy();

    const key = `tenants/${h.a.tenant.id}/approval/${id}.json`;
    const file = path.join(wormDir, ...key.split('/'));
    expect(existsSync(file)).toBe(true);
    const stored = JSON.parse(readFileSync(file, 'utf8'));
    expect(stored).toMatchObject({ id, status: 'APPROVED', signatureBase64: body.signatureBase64, canonicalSha256: body.canonicalSha256 });

    const entries = h.store.listAudit(h.a.tenant.id);
    const persisted = entries.filter((e) => e.action === 'worm.persisted');
    expect(persisted).toHaveLength(1);
    expect(persisted[0]!.detail).toMatchObject({ wormKey: key, sha256: sha256Hex(readFileSync(file)), mode: 'local', retainUntil: expect.any(String) });
    // the worm event follows the signed decision in the chain
    const approveIdx = entries.findIndex((e) => e.action === 'approval.approve');
    expect(entries.indexOf(persisted[0]!)).toBeGreaterThan(approveIdx);

    const verify = await h.call('GET', '/api/v1/audit/verify', viewer);
    expect(verify.status).toBe(200);
    expect(verify.body.ok).toBe(true);
  });

  it('POST /tenants/:tenantId/evidence/flush persists OSCAL + audit evidence that cannot be deleted under retention', async () => {
    const res = await h.call('POST', `/api/v1/tenants/${h.a.tenant.id}/evidence/flush`, compliance);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ ok: true, mode: 'local', sha256: expect.stringMatching(/^[0-9a-f]{64}$/), retainUntil: expect.any(String) });
    expect(res.body.key).toMatch(new RegExp(`^tenants/${h.a.tenant.id}/evidence-bundle/[A-Za-z0-9.-]+\\.json$`));
    expect(new Date(res.body.retainUntil).getTime()).toBeGreaterThan(Date.now());

    const file = path.join(wormDir, ...(res.body.key as string).split('/'));
    const bundle = JSON.parse(readFileSync(file, 'utf8'));
    expect(sha256Hex(readFileSync(file))).toBe(res.body.sha256);
    expect(bundle.oscal['assessment-results'].metadata['oscal-version']).toBe('1.1.2');
    expect(bundle.auditChain).toMatchObject({ ok: true, headHash: expect.stringMatching(/^[0-9a-f]{64}$/) });

    const last = h.store.listAudit(h.a.tenant.id).at(-1)!;
    expect(last.action).toBe('worm.persisted');
    expect(last.detail).toMatchObject({ wormKey: res.body.key, sha256: res.body.sha256, retainUntil: res.body.retainUntil, mode: 'local' });
    expect(h.store.verifyAuditChain(h.a.tenant.id).ok).toBe(true);

    // Deletion is refused while retention is active — via the adapter and directly on the store.
    await expect(worm.verifyDeleteRefused!(res.body.key)).resolves.toEqual({ refused: true, code: 'RETENTION_ACTIVE' });
    const direct = new LocalWormSink({ rootDir: path.resolve(wormDir) });
    expect(() => direct.delete(res.body.key)).toThrow(WormRetentionError);
    expect(() => direct.delete(res.body.key)).toThrow(/RETENTION_ACTIVE/);
    expect(existsSync(file)).toBe(true);
  });

  it('GET /tenants/:tenantId/worm/status reports persisted evidence to viewers of the same tenant', async () => {
    const res = await h.call('GET', `/api/v1/tenants/${h.a.tenant.id}/worm/status`, viewer);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ enabled: true, mode: 'local', retentionDays: 30, persistedCount: 2 });
    expect(res.body.recentKeys[0]).toMatch(/evidence-bundle/);
    expect(res.body.recentKeys[1]).toMatch(/\/approval\//);
  });

  it('enforces RBAC on flush: viewers and developers are refused', async () => {
    expect((await h.call('POST', `/api/v1/tenants/${h.a.tenant.id}/evidence/flush`, viewer)).status).toBe(403);
    expect((await h.call('POST', `/api/v1/tenants/${h.a.tenant.id}/evidence/flush`, dev)).status).toBe(403);
    expect((await h.call('POST', `/api/v1/tenants/${h.a.tenant.id}/evidence/flush`)).status).toBe(401);
  });

  it('cross-tenant requests get an identical 403 whether or not the tenant exists (anti-enumeration)', async () => {
    const before = h.store.listAudit(h.a.tenant.id).length;
    const flushA = await h.call('POST', `/api/v1/tenants/${h.a.tenant.id}/evidence/flush`, otherTenantAdmin);
    const flushGhost = await h.call('POST', '/api/v1/tenants/no-such-tenant/evidence/flush', otherTenantAdmin);
    const statusA = await h.call('GET', `/api/v1/tenants/${h.a.tenant.id}/worm/status`, otherTenantAdmin);
    const statusGhost = await h.call('GET', '/api/v1/tenants/no-such-tenant/worm/status', otherTenantAdmin);
    for (const r of [flushA, flushGhost, statusA, statusGhost]) {
      expect(r.status).toBe(403);
      expect(r.body).toEqual({ error: 'forbidden' });
    }
    expect(h.store.listAudit(h.a.tenant.id).length).toBe(before);
    // the other tenant's own status is visible to it and empty
    const own = await h.call('GET', `/api/v1/tenants/${h.b.tenant.id}/worm/status`, otherTenantAdmin);
    expect(own.body).toMatchObject({ enabled: true, persistedCount: 0, recentKeys: [] });
  });
});

describe('WORM disabled', () => {
  let h: Harness;

  beforeAll(async () => {
    h = await startHarness({ worm: createControlPlaneWormAdapter({ mode: 'off', retentionDays: 365 }) });
  });

  afterAll(async () => {
    await h?.close();
  });

  it('flush returns 503 worm_disabled, approvals still succeed without worm events, status reports disabled', async () => {
    const dev = await h.login(h.a, 'dev-1', 'developer');
    const reviewer = await h.login(h.a, 'sec-1', 'security-reviewer');
    const admin = await h.login(h.a, 'admin-1', 'org-admin');
    const { status } = await registerAndApprove(h, await ingestFixture('deploy-to-vercel'), dev, reviewer);
    expect(status).toBe(200);
    expect(h.store.listAudit(h.a.tenant.id).some((e) => e.action.startsWith('worm.'))).toBe(false);

    const flush = await h.call('POST', `/api/v1/tenants/${h.a.tenant.id}/evidence/flush`, admin);
    expect(flush.status).toBe(503);
    expect(flush.body).toEqual({ error: 'worm_disabled' });

    // cross-tenant still 403 (authorization precedes the disabled check)
    const bAdmin = await h.login(h.b, 'admin-b', 'org-admin');
    expect((await h.call('POST', `/api/v1/tenants/${h.a.tenant.id}/evidence/flush`, bAdmin)).status).toBe(403);

    const st = await h.call('GET', `/api/v1/tenants/${h.a.tenant.id}/worm/status`, admin);
    expect(st.body).toEqual({ enabled: false, mode: 'off', retentionDays: 365, persistedCount: 0, recentKeys: [] });
  });
});

describe('parseWormConfigFromEnv (fail closed)', () => {
  it('defaults to off with 365-day retention', () => {
    expect(parseWormConfigFromEnv({})).toEqual({ mode: 'off', retentionDays: 365 });
  });

  it('local mode defaults the directory to /var/lib/arx/worm', () => {
    expect(parseWormConfigFromEnv({ ARX_CP_WORM_MODE: 'local', ARX_CP_WORM_RETENTION_DAYS: '2190' })).toEqual({ mode: 'local', retentionDays: 2190, localDir: '/var/lib/arx/worm' });
  });

  it('parses complete s3 and gcs configurations', () => {
    expect(
      parseWormConfigFromEnv({
        ARX_CP_WORM_MODE: 's3',
        ARX_CP_WORM_BUCKET: 'evidence',
        ARX_CP_WORM_REGION: 'us-east-1',
        ARX_CP_WORM_ACCESS_KEY_ID: 'AKIDEXAMPLE',
        ARX_CP_WORM_SECRET_ACCESS_KEY: 'example-secret',
        ARX_CP_WORM_ENDPOINT: 'https://minio.internal:9000',
      }),
    ).toMatchObject({ mode: 's3', bucket: 'evidence', region: 'us-east-1', endpoint: 'https://minio.internal:9000' });
    expect(parseWormConfigFromEnv({ ARX_CP_WORM_MODE: 'gcs', ARX_CP_WORM_BUCKET: 'evidence', ARX_CP_WORM_GCS_TOKEN: 'ya29.example' })).toMatchObject({ mode: 'gcs', gcsAccessToken: 'ya29.example' });
  });

  it.each([
    [{ ARX_CP_WORM_MODE: 'tape' }, /ARX_CP_WORM_MODE/],
    [{ ARX_CP_WORM_RETENTION_DAYS: '0' }, /positive integer/],
    [{ ARX_CP_WORM_RETENTION_DAYS: '-5' }, /positive integer/],
    [{ ARX_CP_WORM_RETENTION_DAYS: '1.5' }, /positive integer/],
    [{ ARX_CP_WORM_RETENTION_DAYS: 'forever' }, /positive integer/],
    [{ ARX_CP_WORM_MODE: 's3', ARX_CP_WORM_REGION: 'us-east-1', ARX_CP_WORM_ACCESS_KEY_ID: 'a', ARX_CP_WORM_SECRET_ACCESS_KEY: 'b' }, /ARX_CP_WORM_BUCKET/],
    [{ ARX_CP_WORM_MODE: 's3', ARX_CP_WORM_BUCKET: 'x', ARX_CP_WORM_REGION: 'us-east-1', ARX_CP_WORM_ACCESS_KEY_ID: 'a' }, /ARX_CP_WORM_SECRET_ACCESS_KEY/],
    [{ ARX_CP_WORM_MODE: 'gcs', ARX_CP_WORM_BUCKET: 'x' }, /ARX_CP_WORM_GCS_TOKEN/],
  ] as const)('rejects %j', (env, message) => {
    expect(() => parseWormConfigFromEnv(env)).toThrow(WormConfigError);
    expect(() => parseWormConfigFromEnv(env)).toThrow(message);
  });

  it('keys cannot escape their tenant prefix', () => {
    expect(wormObjectKey('tenant-a', 'approval', 'abc')).toBe('tenants/tenant-a/approval/abc.json');
    expect(() => wormObjectKey('..', 'approval', 'x')).toThrow(WormConfigError);
    expect(() => wormObjectKey('tenant-a', 'approval', '../../tenant-b/x')).toThrow(WormConfigError);
  });

  it('the s3 adapter signs an Object Lock PUT with pure-Node SigV4 (no cloud SDK)', async () => {
    const calls: { url: string; headers: Record<string, string> }[] = [];
    const adapter = createControlPlaneWormAdapter(
      { mode: 's3', retentionDays: 7, bucket: 'evidence', region: 'us-east-1', accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'example-secret' },
      {
        fetchImpl: (async (url: string, init: { headers: Record<string, string> }) => {
          calls.push({ url, headers: init.headers });
          return new Response(null, { status: 200, headers: { 'x-amz-version-id': 'v1' } });
        }) as never,
      },
    );
    const now = new Date(Date.now() + 86_400_000);
    const expectedRetainUntil = new Date(now.getTime() + 7 * 86_400_000).toISOString();
    const r = await adapter.putEvidence({ tenantId: 'tenant-a', kind: 'approval', artifactId: 'abc', payload: { a: 1 }, now });
    expect(r).toEqual({ key: 'tenants/tenant-a/approval/abc.json', sha256: sha256Hex('{"a":1}'), retainUntil: expectedRetainUntil, mode: 's3' });
    expect(calls[0]!.url).toBe('https://evidence.s3.us-east-1.amazonaws.com/tenants/tenant-a/approval/abc.json');
    expect(calls[0]!.headers['x-amz-object-lock-mode']).toBe('COMPLIANCE');
    expect(calls[0]!.headers.Authorization).toMatch(/^AWS4-HMAC-SHA256 /);
    expect(adapter.verifyDeleteRefused).toBeUndefined();
  });
});

describe('Dockerfile invariants (static)', () => {
  const dockerfile = readFileSync(path.join(APP_DIR, 'Dockerfile'), 'utf8');
  const instructions = dockerfile.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));

  it('is a multi-stage build on node:24 with a separate runtime stage', () => {
    const froms = instructions.filter((l) => /^FROM\s/i.test(l));
    expect(froms.length).toBeGreaterThanOrEqual(2);
    for (const f of froms) expect(f).toMatch(/^FROM node:24-(alpine|slim)\b/);
    expect(dockerfile).toMatch(/AS builder/);
    expect(dockerfile).toMatch(/AS runtime/);
    expect(dockerfile).toMatch(/COPY --from=builder/);
    expect(dockerfile).toMatch(/npm prune --omit=dev/);
  });

  it('runs as non-root uid/gid 10001 with /var/lib/arx owned by it', () => {
    expect(dockerfile).toMatch(/addgroup -g 10001 -S arx/);
    expect(dockerfile).toMatch(/adduser -u 10001 -S -G arx/);
    expect(dockerfile).toMatch(/chown -R 10001:10001 \/var\/lib\/arx/);
    const users = instructions.filter((l) => /^USER\s/i.test(l));
    expect(users.at(-1)).toBe('USER 10001:10001');
  });

  it('sets the helm-aligned environment, port, healthcheck and entrypoint', () => {
    expect(dockerfile).toMatch(/NODE_ENV=production/);
    expect(dockerfile).toMatch(/ARX_CP_HOST=0\.0\.0\.0/);
    expect(dockerfile).toMatch(/ARX_CP_PORT=8080/);
    expect(dockerfile).toMatch(/ARX_CP_DB=\/var\/lib\/arx\/control-plane\.sqlite/);
    expect(dockerfile).toMatch(/^EXPOSE 8080$/m);
    expect(dockerfile).toMatch(/HEALTHCHECK[\s\S]*\/healthz/);
    expect(dockerfile).toMatch(/CMD \["node", "apps\/control-plane\/dist\/main\.js"\]/);
  });

  it('bakes in no secrets', () => {
    expect(dockerfile).not.toMatch(/ARX_CP_SESSION_SECRET\s*=/);
    expect(dockerfile).not.toMatch(/(SECRET|TOKEN|PASSWORD|ACCESS_KEY)[A-Z_]*\s*=/);
    expect(dockerfile).not.toMatch(/^\s*ARG\s+\S*(SECRET|TOKEN|PASSWORD|KEY)/im);
    expect(dockerfile).not.toMatch(/BEGIN [A-Z ]*PRIVATE KEY/);
  });

  it('ships a .dockerignore for both the app and the repo-root build context', () => {
    for (const f of ['.dockerignore', 'Dockerfile.dockerignore']) {
      const ignore = readFileSync(path.join(APP_DIR, f), 'utf8');
      expect(ignore).toMatch(/node_modules/);
      expect(ignore).toMatch(/\.env/);
    }
  });
});
