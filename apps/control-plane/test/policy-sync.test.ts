import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  buildPolicyBundle,
  createControlPlaneWormAdapter,
  signPolicyBundle,
  verifySignedPolicyBundle,
  type SignedPolicyBundle,
} from '../src/index.js';
import { startHarness, type Harness } from './helpers.js';

const PUT_BODY = {
  cedarRules: [{ effect: 'permit', principal: { type: 'User' }, action: { type: 'Action', name: 'send_email' } }],
  mcpToolLocks: { 'mailer.send_email': 'allow', 'mailer.list_inbox': 'deny' },
};

describe('policy-sync pure functions', () => {
  const keys = generateKeyPairSync('ed25519');
  const privatePem = keys.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicPem = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const bundle = buildPolicyBundle({
    tenantId: 'tenant-a',
    revision: 1,
    issuedAt: '2026-12-07T00:00:00.000Z',
    expiresAt: '2026-12-08T00:00:00.000Z',
    cedarRules: [{ effect: 'permit' }],
    mcpToolLocks: { 'mailer.send_email': 'allow' },
  });

  it('signs a bundle and verifies it against the embedded and the pinned key', () => {
    const signed = signPolicyBundle(bundle, privatePem);
    expect(signed.signatureAlg).toBe('Ed25519');
    expect(signed.publicKeyPem).toBe(publicPem);
    expect(verifySignedPolicyBundle(signed, publicPem)).toEqual({ ok: true, errors: [] });
    expect(verifySignedPolicyBundle(signed).ok).toBe(true);
  });

  it('rejects a 1-byte tamper and a wrong expected key', () => {
    const signed = signPolicyBundle(bundle, privatePem);
    const tampered: SignedPolicyBundle = { ...signed, bundle: { ...signed.bundle, mcpToolLocks: { 'mailer.send_email': 'deny' } } };
    expect(verifySignedPolicyBundle(tampered, publicPem).ok).toBe(false);
    const other = generateKeyPairSync('ed25519');
    expect(verifySignedPolicyBundle(signed, other.publicKey.export({ type: 'spki', format: 'pem' }).toString()).ok).toBe(false);
  });
});

describe('policy bundle distribution over HTTP', () => {
  let h: Harness;
  let orgAdmin: string;
  let secReviewer: string;
  let viewer: string;
  let developer: string;
  let otherAdmin: string;

  beforeAll(async () => {
    h = await startHarness();
    orgAdmin = await h.login(h.a, 'admin', 'org-admin');
    secReviewer = await h.login(h.a, 'sec', 'security-reviewer');
    viewer = await h.login(h.a, 'view', 'viewer');
    developer = await h.login(h.a, 'dev', 'developer');
    otherAdmin = await h.login(h.b, 'admin-b', 'org-admin');
  });

  afterAll(async () => {
    await h?.close();
  });

  it('GET returns a signed default empty revision 0 bundle before any PUT', async () => {
    const res = await h.call('GET', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, viewer);
    expect(res.status).toBe(200);
    expect(res.body.signatureAlg).toBe('Ed25519');
    expect(res.body.bundle).toMatchObject({ revision: 0, tenantId: h.a.tenant.id, cedarRules: [], mcpToolLocks: {} });
    expect(res.headers.get('etag')).toBe(`"${res.body.bundle.bundleSha256}"`);
    expect(res.headers.get('cache-control')).toBe('private, max-age=0, must-revalidate');
    expect(verifySignedPolicyBundle(res.body, h.a.tenant.signingPublicKeyPem).ok).toBe(true);
  });

  it('PUT stores an incremented revision and GET round-trips it unchanged', async () => {
    const put = await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, orgAdmin, PUT_BODY);
    expect(put.status).toBe(200);
    expect(put.body.bundle).toMatchObject({ revision: 1, cedarRules: PUT_BODY.cedarRules, mcpToolLocks: PUT_BODY.mcpToolLocks });
    expect(put.headers.get('etag')).toBe(`"${put.body.bundle.bundleSha256}"`);

    const get = await h.call('GET', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, viewer);
    expect(get.status).toBe(200);
    expect(get.body).toEqual(put.body);
  });

  it('verifies offline and rejects a 1-byte tamper of the rules or the signature', async () => {
    const put = await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, orgAdmin, PUT_BODY);
    const signed = put.body as SignedPolicyBundle;
    expect(verifySignedPolicyBundle(signed, h.a.tenant.signingPublicKeyPem)).toEqual({ ok: true, errors: [] });

    const tamperedRule = { ...(signed.bundle.cedarRules[0] as Record<string, unknown>), effect: 'forbid' };
    const tamperedRules: SignedPolicyBundle = { ...signed, bundle: { ...signed.bundle, cedarRules: [tamperedRule] } };
    expect(verifySignedPolicyBundle(tamperedRules, h.a.tenant.signingPublicKeyPem).ok).toBe(false);

    const flipped = signed.signatureBase64Url.replace(/[A-Za-z0-9_-]$/, (c) => (c === 'A' ? 'B' : 'A'));
    expect(verifySignedPolicyBundle({ ...signed, signatureBase64Url: flipped }, h.a.tenant.signingPublicKeyPem).ok).toBe(false);
  });

  it('returns 304 on a matching If-None-Match, and a revision increment invalidates the ETag', async () => {
    const put1 = await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, orgAdmin, PUT_BODY);
    const etag1 = put1.headers.get('etag')!;

    const notModified = await fetch(`${h.url}/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, {
      headers: { Authorization: `Bearer ${viewer}`, 'If-None-Match': etag1 },
    });
    expect(notModified.status).toBe(304);
    expect(await notModified.text()).toBe('');

    const put2 = await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, orgAdmin, PUT_BODY);
    const etag2 = put2.headers.get('etag')!;
    expect(etag2).not.toBe(etag1);

    const changed = await fetch(`${h.url}/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, {
      headers: { Authorization: `Bearer ${viewer}`, 'If-None-Match': etag1 },
    });
    expect(changed.status).toBe(200);
    expect((JSON.parse(await changed.text()) as SignedPolicyBundle).bundle.revision).toBe(put2.body.bundle.revision);
  });

  it('enforces RBAC and existence-neutral cross-tenant 403 isolation', async () => {
    expect((await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, viewer, PUT_BODY)).status).toBe(403);
    expect((await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, developer, PUT_BODY)).status).toBe(403);
    expect((await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, secReviewer, PUT_BODY)).status).toBe(200);
    expect((await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, orgAdmin, PUT_BODY)).status).toBe(200);

    for (const r of [
      await h.call('GET', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, otherAdmin),
      await h.call('GET', '/api/v1/tenants/no-such-tenant/policy-bundle', otherAdmin),
      await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, otherAdmin, PUT_BODY),
      await h.call('PUT', '/api/v1/tenants/no-such-tenant/policy-bundle', otherAdmin, PUT_BODY),
    ]) {
      expect(r.status).toBe(403);
      expect(r.body).toEqual({ error: 'forbidden' });
    }
    expect((await h.call('GET', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`)).status).toBe(401);
  });

  it('keeps the hash-chained audit log intact across bundle updates', async () => {
    await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, orgAdmin, PUT_BODY);
    await h.call('PUT', `/api/v1/tenants/${h.a.tenant.id}/policy-bundle`, secReviewer, { cedarRules: [], mcpToolLocks: {} });
    expect(h.store.verifyAuditChain(h.a.tenant.id).ok).toBe(true);
    const updates = h.store.listAudit(h.a.tenant.id).filter((e) => e.action === 'policy_bundle.updated');
    expect(updates.length).toBeGreaterThanOrEqual(2);
    expect(updates.every((e) => e.tenantId === h.a.tenant.id)).toBe(true);
    expect((await h.call('GET', '/api/v1/audit/verify', viewer)).body.ok).toBe(true);
  });
});

describe('policy bundle WORM flush', () => {
  it('persists the signed bundle to WORM when enabled, without breaking the chain', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'arx-cp-policy-'));
    const worm = createControlPlaneWormAdapter({ mode: 'local', retentionDays: 30, localDir: dir });
    const wh = await startHarness({ worm });
    try {
      const admin = await wh.login(wh.a, 'admin', 'org-admin');
      const put = await wh.call('PUT', `/api/v1/tenants/${wh.a.tenant.id}/policy-bundle`, admin, { cedarRules: [{ effect: 'permit' }], mcpToolLocks: {} });
      expect(put.status).toBe(200);
      const persisted = wh.store.listAudit(wh.a.tenant.id).filter((e) => e.action === 'worm.persisted');
      expect(persisted).toHaveLength(1);
      expect(persisted[0]!.detail).toMatchObject({ kind: 'policy-bundle', wormKey: `tenants/${wh.a.tenant.id}/policy-bundle/revision-1.json` });
      expect(wh.store.verifyAuditChain(wh.a.tenant.id).ok).toBe(true);
    } finally {
      await wh.close();
    }
  });
});
