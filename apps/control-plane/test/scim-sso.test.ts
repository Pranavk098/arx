import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  ARX_SCIM_EXTENSION,
  SCIM_LIST_SCHEMA,
  SCIM_PATCH_SCHEMA,
  SCIM_USER_SCHEMA,
  issueSessionToken,
  verifySessionToken,
  verifySsoAssertion,
  type TrustedIdpConfig,
} from '../src/index.js';
import { claimsFor, mintJwt, mintSaml, SESSION_SECRET, startHarness, type Harness, type IdpSigner } from './helpers.js';

const pem = (k: ReturnType<typeof generateKeyPairSync>['publicKey']): string => k.export({ type: 'spki', format: 'pem' }).toString();

describe('verifySsoAssertion (OIDC JWT + structured SAML)', () => {
  const hs: { idp: TrustedIdpConfig; signer: IdpSigner } = {
    idp: { issuer: 'https://idp.hs.example', tenantId: 't1', algorithm: 'HS256', sharedSecret: 'hs-secret-0123456789abcdef0123456789', audience: 'arx' },
    signer: { alg: 'HS256', secret: 'hs-secret-0123456789abcdef0123456789' },
  };
  const ed = generateKeyPairSync('ed25519');
  const edIdp: TrustedIdpConfig = { issuer: 'https://idp.ed.example', tenantId: 't1', algorithm: 'EdDSA', publicKeyPem: pem(ed.publicKey) };
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsIdp: TrustedIdpConfig = { issuer: 'https://idp.rs.example', tenantId: 't1', algorithm: 'RS256', publicKeyPem: pem(rsa.publicKey) };

  it('accepts valid HS256, Ed25519 and RS256 OIDC tokens', () => {
    const a = verifySsoAssertion(mintJwt(hs.signer, claimsFor(hs.idp, 'alice', 'developer', { aud: 'arx' })), hs.idp);
    expect(a).toMatchObject({ protocol: 'oidc', subject: 'alice', tenantId: 't1', role: 'developer' });
    expect(verifySsoAssertion(mintJwt({ alg: 'EdDSA', privateKey: ed.privateKey }, claimsFor(edIdp, 'bob', 'viewer')), edIdp).role).toBe('viewer');
    expect(verifySsoAssertion(mintJwt({ alg: 'RS256', privateKey: rsa.privateKey }, claimsFor(rsIdp, 'carol', 'org-admin')), rsIdp).role).toBe('org-admin');
  });

  it('rejects an expired token', () => {
    const past = Math.floor(Date.now() / 1000) - 3600;
    const jwt = mintJwt(hs.signer, claimsFor(hs.idp, 'alice', 'developer', { aud: 'arx', exp: past }));
    expect(() => verifySsoAssertion(jwt, hs.idp)).toThrow(/expired/);
  });

  it('rejects a wrong issuer even when signed with the trusted key', () => {
    const jwt = mintJwt(hs.signer, claimsFor({ ...hs.idp, issuer: 'https://evil.example' }, 'alice', 'developer', { aud: 'arx' }));
    expect(() => verifySsoAssertion(jwt, hs.idp)).toThrow(/untrusted issuer/);
  });

  it('rejects a tampered payload (privilege escalation) and a forged key', () => {
    const jwt = mintJwt(hs.signer, claimsFor(hs.idp, 'alice', 'viewer', { aud: 'arx' }));
    const [h, p, s] = jwt.split('.') as [string, string, string];
    const escalated = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url').toString()), role: 'org-admin' })).toString('base64url');
    expect(() => verifySsoAssertion(`${h}.${escalated}.${s}`, hs.idp)).toThrow(/invalid SSO signature/);
    const forged = mintJwt({ alg: 'HS256', secret: 'attacker-secret-0123456789abcdef0123' }, claimsFor(hs.idp, 'alice', 'org-admin', { aud: 'arx' }));
    expect(() => verifySsoAssertion(forged, hs.idp)).toThrow(/invalid SSO signature/);
    const otherEd = generateKeyPairSync('ed25519');
    expect(() => verifySsoAssertion(mintJwt({ alg: 'EdDSA', privateKey: otherEd.privateKey }, claimsFor(edIdp, 'bob', 'viewer')), edIdp)).toThrow(/invalid SSO signature/);
  });

  it('rejects alg confusion (`none`, HS256 against an asymmetric IdP)', () => {
    const claims = claimsFor(edIdp, 'bob', 'org-admin');
    const none = `${Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.`;
    expect(() => verifySsoAssertion(none, edIdp)).toThrow(/unexpected token alg/);
    const confused = mintJwt({ alg: 'HS256', secret: edIdp.publicKeyPem! }, claims);
    expect(() => verifySsoAssertion(confused, edIdp)).toThrow(/unexpected token alg/);
  });

  it('rejects wrong audience, foreign tenant claim and unknown role', () => {
    expect(() => verifySsoAssertion(mintJwt(hs.signer, claimsFor(hs.idp, 'a', 'viewer', { aud: 'other' })), hs.idp)).toThrow(/audience/);
    expect(() => verifySsoAssertion(mintJwt(hs.signer, claimsFor(hs.idp, 'a', 'viewer', { aud: 'arx', tenantId: 't2' })), hs.idp)).toThrow(/tenant/);
    expect(() => verifySsoAssertion(mintJwt(hs.signer, claimsFor(hs.idp, 'a', 'viewer', { aud: 'arx', role: 'root' })), hs.idp)).toThrow(/unknown role/);
  });

  it('verifies structured SAML assertions and rejects tampered SAML claims', () => {
    const claims = claimsFor(edIdp, 'dana', 'compliance-officer');
    const saml = mintSaml(ed.privateKey, claims);
    expect(verifySsoAssertion(saml, edIdp)).toMatchObject({ protocol: 'saml', subject: 'dana', role: 'compliance-officer' });
    expect(() => verifySsoAssertion({ ...saml, claims: { ...claims, role: 'org-admin' } }, edIdp)).toThrow(/invalid SSO signature/);
    expect(() => verifySsoAssertion(mintSaml(ed.privateKey, { ...claims, exp: 1 }), edIdp)).toThrow(/expired/);
  });
});

describe('session tokens', () => {
  const user = { id: 'u1', tenantId: 't1', role: 'developer' as const };

  it('round-trips (userId, tenantId, role, exp)', () => {
    const token = issueSessionToken(user, { secret: SESSION_SECRET, ttlSeconds: 60 });
    expect(verifySessionToken(token, { secret: SESSION_SECRET })).toMatchObject({ userId: 'u1', tenantId: 't1', role: 'developer' });
  });

  it('rejects expiry, the wrong key and a tampered tenant binding', () => {
    const token = issueSessionToken(user, { secret: SESSION_SECRET, ttlSeconds: 60, now: new Date('2026-01-01T00:00:00Z') });
    expect(() => verifySessionToken(token, { secret: SESSION_SECRET, now: new Date('2026-01-01T00:01:01Z') })).toThrow(/expired/);
    const fresh = issueSessionToken(user, { secret: SESSION_SECRET });
    expect(() => verifySessionToken(fresh, { secret: `${SESSION_SECRET}x` })).toThrow(/invalid session token/);
    const [p, body, mac] = fresh.split('.') as [string, string, string];
    const moved = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body, 'base64url').toString()), tenantId: 't2' })).toString('base64url');
    expect(() => verifySessionToken(`${p}.${moved}.${mac}`, { secret: SESSION_SECRET })).toThrow(/invalid session token/);
  });
});

describe('SSO exchange + SCIM 2.0 lifecycle over live HTTP', () => {
  let h: Harness;
  let adminA: string;
  let adminB: string;

  beforeAll(async () => {
    h = await startHarness();
    adminA = await h.login(h.a, 'admin-a', 'org-admin');
    adminB = await h.login(h.b, 'admin-b', 'org-admin');
  });

  afterAll(async () => {
    await h?.close();
  });

  it('exchanges SAML assertions too, and rejects untrusted/forged/expired assertions with 401', async () => {
    const ok = await h.call('POST', '/api/v1/auth/sso', undefined, { assertion: mintSaml((h.b.signer as { privateKey: KeyObject }).privateKey, claimsFor(h.b.idp, 'saml-user', 'viewer')) });
    expect(ok.status).toBe(200);
    expect(ok.body.user).toMatchObject({ tenantId: 'tenant-b', role: 'viewer' });

    const untrusted = mintJwt(h.a.signer, claimsFor({ ...h.a.idp, issuer: 'https://rogue.example' }, 'x', 'org-admin', { aud: 'arx-control-plane' }));
    expect((await h.call('POST', '/api/v1/auth/sso', undefined, { assertion: untrusted })).status).toBe(401);
    // A token signed by tenant A's IdP that claims tenant B is refused.
    const crossTenant = mintJwt(h.a.signer, claimsFor(h.a.idp, 'x', 'org-admin', { aud: 'arx-control-plane', tenantId: 'tenant-b' }));
    expect((await h.call('POST', '/api/v1/auth/sso', undefined, { assertion: crossTenant })).status).toBe(401);
    const expired = mintJwt(h.a.signer, claimsFor(h.a.idp, 'x', 'viewer', { aud: 'arx-control-plane', exp: 1000 }));
    expect((await h.call('POST', '/api/v1/auth/sso', undefined, { assertion: expired })).status).toBe(401);
  });

  it('create → list → get → login → deactivate (immediate revocation) → delete', async () => {
    const created = await h.call(
      'POST',
      '/scim/v2/Users',
      adminA,
      {
        schemas: [SCIM_USER_SCHEMA, ARX_SCIM_EXTENSION],
        externalId: 'okta-00u1',
        userName: 'okta-00u1@tenant-a.example',
        displayName: 'Erin Engineer',
        active: true,
        groups: [{ value: 'g1', display: 'platform' }],
        [ARX_SCIM_EXTENSION]: { role: 'developer' },
      },
      'application/scim+json',
    );
    expect(created.status).toBe(201);
    expect(created.headers.get('content-type')).toMatch(/application\/scim\+json/);
    expect(created.body).toMatchObject({ userName: 'okta-00u1@tenant-a.example', active: true, [ARX_SCIM_EXTENSION]: { role: 'developer' }, meta: { resourceType: 'User' } });
    const id = created.body.id as string;

    const dup = await h.call('POST', '/scim/v2/Users', adminA, { userName: 'okta-00u1@tenant-a.example' });
    expect(dup.status).toBe(409);
    expect(dup.body.scimType).toBe('uniqueness');

    const list = await h.call('GET', `/scim/v2/Users?filter=${encodeURIComponent('userName eq "okta-00u1@tenant-a.example"')}`, adminA);
    expect(list.status).toBe(200);
    expect(list.body).toMatchObject({ schemas: [SCIM_LIST_SCHEMA], totalResults: 1 });
    expect(list.body.Resources[0].id).toBe(id);
    expect((await h.call('GET', `/scim/v2/Users/${id}`, adminA)).body.displayName).toBe('Erin Engineer');

    // Tenant isolation: tenant B's admin cannot see or modify the user.
    expect((await h.call('GET', `/scim/v2/Users/${id}`, adminB)).status).toBe(404);
    expect((await h.call('PATCH', `/scim/v2/Users/${id}`, adminB, { schemas: [SCIM_PATCH_SCHEMA], Operations: [{ op: 'replace', path: 'active', value: false }] })).status).toBe(404);
    expect((await h.call('DELETE', `/scim/v2/Users/${id}`, adminB)).status).toBe(404);
    expect((await h.call('GET', '/scim/v2/Users', adminB)).body.Resources.map((u: { id: string }) => u.id)).not.toContain(id);

    // The provisioned user signs in through SSO (matched by externalId) and uses the API.
    const userToken = await h.login(h.a, 'okta-00u1', 'developer');
    expect((await h.call('GET', '/api/v1/capabilities', userToken)).status).toBe(200);

    // Deactivate: the already-issued token stops working on the very next call.
    const patched = await h.call('PATCH', `/scim/v2/Users/${id}`, adminA, { schemas: [SCIM_PATCH_SCHEMA], Operations: [{ op: 'replace', path: 'active', value: false }] });
    expect(patched.status).toBe(200);
    expect(patched.body.active).toBe(false);
    const revoked = await h.call('GET', '/api/v1/capabilities', userToken);
    expect(revoked.status).toBe(401);
    expect(revoked.body.error).toBe('session revoked');
    await expect(h.login(h.a, 'okta-00u1', 'developer')).rejects.toThrow(/403/);

    // Azure-style value-object PATCH reactivates.
    const re = await h.call('PATCH', `/scim/v2/Users/${id}`, adminA, { schemas: [SCIM_PATCH_SCHEMA], Operations: [{ op: 'Replace', value: { active: 'True' } }] });
    expect(re.body.active).toBe(true);
    expect((await h.call('GET', '/api/v1/capabilities', userToken)).status).toBe(200);

    // SCIM role change invalidates sessions bound to the old role.
    await h.call('PATCH', `/scim/v2/Users/${id}`, adminA, { schemas: [SCIM_PATCH_SCHEMA], Operations: [{ op: 'replace', path: `${ARX_SCIM_EXTENSION}:role`, value: 'viewer' }] });
    expect((await h.call('GET', '/api/v1/capabilities', userToken)).status).toBe(401);

    expect((await h.call('DELETE', `/scim/v2/Users/${id}`, adminA)).status).toBe(204);
    expect((await h.call('GET', `/scim/v2/Users/${id}`, adminA)).status).toBe(404);
    expect((await h.call('GET', '/api/v1/capabilities', userToken)).status).toBe(401);

    const actions = h.store.listAudit('tenant-a').map((e) => e.action);
    expect(actions).toEqual(expect.arrayContaining(['scim.user.create', 'scim.user.deactivate', 'scim.user.update', 'scim.user.delete', 'auth.sso.login']));
    expect(h.store.verifyAuditChain('tenant-a').ok).toBe(true);
  });

  it('rejects malformed SCIM input', async () => {
    expect((await h.call('POST', '/scim/v2/Users', adminA, { displayName: 'no username' })).status).toBe(400);
    expect((await h.call('POST', '/scim/v2/Users', adminA, { userName: 'r@a.example', [ARX_SCIM_EXTENSION]: { role: 'root' } })).status).toBe(400);
    expect((await h.call('GET', `/scim/v2/Users?filter=${encodeURIComponent('displayName co "x"')}`, adminA)).body.scimType).toBe('invalidFilter');
  });
});
