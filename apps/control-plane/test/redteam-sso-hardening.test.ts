/**
 * W25d red-team regressions: A4 (SSO account takeover / role escalation) and A17 (JWKS
 * fetched per login over plain http). Each PoC from the report is replayed and must fail.
 */
import { generateKeyPairSync } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { assertTrustedIdpConfig, ControlPlaneStore, createControlPlaneServer, TenantKeyring, verifySsoAssertion, type TrustedIdpConfig } from '../src/index.js';
import { claimsFor, mintJwt, SESSION_SECRET, startHarness, type Harness } from './helpers.js';

const sso = (h: Harness, assertion: string) => h.call('POST', '/api/v1/auth/sso', undefined, { assertion });

describe('A4: SSO account takeover and privilege escalation', () => {
  let h: Harness;
  beforeAll(async () => {
    h = await startHarness();
  });
  afterAll(async () => {
    await h?.close();
  });

  it('rejects a token minted for a different OIDC client (aud=other-app) and a mismatched azp', async () => {
    const other = await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'u1', 'viewer', { aud: 'other-app' })));
    expect(other.status).toBe(401);
    const azp = await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'u1', 'viewer', { azp: 'other-app' })));
    expect(azp.status).toBe(401);
    expect(azp.body.error).toMatch(/azp/);
  });

  it('rejects a 10-year token with no iat, a stale iat and an over-long lifetime', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const noIat = claimsFor(h.b.idp, 'u1', 'viewer', { exp: nowSec + 10 * 365 * 86400 });
    delete noIat.iat;
    expect((await sso(h, mintJwt(h.b.signer, noIat))).status).toBe(401);
    expect((await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'u1', 'viewer', { iat: nowSec - 3600, exp: nowSec + 300 })))).status).toBe(401);
    const longLived = await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'u1', 'viewer', { iat: nowSec, exp: nowSec + 10 * 365 * 86400 })));
    expect(longLived.status).toBe(401);
    expect(longLived.body.error).toMatch(/lifetime/);
  });

  it('rejects email_verified=false (and non-boolean "true") for JIT provisioning', async () => {
    expect((await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'unverified', 'viewer', { email_verified: false })))).status).toBe(401);
    expect((await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'unverified', 'viewer', { email_verified: 'true' })))).status).toBe(401);
    expect(h.store.findUserByExternalId('tenant-b', 'unverified')).toBeUndefined();
  });

  it('a self-asserted role=org-admin claim gives a new JIT user only viewer', async () => {
    const res = await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'selfie', 'viewer', { role: 'org-admin', groups: [] })));
    expect(res.status).toBe(200);
    expect(res.body.user.role).toBe('viewer');
  });

  it('never raises an existing user above the stored/SCIM role', async () => {
    await h.login(h.b, 'lowly', 'viewer');
    const res = await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'lowly', 'org-admin', { role: 'org-admin', groups: ['org-admin'] })));
    expect(res.status).toBe(200);
    expect(res.body.user.role).toBe('viewer');
    expect(h.store.findUserByExternalId('tenant-b', 'lowly')!.role).toBe('viewer');
  });

  it('PoC: an attacker identity with the victim email cannot re-link the victim account (account_conflict)', async () => {
    const victim = h.store.createUser('tenant-b', { externalId: 'okta|alice', email: 'alice@globex.example', displayName: 'Alice', role: 'viewer', now: new Date() });
    const attack = mintJwt(h.b.signer, claimsFor(h.b.idp, 'social|mallory', 'org-admin', { email: 'alice@globex.example', role: 'org-admin', groups: ['org-admin'] }));
    const res = await sso(h, attack);
    expect(res.status).toBe(401);
    expect(res.body.error).toMatch(/account_conflict/);
    const after = h.store.getUser('tenant-b', victim.id)!;
    expect(after).toMatchObject({ externalId: 'okta|alice', role: 'viewer' });
  });

  it('links a SCIM account without externalId by verified email only, keeping the SCIM role', async () => {
    const scim = h.store.createUser('tenant-b', { email: 'erin@globex.example', displayName: 'Erin', role: 'developer', now: new Date() });
    const unverified = await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'okta|erin', 'org-admin', { email: 'erin@globex.example', email_verified: false })));
    expect(unverified.status).toBe(401);
    expect(h.store.getUser('tenant-b', scim.id)!.externalId).toBeNull();
    const ok = await sso(h, mintJwt(h.b.signer, claimsFor(h.b.idp, 'okta|erin', 'org-admin', { email: 'erin@globex.example' })));
    expect(ok.status).toBe(200);
    expect(h.store.getUser('tenant-b', scim.id)).toMatchObject({ externalId: 'okta|erin', role: 'developer' });
  });

  it('allowUnsafeRoleClaim opts in to the raw role claim for JIT users only', async () => {
    const idp: TrustedIdpConfig = { ...h.b.idp, groupRoleMap: {}, allowUnsafeRoleClaim: true };
    const id = await verifySsoAssertion(mintJwt(h.b.signer, claimsFor(idp, 'x', 'org-admin')), idp);
    expect(id.role).toBe('org-admin');
    const safe = await verifySsoAssertion(mintJwt(h.b.signer, claimsFor(idp, 'x', 'org-admin')), { ...idp, allowUnsafeRoleClaim: false });
    expect(safe.role).toBe('viewer');
  });

  it('makes audience mandatory in TrustedIdpConfig', async () => {
    const noAud = { ...h.b.idp, audience: '' } as TrustedIdpConfig;
    const missing = { ...h.b.idp } as Partial<TrustedIdpConfig>;
    delete missing.audience;
    expect(() => assertTrustedIdpConfig(noAud)).toThrow(/audience/);
    expect(() => assertTrustedIdpConfig(missing as TrustedIdpConfig)).toThrow(/audience/);
    expect(() => createControlPlaneServer({ store: new ControlPlaneStore(), keyring: new TenantKeyring(), sessionSecret: SESSION_SECRET, trustedIdps: [missing as TrustedIdpConfig] })).toThrow(/audience/);
    await expect(verifySsoAssertion(mintJwt(h.b.signer, claimsFor(h.b.idp, 'x', 'viewer')), noAud)).rejects.toThrow(/audience/);
  });
});

describe('A17: JWKS memoization and https enforcement', () => {
  const ed = generateKeyPairSync('ed25519');
  let fetches = 0;
  let server: Server;
  let jwksUri: string;

  beforeAll(async () => {
    const jwk = { ...ed.publicKey.export({ format: 'jwk' }), alg: 'EdDSA', use: 'sig' };
    server = createServer((_req, res) => {
      fetches += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    jwksUri = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks.json`;
  });
  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
  });

  it('PoC: 5 verifications reuse one remote JWKS (1 fetch, not 5)', async () => {
    const idp: TrustedIdpConfig = { issuer: 'https://idp.jwks.example', tenantId: 't1', algorithm: 'EdDSA', jwksUri, audience: 'arx', allowInsecureHttpJwks: true };
    for (let i = 0; i < 5; i++) {
      const id = await verifySsoAssertion(mintJwt({ alg: 'EdDSA', privateKey: ed.privateKey }, claimsFor(idp, `u${i}`, 'viewer')), idp);
      expect(id.subject).toBe(`u${i}`);
    }
    expect(fetches).toBe(1);
  });

  it('rejects http: and loopback/private JWKS hosts without the explicit dev opt-in', async () => {
    const base: TrustedIdpConfig = { issuer: 'https://idp.jwks.example', tenantId: 't1', algorithm: 'EdDSA', audience: 'arx' };
    const bad = [
      jwksUri,
      'http://idp.example.com/jwks.json',
      'https://127.0.0.1/jwks',
      'https://localhost/jwks',
      'https://[::1]/jwks',
      'https://10.0.0.5/jwks',
      'https://169.254.169.254/latest/meta-data',
      'https://172.16.0.1/jwks',
      'https://172.31.255.1/jwks',
      'https://192.168.1.1/jwks',
    ];
    for (const uri of bad) expect(() => assertTrustedIdpConfig({ ...base, jwksUri: uri }), uri).toThrow(/jwksUri/);
    expect(() => assertTrustedIdpConfig({ ...base, jwksUri: 'https://idp.example.com/.well-known/jwks.json' })).not.toThrow();
    expect(() => assertTrustedIdpConfig({ ...base, jwksUri: 'https://172.32.0.1/jwks' })).not.toThrow();
    const before = fetches;
    await expect(verifySsoAssertion(mintJwt({ alg: 'EdDSA', privateKey: ed.privateKey }, claimsFor({ ...base, jwksUri }, 'u', 'viewer')), { ...base, jwksUri })).rejects.toThrow(/jwksUri/);
    expect(fetches).toBe(before);
  });
});
