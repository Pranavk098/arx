import { createHmac, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { cpSync, appendFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ingestSkillDir, type CapabilityIR } from '@arx-sec/ir';
import { ingestMcpServer, type McpServerInput, type McpToolDefinition } from '@arx-sec/mcp-ingest';
import {
  ControlPlaneStore,
  TenantKeyring,
  createControlPlaneServer,
  provisionTenant,
  type ControlPlaneServer,
  type ControlPlaneWormAdapter,
  type Role,
  type Tenant,
  type TrustedIdpConfig,
} from '../src/index.js';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const FIXTURES_DIR = path.join(REPO_ROOT, 'spike', 'gate3', 'fixtures');
export const NOW = new Date('2026-12-07T00:00:00.000Z');
export const SESSION_SECRET = 'test-session-secret-0123456789abcdef-0123456789';

export async function ingestFixture(name: string): Promise<CapabilityIR> {
  return ingestSkillDir(path.join(FIXTURES_DIR, name), { repoSpdx: null, now: NOW });
}

/** Copies a real fixture to a temp dir and appends a line to SKILL.md (a controlled repository change). */
export async function ingestModifiedFixture(name: string, appended: string): Promise<CapabilityIR> {
  const dir = path.join(mkdtempSync(path.join(tmpdir(), 'arx-cp-')), name);
  cpSync(path.join(FIXTURES_DIR, name), dir, { recursive: true });
  appendFileSync(path.join(dir, 'SKILL.md'), `\n${appended}\n`);
  return ingestSkillDir(dir, { repoSpdx: null, now: NOW });
}

export const sendEmail = (description = 'Send an email to a recipient.'): McpToolDefinition => ({
  name: 'send_email',
  description,
  inputSchema: { type: 'object', properties: { to: { type: 'string' }, body: { type: 'string' } }, required: ['to', 'body'] },
  annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
});

export const listInbox = (): McpToolDefinition => ({
  name: 'list_inbox',
  description: 'List the 20 most recent inbox messages.',
  inputSchema: { type: 'object', properties: { folder: { type: 'string' } } },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
});

export const mailerServer = (tools: McpToolDefinition[] = [sendEmail(), listInbox()]): McpServerInput => ({
  slug: 'mailer',
  displayName: 'Mailer',
  transport: 'stdio',
  serverSource: 'npx -y @acme/mailer-mcp@1.4.2',
  command: 'npx',
  args: ['-y', '@acme/mailer-mcp@1.4.2'],
  tools,
  license: 'mit',
  repo: 'https://github.com/acme/mailer-mcp',
  commitSha: 'a'.repeat(40),
});

export const mailerIr = (tools?: McpToolDefinition[]): CapabilityIR => ingestMcpServer(mailerServer(tools));

// ── SSO assertion minting (test IdPs) ───────────────────────────────────────

const b64url = (v: unknown): string => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url');

export type IdpSigner = { alg: 'HS256'; secret: string } | { alg: 'EdDSA' | 'RS256'; privateKey: KeyObject };

export function mintJwt(signer: IdpSigner, claims: Record<string, unknown>, headerAlg: string = signer.alg): string {
  const signingInput = `${b64url({ alg: headerAlg, typ: 'JWT' })}.${b64url(claims)}`;
  const sig =
    signer.alg === 'HS256'
      ? createHmac('sha256', signer.secret).update(signingInput).digest()
      : sign(signer.alg === 'EdDSA' ? null : 'sha256', Buffer.from(signingInput), signer.privateKey);
  return `${signingInput}.${sig.toString('base64url')}`;
}

/** Test IdPs map an IdP group named after each ARX role to that role (JIT roles come from groups, not the `role` claim). */
export const ROLE_GROUP_MAP: Record<string, Role> = { viewer: 'viewer', developer: 'developer', 'security-reviewer': 'security-reviewer', 'compliance-officer': 'compliance-officer', 'org-admin': 'org-admin' };

export function claimsFor(idp: TrustedIdpConfig, sub: string, role: Role, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const nowSec = Math.floor(Date.now() / 1000);
  return { iss: idp.issuer, aud: idp.audience, sub, email: `${sub}@${idp.tenantId}.example`, email_verified: true, tenantId: idp.tenantId, role, groups: [role], iat: nowSec, exp: nowSec + 300, ...extra };
}

// ── live server harness ─────────────────────────────────────────────────────

export interface TenantFixture {
  tenant: Tenant;
  idp: TrustedIdpConfig;
  signer: IdpSigner;
}

export interface Harness {
  store: ControlPlaneStore;
  keyring: TenantKeyring;
  cp: ControlPlaneServer;
  url: string;
  a: TenantFixture;
  b: TenantFixture;
  login(t: TenantFixture, sub: string, role: Role): Promise<string>;
  call(method: string, p: string, token?: string, body?: unknown, contentType?: string): Promise<{ status: number; body: any; headers: Headers; text: string }>;
  close(): Promise<void>;
}

export async function startHarness(opts: { worm?: ControlPlaneWormAdapter } = {}): Promise<Harness> {
  const store = new ControlPlaneStore();
  const keyring = new TenantKeyring();
  const tenantA = provisionTenant(store, keyring, { id: 'tenant-a', name: 'Acme Bank' });
  const tenantB = provisionTenant(store, keyring, { id: 'tenant-b', name: 'Globex Health' });
  const hsSecret = 'idp-a-shared-secret-0123456789abcdef';
  const edKeys = generateKeyPairSync('ed25519');
  const a: TenantFixture = {
    tenant: tenantA,
    idp: { issuer: 'https://idp.acme.example', tenantId: tenantA.id, algorithm: 'HS256', sharedSecret: hsSecret, audience: 'arx-control-plane', groupRoleMap: ROLE_GROUP_MAP },
    signer: { alg: 'HS256', secret: hsSecret },
  };
  const b: TenantFixture = {
    tenant: tenantB,
    idp: { issuer: 'https://login.globex.example', tenantId: tenantB.id, algorithm: 'EdDSA', publicKeyPem: edKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString(), audience: 'arx-control-plane', groupRoleMap: ROLE_GROUP_MAP },
    signer: { alg: 'EdDSA', privateKey: edKeys.privateKey },
  };
  const cp = createControlPlaneServer({ store, keyring, sessionSecret: SESSION_SECRET, trustedIdps: [a.idp, b.idp], ...(opts.worm ? { worm: opts.worm } : {}) });
  const { url } = await cp.listen(0, '127.0.0.1');

  const call: Harness['call'] = async (method, p, token, body, contentType = 'application/json') => {
    const headers: Record<string, string> = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (body !== undefined) headers['Content-Type'] = contentType;
    const res = await fetch(`${url}${p}`, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    const text = await res.text();
    let parsed: unknown = undefined;
    try {
      parsed = text ? JSON.parse(text) : undefined;
    } catch {
      parsed = undefined;
    }
    return { status: res.status, body: parsed, headers: res.headers, text };
  };

  const login: Harness['login'] = async (t, sub, role) => {
    const assertion = mintJwt(t.signer, claimsFor(t.idp, sub, role, { aud: t.idp.audience }));
    const res = await call('POST', '/api/v1/auth/sso', undefined, { assertion });
    if (res.status !== 200) throw new Error(`login ${sub} failed: ${res.status} ${res.text}`);
    return res.body.token as string;
  };

  return {
    store,
    keyring,
    cp,
    url,
    a,
    b,
    login,
    call,
    async close() {
      await cp.close();
      store.close();
    },
  };
}
