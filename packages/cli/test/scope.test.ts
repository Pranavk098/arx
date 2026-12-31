/** W3-CLI-GATE — `arx scope validate` & `arx scope evaluate`: profile gate, exit codes, manifest invariants. */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  computeRuleTableDigest,
  generateScopeKeyPair,
  renderComplianceProfileYaml,
  signWaiver,
  type ComplianceProfile,
  type RuleTable,
} from '@arx-sec/control-registry';
import { AssetSnapshotSchema, PopulationManifestSchema, sha256Hex, type AssetSnapshot } from '@arx-sec/ir';
import {
  buildAssetSnapshot,
  computeNativeAssetId,
  type RawDiscoveredAsset,
} from '@arx-sec/workflow-scanner';
import { runCli } from '../src/index.js';
import { cleanupTempDirs, makeIo, tmpDir } from './helpers.js';

afterEach(cleanupTempDirs);

const NOW = '2026-06-01T00:00:00.000Z';
const OBSERVED_AT = '2026-05-01T00:00:00.000Z';
const EXTRACTOR = { id: 'test-extractor', version: '1.0.0', normalizationVersion: 'n1' };
const TENANT = 'acme';

const key = generateScopeKeyPair();

const RULE_TABLE: RuleTable = {
  schemaVersion: 'arx.scope.rule-table/1',
  tableId: 'soc2-cc61',
  version: '1.0.0',
  framework: 'SOC2',
  requirementId: 'SOC2-CC6.1',
  defaultOutcome: 'IN_SCOPE',
  rules: [{ ruleId: 'prod-in-scope', effect: 'APPLICABLE', when: { op: 'eq', fact: 'environment', value: 'production' } }],
};

const TABLE_TEXT = `${JSON.stringify(RULE_TABLE, null, 2)}\n`;

function nativeKey(nativeId: string) {
  return { tenant: TENANT, sourceType: 'git-repo' as const, sourceAccount: 'acme', nativeId };
}

function raw(id: string, env: string): RawDiscoveredAsset {
  const nativeId = `github:acme/${id}`;
  return {
    nativeKey: nativeKey(nativeId),
    contentSubject: { id },
    locator: `github.com/acme/${id}`,
    facts: { environment: env },
    provenance: { sourceQuery: 'q', pageCursor: null, watermark: null, rawRecordDigest: sha256Hex(id), observedAt: OBSERVED_AT },
  };
}

function source(count: number, overrides: Record<string, unknown> = {}) {
  return {
    sourceType: 'git-repo' as const,
    sourceAccount: 'acme',
    sourceQuery: 'q',
    filters: {},
    pageCount: 1,
    pagesComplete: true,
    startCursor: null,
    endCursor: null,
    watermark: null,
    sourceReportedCount: count,
    extractionStartedAt: OBSERVED_AT,
    extractionEndedAt: OBSERVED_AT,
    ...overrides,
  };
}

function completeSnapshot(): AssetSnapshot {
  return buildAssetSnapshot({
    tenant: TENANT,
    observedAt: OBSERVED_AT,
    extractor: EXTRACTOR,
    sources: [source(2)],
    rawAssets: [raw('repo-a', 'production'), raw('repo-b', 'production')],
  });
}

function waiver(assetId: string, opts: { issuedAt: string; expiresAt: string; profileId?: string }) {
  return signWaiver(
    {
      schemaVersion: 'arx.scope.waiver/1',
      waiverId: 'waiver-001',
      profileId: opts.profileId ?? 'acme-prod',
      assetIds: [assetId],
      requirementIds: ['SOC2-CC6.1'],
      ruleTableDigest: computeRuleTableDigest(RULE_TABLE),
      owner: 'sec-eng',
      justification: 'Asset retired under change-board record 4711 for this cycle.',
      issuedAt: opts.issuedAt,
      expiresAt: opts.expiresAt,
    },
    key.privateKeyPem,
    { signedAt: opts.issuedAt },
  );
}

/** Writes a complete project dir (profile + rule table + optional snapshot) and returns its paths. */
function project(opts: { waivers?: ComplianceProfile['waivers']; tenant?: string; snapshot?: AssetSnapshot | null } = {}): string {
  const dir = tmpDir('w3-scope-');
  mkdirSync(path.join(dir, 'policies'), { recursive: true });
  writeFileSync(path.join(dir, 'policies', 'scope-rules.json'), TABLE_TEXT, { flag: 'wx' });
  const profile: ComplianceProfile = {
    version: 1,
    profileId: 'acme-prod',
    tenant: opts.tenant ?? TENANT,
    frameworks: ['SOC2'],
    declarations: { environments: ['production'], jurisdictions: ['us'], dataClasses: ['confidential'] },
    assetSelectors: [{ id: 'main-repos', sourceType: 'git-repo', includePrefixes: ['github.com/'] }],
    ruleTables: [{ tableId: RULE_TABLE.tableId, path: 'policies/scope-rules.json', sha256: sha256Hex(TABLE_TEXT) }],
    trust: { signingKeys: [{ keyId: key.keyId, publicKeyPem: key.publicKeyPem, roles: ['reviewer', 'approver', 'rule-author'] }] },
    waivers: opts.waivers ?? [],
    limitations: ['Scope decisions are empirical evidence, not attestation.'],
  };
  writeFileSync(path.join(dir, 'arx.compliance.yaml'), renderComplianceProfileYaml(profile));
  if (opts.snapshot !== undefined && opts.snapshot !== null) {
    writeFileSync(path.join(dir, 'snapshot.json'), JSON.stringify(opts.snapshot, null, 2));
  }
  return dir;
}

describe('arx scope validate', () => {
  it('valid profile exits 0', async () => {
    const dir = project({ snapshot: completeSnapshot() });
    const { io, out, err } = makeIo({ cwd: dir });
    expect(await runCli(['scope', 'validate', '--now', NOW], io)).toBe(0);
    expect(out()).toContain('valid');
  });

  it('duplicate YAML key, alias, forbidden wording and path traversal exit 2', async () => {
    const base = project();
    const text = () => readFileSync(path.join(base, 'arx.compliance.yaml'), 'utf8');

    writeFileSync(path.join(base, 'arx.compliance.yaml'), text() + 'tenant: other\n');
    expect(await runCli(['scope', 'validate'], makeIo({ cwd: base }).io)).toBe(2);

    writeFileSync(path.join(base, 'arx.compliance.yaml'), 'defaults: &d\n  id: main-repos\n' + text().replace('id: main-repos', '<<: *d'));
    expect(await runCli(['scope', 'validate'], makeIo({ cwd: base }).io)).toBe(2);

    writeFileSync(path.join(base, 'arx.compliance.yaml'), text().replace('empirical evidence, not attestation.', 'guarantees compliant outcomes.'));
    expect(await runCli(['scope', 'validate'], makeIo({ cwd: base }).io)).toBe(2);

    writeFileSync(path.join(base, 'arx.compliance.yaml'), text().replace('policies/scope-rules.json', '../evil.json'));
    expect(await runCli(['scope', 'validate'], makeIo({ cwd: base }).io)).toBe(2);
  });

  it('rule-table hash mismatch exits 2', async () => {
    const dir = project();
    writeFileSync(path.join(dir, 'policies', 'scope-rules.json'), TABLE_TEXT.replace('"tableId": "soc2-cc61"', '"tableId": "soc2-cc61-tampered"'));
    const { io, err } = makeIo({ cwd: dir });
    expect(await runCli(['scope', 'validate'], io)).toBe(2);
    expect(err()).toContain('sha256');
  });

  it('expired and revoked waivers exit 2', async () => {
    const assetId = computeNativeAssetId(nativeKey('github:acme/repo-a'));
    const expired = project({ waivers: [waiver(assetId, { issuedAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-02-01T00:00:00.000Z' })] });
    expect(await runCli(['scope', 'validate', '--now', NOW], makeIo({ cwd: expired }).io)).toBe(2);

    const dir = tmpDir('w3-scope-');
    mkdirSync(path.join(dir, 'policies'), { recursive: true });
    writeFileSync(path.join(dir, 'policies', 'scope-rules.json'), TABLE_TEXT, { flag: 'wx' });
    const profile: ComplianceProfile = {
      version: 1,
      profileId: 'acme-prod',
      tenant: TENANT,
      frameworks: ['SOC2'],
      declarations: { environments: ['production'], jurisdictions: ['us'], dataClasses: ['confidential'] },
      assetSelectors: [{ id: 'main-repos', sourceType: 'git-repo', includePrefixes: ['github.com/'] }],
      ruleTables: [{ tableId: RULE_TABLE.tableId, path: 'policies/scope-rules.json', sha256: sha256Hex(TABLE_TEXT) }],
      trust: { signingKeys: [{ keyId: key.keyId, publicKeyPem: key.publicKeyPem, roles: ['reviewer', 'approver'], revokedAt: '2026-03-01T00:00:00.000Z' }] },
      waivers: [waiver(assetId, { issuedAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-12-31T00:00:00.000Z' })],
      limitations: ['Scope decisions are empirical evidence, not attestation.'],
    };
    writeFileSync(path.join(dir, 'arx.compliance.yaml'), renderComplianceProfileYaml(profile));
    expect(await runCli(['scope', 'validate', '--now', NOW], makeIo({ cwd: dir }).io)).toBe(2);
  });

  it('missing profile file exits 1', async () => {
    const dir = tmpDir('w3-scope-missing-');
    const { io, err } = makeIo({ cwd: dir });
    expect(await runCli(['scope', 'validate'], io)).toBe(1);
  });
});

describe('arx scope evaluate', () => {
  it('complete snapshot + valid profile exits 0 and writes a canonical PopulationManifest', async () => {
    const dir = project({ snapshot: completeSnapshot() });
    const { io, out, err } = makeIo({ cwd: dir });
    const code = await runCli(
      ['scope', 'evaluate', '--snapshot', 'snapshot.json', '--manifest-id', 'manifest-001', '--out', 'manifests/m1.json', '--decisions-out', 'manifests/m1-decisions.json', '--now', NOW],
      io,
    );
    expect(code).toBe(0);
    const manifest = PopulationManifestSchema.parse(JSON.parse(readFileSync(path.join(dir, 'manifests', 'm1.json'), 'utf8')));
    expect(manifest.manifestId).toBe('manifest-001');
    expect(manifest.counts).toMatchObject({ denominatorAssets: 2, inScope: 2, outOfScope: 0, unknown: 0, unsignedExclusions: 0 });
    expect(manifest.scopeDecisions.length).toBe(2);
    expect(manifest.scopeCompleteness).toBe(1);
    expect(out()).toContain('wrote manifests/m1.json');
  });

  it('expired / rejected waiver exits 2', async () => {
    const assetId = computeNativeAssetId(nativeKey('github:acme/repo-a'));
    const dir = project({ waivers: [waiver(assetId, { issuedAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-02-01T00:00:00.000Z' })], snapshot: completeSnapshot() });
    const { io, err } = makeIo({ cwd: dir });
    expect(await runCli(['scope', 'evaluate', '--snapshot', 'snapshot.json', '--now', NOW], io)).toBe(2);
  });

  it('incomplete snapshot (pagesComplete: false) exits 10 with no output file', async () => {
    const snapshot = buildAssetSnapshot({
      tenant: TENANT,
      observedAt: OBSERVED_AT,
      extractor: EXTRACTOR,
      sources: [source(2, { pagesComplete: false })],
      rawAssets: [raw('repo-a', 'production'), raw('repo-b', 'production')],
      allowIncompleteSnapshot: true,
    });
    const dir = project({ snapshot });
    const { io, err } = makeIo({ cwd: dir });
    expect(await runCli(['scope', 'evaluate', '--snapshot', 'snapshot.json', '--out', 'm.json'], io)).toBe(10);
    expect(existsSync(path.join(dir, 'm.json'))).toBe(false);
  });

  it('sourceReportedCount mismatch and unresolved duplicate conflicts exit 10 with no output file', async () => {
    const mismatch = buildAssetSnapshot({
      tenant: TENANT,
      observedAt: OBSERVED_AT,
      extractor: EXTRACTOR,
      sources: [source(5)],
      rawAssets: [raw('repo-a', 'production'), raw('repo-b', 'production')],
      allowIncompleteSnapshot: true,
    });
    const dirA = project({ snapshot: mismatch });
    expect(await runCli(['scope', 'evaluate', '--snapshot', 'snapshot.json', '--out', 'm.json'], makeIo({ cwd: dirA }).io)).toBe(10);
    expect(existsSync(path.join(dirA, 'm.json'))).toBe(false);

    const conflict = buildAssetSnapshot({
      tenant: TENANT,
      observedAt: OBSERVED_AT,
      extractor: EXTRACTOR,
      sources: [source(3)],
      rawAssets: [raw('repo-a', 'production'), raw('repo-b', 'production'), { ...raw('repo-b', 'staging'), contentSubject: { other: true } }],
      allowIncompleteSnapshot: true,
    });
    const dirB = project({ snapshot: conflict });
    expect(await runCli(['scope', 'evaluate', '--snapshot', 'snapshot.json'], makeIo({ cwd: dirB }).io)).toBe(10);
    expect(existsSync(path.join(dirB, 'm.json'))).toBe(false);
  });

  it('tenant mismatch exits 2; missing snapshot file exits 1', async () => {
    const foreign = buildAssetSnapshot({
      tenant: 'other',
      observedAt: OBSERVED_AT,
      extractor: EXTRACTOR,
      sources: [{ ...source(1), sourceAccount: 'other' }],
      rawAssets: [{ ...raw('repo-a', 'production'), nativeKey: { tenant: 'other', sourceType: 'git-repo', sourceAccount: 'other', nativeId: 'github:other/repo-a' } }],
    });
    const dir = project({ tenant: 'acme', snapshot: foreign });
    expect(await runCli(['scope', 'evaluate', '--snapshot', 'snapshot.json'], makeIo({ cwd: dir }).io)).toBe(2);
    expect(await runCli(['scope', 'evaluate', '--snapshot', 'nope.json'], makeIo({ cwd: dir }).io)).toBe(1);
  });
});
