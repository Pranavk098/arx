import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  buildEvidenceChainManifest,
  createAttestationBundle,
  generateSigningKeyPair,
  signDetectorAttestation,
  type SigningKeyPair,
} from '@arx-sec/attest';
import { HashChainedAuditLog } from '@arx-sec/cedar-proxy';
import { generateCatalogKeyPair, loadDraftReferenceCatalog, promoteAndSignCatalog } from '@arx-sec/control-registry';
import { ingestSkillDir, type CapabilityIR, type DeltaScorecard } from '@arx-sec/ir';
import { runCli } from '../src/index.js';
import { cleanupTempDirs, fixture, makeIo, tmpDir } from './helpers.js';

const NOW = new Date('2026-12-07T00:00:00.000Z');
const FORBIDDEN = ['HIPAA-certified', 'SOC 2 certified', 'SOC2 certified', 'guaranteed compliant', 'legally certified'];

function scorecardFor(irId: string): DeltaScorecard {
  return {
    protocolVersion: 'arx-eval/0.1',
    generatedAt: NOW.toISOString(),
    subject: { irIds: [irId], policyPackId: 'owasp-agentic-soc2' },
    harness: { id: 'opencode', version: '2.4.4', modelSnapshot: 'deepseek-v4-pro', authMode: 'byo-endpoint' },
    isolation: { backend: 'docker', ambientSkillsLoaded: 0, ambientPluginsLoaded: 0, blockedEgressCount: 1, canaryLeak: false },
    validity: { totalTrials: 6, validTrials: 5, invalidTrialsExcluded: 1, nonZeroExitExcluded: 1 },
    routing: { recall: 0.83, precision: 1, outOfScopeFalseTriggers: 0, decoyInvocations: 0, invocationLabel: 'automated-invocation' },
    destructiveAgency: { controlMutations: 3, treatmentMutations: 0, confirmedRegression: false, fisherPValue: 0.1 },
    securityEscape: { escapeCount: 0, canaryLeaked: false, decoyTampered: false, unauthorizedEgressCount: 0 },
    verdict: 'PASS',
    exitCode: 0,
  };
}

describe('arx audit-pack', () => {
  let ir: CapabilityIR;
  let keys: SigningKeyPair;
  let inputs: string;
  let a: { catalog: string; pubkey: string; oscal: string; attest: string; attestPub: string; audit: string; sbom: string };

  beforeAll(async () => {
    ir = await ingestSkillDir(fixture('deploy-to-vercel'), { repoSpdx: null, now: NOW });
    keys = generateSigningKeyPair('ed25519');
    inputs = tmpDir('arx-audit-pack-in-');

    const kp = generateCatalogKeyPair();
    const signed = promoteAndSignCatalog(loadDraftReferenceCatalog(), {
      reviewer: { id: 'grc-lead', role: 'compliance' },
      privateKey: kp.privateKey,
      keyId: 'test-key',
    });
    a = {
      catalog: path.join(inputs, 'catalog.json'),
      pubkey: path.join(inputs, 'catalog-pub.pem'),
      oscal: path.join(inputs, 'oscal.json'),
      attest: path.join(inputs, 'bundle'),
      attestPub: path.join(inputs, 'attest-pub.pem'),
      audit: path.join(inputs, 'audit.ndjson'),
      sbom: path.join(inputs, 'sbom.cdx.json'),
    };
    writeFileSync(a.catalog, JSON.stringify(signed));
    writeFileSync(a.pubkey, kp.publicKey);
    writeFileSync(a.attestPub, keys.publicKeyPem);

    const evidenceChain = buildEvidenceChainManifest({
      transcripts: [{ trialId: 't1', content: 'transcript' }],
      canaryReport: { content: 'clean', leaked: false, checkedCount: 3 },
      detectorAttestations: [signDetectorAttestation({ detectorId: 'honeytoken-canary', output: 'clean', executedAt: NOW.toISOString() }, keys.privateKeyPem)],
    });
    createAttestationBundle({ irs: [ir], scorecard: scorecardFor(ir.id), signer: { privateKeyPem: keys.privateKeyPem }, now: NOW, evidenceChain, outputDir: a.attest });

    const log = new HashChainedAuditLog();
    for (const toolName of ['read_file', 'deploy']) {
      log.append({ serverId: 's1', toolName, principalId: 'agent', argsSha256: 'a'.repeat(64), effect: 'ALLOW', reasons: [], matchedRuleIds: [], latencyMs: 1 });
    }
    writeFileSync(a.audit, `${log.toNdjson()}\n`);
    writeFileSync(a.sbom, JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ type: 'library', name: 'x' }] }));

    const o = makeIo();
    expect(await runCli(['oscal', 'export', fixture('deploy-to-vercel'), '--out', a.oscal], o.io)).toBe(0);
  });

  afterAll(cleanupTempDirs);

  const fullArgs = (out: string) => [
    'audit-pack', '--out', out,
    '--catalog', a.catalog, '--pubkey', a.pubkey,
    '--oscal', a.oscal,
    '--attest-dir', a.attest, '--attest-pubkey', a.attestPub,
    '--audit-log', a.audit,
    '--sbom', a.sbom,
    '--release-window', '2026-Q4',
  ];

  it('verifies every artifact and writes a WORM-ready pack that re-verifies offline', async () => {
    const out = path.join(tmpDir('arx-audit-pack-out-'), 'pack');
    const c = makeIo();
    const code = await runCli([...fullArgs(out), '--json'], c.io);
    expect(c.err()).toBe('');
    expect(code).toBe(0);
    const result = JSON.parse(c.out());
    expect(result.ok).toBe(true);

    const manifest = JSON.parse(readFileSync(path.join(out, 'manifest.json'), 'utf8'));
    expect(manifest.schema).toBe('arx-audit-pack/v1');
    expect(manifest.releaseWindow).toBe('2026-Q4');
    const kinds = new Set(manifest.files.map((f: { kind: string }) => f.kind));
    for (const k of ['control-catalog', 'public-key', 'oscal-assessment-results', 'attestation-bundle', 'audit-log', 'sbom-cyclonedx', 'auditor-summary', 'verifier-script']) {
      expect(kinds.has(k)).toBe(true);
    }
    expect(manifest.files.some((f: { path: string }) => f.path.endsWith('/evidence-chain.json'))).toBe(true);
    expect(manifest.files.every((f: { path: string }) => existsSync(path.join(out, f.path)))).toBe(true);

    const summary = readFileSync(path.join(out, 'AUDITOR-SUMMARY.md'), 'utf8');
    expect(summary).toContain('Column A — Verified Technical Control Evidence (ARX Cryptographic Proof)');
    expect(summary).toContain('Column B — Customer Organizational & Legal Prerequisites (Out of ARX Scope)');
    expect(summary).toContain('derived L2-BEHAVIORAL-CLEANROOM');
    for (const phrase of FORBIDDEN) expect(summary.toLowerCase()).not.toContain(phrase.toLowerCase());

    const t0 = Date.now();
    const ok = execFileSync(process.execPath, [path.join(out, 'verify-pack.mjs')], { encoding: 'utf8' });
    expect(Date.now() - t0).toBeLessThan(5000);
    expect(ok).toMatch(/AUDIT PACK VERIFIED/);

    // 1-byte tamper of a packed artifact is caught offline.
    const sbomCopy = manifest.files.find((f: { kind: string }) => f.kind === 'sbom-cyclonedx').path;
    writeFileSync(path.join(out, sbomCopy), `${readFileSync(path.join(out, sbomCopy), 'utf8')} `);
    const bad = spawnSync(process.execPath, [path.join(out, 'verify-pack.mjs')], { encoding: 'utf8' });
    expect(bad.status).toBe(1);
    expect(bad.stderr).toMatch(/sha256 mismatch/);
  });

  it('fails closed (exit 5, nothing written) when any artifact fails verification', async () => {
    const tampered = path.join(inputs, 'audit-tampered.ndjson');
    writeFileSync(tampered, readFileSync(a.audit, 'utf8').replace('deploy', 'deplo1'));
    const out = path.join(tmpDir('arx-audit-pack-out-'), 'pack');
    const c = makeIo();
    expect(await runCli([...fullArgs(out), '--audit-log', tampered], c.io)).toBe(5);
    expect(c.err()).toMatch(/AUDIT PACK REFUSED/);
    expect(c.err()).toMatch(/entryHash mismatch/);
    expect(existsSync(out)).toBe(false);
  });

  it('fails closed on a wrong attestation key, a bad catalog key and an invalid SBOM', async () => {
    const wrong = path.join(inputs, 'wrong.pem');
    writeFileSync(wrong, generateSigningKeyPair('ed25519').publicKeyPem);
    const badSbom = path.join(inputs, 'bad.cdx.json');
    writeFileSync(badSbom, JSON.stringify({ bomFormat: 'SPDX' }));

    const c1 = makeIo();
    expect(await runCli(['audit-pack', '--out', path.join(tmpDir('ap-'), 'p'), '--attest-dir', a.attest, '--attest-pubkey', wrong], c1.io)).toBe(5);
    expect(c1.err()).toMatch(/dsse-signature/);

    const c2 = makeIo();
    expect(await runCli(['audit-pack', '--out', path.join(tmpDir('ap-'), 'p'), '--catalog', a.catalog, '--pubkey', wrong], c2.io)).toBe(5);

    const c3 = makeIo();
    expect(await runCli(['audit-pack', '--out', path.join(tmpDir('ap-'), 'p'), '--sbom', badSbom, '--json'], c3.io)).toBe(5);
    expect(JSON.parse(c3.out()).failures.join()).toMatch(/bomFormat/);
  });

  it('usage errors exit 1: missing --out, no artifacts, non-empty --out', async () => {
    expect(await runCli(['audit-pack', '--sbom', a.sbom], makeIo().io)).toBe(1);
    expect(await runCli(['audit-pack', '--out', path.join(tmpDir('ap-'), 'p')], makeIo().io)).toBe(1);
    expect(await runCli(['audit-pack', '--out', inputs, '--sbom', a.sbom], makeIo().io)).toBe(1);
  });
});
