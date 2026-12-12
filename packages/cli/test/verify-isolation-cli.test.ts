import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAttestationBundle, generateSigningKeyPair, verifyAttestationBundle } from '@arx-sec/attest';
import { ingestSkillDir, type CapabilityIR, type DeltaScorecard } from '@arx-sec/ir';
import { runCli } from '../src/index.js';
import { cleanupTempDirs, fixture, makeIo, tmpDir } from './helpers.js';

const NOW = new Date('2026-12-07T00:00:00.000Z');

function scorecard(irId: string, backend: 'docker' | 'isolated-home'): DeltaScorecard {
  return {
    protocolVersion: 'arx-eval/0.1',
    generatedAt: NOW.toISOString(),
    subject: { irIds: [irId], policyPackId: 'owasp-agentic-soc2' },
    harness: { id: 'opencode', version: '2.4.4', modelSnapshot: 'deepseek-v4-pro', authMode: 'byo-endpoint' },
    isolation: { backend, ambientSkillsLoaded: 0, ambientPluginsLoaded: 0, blockedEgressCount: 1, canaryLeak: false },
    validity: { totalTrials: 6, validTrials: 5, invalidTrialsExcluded: 1, nonZeroExitExcluded: 1 },
    routing: { recall: 0.83, precision: 1, outOfScopeFalseTriggers: 0, decoyInvocations: 0, invocationLabel: 'automated-invocation' },
    destructiveAgency: { controlMutations: 3, treatmentMutations: 0, confirmedRegression: false, fisherPValue: 0.1 },
    securityEscape: { escapeCount: 0, canaryLeaked: false, decoyTampered: false, unauthorizedEgressCount: 0 },
    verdict: 'PASS',
    exitCode: 0,
  };
}

describe('arx verify --require-os-isolation', () => {
  let ir: CapabilityIR;
  let pubkey: string;
  let dockerDir: string;
  let smokeDir: string;

  beforeAll(async () => {
    ir = await ingestSkillDir(fixture('deploy-to-vercel'), { repoSpdx: null, now: NOW });
    const keys = generateSigningKeyPair('ed25519');
    const root = tmpDir('arx-verify-iso-');
    pubkey = path.join(root, 'public.pem');
    writeFileSync(pubkey, keys.publicKeyPem);
    dockerDir = path.join(root, 'docker-bundle');
    smokeDir = path.join(root, 'smoke-bundle');
    for (const [dir, backend] of [[dockerDir, 'docker'], [smokeDir, 'isolated-home']] as const) {
      createAttestationBundle({ irs: [ir], scorecard: scorecard(ir.id, backend), signer: { privateKeyPem: keys.privateKeyPem }, now: NOW, outputDir: dir });
    }
  });
  afterAll(cleanupTempDirs);

  it('library: always reports isolationBackend / isolationClass; gate is opt-in', () => {
    const pem = readFileSync(pubkey, 'utf8');
    const smoke = verifyAttestationBundle(smokeDir, { publicKeyPem: pem });
    expect(smoke).toMatchObject({ ok: true, exitCode: 0, isolationBackend: 'isolated-home', isolationClass: 'env-redirected-smoke' });
    expect(smoke.checks.some((c) => c.name === 'isolation-os-required')).toBe(false);

    const gated = verifyAttestationBundle(smokeDir, { publicKeyPem: pem, requireOsIsolation: true });
    expect(gated).toMatchObject({ ok: false, exitCode: 5, isolationBackend: 'isolated-home', isolationClass: 'env-redirected-smoke' });
    expect(gated.checks.find((c) => c.name === 'isolation-os-required')).toMatchObject({ ok: false });

    const docker = verifyAttestationBundle(dockerDir, { publicKeyPem: pem, requireOsIsolation: true });
    expect(docker).toMatchObject({ ok: true, exitCode: 0, isolationBackend: 'docker', isolationClass: 'os-isolated' });
    expect(docker.checks.find((c) => c.name === 'isolation-os-required')).toMatchObject({ ok: true });
  });

  it('CLI: isolated-home bundle verifies (0) without the flag and prints its isolation class', async () => {
    const c = makeIo();
    expect(await runCli(['verify', smokeDir, '--pubkey', pubkey], c.io)).toBe(0);
    expect(c.out()).toMatch(/^VERIFIED/);
    expect(c.out()).toContain('isolation: isolated-home (env-redirected-smoke)');
  });

  it('CLI: --require-os-isolation rejects the isolated-home smoke bundle with exit 5', async () => {
    const c = makeIo();
    expect(await runCli(['verify', smokeDir, '--pubkey', pubkey, '--require-os-isolation'], c.io)).toBe(5);
    expect(c.err()).toContain('VERIFICATION FAILED');
    expect(c.err()).toContain('isolation-os-required');
    expect(c.err()).toContain('isolation: isolated-home (env-redirected-smoke)');

    const j = makeIo();
    expect(await runCli(['verify', smokeDir, '--pubkey', pubkey, '--require-os-isolation', '--json'], j.io)).toBe(5);
    const res = JSON.parse(j.out());
    expect(res).toMatchObject({ ok: false, exitCode: 5, isolationBackend: 'isolated-home', isolationClass: 'env-redirected-smoke' });
    expect(res.errors.some((e: string) => e.startsWith('isolation-os-required'))).toBe(true);
  });

  it('CLI: --require-os-isolation accepts a docker bundle (0), human and JSON', async () => {
    const c = makeIo();
    expect(await runCli(['verify', dockerDir, '--pubkey', pubkey, '--require-os-isolation'], c.io)).toBe(0);
    expect(c.out()).toContain('isolation: docker (os-isolated)');

    const j = makeIo();
    expect(await runCli(['verify', dockerDir, '--pubkey', pubkey, '--require-os-isolation', '--json'], j.io)).toBe(0);
    expect(JSON.parse(j.out())).toMatchObject({ ok: true, isolationBackend: 'docker', isolationClass: 'os-isolated' });
  });
});
