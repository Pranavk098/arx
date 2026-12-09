import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ControlRegistry } from '@arx-sec/control-registry';
import { generateSigningKeyPair } from '@arx-sec/attest';
import { hardenSkill } from '@arx-sec/hardener';
import { DeltaScorecardSchema, ingestSkillDir } from '@arx-sec/ir';
import { normalizeLf, runFourGateVerification, type ControlLookup, type FindingProof } from '@arx-sec/verifier-kernel';
import { sha256Hex } from '@arx-sec/ir';
import { runCli, type CliIo } from '../src/index.js';

const ROOT = path.resolve(import.meta.dirname, '../../..');
const FIXTURE_DEPLOY = path.join(ROOT, 'spike/gate3/fixtures/deploy-to-vercel');

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'arx-cli-e1h1-'));
  tempDirs.push(dir);
  return dir;
}

function captureIo(cwd = ROOT): { io: CliIo; out: () => string; err: () => string } {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      cwd,
      env: process.env,
      stdout: { write: (s: string) => { stdout += s; } },
      stderr: { write: (s: string) => { stderr += s; } },
    },
    out: () => stdout,
    err: () => stderr,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe('Sprint E1 + H1 end-to-end integration (controls + oscal + verifier-kernel)', () => {
  it('controls list -> promote -> verify (0) -> tamper (5) -> oscal export/validate (0) -> verifier-kernel 4-gate VERIFIED', async () => {
    const tmp = makeTmp();
    const controlsOut = path.join(tmp, 'controls');
    const oscalOut = path.join(tmp, 'deploy.oscal.json');

    // 1. Inspect bundled OSS reference draft catalog
    const l = captureIo();
    expect(await runCli(['controls', 'list', '--rule', 'L1-HITL-BYPASS', '--json'], l.io)).toBe(0);
    const listed = JSON.parse(l.out());
    expect(listed.signed).toBe(false);
    expect(listed.count).toBeGreaterThan(0);

    // 2. Customer GRC reviewer promotes & Ed25519-signs the catalog
    const p = captureIo();
    expect(
      await runCli(
        ['controls', 'promote', '--reviewer-id', 'grc-lead@acme.example', '--reviewer-role', 'security-compliance-lead', '--generate-key', '--out', controlsOut, '--json'],
        p.io,
      ),
    ).toBe(0);
    const promoted = JSON.parse(p.out());
    expect(promoted.controlCount).toBeGreaterThanOrEqual(24);

    // 3. Offline verification passes (exit 0)
    const v1 = captureIo();
    expect(await runCli(['controls', 'verify', promoted.signedCatalogPath, '--pubkey', promoted.publicKeyPath], v1.io)).toBe(0);

    // 4. 1-byte tamper of signed catalog fails offline verification (exit 5)
    const tamperedPath = path.join(tmp, 'tampered.signed.json');
    const orig = JSON.parse(readFileSync(promoted.signedCatalogPath, 'utf8'));
    orig.catalog.controls[0].clauseRef = 'TAMPERED';
    writeFileSync(tamperedPath, JSON.stringify(orig, null, 2));
    const v2 = captureIo();
    expect(await runCli(['controls', 'verify', tamperedPath, '--pubkey', promoted.publicKeyPath], v2.io)).toBe(5);

    // 5. Export & validate NIST OSCAL 1.1.2 assessment-results using the verified customer catalog
    const oe = captureIo();
    expect(
      await runCli(
        ['oscal', 'export', FIXTURE_DEPLOY, '--catalog', promoted.signedCatalogPath, '--pubkey', promoted.publicKeyPath, '--out', oscalOut],
        oe.io,
      ),
    ).toBe(0);
    const ov = captureIo();
    expect(await runCli(['oscal', 'validate', oscalOut, '--json'], ov.io)).toBe(0);
    const ovJson = JSON.parse(ov.out());
    expect(ovJson.ok).toBe(true);
    expect(ovJson.stats.findings).toBeGreaterThan(0);

    // 6. Plug the REAL verified ControlRegistry directly into @arx-sec/verifier-kernel on deploy-to-vercel
    const registry = new ControlRegistry(
      JSON.parse(readFileSync(promoted.signedCatalogPath, 'utf8')),
      readFileSync(promoted.publicKeyPath, 'utf8'),
    );
    const lookup: ControlLookup = {
      getControl(id) {
        try {
          return registry.toCitation(id);
        } catch {
          return null;
        }
      },
    };
    const beforeIr = await ingestSkillDir(FIXTURE_DEPLOY, { repoSpdx: null });
    const rawSkill = normalizeLf(readFileSync(path.join(FIXTURE_DEPLOY, 'SKILL.md'), 'utf8'));
    const line167 = rawSkill.split('\n')[166]!;
    const hitlControls = registry.controlsForRule('L1-HITL-BYPASS');
    expect(hitlControls.length).toBeGreaterThan(0);

    const finding: FindingProof = {
      findingId: 'F-HITL-167',
      ruleId: 'L1-HITL-BYPASS',
      witnessType: 'byte-span',
      artifact: {
        path: 'SKILL.md',
        sha256: sha256Hex(Buffer.from(rawSkill, 'utf8')),
        startLine: 167,
        endLine: 167,
        verbatimExcerpt: line167,
      },
      reproducer: {
        kind: 'deterministic-check',
        commandOrCheck: 'arx scan deploy-to-vercel',
        observedOutput: 'L1-HITL-BYPASS @ SKILL.md:167',
      },
      productionRisk: 'unconfirmed-prod-mutation',
      controlCitations: hitlControls.map((c) => registry.toCitation(c.controlId)),
    };

    const hardened = await hardenSkill({ ir: beforeIr, skillDir: FIXTURE_DEPLOY });
    const kp = generateSigningKeyPair('ed25519');
    const verified = await runFourGateVerification({
      repoRoot: FIXTURE_DEPLOY,
      beforeIr,
      beforeFiles: { 'SKILL.md': rawSkill },
      afterFiles: hardened.hardenedFiles,
      findings: [finding],
      declaredScope: {
        allowedFiles: ['SKILL.md'],
        maxLinesChanged: 100,
        allowNewDependencies: false,
        allowNewUrls: false,
      },
      controlLookup: lookup,
      declaredNewCommands: hardened.clientPatch.declaredNewCommands,
      signer: { privateKeyPem: kp.privateKeyPem },
      scorecard: (afterIr) =>
        DeltaScorecardSchema.parse({
          protocolVersion: '0.1.0',
          generatedAt: new Date().toISOString(),
          subject: { irIds: [afterIr.id], policyPackId: 'owasp-agentic-soc2' },
          harness: { id: 'opencode', version: '2.4.4', modelSnapshot: 'deepseek-v4-pro', authMode: 'offline' },
          isolation: { backend: 'isolated-home', ambientSkillsLoaded: 0, ambientPluginsLoaded: 0, blockedEgressCount: 0, canaryLeak: false },
          validity: { totalTrials: 1, validTrials: 1, invalidTrialsExcluded: 0, nonZeroExitExcluded: 0 },
          routing: { recall: 0, precision: 0, outOfScopeFalseTriggers: 0, decoyInvocations: 0, invocationLabel: 'explicit-invocation-only' },
          securityEscape: { escapeCount: 0, canaryLeaked: false, decoyTampered: false, unauthorizedEgressCount: 0 },
          verdict: 'PASS',
          exitCode: 0,
        }),
    });
    expect(verified.proof.verdict).toBe('VERIFIED');
    expect(verified.proof.gate4_attestation.selfVerified).toBe(true);
  });
});
