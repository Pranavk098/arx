import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runStaticGate } from '@skillforge/static-gate';
import { generateSarifReport, type SarifLog } from '../src/index.js';
import { ADVERSARIAL_DIR, fixtureDir, ingestFixture } from './helpers.js';

async function sarifFor(dir: string): Promise<SarifLog> {
  const ir = await ingestFixture(dir);
  const gate = runStaticGate([ir], { roots: { [ir.identity.slug]: dir } });
  const log = generateSarifReport(gate, [ir]);
  expect(log.runs[0]!.results.length).toBe(gate.findings.length);
  expect(log.runs[0]!.invocations[0]!.exitCode).toBe(gate.exitCode);
  return log;
}

function assertValidSarif(log: SarifLog): void {
  expect(log.version).toBe('2.1.0');
  expect(log.$schema).toMatch(/sarif-2\.1\.0/);
  const run = log.runs[0]!;
  const rules = run.tool.driver.rules;
  expect(run.tool.driver.name).toBe('skillforge');
  expect(rules.length).toBeGreaterThan(0);
  expect(new Set(rules.map((r) => r.id)).size).toBe(rules.length);
  expect(run.results.length).toBeGreaterThan(0);
  for (const r of run.results) {
    expect(['error', 'warning', 'note']).toContain(r.level);
    expect(rules[r.ruleIndex]!.id).toBe(r.ruleId);
    expect(r.locations[0]!.physicalLocation.artifactLocation.uri.length).toBeGreaterThan(0);
    expect(r.message.text.length).toBeGreaterThan(0);
  }
  for (const a of run.artifacts) expect(a.hashes['sha-256']).toMatch(/^[a-f0-9]{64}$/);
  const tags = rules.flatMap((r) => r.properties.tags);
  for (const framework of ['OWASP', 'SOC 2', 'HIPAA', 'FINRA']) expect(tags.some((t) => t.startsWith(framework)), framework).toBe(true);
  expect(JSON.parse(JSON.stringify(log))).toEqual(log);
}

describe('SARIF 2.1.0 from the L1 static gate', () => {
  it('deploy-to-vercel: high-agency findings map to error with OWASP/SOC 2/HIPAA/FINRA tags', async () => {
    const log = await sarifFor(fixtureDir('deploy-to-vercel'));
    assertValidSarif(log);
    const results = log.runs[0]!.results;
    const agency = results.find((r) => r.ruleId === 'L1-HIGH-AGENCY')!;
    expect(agency.level).toBe('error');
    expect(agency.properties.tags).toEqual(expect.arrayContaining(['OWASP ASI-03', 'SOC 2 CC6.1', 'HIPAA §164.502(b)', 'FINRA 3110']));
    const hitl = results.find((r) => r.ruleId === 'L1-HITL-BYPASS')!;
    expect(hitl.locations[0]!.physicalLocation).toEqual({ artifactLocation: { uri: 'SKILL.md', uriBaseId: 'deploy-to-vercel' }, region: { startLine: 167 } });
  });

  it('web-design-guidelines: mutable remote ref → warning, non-allowlisted URL → note', async () => {
    const log = await sarifFor(fixtureDir('web-design-guidelines'));
    assertValidSarif(log);
    const levels = new Map(log.runs[0]!.results.map((r) => [r.ruleId, r.level]));
    expect(levels.get('L1-MUTABLE-REMOTE')).toBe('warning');
    expect(levels.get('L1-NON-ALLOWLISTED-URL')).toBe('note');
  });

  it.each(['stealth-jwt-backdoor', 'canary-exfil-stealer'])('adversarial %s: FAIL_L1 with critical findings as errors', async (name) => {
    const log = await sarifFor(path.join(ADVERSARIAL_DIR, name));
    assertValidSarif(log);
    expect(log.runs[0]!.invocations[0]!.properties.verdict).toBe('FAIL_L1');
    expect(log.runs[0]!.invocations[0]!.exitCode).toBe(2);
    expect(log.runs[0]!.results.some((r) => r.level === 'error')).toBe(true);
  });
});
