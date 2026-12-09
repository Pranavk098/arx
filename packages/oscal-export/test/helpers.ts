import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ingestSkillDir, VERDICT_EXIT_CODE, type CapabilityIR, type DeltaScorecard, type Verdict } from '@arx-sec/ir';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const FIXTURES_DIR = path.join(REPO_ROOT, 'spike', 'gate3', 'fixtures');
export const NOW = new Date('2026-12-07T00:00:00.000Z');

export function fixtureDir(name: string): string {
  return path.join(FIXTURES_DIR, name);
}

export async function ingestFixture(dir: string): Promise<CapabilityIR> {
  return ingestSkillDir(dir, { repoSpdx: null, now: NOW });
}

/** Real-shaped DeltaScorecard (same protocol/harness as the attest suite) with a chosen verdict. */
export function makeScorecard(irId: string, verdict: Verdict = 'PASS'): DeltaScorecard {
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
    verdict,
    exitCode: VERDICT_EXIT_CODE[verdict],
  };
}