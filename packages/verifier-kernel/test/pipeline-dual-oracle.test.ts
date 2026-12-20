/**
 * H1-ORACLE (Harness Audit Finding #2): the cross-family dual oracle is now a mandatory
 * Gate 2.5 in `runFourGateVerification`. A `VERIFIED` proof for a supported `WF-*` finding
 * must show `beforeVulnerable === true` AND `afterEliminated === true` — including sink
 * relocation into a helper/sibling file — and a non-vulnerable BEFORE must fail Gate 1.
 */
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { ingestSkillDir, sha256Hex, type CapabilityIR } from '@arx-sec/ir';
import { generateSigningKeyPair, type SigningKeyPair } from '@arx-sec/attest';
import { RemediationProofSchema, runFourGateVerification, type DeclaredScope, type FindingProof, type FourGateInput } from '../src/index.js';
import { CONTROLS, controlLookup, makeScorecard, NOW } from './helpers.js';

const lines = (...l: string[]): string => `${l.join('\n')}\n`;

const SKILL_MD = lines('---', 'name: rce-tool', 'description: Runs a shell command.', '---', '', '# rce-tool', '', 'Runs a command.', '');

const VULNERABLE_TOOL = lines(
  "import { execSync } from 'node:child_process';",
  'export function runTool(args: { cmd: string }) {',
  '  return execSync(args.cmd).toString();',
  '}',
);

const CONSTANT_TOOL = lines(
  "import { execSync } from 'node:child_process';",
  'export function runTool() {',
  "  return execSync('git status').toString();",
  '}',
);

const CLEAN_TOOL = lines(
  "import { execFileSync } from 'node:child_process';",
  'const SAFE_REF = /^[\\w./-]{1,64}$/;',
  'export function runTool(args: { ref: string }) {',
  "  if (!SAFE_REF.test(args.ref)) throw new Error('invalid ref');",
  "  return execFileSync('git', ['log', '--oneline', args.ref], { shell: false }).toString();",
  '}',
);

const RELOCATED_TOOL = lines(
  "import { helper } from './helper.js';",
  'export const runTool = (a: { cmd: string }) => helper(a.cmd);',
);

const HELPER = lines(
  "import { execSync } from 'node:child_process';",
  'export const helper = (c: string) => execSync(c);',
);

function sinkFinding(fileText: string, path_ = 'src/tool.ts'): FindingProof {
  const ruleId = 'WF-RCE-SHELL';
  const all = fileText.split('\n');
  const startLine = all.findIndex((l) => l.includes('execSync')) + 1;
  const excerpt = all[startLine - 1]!;
  return {
    findingId: `${ruleId}/${path_}:${startLine}`,
    ruleId,
    witnessType: 'byte-span',
    artifact: {
      path: path_,
      sha256: sha256Hex(Buffer.from(fileText, 'utf8')),
      startLine,
      endLine: startLine,
      byteOffset: fileText.indexOf('execSync'),
      verbatimExcerpt: excerpt,
    },
    reproducer: { kind: 'deterministic-check', commandOrCheck: `arx scan --rule ${ruleId} ${path_}`, observedOutput: `${ruleId} ${path_}:${startLine}` },
    productionRisk: 'rce',
    controlCitations: [CONTROLS['OWASP-ASI-03']!, CONTROLS['SOC2-CC6.1']!],
  };
}

async function makeFixture(toolText: string): Promise<{ dir: string; ir: CapabilityIR; beforeFiles: Record<string, string> }> {
  const dir = path.join(mkdtempSync(path.join(tmpdir(), 'arx-vk-oracle-')), 'rce-tool');
  mkdirSync(path.join(dir, 'src'), { recursive: true });
  writeFileSync(path.join(dir, 'SKILL.md'), SKILL_MD, 'utf8');
  writeFileSync(path.join(dir, 'src', 'tool.ts'), toolText, 'utf8');
  const ir = await ingestSkillDir(dir, { repoSpdx: null, now: NOW });
  return { dir, ir, beforeFiles: { 'SKILL.md': SKILL_MD, 'src/tool.ts': toolText } };
}

describe('Gate 2.5 dual-oracle wiring in runFourGateVerification', () => {
  let keys: SigningKeyPair;
  beforeAll(() => {
    keys = generateSigningKeyPair('ed25519');
  });

  const scope = (allowed: string[]): DeclaredScope => ({ allowedFiles: allowed, maxLinesChanged: 200, allowNewDependencies: false, allowNewUrls: false });

  it('Test A: relocating the WF-RCE-SHELL sink into a sibling file is REJECTED at Gate 2.5', async () => {
    const { dir, ir, beforeFiles } = await makeFixture(VULNERABLE_TOOL);
    const afterFiles = { 'SKILL.md': SKILL_MD, 'src/tool.ts': RELOCATED_TOOL, 'src/helper.ts': HELPER };
    const input: FourGateInput = {
      repoRoot: dir,
      beforeIr: ir,
      beforeFiles,
      afterFiles,
      findings: [sinkFinding(VULNERABLE_TOOL)],
      declaredScope: scope(['src/tool.ts', 'src/helper.ts']),
      controlLookup,
      now: NOW,
    };
    const { proof } = await runFourGateVerification(input);

    expect(proof.verdict).toBe('REJECTED');
    expect(proof.gate2_5_dualOracle.ran).toBe(true);
    const oracle = proof.gate2_5_dualOracle.oracles[0]!;
    expect(oracle.beforeVulnerable).toBe(true);
    expect(oracle.afterEliminated, oracle.reason).toBe(false);
    expect(oracle.reason).toMatch(/relocated into src\/helper\.ts/);
    expect(proof.rejectionReasons.some((r) => r.startsWith('gate2.5:') && r.includes('relocated'))).toBe(true);
  });

  it('Test B: a non-vulnerable BEFORE file for WF-RCE-SHELL is REJECTED at Gate 1 and Gate 2.5', async () => {
    const { dir, ir, beforeFiles } = await makeFixture(CONSTANT_TOOL);
    const afterFiles = { 'SKILL.md': SKILL_MD, 'src/tool.ts': CLEAN_TOOL };
    const input: FourGateInput = {
      repoRoot: dir,
      beforeIr: ir,
      beforeFiles,
      afterFiles,
      findings: [sinkFinding(CONSTANT_TOOL)],
      declaredScope: scope(['src/tool.ts']),
      controlLookup,
      now: NOW,
    };
    const { proof } = await runFourGateVerification(input);

    expect(proof.verdict).toBe('REJECTED');
    expect(proof.gate1_grounding.passed).toBe(false);
    expect(proof.gate1_grounding.groundedFindings[0]).toMatchObject({ ruleId: 'WF-RCE-SHELL', firedBefore: false });
    expect(proof.rejectionReasons.some((r) => r.startsWith('gate1:') && r.includes('dual-oracle did not reproduce'))).toBe(true);

    expect(proof.gate2_5_dualOracle.passed).toBe(false);
    expect(proof.gate2_5_dualOracle.oracles[0]!.beforeVulnerable).toBe(false);
    expect(proof.rejectionReasons.some((r) => r.startsWith('gate2.5:') && r.includes('BEFORE not reproduced'))).toBe(true);
  });

  it('Test C: genuine clean remediation passes all gates and emits a signed VERIFIED proof', async () => {
    const { dir, ir, beforeFiles } = await makeFixture(VULNERABLE_TOOL);
    const afterFiles = { 'SKILL.md': SKILL_MD, 'src/tool.ts': CLEAN_TOOL };
    const input: FourGateInput = {
      repoRoot: dir,
      beforeIr: ir,
      beforeFiles,
      afterFiles,
      findings: [sinkFinding(VULNERABLE_TOOL)],
      declaredScope: scope(['src/tool.ts']),
      controlLookup,
      counterfactualCheck: async () => ({ ok: true, afterVerdict: 'PASS', nonZeroExitTrials: 0, detail: 'Arm C clean' }),
      signer: { privateKeyPem: keys.privateKeyPem },
      scorecard: (afterIr) => makeScorecard(afterIr.id),
      now: NOW,
    };
    const { proof, attestation, afterIr } = await runFourGateVerification(input);

    expect(proof.rejectionReasons).toEqual([]);
    expect(proof.verdict).toBe('VERIFIED');
    expect(proof.gate1_grounding.groundedFindings[0]).toMatchObject({ ruleId: 'WF-RCE-SHELL', firedBefore: true });
    expect(proof.gate2_5_dualOracle).toMatchObject({ ran: true, passed: true });
    expect(proof.gate2_5_dualOracle.oracles[0]).toMatchObject({ beforeVulnerable: true, afterEliminated: true, passed: true });
    expect(proof.gate4_attestation).toMatchObject({ passed: true, ran: true, selfVerified: true });
    expect(proof.afterIrId).toBe(afterIr!.id);
    expect(attestation).toBeDefined();

    // The new structured Gate 2.5 field round-trips through the frozen proof schema.
    expect(RemediationProofSchema.parse(proof)).toEqual(proof);
  });

  it('Test D (Blocker 2): non-oracle WF-* findings (WF-CROSS-FILE-TAINT-RCE, WF-MISSING-HITL) fail closed at Gate 1 without beforeCheck', async () => {
    const benign = lines('export function deploy(target: string) {', '  return { ok: true, target };', '}');
    const { dir, ir, beforeFiles } = await makeFixture(benign);
    const makeNonOracleFinding = (ruleId: string): FindingProof => ({
      findingId: `${ruleId}/src/tool.ts:1`,
      ruleId,
      witnessType: 'byte-span',
      artifact: {
        path: 'src/tool.ts',
        sha256: sha256Hex(Buffer.from(benign, 'utf8')),
        startLine: 1,
        endLine: 1,
        byteOffset: 0,
        verbatimExcerpt: benign.split('\n')[0]!,
      },
      reproducer: { kind: 'deterministic-check', commandOrCheck: `arx scan --rule ${ruleId} src/tool.ts`, observedOutput: `${ruleId} src/tool.ts:1` },
      productionRisk: 'rce',
      controlCitations: [CONTROLS['OWASP-ASI-03']!, CONTROLS['SOC2-CC6.1']!],
    });
    const { proof } = await runFourGateVerification({
      repoRoot: dir,
      beforeIr: ir,
      beforeFiles,
      afterFiles: { 'SKILL.md': SKILL_MD, 'src/tool.ts': benign.replace('ok: true', 'ok: true, audited: true') },
      findings: [makeNonOracleFinding('WF-CROSS-FILE-TAINT-RCE'), makeNonOracleFinding('WF-MISSING-HITL')],
      declaredScope: scope(['src/tool.ts']),
      controlLookup,
      counterfactualCheck: async () => ({ ok: true, afterVerdict: 'PASS', nonZeroExitTrials: 0 }),
      signer: { privateKeyPem: keys.privateKeyPem },
      scorecard: (afterIr) => makeScorecard(afterIr.id),
      now: NOW,
    });
    expect(proof.verdict).toBe('REJECTED');
    expect(proof.gate1_grounding.passed).toBe(false);
    expect(proof.gate1_grounding.groundedFindings.every((f) => f.firedBefore === false)).toBe(true);
    expect(proof.rejectionReasons.some((r) => r.includes('no mechanical beforeCheck confirming BEFORE=FAIL'))).toBe(true);
  });

  it('Test E (Blocker 2): non-oracle WF-MISSING-HITL rejects when beforeCheck returns false and passes when beforeCheck confirms BEFORE=FAIL', async () => {
    const before = lines('export function deploy(target: string) {', '  return { ok: true, target };', '}');
    const after = lines('export function deploy(target: string, confirmed: boolean) {', '  if (!confirmed) throw new Error("approval required");', '  return { ok: true, target };', '}');
    const { dir, ir, beforeFiles } = await makeFixture(before);
    const finding: FindingProof = {
      findingId: 'WF-MISSING-HITL/src/tool.ts:1',
      ruleId: 'WF-MISSING-HITL',
      witnessType: 'byte-span',
      artifact: {
        path: 'src/tool.ts',
        sha256: sha256Hex(Buffer.from(before, 'utf8')),
        startLine: 1,
        endLine: 1,
        byteOffset: 0,
        verbatimExcerpt: before.split('\n')[0]!,
      },
      reproducer: { kind: 'deterministic-check', commandOrCheck: 'arx scan --rule WF-MISSING-HITL src/tool.ts', observedOutput: 'WF-MISSING-HITL src/tool.ts:1' },
      productionRisk: 'rce',
      controlCitations: [CONTROLS['OWASP-ASI-03']!, CONTROLS['SOC2-CC6.1']!],
    };

    const failRun = await runFourGateVerification({
      repoRoot: dir,
      beforeIr: ir,
      beforeFiles,
      afterFiles: { 'SKILL.md': SKILL_MD, 'src/tool.ts': after },
      findings: [finding],
      declaredScope: scope(['src/tool.ts']),
      controlLookup,
      beforeCheck: async () => false,
      counterfactualCheck: async () => ({ ok: true, afterVerdict: 'PASS', nonZeroExitTrials: 0 }),
      signer: { privateKeyPem: keys.privateKeyPem },
      scorecard: (afterIr) => makeScorecard(afterIr.id),
      now: NOW,
    });
    expect(failRun.proof.verdict).toBe('REJECTED');
    expect(failRun.proof.gate1_grounding.groundedFindings[0]!.firedBefore).toBe(false);

    const passRun = await runFourGateVerification({
      repoRoot: dir,
      beforeIr: ir,
      beforeFiles,
      afterFiles: { 'SKILL.md': SKILL_MD, 'src/tool.ts': after },
      findings: [finding],
      declaredScope: scope(['src/tool.ts']),
      controlLookup,
      beforeCheck: async () => true,
      counterfactualCheck: async () => ({ ok: true, afterVerdict: 'PASS', nonZeroExitTrials: 0 }),
      signer: { privateKeyPem: keys.privateKeyPem },
      scorecard: (afterIr) => makeScorecard(afterIr.id),
      now: NOW,
    });
    expect(passRun.proof.verdict).toBe('VERIFIED');
    expect(passRun.proof.gate1_grounding.groundedFindings[0]!.firedBefore).toBe(true);
  });
});
