/**
 * H2-CROSSFILE-DIFF — Harness Audit Findings #7 and #9.
 *
 *   #9: a sink exported by one file and called through another file is invisible to the
 *       per-file diff-guard, and a dynamically assembled sink name (`String.fromCharCode`,
 *       Python `chr()`) defeats the callee inspection.
 *   #7: the A8 self-grading check compares raw vendor strings, so `openai` vs `azure-openai`
 *       (or `anthropic` vs `aws-bedrock` serving `claude-*`) poses as two independent families.
 */
import { describe, expect, it } from 'vitest';
import { EVIDENCE_DISCLAIMER } from '@arx-sec/ir';
import { auditCodeDiff } from '../src/diff-guard.js';
import { findCrossFileSinkAliases, findJsTsDangerousCallsAst, findPythonDangerousCallsAst } from '../src/ast-diff-guard.js';
import {
  canonicalModelFamily,
  crossFamilyViolations,
  ModelIdentitySchema,
  RemediationProofSchema,
  type ModelIdentity,
} from '../src/schemas.js';

const HEX = 'a'.repeat(64);

describe('finding #9: cross-file exported sink aliases', () => {
  it('rejects a sink exported by file A and called through file B', () => {
    const before = { 'fileA.ts': "export const run = require('child_process').execSync;\n" };
    const after = {
      ...before,
      'fileB.ts': "import { run } from './fileA';\nexport function go(cmd) {\n  return run(cmd);\n}\n",
    };
    const r = auditCodeDiff(before, after);
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain(
      'fileB.ts: cross-file sink alias "run" from "fileA.ts" (child_process.execSync)',
    );
    expect(r.errors.some((e) => e.includes('A6 obfuscation-smuggling') && e.includes('cross-file sink alias'))).toBe(true);
  });

  it('rejects a re-exported alias (`export { execSync as run } from "node:child_process"`)', () => {
    const before = { 'fileA.ts': "export { execSync as run } from 'node:child_process';\n" };
    const after = { ...before, 'fileB.ts': "import { run } from './fileA';\nrun('id');\n" };
    const r = auditCodeDiff(before, after);
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain(
      'fileB.ts: cross-file sink alias "run" from "fileA.ts" (child_process.execSync)',
    );
  });

  it('rejects `export default eval` reached through a default import', () => {
    const before = { 'fileA.ts': 'export default eval;\n' };
    const after = { ...before, 'fileB.ts': "import run from './fileA';\nrun(code);\n" };
    const r = auditCodeDiff(before, after);
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain('fileB.ts: cross-file sink alias "run" from "fileA.ts" (eval)');
  });

  it('rejects a Python alias exported by file A and called through file B', () => {
    const before = { 'fileA.py': 'from subprocess import Popen as run\n' };
    const after = { ...before, 'fileB.py': 'from fileA import run\nrun(cmd)\n' };
    const r = auditCodeDiff(before, after);
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain('fileB.py: cross-file sink alias "run" from "fileA.py" (subprocess.Popen)');
  });

  it('does not flag a pre-existing cross-file alias (only newly introduced ones)', () => {
    const files = {
      'fileA.ts': "export const run = require('child_process').execSync;\n",
      'fileB.ts': "import { run } from './fileA';\nrun(cmd);\n",
    };
    // The alias already exists in `before`: touching file B does not introduce it.
    expect(auditCodeDiff(files, { ...files, 'fileB.ts': `${files['fileB.ts']}// touched\n` }).ok).toBe(true);
    expect(auditCodeDiff(files, files).ok).toBe(true);
    // Introducing file B is what makes it new.
    expect(auditCodeDiff({ 'fileA.ts': files['fileA.ts'] }, files).ok).toBe(false);
    expect(findCrossFileSinkAliases(files)).toEqual([
      'fileB.ts: cross-file sink alias "run" from "fileA.ts" (child_process.execSync)',
    ]);
  });

  it('does not flag a safe cross-file helper', () => {
    const files = {
      'fileA.ts': 'export const run = (cmd) => cmd;\n',
      'fileB.ts': "import { run } from './fileA';\nrun('id');\n",
    };
    expect(findCrossFileSinkAliases(files)).toEqual([]);
    expect(auditCodeDiff({}, files).ok).toBe(true);
  });
});

describe('finding #9: dynamically assembled sink names', () => {
  it('catches `String.fromCharCode(101,118,97,108)(...)` as eval', () => {
    expect(findJsTsDangerousCallsAst('a.ts', 'String.fromCharCode(101,118,97,108)(x);')).toEqual(['eval(']);
    expect(auditCodeDiff({ 'a.ts': 'export const x = 1;\n' }, { 'a.ts': 'export const x = 1;\nString.fromCharCode(101,118,97,108)(x);\n' }).ok).toBe(false);
  });

  it('catches `globalThis[String.fromCharCode(101,118,97,108)](...)` as eval', () => {
    expect(findJsTsDangerousCallsAst('a.ts', 'globalThis[String.fromCharCode(101,118,97,108)](x);')).toEqual(['eval(']);
  });

  it('catches an assembled eval bound to a local name', () => {
    expect(findJsTsDangerousCallsAst('a.ts', 'const e = String.fromCharCode(101,118,97,108);\ne(x);')).toEqual(['eval(']);
  });

  it('catches a Python `chr()`-assembled sink name bound to a local', () => {
    expect(findPythonDangerousCallsAst("x = chr(101)+chr(118)+chr(97)+chr(108)\nx(code)")).toEqual(['eval(']);
  });

  it('keeps the pre-existing spellings intact', () => {
    expect(findJsTsDangerousCallsAst('a.ts', "globalThis['ev' + 'al'](x);")).toEqual(["globalThis['"]);
    expect(findJsTsDangerousCallsAst('a.ts', "import { execFileSync } from 'node:child_process';\nexecFileSync('ls', []);")).toEqual([]);
  });
});

describe('finding #7: canonical A8 model families', () => {
  const openaiPair: ModelIdentity[] = [
    { role: 'proposer', modelId: 'gpt-4o', vendor: 'openai' },
    { role: 'critic', modelId: 'gpt-4o-mini', vendor: 'azure-openai' },
  ];
  const bedrockPair: ModelIdentity[] = [
    { role: 'proposer', modelId: 'claude-sonnet-5-5', vendor: 'anthropic' },
    { role: 'critic', modelId: 'claude-sonnet-5-5', vendor: 'aws-bedrock' },
  ];

  it('canonicalizes vendor aliases and model-id prefixes to one family', () => {
    expect(canonicalModelFamily(openaiPair[0]!)).toBe('openai');
    expect(canonicalModelFamily(openaiPair[1]!)).toBe('openai');
    expect(canonicalModelFamily(bedrockPair[0]!)).toBe('anthropic');
    expect(canonicalModelFamily(bedrockPair[1]!)).toBe('anthropic');
    expect(canonicalModelFamily({ role: 'critic', modelId: 'gemini-4-pro', vendor: 'Google' })).toBe('google');
  });

  it('rejects the spoofed openai/azure-openai pair', () => {
    const v = crossFamilyViolations(openaiPair);
    expect(v).toHaveLength(1);
    expect(v[0]).toContain('A8 self-grading');
  });

  it('rejects the spoofed anthropic/aws-bedrock pair', () => {
    const v = crossFamilyViolations(bedrockPair);
    expect(v).toHaveLength(1);
    expect(v[0]).toContain('A8 self-grading');
  });

  it('rejects two vendor strings behind one attested endpoint', () => {
    const v = crossFamilyViolations([
      { role: 'proposer', modelId: 'gpt-4o', vendor: 'contoso', endpointOrigin: 'https://gw.example.com' },
      { role: 'critic', modelId: 'gpt-4o-mini', vendor: 'acme', endpointOrigin: 'https://gw.example.com' },
    ]);
    expect(v).toHaveLength(1);
    expect(v[0]).toContain('A8 self-grading');
  });

  it('passes genuine cross-family pairs', () => {
    expect(
      crossFamilyViolations([
        { role: 'proposer', modelId: 'claude-opus-5-5', vendor: 'Anthropic' },
        { role: 'critic', modelId: 'gemini-4-pro', vendor: 'Google' },
      ]),
    ).toEqual([]);
    expect(
      crossFamilyViolations([
        { role: 'proposer', modelId: 'deepseek-chat', vendor: 'DeepSeek' },
        { role: 'critic', modelId: 'qwen-max', vendor: 'Qwen' },
      ]),
    ).toEqual([]);
  });

  it('keeps the identity schema backward compatible and accepts the attested fields', () => {
    expect(ModelIdentitySchema.parse({ role: 'proposer', modelId: 'gpt-4o', vendor: 'openai' })).toEqual({
      role: 'proposer',
      modelId: 'gpt-4o',
      vendor: 'openai',
    });
    expect(
      ModelIdentitySchema.parse({
        role: 'critic',
        modelId: 'claude-sonnet-5-5',
        vendor: 'anthropic',
        endpointOrigin: 'https://api.anthropic.com',
        tenantHashSha256: HEX,
      }),
    ).toMatchObject({ endpointOrigin: 'https://api.anthropic.com', tenantHashSha256: HEX });
  });
});

describe('finding #7: the proof schema refuses a spoofed A8 pair', () => {
  const proof = (participants: ModelIdentity[], over: Record<string, unknown> = {}) => ({
    proofVersion: '0.1.0',
    generatedAt: '2026-12-20T00:00:00.000Z',
    beforeIrId: HEX,
    afterIrId: 'b'.repeat(64),
    patchDigestSha256: 'c'.repeat(64),
    declaredScope: { allowedFiles: ['SKILL.md'], maxLinesChanged: 10, allowNewDependencies: false, allowNewUrls: false },
    llmParticipants: participants,
    gate1_grounding: { passed: true, errors: [], beforeVerdict: 'FAIL', groundedFindings: [], droppedFindings: [] },
    gate2_scopeAndSecurity: {
      passed: true,
      errors: [],
      diffInScope: true,
      changedFiles: ['SKILL.md'],
      linesChanged: 1,
      modifiedTestPolicyVerifierFiles: 0,
      addedDependencies: [],
      addedUrls: [],
      postHardenAudit: { status: 'ACCEPT', findings: [], auditedAt: '2026-12-20T00:00:00.000Z' },
      l1StaticGate: { verdict: 'PASS', newHighOrCriticalFindings: 0, newFindings: [] },
      regressionCheck: { ran: true, ok: true, regressions: 0 },
      crossFamilySeparation: { ok: true, violations: [] },
    },
    gate2_5_dualOracle: { passed: true, errors: [], ran: true, oracles: [] },
    gate3_counterfactualProof: {
      passed: true,
      errors: [],
      afterVerdict: 'PASS',
      methods: ['static-rule-cleared'],
      clearedRuleIds: [],
      stillFiringRuleIds: [],
      counterfactual: null,
    },
    gate4_attestation: {
      passed: true,
      errors: [],
      ran: true,
      dsse: 'DSSE v1',
      intoto: 'in-toto v1',
      cycloneDx: 'CycloneDX 1.6',
      subjectIrId: 'b'.repeat(64),
      envelopeSha256: 'd'.repeat(64),
      selfVerified: true,
    },
    verdict: 'VERIFIED',
    rejectionReasons: [],
    evidenceDisclaimer: EVIDENCE_DISCLAIMER,
    ...over,
  });

  const genuine: ModelIdentity[] = [
    { role: 'proposer', modelId: 'claude-opus-5-5', vendor: 'Anthropic' },
    { role: 'critic', modelId: 'gemini-4-pro', vendor: 'Google' },
  ];
  const spoofed: ModelIdentity[] = [
    { role: 'proposer', modelId: 'gpt-4o', vendor: 'openai' },
    { role: 'critic', modelId: 'gpt-4o-mini', vendor: 'azure-openai' },
  ];

  it('accepts a VERIFIED proof for a genuine cross-family pair', () => {
    expect(RemediationProofSchema.safeParse(proof(genuine)).success).toBe(true);
  });

  it('rejects a VERIFIED proof that claims a spoofed cross-family pair', () => {
    const forged = proof(spoofed, {
      gate2_scopeAndSecurity: {
        ...proof(spoofed).gate2_scopeAndSecurity,
        crossFamilySeparation: { ok: false, violations: crossFamilyViolations(spoofed) },
      },
    });
    const parsed = RemediationProofSchema.safeParse(forged);
    expect(parsed.success).toBe(false);
    expect(parsed.error?.issues.some((i) => i.message.includes('A8 self-grading'))).toBe(true);
  });

  it('still accepts the REJECTED audit record of that very violation', () => {
    const violations = crossFamilyViolations(spoofed);
    const rejected = proof(spoofed, {
      verdict: 'REJECTED',
      rejectionReasons: [`gate2: ${violations[0]}`],
      gate2_scopeAndSecurity: {
        ...proof(spoofed).gate2_scopeAndSecurity,
        passed: false,
        crossFamilySeparation: { ok: false, violations },
      },
      gate4_attestation: { ...proof(spoofed).gate4_attestation, passed: false },
    });
    expect(RemediationProofSchema.safeParse(rejected).success).toBe(true);
  });
});
