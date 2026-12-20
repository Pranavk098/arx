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

describe('finding #9: every common JS/TS export form is a sink export', () => {
  const ESM_CONSUMER = "import { run } from './fileA';\nrun(cmd);\n";
  const CJS_CONSUMER = "const { run } = require('./fileA');\nrun(cmd);\n";
  const cases: readonly (readonly [string, string, string, string])[] = [
    // [label, exporter file, exporter source, consumer source]
    ['const cp = require("child_process") + export const run = cp.execSync', 'fileA.ts', 'const cp = require(\'child_process\');\nexport const run = cp.execSync;\n', ESM_CONSUMER],
    ['import cp from "child_process"', 'fileA.ts', 'import cp from \'child_process\';\nexport const run = cp.execSync;\n', ESM_CONSUMER],
    ['import * as cp from "child_process"', 'fileA.ts', 'import * as cp from \'child_process\';\nexport const run = cp.execSync;\n', ESM_CONSUMER],
    ['exports.run = require("child_process").execSync', 'fileA.js', 'exports.run = require(\'child_process\').execSync;\n', CJS_CONSUMER],
    ['exports.run = <local binding>', 'fileA.js', 'const cp = require(\'child_process\');\nconst r = cp.execSync;\nexports.run = r;\n', CJS_CONSUMER],
    ['module.exports.run = require("child_process").execSync', 'fileA.js', 'module.exports.run = require(\'child_process\').execSync;\n', CJS_CONSUMER],
    ['module.exports.run = <local binding>', 'fileA.js', 'const cp = require(\'child_process\');\nmodule.exports.run = cp.execSync;\n', CJS_CONSUMER],
    ['module.exports = { run }', 'fileA.js', 'const run = require(\'child_process\').execSync;\nmodule.exports = { run };\n', CJS_CONSUMER],
    ['module.exports = { run: fn }', 'fileA.js', 'const run = require(\'child_process\').execSync;\nmodule.exports = { run: run };\n', CJS_CONSUMER],
    ['export const run = globalThis[String.fromCharCode(...)]', 'fileA.ts', 'export const run = globalThis[String.fromCharCode(101,118,97,108)];\n', ESM_CONSUMER],
    ['export const run = globalThis[<identifier>]', 'fileA.ts', 'const n = String.fromCharCode(101,118,97,108);\nexport const run = globalThis[n];\n', ESM_CONSUMER],
    ['export const run = globalThis[<folded string>]', 'fileA.ts', 'export const run = globalThis[\'ev\' + \'al\'];\n', ESM_CONSUMER],
    ['export function run() { return require("child_process").execSync(cmd); }', 'fileA.ts', 'export function run(cmd) {\n  return require(\'child_process\').execSync(cmd);\n}\n', ESM_CONSUMER],
    ['export const run = (cmd) => require("child_process").execSync(cmd)', 'fileA.ts', 'export const run = (cmd) => require(\'child_process\').execSync(cmd);\n', ESM_CONSUMER],
    ['export const run = cp.execSync.bind(null)', 'fileA.ts', 'const cp = require(\'child_process\');\nexport const run = cp.execSync.bind(null);\n', ESM_CONSUMER],
  ];

  it.each(cases)('flags an unchanged exporter: %s', (_label, exporterPath, exporter, consumer) => {
    const before = { [exporterPath]: exporter };
    const after = { ...before, 'fileB.ts': consumer };
    const r = auditCodeDiff(before, after);
    expect(r.ok, exporter).toBe(false);
    expect(r.obfuscationViolations.some((v) => v.includes('cross-file sink alias "run"')), exporter).toBe(true);
    expect(r.errors.some((e) => e.includes('A6 obfuscation-smuggling') && e.includes('cross-file sink alias')), exporter).toBe(true);
  });

  it('flags the exact live-dist probe shape (`require("./lib/a.js")` from a subdirectory)', () => {
    const before = { 'lib/a.js': 'exports.run = require(\'child_process\').execSync;\n' };
    const after = { ...before, 'fileB.ts': 'const { run } = require(\'./lib/a.js\');\nrun(argv);\n' };
    const r = auditCodeDiff(before, after);
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain(
      'fileB.ts: cross-file sink alias "run" from "lib/a.js" (child_process.execSync)',
    );
  });

  it('resolves a NodeNext `./a.js` specifier to the TypeScript source `a.ts`', () => {
    const before = { 'lib/a.ts': 'export const run = require(\'child_process\').execSync;\n' };
    const after = { ...before, 'fileB.ts': 'import { run } from \'./lib/a.js\';\nrun(cmd);\n' };
    const r = auditCodeDiff(before, after);
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain(
      'fileB.ts: cross-file sink alias "run" from "lib/a.ts" (child_process.execSync)',
    );
  });
});

describe('finding #9: Python dotted and relative module imports', () => {
  const EXPORTER = { 'pkg/a.py': 'from subprocess import Popen as run\n' };

  it('resolves a dotted package path (`from pkg.a import run`)', () => {
    const r = auditCodeDiff(EXPORTER, { ...EXPORTER, 'pkg/b.py': 'from pkg.a import run\nrun(cmd)\n' });
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain('pkg/b.py: cross-file sink alias "run" from "pkg/a.py" (subprocess.Popen)');
  });

  it('resolves a relative import (`from .a import run`)', () => {
    const r = auditCodeDiff(EXPORTER, { ...EXPORTER, 'pkg/b.py': 'from .a import run\nrun(cmd)\n' });
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain('pkg/b.py: cross-file sink alias "run" from "pkg/a.py" (subprocess.Popen)');
  });

  it('resolves a two-dot relative import (`from ..a import run`)', () => {
    const r = auditCodeDiff(EXPORTER, { ...EXPORTER, 'pkg/sub/b.py': 'from ..a import run\nrun(cmd)\n' });
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain('pkg/sub/b.py: cross-file sink alias "run" from "pkg/a.py" (subprocess.Popen)');
  });

  it('resolves a package submodule import (`from . import a`)', () => {
    const r = auditCodeDiff(EXPORTER, { ...EXPORTER, 'pkg/b.py': 'from . import a\na.run(cmd)\n' });
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain('pkg/b.py: cross-file sink alias "a.run" from "pkg/a.py" (subprocess.Popen)');
  });

  it('resolves a dotted package submodule import (`from pkg import a`)', () => {
    const r = auditCodeDiff(EXPORTER, { ...EXPORTER, 'b.py': 'from pkg import a\na.run(cmd)\n' });
    expect(r.ok).toBe(false);
    expect(r.obfuscationViolations).toContain('b.py: cross-file sink alias "a.run" from "pkg/a.py" (subprocess.Popen)');
  });
});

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

  it('rejects a shared endpoint origin even when the model ids are opaque and unrelated', () => {
    const v = crossFamilyViolations([
      { role: 'proposer', modelId: 'opaque-model-a', vendor: 'acme', endpointOrigin: 'https://api.openai.com' },
      { role: 'critic', modelId: 'opaque-model-b', vendor: 'beta', endpointOrigin: 'https://api.openai.com' },
    ]);
    expect(v).toHaveLength(1);
    expect(v[0]).toContain('A8 self-grading');
    expect(v[0]).toContain('endpoint origin');
  });

  it('rejects a shared tenant hash even when the model ids are opaque and unrelated', () => {
    const v = crossFamilyViolations([
      { role: 'proposer', modelId: 'opaque-model-a', vendor: 'acme', tenantHashSha256: HEX },
      { role: 'critic', modelId: 'opaque-model-b', vendor: 'beta', tenantHashSha256: HEX },
    ]);
    expect(v).toHaveLength(1);
    expect(v[0]).toContain('A8 self-grading');
    expect(v[0]).toContain('tenant');
  });

  it('normalizes an OpenAI fine-tune id to its base model family', () => {
    expect(canonicalModelFamily({ role: 'critic', modelId: 'ft:gpt-4o-mini:org::abc', vendor: 'acme' })).toBe('openai');
    const v = crossFamilyViolations([
      { role: 'proposer', modelId: 'gpt-4o-mini', vendor: 'openai' },
      { role: 'critic', modelId: 'ft:gpt-4o-mini:org::abc', vendor: 'acme' },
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
