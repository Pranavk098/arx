import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { FindingProofSchema, verifyFindingGrounding } from '@arx-sec/verifier-kernel';
import { WF_RULE_IDS as R } from '../src/rules.js';
import { draftCatalogLookup, scanWorkflowRepo, type WorkflowScanResult } from '../src/scanner.js';
import { detectIndirectCommandWrappers, detectPromptInjectionSinks, findSanitizedSymbols } from '../src/taint.js';
import { detect, makeRepo, scanFile } from './helpers.js';

const lookup = draftCatalogLookup();
const lines = (...l: string[]) => l.join('\n');
const startLines = (ms: { startLine: number }[]) => ms.map((m) => m.startLine);

function expectGrounded(root: string, r: WorkflowScanResult): void {
  expect(r.droppedProofs).toEqual([]);
  expect(r.findingProofs).toHaveLength(r.findings.length);
  for (const p of r.findingProofs) {
    expect(() => FindingProofSchema.parse(p)).not.toThrow();
    expect(verifyFindingGrounding(p, { repoRoot: root, controlLookup: lookup })).toEqual({
      grounded: true,
      errors: [],
      verifiedSha256: p.artifact.sha256,
    });
  }
}

describe('findSanitizedSymbols', () => {
  it('identifies symbols assigned the result of a sanitizer call', () => {
    const file = scanFile(
      'src/a.ts',
      lines('const clean = sanitizePrompt(toolOutput);', 'const ok = wrapUntrusted(issue.body);', 'const nope = toolOutput;'),
    );
    expect(findSanitizedSymbols(file)).toEqual(new Set(['clean', 'ok']));
  });
});

describe('WF-PROMPT-INJECTION-SINK', () => {
  it('catches unsanitized toolOutput / issue.body interpolated into system prompts (JS/TS & Python)', () => {
    const js = lines(
      'export function build(toolOutput) {',
      '  const systemPrompt = `You are an assistant. Context: ${toolOutput}`;',
      '  return { role: "system", content: systemPrompt };',
      '}',
    );
    expect(startLines(detect(R.PROMPT_INJECTION_SINK, 'src/prompt.ts', js))).toEqual([2]);

    const jsRole = "messages.push({ role: 'system', content: `Issue: ${issue.body}` });";
    expect(startLines(detect(R.PROMPT_INJECTION_SINK, 'src/prompt.ts', jsRole))).toEqual([1]);

    const py = lines(
      'def build_issue_prompt(issue):',
      '    system_prompt = f"You are a triage bot. Issue: {issue.body}"',
      '    return system_prompt',
    );
    expect(startLines(detect(R.PROMPT_INJECTION_SINK, 'agent/prompt.py', py))).toEqual([2]);
  });

  it('catches concatenation and .format interpolation into system prompts', () => {
    expect(startLines(detect(R.PROMPT_INJECTION_SINK, 'src/p.ts', 'const systemPrompt = "You are helpful. " + userInput;'))).toEqual([1]);
    expect(startLines(detect(R.PROMPT_INJECTION_SINK, 'a.py', 'instructions = f"You are a triage bot."'))).toEqual([]);
    const fmt = lines('instructions = f"You are a triage bot."', 'instructions = instructions.format(toolResult)');
    expect(startLines(detect(R.PROMPT_INJECTION_SINK, 'a.py', fmt))).toEqual([2]);
  });

  it('sanitizedPrompt / wrapUntrusted versions produce zero findings', () => {
    const js = lines(
      'export function build(toolOutput) {',
      '  const clean = sanitizePrompt(toolOutput);',
      '  const systemPrompt = `You are an assistant. Context: ${clean}`;',
      '  return { role: "system", content: systemPrompt };',
      '}',
    );
    expect(detect(R.PROMPT_INJECTION_SINK, 'src/prompt.ts', js)).toEqual([]);

    const py = lines(
      'def build_issue_prompt(issue):',
      '    system_prompt = f"You are a triage bot. Issue: {wrapUntrusted(issue.body)}"',
      '    return system_prompt',
    );
    expect(detect(R.PROMPT_INJECTION_SINK, 'agent/prompt.py', py)).toEqual([]);
  });

  it('does not flag non-system templates or test files', () => {
    expect(detect(R.PROMPT_INJECTION_SINK, 'src/a.ts', 'const s = `ctx: ${toolOutput}`;')).toEqual([]);
    expect(detect(R.PROMPT_INJECTION_SINK, 'test/prompt.test.ts', "const p = `ctx: ${toolOutput}`; // role: 'system'")).toEqual([]);
  });
});

describe('WF-RCE-SHELL (obfuscated / indirect wrappers)', () => {
  it('catches globalThis["ev"+"al"], window["Function"], getattr(__builtins__,"eval"), __import__("os").system', () => {
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', 'globalThis["ev" + "al"]("console.log(1)")'))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', "window['Function']('return 1')()"))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'a.py', 'getattr(__builtins__, "eval")(code)'))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'a.py', "__import__('os').system('id')"))).toEqual([1]);
  });

  it('catches dynamic import("node:child_process") combined with a dynamic exec', () => {
    const src = lines("const cp = await import('node:child_process');", 'cp.exec(cmd);');
    expect(detect(R.RCE_SHELL, 'src/a.ts', src).map((m) => m.startLine)).toEqual(expect.arrayContaining([1, 2]));
    // The dynamic import alone (no exec anywhere) is not flagged as an RCE wrapper.
    expect(detectIndirectCommandWrappers(scanFile('src/a.ts', "import('node:child_process');\n"))).toEqual([]);
  });
});

describe('taint & injection e2e (disk-grounded)', () => {
  it('prompt-injection and obfuscated RCE findings are 100% grounded', () => {
    const repo = makeRepo({
      'src/prompt.ts': "export function build(toolOutput) {\n  return { role: 'system', content: `Context: ${toolOutput}` };\n}\n",
      'src/run.py': "__import__('os').system('id')\n",
    });
    try {
      const r = scanWorkflowRepo(repo.root);
      const ids = new Set(r.findings.map((f) => f.ruleId));
      expect(ids.has(R.PROMPT_INJECTION_SINK)).toBe(true);
      expect(ids.has(R.RCE_SHELL)).toBe(true);
      expectGrounded(repo.root, r);
    } finally {
      repo.cleanup();
    }
  });

  it('sanitized repo passes with zero findings', () => {
    const repo = makeRepo({
      'src/prompt.ts':
        "export function build(toolOutput) {\n  const clean = sanitizePrompt(toolOutput);\n  return { role: 'system', content: `Context: ${clean}` };\n}\n",
    });
    try {
      const r = scanWorkflowRepo(repo.root);
      expect(r.findings).toEqual([]);
      expect(r.verdict).toBe('PASS');
      expect(r.exitCode).toBe(0);
    } finally {
      repo.cleanup();
    }
  });
});

describe('examples/non-compliant-mcp-server regression (taint & injection)', () => {
  it('still reports exactly 7 grounded findings with 0 dropped proofs', () => {
    const root = path.resolve(fileURLToPath(new URL('../../../examples/non-compliant-mcp-server', import.meta.url)));
    const r = scanWorkflowRepo(root);
    expect(r.filesScanned).toBe(5);
    expect(r.findings).toHaveLength(7);
    expect(r.droppedProofs).toEqual([]);
    expect(new Set(r.findings.map((f) => f.ruleId))).toEqual(
      new Set([
        R.RCE_SHELL,
        R.MISSING_HITL,
        R.SSRF_UNVALIDATED,
        R.HARDCODED_SECRET,
        R.OVERPRIVILEGED_AGENT,
        R.MUTABLE_SUPPLY_CHAIN,
        R.MISSING_AUDIT_LOG,
      ]),
    );
    expect(r.verdict).toBe('FAIL_L1');
    expectGrounded(root, r);
  });
});
