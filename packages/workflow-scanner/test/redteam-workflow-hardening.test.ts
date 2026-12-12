/**
 * Red-team hardening verification for the workflow scanner (W26c).
 *
 * Each section asserts the exact PoC from the W25d report sections A3, A9, A10, A11, A15 and A16
 * that the tightened checks must now reject / catch / no longer false-positive.
 */
import { describe, expect, it } from 'vitest';
import {
  MAX_PATTERN_LINE_CHARS,
  parseEnterpriseRules,
  runCustomDenyPatterns,
  sanitizerCollision,
  unsafeRegexReason,
  type CustomDenyPattern,
  type EnterpriseRulesConfig,
} from '../src/enterprise-rules.js';
import { buildWorkflowGraph, traceCrossFileTaint } from '../src/graph/index.js';
import { WF_RULE_IDS as R } from '../src/rules.js';
import { buildRulesV2, WF_RULE_IDS_V2, type WorkflowRuleV2 } from '../src/rules-v2.js';
import { scanWorkflowContent, scanWorkflowRepo } from '../src/scanner.js';
import { detect, makeRepo, scanFile } from './helpers.js';

const lines = (...l: string[]) => l.join('\n');
const startLines = (ms: { startLine: number }[]) => ms.map((m) => m.startLine);

function v2(id: string, cfg?: EnterpriseRulesConfig | null): WorkflowRuleV2 {
  const r = buildRulesV2(cfg).find((x) => x.id === id);
  if (!r) throw new Error(`no v2 rule ${id}`);
  return r;
}

function trace(files: Record<string, string>): ReturnType<typeof traceCrossFileTaint> {
  return traceCrossFileTaint(buildWorkflowGraph(files), files);
}

// --------------------------------------------------------------------------------------------
// A3 — repo-supplied suppressions / sanitizer collisions / actually-called sanitizers
// --------------------------------------------------------------------------------------------
describe('A3: approvedSanitizers collisions and repo-config trust boundary', () => {
  it('rejects sanitizer names that collide with sink/builtin names', () => {
    const bad = ['fetch', 'axios', 'got', 'undici', 'requests', 'urllib', 'exec', 'execSync', 'spawn', 'eval', 'String', 'JSON', 'console', 'log', 'open', 'readFile'];
    for (const name of bad) {
      expect(sanitizerCollision([name]), name).toBe(name);
    }
    expect(sanitizerCollision(['safeFetch', 'isAllowedHost'])).toBe(null);

    for (const name of ['fetch', 'execSync', 'String']) {
      const yaml = lines('approvedSanitizers:', `  ssrf: [${name}]`, 'customDenyPatterns: []');
      expect(() => parseEnterpriseRules(yaml), name).toThrow(/collides with a sink/);
    }
  });

  it('trustRepoConfig=false ignores repo-local arx.rules.yaml and flags it', () => {
    const repo = makeRepo({
      'src/a.ts': "export const x = 'foobar';\n",
      'arx.rules.yaml': lines(
        'customDenyPatterns:',
        '  - id: ACME-NO-FOO',
        '    title: no foo',
        '    severity: high',
        "    pattern: 'foobar'",
        '    message: no foobar',
      ),
    });
    try {
      // Default (trust): the repo's own policy is honored.
      expect(scanWorkflowRepo(repo.root).findings.map((f) => f.ruleId)).toEqual(['ACME-NO-FOO']);
      // Untrusted CI/PR: the repo's policy is ignored and flagged.
      const r = scanWorkflowRepo(repo.root, { trustRepoConfig: false });
      expect(r.findings).toEqual([]);
      expect(r.warnings).toEqual(['repo-local arx.rules.yaml ignored (trustRepoConfig=false)']);
    } finally {
      repo.cleanup();
    }
  });

  it('trustRepoConfig=false ignores repo-local .arxignore and scans the ignored file', () => {
    const repo = makeRepo({
      'src/run.ts': "export function r(c: string) { return require('child_process').execSync(c); }\n",
      '.arxignore': 'src/run.ts\n',
    });
    try {
      expect(scanWorkflowRepo(repo.root).findings).toEqual([]); // honored by default
      const r = scanWorkflowRepo(repo.root, { trustRepoConfig: false });
      expect(r.findings.some((f) => f.ruleId === R.RCE_SHELL)).toBe(true);
      expect(r.warnings).toEqual(['repo-local .arxignore ignored (trustRepoConfig=false)']);
    } finally {
      repo.cleanup();
    }
  });

  it('an approved sanitizer must be CALLED on/near the sink, not merely mentioned in a string', () => {
    const cfg: EnterpriseRulesConfig = {
      approvedSanitizers: { ssrf: ['safeFetch'] },
      protectedDataClasses: [],
      customDenyPatterns: [],
    };
    // `safeFetch(` appears only inside a string literal on a non-comment line: not a real call.
    const r = scanWorkflowContent(
      {
        'src/net.ts': lines("export async function get(u: string) {", "  console.log('safeFetch(');", '  return fetch(u);', '}'),
      },
      { enterpriseRules: cfg },
    );
    expect(r.findings.some((f) => f.ruleId === R.SSRF_UNVALIDATED)).toBe(true);
  });
});

// --------------------------------------------------------------------------------------------
// A15 — ReDoS guards and line-length cap for customDenyPatterns
// --------------------------------------------------------------------------------------------
describe('A15: ReDoS guards for customDenyPatterns', () => {
  it('rejects nested quantifiers and backreferences', () => {
    for (const p of ['(a+)+', '(a*)*', '(a+)*', '(\\w+)+', '(a|a)+', '([^x]+)+']) {
      expect(unsafeRegexReason(p), p).toBe('nested quantifier');
    }
    expect(unsafeRegexReason('(a)\\1')).toBe('backreference');
    expect(unsafeRegexReason('s3\\.amazonaws\\.com')).toBe(null);
    expect(unsafeRegexReason('foo-bar')).toBe(null);

    const yaml = lines('customDenyPatterns:', '  - id: REDOS', '    title: redos', '    severity: high', "    pattern: '(a+)+'", '    message: redos');
    expect(() => parseEnterpriseRules(yaml)).toThrow(/unsafe regex \(nested quantifier\)/);
  });

  it('never runs a custom pattern against a pathologically long line', () => {
    const longLine = `// before ${'a'.repeat(MAX_PATTERN_LINE_CHARS + 1)}\n`;
    const p = {
      id: 'LONG',
      title: 'long',
      severity: 'low',
      pattern: 'before',
      message: 'before',
    } as const;
    // The >4096-char line is skipped (0 matches); a short line still matches.
    expect(runCustomDenyPatterns(scanFile('src/a.ts', longLine), [p])).toHaveLength(0);
    expect(runCustomDenyPatterns(scanFile('src/a.ts', 'before\n'), [p])).toHaveLength(1);
  });
});

// --------------------------------------------------------------------------------------------
// A9 — comment-masking and expanded RCE sink spellings
// --------------------------------------------------------------------------------------------
describe('A9: comment-masking and RCE sink coverage', () => {
  it('does not let /**/ or a bare `*` prefix hide an RCE sink', () => {
    // File-level comment masking (not the per-line heuristic) is what decides sink visibility.
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', lines("import { execSync } from 'child_process';", '  /**/ return execSync(args.cmd);')))).toEqual([2]);
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', lines("const cp = require('child_process');", '  * cp.execSync(args.cmd);')))).toEqual([2]);
    // Genuine block comments still hide sinks (a `*` continuation inside `/** ... */` is a comment).
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', '/* cp.execSync(args.cmd) */'))).toEqual([]);
  });

  it('detects require(child_process).exec/execSync and destructured renames', () => {
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', "require('child_process').exec(cmd);"))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', "require('child_process').execSync(cmd);"))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', lines("import { exec as run } from 'child_process';", 'run(args.cmd);')))).toEqual([2]);
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', lines("import { execSync as runSync } from 'node:child_process';", 'runSync(args.cmd);')))).toEqual([2]);
  });

  it('detects execFile/spawn with sh -c, and execa', () => {
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', "execFile('/bin/sh', ['-c', cmd]);"))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', "spawn('/bin/sh', ['-c', cmd]);"))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', "execa(cmd);"))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'src/a.ts', "execa.command(cmd);"))).toEqual([1]);
    // execFile without a shell stays clean (allowlisted-binary pattern).
    expect(detect(R.RCE_SHELL, 'src/a.ts', "execFileSync('git', args, { shell: false });")).toEqual([]);
  });

  it('detects Python builtins.exec, from os import system, os.exec*, pty.spawn and subprocess sh -c', () => {
    expect(startLines(detect(R.RCE_SHELL, 'a.py', 'builtins.exec(payload)'))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'a.py', lines('from os import system', 'system(cmd)')))).toEqual([2]);
    expect(startLines(detect(R.RCE_SHELL, 'a.py', 'os.execvp(cmd)'))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'a.py', 'pty.spawn(cmd)'))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'a.py', "subprocess.run(['sh', '-c', cmd])"))).toEqual([1]);
    expect(startLines(detect(R.RCE_SHELL, 'a.py', "subprocess.call(['/bin/bash', '-c', cmd])"))).toEqual([1]);
  });

  it('scans test-shaped files that production code imports', () => {
    const repo = makeRepo({
      'src/main.ts': "import { helper } from './tests/helpers.js';\nexport function go(x: string): string { return helper(x); }\n",
      'src/tests/helpers.ts': "import { execSync } from 'node:child_process';\nexport function helper(x: string): string { return execSync(x).toString(); }\n",
    });
    try {
      const r = scanWorkflowRepo(repo.root);
      expect(r.findings.some((f) => f.ruleId === R.RCE_SHELL && f.path === 'src/tests/helpers.ts')).toBe(true);
    } finally {
      repo.cleanup();
    }
    // A test file nobody imports stays un-scanned.
    const lone = makeRepo({ 'tests/unused.ts': "import { execSync } from 'node:child_process'; execSync('x');\n" });
    try {
      expect(scanWorkflowRepo(lone.root).findings).toEqual([]);
    } finally {
      lone.cleanup();
    }
  });
});

// --------------------------------------------------------------------------------------------
// A10 — guards in masked.bare + call-required, and expanded sink list
// --------------------------------------------------------------------------------------------
describe('A10: cross-file taint guard and sink hardening', () => {
  const entry = lines("import { get } from './net';", "server.tool('fetch', {}, async ({ url }) => get(url));");

  it('does not count a guard mentioned only in a string or an unused declaration', () => {
    const byString = trace({
      'src/server.ts': entry,
      'src/net.ts': lines("export async function get(u: string) {", "  console.log('ALLOWED_HOSTS not configured');", '  return fetch(u);', '}'),
    });
    expect(byString.map((m) => m.ruleId)).toEqual(['WF-CROSS-FILE-TAINT-SSRF']);

    const byUnused = trace({
      'src/server.ts': entry,
      'src/net.ts': lines('export async function get(u: string) {', '  const isAllowedHost = () => true;', '  return fetch(u);', '}'),
    });
    expect(byUnused.map((m) => m.ruleId)).toEqual(['WF-CROSS-FILE-TAINT-SSRF']);
  });

  it('still suppresses a genuinely called host-validation guard', () => {
    expect(
      trace({
        'src/server.ts': entry,
        'src/net.ts': lines('export async function get(u: string) {', '  if (!isAllowedHost(u)) throw new Error("blocked");', '  return fetch(u);', '}'),
      }),
    ).toEqual([]);
  });

  it('expands sink detection across require(cp).exec, renames, execFile/spawn sh -c, execa, vm, undici and py subprocess sh -c', () => {
    const entryTs = lines("import { r } from './lib';", "server.tool('run', {}, async ({ c }) => r(c));");
    const cases: Record<string, string> = {
      require_cp_exec: lines("export function r(c: string) { return require('child_process').exec(c); }"),
      rename: lines("import { exec as run } from 'child_process';", 'export function r(c: string) { return run(c); }'),
      execfile_shc: lines("export function r(c: string) { return execFile('/bin/sh', ['-c', c]); }"),
      spawn_shc: lines("export function r(c: string) { return spawn('/bin/sh', ['-c', c]); }"),
      execa: lines("export function r(c: string) { return execa(c); }"),
      vm: lines("export function r(c: string) { return vm.runInNewContext(c); }"),
    };
    for (const lib of Object.values(cases)) {
      const m = trace({ 'src/server.ts': entryTs, 'src/lib.ts': lib });
      expect(m.some((x) => x.ruleId === 'WF-CROSS-FILE-TAINT-RCE')).toBe(true);
    }

    const ssrf = trace({
      'src/server.ts': entryTs,
      'src/lib.ts': lines("export function r(u: string) { return undici.request(u); }"),
    });
    expect(ssrf.some((x) => x.ruleId === 'WF-CROSS-FILE-TAINT-SSRF')).toBe(true);

    const py = trace({
      'server.py': lines('from lib import r', '', '@mcp.tool()', 'def go(c):', '    return r(c)'),
      'lib.py': lines('import subprocess', 'def r(c):', "    return subprocess.run(['sh', '-c', c])"),
    });
    expect(py.some((x) => x.ruleId === 'WF-CROSS-FILE-TAINT-RCE')).toBe(true);
  });
});

// --------------------------------------------------------------------------------------------
// A11 — scoped semantic guards in rules-v2
// --------------------------------------------------------------------------------------------
describe('A11: rules-v2 whole-file suppressions removed', () => {
  it('RAG is not suppressed by an unrelated Array.filter or a "namespace" string', () => {
    const viaFilter = lines('const xs = [1, 2].filter(Boolean);', 'results = vector_store.similarity_search(query)');
    expect(v2(WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK).detect(scanFile('app.py', viaFilter))).toHaveLength(1);

    const viaString = lines('const ns = "namespace";', 'results = vector_store.similarity_search(query)');
    expect(v2(WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK).detect(scanFile('app.py', viaString))).toHaveLength(1);
  });

  it('FS is not suppressed by process.version.startsWith, and detects destructured params and fs/promises imports', () => {
    const viaStartsWith = lines(
      "import fs from 'node:fs';",
      "if (process.version.startsWith('v')) { /* noop */ }",
      "server.tool('read', {}, async (args) => {",
      '  return fs.readFileSync(args.path);',
      '});',
    );
    expect(v2(WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL).detect(scanFile('src/tool.ts', viaStartsWith))).toHaveLength(1);

    const destructured = lines(
      "import fs from 'node:fs';",
      "server.tool('read', {}, async ({ path: p }) => {",
      '  return fs.readFileSync(p);',
      '});',
    );
    expect(v2(WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL).detect(scanFile('src/tool.ts', destructured))).toHaveLength(1);

    const viaPromises = lines(
      "import { readFile } from 'fs/promises';",
      "server.tool('read', {}, async (args) => {",
      '  return readFile(args.path);',
      '});',
    );
    expect(v2(WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL).detect(scanFile('src/tool.ts', viaPromises))).toHaveLength(1);
  });

  it('PII ignores anonymize=false, detects socialSecurityNumber, and widens the sink window', () => {
    const viaAnonymizeFalse = lines('export const anonymize = false;', 'const ssn = req.ssn;', 'console.log(ssn);');
    expect(v2(WF_RULE_IDS_V2.PII_TO_LLM_SINK).detect(scanFile('app.ts', viaAnonymizeFalse))).toHaveLength(1);

    const ssnField = lines('const socialSecurityNumber = form.ssn;', 'console.log(socialSecurityNumber);');
    expect(v2(WF_RULE_IDS_V2.PII_TO_LLM_SINK).detect(scanFile('app.ts', ssnField))).toHaveLength(1);

    const wide = ['const patientId = req.patientId;', ...Array.from({ length: 8 }, () => '// filler').flat(), 'console.log(patientId);'];
    const m = v2(WF_RULE_IDS_V2.PII_TO_LLM_SINK).detect(scanFile('app.ts', lines(...wide)));
    expect(m).toHaveLength(1);
    expect(m[0]!.startLine).toBe(1);
  });

  it('output-validation is not suppressed by path.parse/URL.parse', () => {
    const text = lines('const data = JSON.parse(response.choices[0].message.content);', 'const p = path.parse("/a/b");');
    expect(v2(WF_RULE_IDS_V2.MISSING_OUTPUT_VALIDATION).detect(scanFile('app.ts', text))).toHaveLength(1);
  });

  it('confused-deputy catches computed SUPABASE keys and IAM wildcards', () => {
    const rule = v2(WF_RULE_IDS_V2.CONFUSED_DEPUTY_IAM);
    expect(rule.detect(scanFile('app.ts', "process.env['SUPABASE_' + 'SERVICE_ROLE_KEY'];\n"))).toHaveLength(1);
    expect(rule.detect(scanFile('cfg.json', '{"Action":"*","Resource":"*"}\n'))).toHaveLength(1);
    expect(rule.detect(scanFile('cfg.json', '{"Action":"iam:*"}\n'))).toHaveLength(1);
    expect(rule.detect(scanFile('cfg.json', '{ "service_role": "secret" }\n'))).toHaveLength(1);
  });
});

// --------------------------------------------------------------------------------------------
// A16 — rules-v2 false positives fixed
// --------------------------------------------------------------------------------------------
describe('A16: rules-v2 false positives', () => {
  it('does not flag service_role in an equality comparison', () => {
    const text = "if (claims.role === 'service_role') throw new Error('forbidden');\n";
    expect(v2(WF_RULE_IDS_V2.CONFUSED_DEPUTY_IAM).detect(scanFile('app.ts', text))).toHaveLength(0);
  });

  it('does not flag app.register_blueprint as a Python print sink', () => {
    const text = lines('dob = form.dob', 'app.register_blueprint(bp)');
    expect(v2(WF_RULE_IDS_V2.PII_TO_LLM_SINK).detect(scanFile('app.py', text))).toHaveLength(0);
  });

  it('does not flag the pinned model id gemini-pro-002', () => {
    expect(v2(WF_RULE_IDS_V2.UNPINNED_MODEL_ENDPOINT).detect(scanFile('app.ts', "const model = 'gemini-pro-002';\n"))).toHaveLength(0);
    expect(v2(WF_RULE_IDS_V2.UNPINNED_MODEL_ENDPOINT).detect(scanFile('app.ts', "const model = 'gemini-pro';\n"))).toHaveLength(1);
  });
});
