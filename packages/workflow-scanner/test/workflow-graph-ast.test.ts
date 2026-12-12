/**
 * WorkflowGraphIR v2 (W27b / #11 / B4): real TS Compiler API + Python AST extraction and
 * argument-level def-use taint. Each case is one of the W25d B4 gaps.
 */
import { describe, expect, it } from 'vitest';
import { analyzePyFile, parsePython } from '../src/graph/py-ast.js';
import { analyzeTsFile } from '../src/graph/ts-ast.js';
import { buildWorkflowGraph, traceCrossFileTaint, type WorkflowGraphIR } from '../src/graph/index.js';

const lines = (...l: string[]) => l.join('\n');
const trace = (files: Record<string, string>, opts?: Parameters<typeof buildWorkflowGraph>[1]) =>
  traceCrossFileTaint(buildWorkflowGraph(files, opts), files);
const chains = (files: Record<string, string>, opts?: Parameters<typeof buildWorkflowGraph>[1]) =>
  trace(files, opts).map((m) => `${m.ruleId}: ${m.callChain.join(' -> ')}`);
const node = (g: WorkflowGraphIR, id: string) => {
  const n = g.nodes.find((x) => x.id === id);
  if (!n) throw new Error(`missing node ${id}; have ${g.nodes.map((x) => x.id).join(', ')}`);
  return n;
};

const toolEntry = (imp: string, body: string) =>
  lines(imp, "server.tool('run', {}, async ({ cmd, url }) => {", `  ${body}`, '});');

describe('B4: receiver-type resolution (TS)', () => {
  const shell = lines(
    "import { execSync } from 'node:child_process';",
    'export class Shell {',
    '  run(cmd: string) {',
    '    return execSync(cmd).toString();',
    '  }',
    '  static exec(cmd: string) {',
    '    return execSync(cmd);',
    '  }',
    '}',
    'export const helper = {',
    '  run(cmd: string) {',
    '    return execSync(cmd);',
    '  },',
    '};',
  );

  it('extracts class methods and object-literal methods as nodes', () => {
    const g = buildWorkflowGraph({ 'lib/shell.ts': shell });
    expect(node(g, 'lib/shell.ts::Shell.run')).toMatchObject({ startLine: 3, endLine: 5, exported: true, sinks: [{ kind: 'shell-rce', line: 4 }] });
    expect(node(g, 'lib/shell.ts::Shell.exec').sinks.map((s) => s.line)).toEqual([7]);
    expect(node(g, 'lib/shell.ts::helper.run').sinks.map((s) => s.line)).toEqual([12]);
  });

  it('instance method via `const s = new Shell(); s.run(x)`', () => {
    const files = {
      'src/server.ts': toolEntry("import { Shell } from '../lib/shell.js';", 'const s = new Shell(); return s.run(cmd);'),
      'lib/shell.ts': shell,
    };
    const [m, ...rest] = trace(files);
    expect(rest).toEqual([]);
    expect(m).toMatchObject({
      ruleId: 'WF-CROSS-FILE-TAINT-RCE',
      entryLine: 3,
      entryByteOffset: files['src/server.ts'].indexOf('s.run(cmd)'),
      sinkFile: 'lib/shell.ts',
      sinkLine: 4,
      callChain: ['src/server.ts::run', 'lib/shell.ts::Shell.run'],
    });
  });

  it('instance method via `new Shell().run(x)`', () => {
    const files = { 'src/server.ts': toolEntry("import { Shell } from '../lib/shell.js';", 'return new Shell().run(cmd);'), 'lib/shell.ts': shell };
    expect(chains(files)).toEqual(['WF-CROSS-FILE-TAINT-RCE: src/server.ts::run -> lib/shell.ts::Shell.run']);
  });

  it('static method `H.run(x)` through an aliased import', () => {
    const files = { 'src/server.ts': toolEntry("import { Shell as H } from '../lib/shell.js';", 'return H.exec(cmd);'), 'lib/shell.ts': shell };
    expect(chains(files)).toEqual(['WF-CROSS-FILE-TAINT-RCE: src/server.ts::run -> lib/shell.ts::Shell.exec']);
  });

  it('object-literal method `helper.run(x)`', () => {
    const files = { 'src/server.ts': toolEntry("import { helper } from '../lib/shell.js';", 'return helper.run(cmd);'), 'lib/shell.ts': shell };
    expect(chains(files)).toEqual(['WF-CROSS-FILE-TAINT-RCE: src/server.ts::run -> lib/shell.ts::helper.run']);
  });

  it('`new NetHelper().fetchPage(userUrl)` and `this.` dispatch inside the class', () => {
    const files = {
      'src/server.ts': toolEntry("import { NetHelper } from './net';", 'return new NetHelper().fetchPage(url);'),
      'src/net.ts': lines(
        'export class NetHelper {',
        '  fetchPage(u: string) {',
        '    return this.get(u);',
        '  }',
        '  private get(u: string) {',
        '    return fetch(u);',
        '  }',
        '}',
      ),
    };
    expect(chains(files)).toEqual(['WF-CROSS-FILE-TAINT-SSRF: src/server.ts::run -> src/net.ts::NetHelper.fetchPage -> src/net.ts::NetHelper.get']);
  });
});

describe('B4: dynamic imports and tsconfig path aliases', () => {
  const exec = lines("import { execSync } from 'node:child_process';", 'export function run(c: string) {', '  return execSync(c);', '}');

  it("dynamic `await import('./exec.js')` (namespace and destructured)", () => {
    const ns = { 'src/server.ts': toolEntry('', "const m = await import('./exec.js'); return m.run(cmd);"), 'src/exec.ts': exec };
    const g = buildWorkflowGraph(ns);
    expect(g.imports).toContainEqual({ fromFile: 'src/server.ts', toFile: 'src/exec.ts', importedSymbol: '*', localAlias: 'm', line: 3 });
    expect(chains(ns)).toEqual(['WF-CROSS-FILE-TAINT-RCE: src/server.ts::run -> src/exec.ts::run']);

    const named = { 'src/server.ts': toolEntry('', "const { run: go } = await import('./exec.js'); return go(cmd);"), 'src/exec.ts': exec };
    expect(chains(named)).toEqual(['WF-CROSS-FILE-TAINT-RCE: src/server.ts::run -> src/exec.ts::run']);

    const inline = { 'src/server.ts': toolEntry('', "return (await import('./exec.js')).run(cmd);"), 'src/exec.ts': exec };
    expect(chains(inline)).toEqual(['WF-CROSS-FILE-TAINT-RCE: src/server.ts::run -> src/exec.ts::run']);
  });

  it('tsconfig.json `@/*` paths (with comments) and baseUrl resolve imports', () => {
    const files = {
      'tsconfig.json': lines('{', '  // aliases', '  "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["src/*"] }, },', '}'),
      'src/server.ts': toolEntry("import { getPage } from '@/lib/net';", 'return getPage(url);'),
      'src/lib/net.ts': lines('export async function getPage(u: string) {', '  return fetch(u);', '}'),
    };
    const g = buildWorkflowGraph(files);
    expect(g.fileCount).toBe(2);
    expect(g.imports).toEqual([{ fromFile: 'src/server.ts', toFile: 'src/lib/net.ts', importedSymbol: 'getPage', localAlias: 'getPage', line: 1 }]);
    expect(chains(files)).toEqual(['WF-CROSS-FILE-TAINT-SSRF: src/server.ts::run -> src/lib/net.ts::getPage']);
    // Without the tsconfig the alias is an unresolved package import.
    const { 'tsconfig.json': _cfg, ...noCfg } = files;
    expect(trace(noCfg)).toEqual([]);
  });
});

describe('B4: registrations and renamed child_process imports', () => {
  it('TS `registerTool(handler)` makes the handler an entrypoint', () => {
    const files = {
      'src/tools.ts': lines(
        "import { runIt } from './lib';",
        'async function handler(input: { cmd: string }) {',
        '  return runIt(input.cmd);',
        '}',
        'registerTool(handler);',
      ),
      'src/lib.ts': lines("import { exec } from 'child_process';", 'export function runIt(c: string) {', '  exec(c);', '}'),
    };
    const g = buildWorkflowGraph(files);
    expect(node(g, 'src/tools.ts::handler').kind).toBe('tool-handler');
    expect(chains(files)).toEqual(['WF-CROSS-FILE-TAINT-RCE: src/tools.ts::handler -> src/lib.ts::runIt']);
  });

  it('namespace / renamed / destructured child_process imports are sinks', () => {
    const entry = toolEntry("import { r } from './lib';", 'return r(cmd);');
    const libs = [
      lines("import * as proc from 'node:child_process';", 'export function r(c: string) { return proc.execSync(c); }'),
      lines("import cp from 'child_process';", 'export function r(c: string) { return cp.exec(c); }'),
      lines("const { execSync: sh } = require('child_process');", 'export function r(c: string) { return sh(c); }'),
      lines("const proc = require('node:child_process');", "export function r(c: string) { return proc.spawn('bash', ['-c', c]); }"),
    ];
    for (const lib of libs) {
      expect(chains({ 'src/server.ts': entry, 'src/lib.ts': lib }), lib).toEqual(['WF-CROSS-FILE-TAINT-RCE: src/server.ts::run -> src/lib.ts::r']);
    }
    // spawn without a shell stays clean.
    const safe = lines("import * as proc from 'child_process';", "export function r(c: string) { return proc.spawn('git', [c]); }");
    expect(trace({ 'src/server.ts': entry, 'src/lib.ts': safe })).toEqual([]);
  });
});

describe('B4: def-use precision', () => {
  const net = lines('export async function fetchPage(u: string) {', '  return fetch(u);', '}');

  it('constant argument to a helper -> no false positive; tainted argument -> detected', () => {
    const constant = {
      'src/server.ts': toolEntry("import { fetchPage } from './net';", "const CONSTANT_URL = 'https://api.example.com/x';\n  return fetchPage(CONSTANT_URL);"),
      'src/net.ts': net,
    };
    expect(trace(constant)).toEqual([]);

    const exportedEntry = {
      'src/entry.ts': lines(
        "import { fetchPage } from './net';",
        "const CONSTANT_URL = 'https://api.example.com/x';",
        'export async function entry(userUrl: string) {',
        '  console.log(userUrl);',
        '  return fetchPage(CONSTANT_URL);',
        '}',
      ),
      'src/net.ts': net,
    };
    expect(trace(exportedEntry)).toEqual([]);

    const tainted = { ...exportedEntry, 'src/entry.ts': exportedEntry['src/entry.ts'].replace('fetchPage(CONSTANT_URL)', 'fetchPage(`${userUrl}/x`)') };
    expect(chains(tainted)).toEqual(['WF-CROSS-FILE-TAINT-SSRF: src/entry.ts::entry -> src/net.ts::fetchPage']);
  });

  it('tracks the exact parameter position across hops', () => {
    const files = {
      'src/server.ts': toolEntry("import { two } from './mid';", "return two('ls', cmd);"),
      'src/mid.ts': lines("import { run } from './sh';", 'export function two(safe: string, bad: string) {', '  const parts = { c: bad };', '  run(safe);', '  return run(parts.c);', '}'),
      'src/sh.ts': lines("import { execSync } from 'child_process';", 'export function run(x: string) { return execSync(x); }'),
    };
    const [m, ...rest] = trace(files);
    expect(rest).toEqual([]);
    expect(m?.callChain).toEqual(['src/server.ts::run', 'src/mid.ts::two', 'src/sh.ts::run']);

    const swapped = { ...files, 'src/server.ts': toolEntry("import { two } from './mid';", "return two(cmd, 'ls');") };
    // `safe` (now tainted) still reaches run(safe) on line 4: detected through that call site.
    expect(trace(swapped).map((x) => x.callChain.length)).toEqual([3]);
    // `two` is itself an exported entry, so only chains starting at the tool handler matter here.
    const fromTool = (f: Record<string, string>) => trace(f).filter((x) => x.callChain[0] === 'src/server.ts::run');
    const neither = { ...files, 'src/mid.ts': files['src/mid.ts'].replace('run(parts.c)', "run('pwd')") };
    expect(fromTool(neither)).toEqual([]);
    expect(fromTool(files)).toHaveLength(1);
  });

  it('a guard on an unrelated variable does NOT sanitize the sink', () => {
    const files = {
      'src/server.ts': toolEntry("import { fetchPage } from './net';", 'return fetchPage(url, cmd);'),
      'src/net.ts': lines(
        'export async function fetchPage(u: string, other: string) {',
        '  if (!isAllowedHost(other)) throw new Error("blocked");',
        "  const unused = validateUrl('https://example.com');",
        '  return fetch(u);',
        '}',
      ),
    };
    expect(chains(files)).toEqual(['WF-CROSS-FILE-TAINT-SSRF: src/server.ts::run -> src/net.ts::fetchPage']);
  });

  it('a guard that does not dominate the sink does NOT sanitize it', () => {
    const files = {
      'src/server.ts': toolEntry("import { fetchPage } from './net';", 'return fetchPage(url);'),
      'src/net.ts': lines('export async function fetchPage(u: string) {', '  if (!isAllowedHost(u)) console.warn("odd host");', '  return fetch(u);', '}'),
    };
    expect(trace(files)).toHaveLength(1);
  });

  it('a sanitizer return value flowing to the sink is CLEAN; the raw value is not', () => {
    const clean = {
      'src/server.ts': toolEntry("import { fetchPage } from './net';", 'return fetchPage(url);'),
      'src/net.ts': lines('export async function fetchPage(u: string) {', '  const safe = validateUrl(u);', '  return fetch(safe);', '}'),
    };
    expect(trace(clean)).toEqual([]);
    const raw = { ...clean, 'src/net.ts': clean['src/net.ts'].replace('fetch(safe)', 'fetch(u)') };
    expect(trace(raw)).toHaveLength(1);
  });

  it('an SSRF guard does not clear shell-RCE taint on the same value', () => {
    const files = {
      'src/server.ts': toolEntry("import { both } from './lib';", 'return both(cmd);'),
      'src/lib.ts': lines(
        "import { execSync } from 'child_process';",
        'export async function both(x: string) {',
        '  if (!isAllowedHost(x)) throw new Error("no");',
        '  await fetch(x);',
        '  return execSync(x);',
        '}',
      ),
    };
    expect(trace(files).map((m) => m.ruleId)).toEqual(['WF-CROSS-FILE-TAINT-RCE']);
  });
});

describe('B4: Python AST', () => {
  it('parses decorators, classes, methods, async defs, f-strings and recovers from bad syntax', () => {
    const src = lines(
      'import subprocess as sp',
      'from .util import (a as b,',
      '    c)',
      '',
      '@mcp.tool()',
      'async def go(cmd: str, *rest, **kw) -> str:',
      '    """doc"""',
      '    x = f"echo {cmd!r:>10} {{literal}}"',
      '    return sp.run(["sh", "-c", x])',
      '',
      'class Runner(Base):',
      '    @staticmethod',
      '    def s(c): return c',
      '    def exec_cmd(self, c):',
      '        match c:',
      '            case _:',
      '                pass',
      '        return os.system(c)',
      'def broken(x):',
      '    y = = 1',
      '    return y',
      'def after(z): return z',
    );
    const mod = parsePython(src);
    expect(mod.filter((s) => s.t === 'def' || s.t === 'class').map((s) => (s as { name: string }).name)).toEqual(['go', 'Runner', 'broken', 'after']);
    const facts = analyzePyFile(src);
    expect(facts.units.map((u) => [u.name, u.params, u.startLine, u.endLine])).toEqual([
      ['go', ['cmd', 'rest', 'kw'], 5, 9],
      ['Runner.s', ['c'], 12, 13],
      ['Runner.exec_cmd', ['c'], 14, 18],
      ['broken', ['x'], 19, 21],
      ['after', ['z'], 22, 22],
    ]);
    const run = facts.units[0]?.calls.find((c) => c.calleeText === 'sp.run');
    expect(run?.moduleCall).toEqual({ module: 'subprocess', member: 'run' });
    expect(run?.args[0]?.flow).toEqual({ rce: 1, ssrf: 1 });
  });

  it('`add_tool(fn)` -> `Runner().exec_cmd(x)` -> `subprocess.run(["sh", "-c", x])`', () => {
    const files = {
      'server.py': lines(
        'from mcp.server.fastmcp import FastMCP',
        'from lib.runner import Runner',
        '',
        'mcp = FastMCP("x")',
        '',
        'def handler(cmd: str) -> str:',
        '    return Runner().exec_cmd(cmd)',
        '',
        'mcp.add_tool(handler)',
      ),
      'lib/runner.py': lines(
        'import subprocess',
        '',
        'class Runner:',
        '    def exec_cmd(self, x):',
        '        return subprocess.run(["sh", "-c", x], capture_output=True)',
      ),
    };
    const g = buildWorkflowGraph(files);
    expect(node(g, 'server.py::handler').kind).toBe('tool-handler');
    expect(trace(files)).toEqual([
      expect.objectContaining({
        ruleId: 'WF-CROSS-FILE-TAINT-RCE',
        entryFile: 'server.py',
        entryLine: 7,
        entryByteOffset: files['server.py'].indexOf('Runner().exec_cmd(cmd)'),
        sinkFile: 'lib/runner.py',
        sinkLine: 5,
        callChain: ['server.py::handler', 'lib/runner.py::Runner.exec_cmd'],
      }),
    ]);
  });

  it('receiver tracking: `h = Helper(); h.run(cmd)` and static `Helper.run(cmd)`', () => {
    const helper = lines(
      'import os',
      'class Helper:',
      '    def run(self, cmd):',
      '        os.system(cmd)',
      '    @staticmethod',
      '    def srun(cmd):',
      '        os.system(cmd)',
    );
    const inst = {
      'app.py': lines('from helpers import Helper', '@tool', 'def go(cmd):', '    h = Helper()', '    h.run(cmd)'),
      'helpers.py': helper,
    };
    expect(chains(inst)).toEqual(['WF-CROSS-FILE-TAINT-RCE: app.py::go -> helpers.py::Helper.run']);
    const stat = { 'app.py': lines('import helpers', '@tool', 'def go(cmd):', '    helpers.Helper.srun(cmd)'), 'helpers.py': helper };
    expect(chains(stat)).toEqual(['WF-CROSS-FILE-TAINT-RCE: app.py::go -> helpers.py::Helper.srun']);
  });

  it("`importlib.import_module('runner')` resolves the module", () => {
    const files = {
      'app.py': lines('import importlib', '', '@mcp.tool()', 'def go(cmd):', "    runner = importlib.import_module('runner')", '    return runner.run_it(cmd)'),
      'runner.py': lines('import subprocess', 'def run_it(c):', '    return subprocess.check_output(c, shell=True)'),
    };
    const g = buildWorkflowGraph(files);
    expect(g.imports).toContainEqual({ fromFile: 'app.py', toFile: 'runner.py', importedSymbol: '*', localAlias: 'runner', line: 5 });
    expect(chains(files)).toEqual(['WF-CROSS-FILE-TAINT-RCE: app.py::go -> runner.py::run_it']);
  });

  it('renamed module imports and session objects are sinks (subprocess as sp, aiohttp, requests.Session)', () => {
    const entry = lines('from lib import r', '@tool', 'def go(x):', '    return r(x)');
    const libs = [
      lines('import subprocess as sp', 'def r(c):', '    return sp.Popen(c, shell=True)'),
      lines('from os import system as sysrun', 'def r(c):', '    return sysrun(c)'),
      lines('import builtins', 'def r(c):', '    return builtins.exec(c)'),
    ];
    for (const lib of libs) expect(chains({ 'app.py': entry, 'lib.py': lib }), lib).toEqual(['WF-CROSS-FILE-TAINT-RCE: app.py::go -> lib.py::r']);
    const ssrf = [
      lines('import aiohttp', 'async def r(u):', '    async with aiohttp.ClientSession() as s:', '        return await s.get(u)'),
      lines('import requests', 'def r(u):', '    s = requests.Session()', '    return s.get(u)'),
      lines('import urllib.request', 'def r(u):', '    return urllib.request.urlopen(u)'),
    ];
    for (const lib of ssrf) expect(chains({ 'app.py': entry, 'lib.py': lib }), lib).toEqual(['WF-CROSS-FILE-TAINT-SSRF: app.py::go -> lib.py::r']);
  });

  it('Python def-use: constant arg -> clean, unrelated guard -> detected, sanitizer return -> clean', () => {
    const net = (body: string) => lines('import requests', 'def fetch_doc(url, other=None):', body, '    return requests.get(url)');
    const entry = (call: string) => lines('from net import fetch_doc', '@mcp.tool()', 'def get_doc(url: str, other: str):', `    return ${call}`);
    expect(trace({ 'server.py': entry("fetch_doc('https://example.com')"), 'net.py': net('    pass') })).toEqual([]);
    expect(trace({ 'server.py': entry('fetch_doc(url)'), 'net.py': net('    pass') })).toHaveLength(1);
    expect(
      trace({ 'server.py': entry('fetch_doc(url, other)'), 'net.py': net('    if not is_allowed_host(other):\n        raise ValueError()') }),
    ).toHaveLength(1);
    expect(trace({ 'server.py': entry('fetch_doc(url)'), 'net.py': net('    if not is_allowed_host(url):\n        raise ValueError()') })).toEqual([]);
    const sanitized = lines('import requests', 'def fetch_doc(url):', '    clean = validate_url(url)', '    return requests.get(clean)');
    expect(trace({ 'server.py': entry('fetch_doc(url)'), 'net.py': sanitized })).toEqual([]);
    // keyword argument mapping: url=... reaches the `url` parameter.
    expect(trace({ 'server.py': entry("fetch_doc(other='x', url=url)"), 'net.py': net('    pass') })).toHaveLength(1);
    expect(trace({ 'server.py': entry("fetch_doc(other=url, url='https://example.com')"), 'net.py': net('    pass') })).toEqual([]);
  });

  it('enterprise approvedSanitizers participate in semantic guarding', () => {
    const files = {
      'src/server.ts': toolEntry("import { fetchPage } from './net';", 'return fetchPage(url);'),
      'src/net.ts': lines('export async function fetchPage(u: string) {', '  return fetch(acmeClean(u));', '}'),
    };
    expect(trace(files)).toHaveLength(1);
    expect(trace(files, { approvedSanitizers: { ssrf: ['acmeClean'] } })).toEqual([]);
  });
});

describe('ts-ast facts', () => {
  it('extracts imports of every form and ignores type-only imports', () => {
    const facts = analyzeTsFile(
      'a.ts',
      lines(
        "import def, { a, b as c, type T } from './x';",
        "import type { U } from './u';",
        "import * as ns from './ns';",
        "export { e as f } from './e';",
        "export * from './star';",
        "const { g, h: i } = require('./req');",
        "const j = require('./req2').k;",
        "const dyn = () => import('./lazy');",
      ),
    );
    expect(facts.imports.map((i) => `${i.kind}:${i.spec}:${i.imported}->${i.local}@${i.line}`)).toEqual([
      'static:./x:default->def@1',
      'static:./x:a->a@1',
      'static:./x:b->c@1',
      'static:./ns:*->ns@3',
      'reexport:./e:e->f@4',
      'reexport-star:./star:*->*@5',
      'require:./req:g->g@6',
      'require:./req:h->i@6',
      'require:./req2:k->j@7',
      'dynamic:./lazy:*->*@8',
    ]);
  });
});
