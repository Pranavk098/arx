import { describe, expect, it } from 'vitest';
import { buildWorkflowGraph, traceCrossFileTaint, type WorkflowGraphIR } from '../src/graph/index.js';

const lines = (...l: string[]) => l.join('\n');
const node = (g: WorkflowGraphIR, id: string) => {
  const n = g.nodes.find((x) => x.id === id);
  if (!n) throw new Error(`missing node ${id}; have ${g.nodes.map((x) => x.id).join(', ')}`);
  return n;
};
const trace = (files: Record<string, string>, opts?: Parameters<typeof buildWorkflowGraph>[1]) =>
  traceCrossFileTaint(buildWorkflowGraph(files, opts), files);

const RCE_CONTROLS = ['OWASP-ASI02', 'OWASP-ASI05', 'NIST-SP-800-218A-PW.4', 'EU-AI-ACT-ART-15', 'PCI-DSS-4.0.1-6.3'];
const SSRF_CONTROLS = ['SOC2-CC6.1', 'EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32'];

const threeHop = {
  'routes/tools.ts': lines(
    "import { dispatch } from '../services/dispatch.js';",
    '',
    '// Exposed to the agent as the `run` tool. execSync(args.cmd) in a comment is not a sink.',
    'export async function handleRun(args: { cmd: string }): Promise<string> {',
    '  const result = await dispatch(args.cmd);',
    '  return result;',
    '}',
  ),
  'services/dispatch.ts': lines(
    "import { execHelper } from '../lib/shell';",
    '',
    'export function dispatch(cmd: string): string {',
    '  return execHelper(cmd);',
    '}',
  ),
  'lib/shell.ts': lines(
    "import { execSync } from 'node:child_process';",
    '',
    'export const execHelper = (cmd: string): string => execSync(cmd).toString();',
  ),
};

describe('buildWorkflowGraph', () => {
  it('resolves JS/TS imports (.js -> .ts, extensionless) and builds call edges with spans', () => {
    const g = buildWorkflowGraph(threeHop);
    expect(g.graphVersion).toBe('1');
    expect(g.fileCount).toBe(3);
    expect(g.imports).toEqual([
      { fromFile: 'routes/tools.ts', toFile: 'services/dispatch.ts', importedSymbol: 'dispatch', localAlias: 'dispatch', line: 1 },
      { fromFile: 'services/dispatch.ts', toFile: 'lib/shell.ts', importedSymbol: 'execHelper', localAlias: 'execHelper', line: 1 },
    ]);
    expect(g.calls).toEqual([
      { fromNodeId: 'routes/tools.ts::handleRun', toNodeId: 'services/dispatch.ts::dispatch', line: 5 },
      { fromNodeId: 'services/dispatch.ts::dispatch', toNodeId: 'lib/shell.ts::execHelper', line: 4 },
    ]);
    const entry = node(g, 'routes/tools.ts::handleRun');
    expect(entry).toMatchObject({ startLine: 4, endLine: 7, exported: true, language: 'js', kind: 'helper-fn', sinks: [] });
    expect(entry.callees).toEqual([{ name: 'dispatch', line: 5, importedFrom: 'services/dispatch.ts' }]);
    expect(node(g, 'lib/shell.ts::execHelper')).toMatchObject({
      startLine: 3,
      endLine: 3,
      sinks: [{ kind: 'shell-rce', line: 3, evidence: 'export const execHelper = (cmd: string): string => execSync(cmd).toString();' }],
    });
  });

  it('resolves require(), default imports, namespace imports and /index.ts barrels', () => {
    const g = buildWorkflowGraph({
      'src/a.cjs': lines("const { runCmd: rc } = require('./lib/run.cjs');", 'function go(x) {', '  return rc(x);', '}', 'module.exports = { go };'),
      'src/lib/run.cjs': lines("const cp = require('child_process');", 'function runCmd(c) { return cp.execSync(c); }', 'module.exports = { runCmd };'),
      'src/b.ts': lines("import net from './net';", "import * as tools from './tools';", 'export function b(u: string) {', '  net(u);', '  return tools.helper(u);', '}'),
      'src/net.ts': lines('export default async function fetchIt(u: string) {', '  return fetch(u);', '}'),
      'src/tools/index.ts': lines("export { helper } from './helper.js';"),
      'src/tools/helper.ts': lines('export function helper(u: string) {', '  return u;', '}'),
    });
    expect(node(g, 'src/a.cjs::go').exported).toBe(true);
    expect(g.calls).toEqual(
      expect.arrayContaining([
        { fromNodeId: 'src/a.cjs::go', toNodeId: 'src/lib/run.cjs::runCmd', line: 3 },
        { fromNodeId: 'src/b.ts::b', toNodeId: 'src/net.ts::fetchIt', line: 4 },
        { fromNodeId: 'src/b.ts::b', toNodeId: 'src/tools/helper.ts::helper', line: 5 },
      ]),
    );
    expect(node(g, 'src/lib/run.cjs::runCmd').sinks.map((s) => s.kind)).toEqual(['shell-rce']);
  });

  it('resolves Python dotted, relative and module imports and decorated spans', () => {
    const g = buildWorkflowGraph({
      'app/server.py': lines(
        'from mcp.server.fastmcp import FastMCP',
        'from .helpers import fetch_url',
        'import lib.shell',
        'from lib.shell import run_cmd as rc',
        '',
        'mcp = FastMCP("x")',
        '',
        '@mcp.tool()',
        'async def go(url: str, cmd: str) -> str:',
        '    """os.system(cmd) inside a docstring is not a sink."""',
        '    lib.shell.run_cmd(cmd)',
        '    rc(cmd)',
        '    return fetch_url(url)',
        '',
        'def _private():',
        '    pass',
      ),
      'app/helpers.py': lines('import httpx', '', 'def fetch_url(u):', '    return httpx.get(u)'),
      'lib/shell/__init__.py': lines('import subprocess', '', 'def run_cmd(c):', '    subprocess.run(', '        c,', '        shell=True,', '    )'),
    });
    const go = node(g, 'app/server.py::go');
    expect(go).toMatchObject({ kind: 'tool-handler', language: 'py', framework: 'fastmcp', startLine: 8, endLine: 13, exported: true, sinks: [] });
    expect(node(g, 'app/server.py::_private').exported).toBe(false);
    expect(g.calls.filter((c) => c.fromNodeId === go.id)).toEqual([
      { fromNodeId: go.id, toNodeId: 'lib/shell/__init__.py::run_cmd', line: 11 },
      { fromNodeId: go.id, toNodeId: 'lib/shell/__init__.py::run_cmd', line: 12 },
      { fromNodeId: go.id, toNodeId: 'app/helpers.py::fetch_url', line: 13 },
    ]);
    expect(node(g, 'lib/shell/__init__.py::run_cmd')).toMatchObject({ startLine: 3, endLine: 7, sinks: [{ kind: 'shell-rce', line: 4 }] });
    expect(node(g, 'app/helpers.py::fetch_url').sinks).toEqual([{ kind: 'http-ssrf', line: 4, evidence: 'return httpx.get(u)' }]);
  });

  it('detects tool registrations, agents, built-in and custom guards; output is order-independent', () => {
    const files = {
      'src/server.ts': lines(
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';",
        "import { fetchPage } from './net.js';",
        "const server = new McpServer({ name: 'x', version: '1' });",
        "server.tool('fetch_page', { url: z.string() }, async ({ url }) => {",
        '  auditLog(url);',
        '  return fetchPage(url);',
        '});',
      ),
      'src/net.ts': lines('export async function fetchPage(url: string) {', '  if (!acmeSafeFetch(url)) throw new Error();', '  return fetch(url);', '}'),
      'src/agent.ts': lines("import { fetchPage } from './net.js';", "export const researcher = new Agent({ name: 'r', tools: [fetchPage] });"),
    };
    const g = buildWorkflowGraph(files, { approvedSanitizers: { ssrf: ['acmeSafeFetch'] } });
    expect(node(g, 'src/server.ts::fetch_page')).toMatchObject({ kind: 'tool-handler', framework: 'mcp', startLine: 4, endLine: 7, guards: ['audit-log'] });
    expect(node(g, 'src/net.ts::fetchPage').guards).toEqual(['ssrf-guard']);
    expect(node(g, 'src/agent.ts::researcher')).toMatchObject({ kind: 'agent', exported: true });
    expect(g.calls).toContainEqual({ fromNodeId: 'src/agent.ts::researcher', toNodeId: 'src/net.ts::fetchPage', line: 2 });
    expect(buildWorkflowGraph(files).nodes.find((n) => n.id === 'src/net.ts::fetchPage')?.guards).toEqual([]);

    const reversed = Object.fromEntries(Object.entries(files).reverse());
    expect(JSON.stringify(buildWorkflowGraph(reversed))).toBe(JSON.stringify(buildWorkflowGraph(files)));
  });
});

describe('traceCrossFileTaint', () => {
  it('JS 3-file chain routes -> services -> lib execSync => WF-CROSS-FILE-TAINT-RCE (exact chain + call site)', () => {
    const matches = trace(threeHop);
    const text = threeHop['routes/tools.ts'];
    const offset = text.indexOf('dispatch(args.cmd)');
    expect(offset).toBe(240);
    expect(matches).toEqual([
      {
        ruleId: 'WF-CROSS-FILE-TAINT-RCE',
        severity: 'critical',
        entryFile: 'routes/tools.ts',
        entryLine: 5,
        entryByteOffset: offset,
        sinkFile: 'lib/shell.ts',
        sinkLine: 3,
        callChain: ['routes/tools.ts::handleRun', 'services/dispatch.ts::dispatch', 'lib/shell.ts::execHelper'],
        evidence: 'cross-file taint to shell-rce: routes/tools.ts::handleRun -> services/dispatch.ts::dispatch -> lib/shell.ts::execHelper',
        controlIds: RCE_CONTROLS,
      },
    ]);
  });

  it('JS 2-file MCP tool -> helper fetch => WF-CROSS-FILE-TAINT-SSRF; CRLF input keeps LF offsets', () => {
    const server = lines(
      "import { fetchPage } from './net.js';",
      "server.tool('fetch_page', { url: z.string() }, async ({ url }) => fetchPage(url));",
    );
    const files = { 'src/server.ts': server.replace(/\n/g, '\r\n'), 'src/net.ts': 'export const fetchPage = async (u: string) => (await fetch(u)).text();' };
    const [m, ...rest] = trace(files);
    expect(rest).toEqual([]);
    expect(m).toMatchObject({
      ruleId: 'WF-CROSS-FILE-TAINT-SSRF',
      severity: 'high',
      entryFile: 'src/server.ts',
      entryLine: 2,
      entryByteOffset: server.indexOf('fetchPage(url)'),
      sinkFile: 'src/net.ts',
      sinkLine: 1,
      callChain: ['src/server.ts::fetch_page', 'src/net.ts::fetchPage'],
      controlIds: SSRF_CONTROLS,
    });
  });

  it('Python @mcp.tool() -> from lib.net import fetch_doc -> requests.get => WF-CROSS-FILE-TAINT-SSRF', () => {
    const server = lines(
      'from mcp.server.fastmcp import FastMCP',
      'from lib.net import fetch_doc',
      '',
      'mcp = FastMCP("docs")',
      '',
      '@mcp.tool()',
      'def get_doc(url: str) -> str:',
      '    """Fetch a document."""',
      '    return fetch_doc(url)',
    );
    const files = { 'server.py': server, 'lib/net.py': lines('import requests', '', 'def fetch_doc(url):', '    return requests.get(url, timeout=5).text') };
    expect(trace(files)).toEqual([
      {
        ruleId: 'WF-CROSS-FILE-TAINT-SSRF',
        severity: 'high',
        entryFile: 'server.py',
        entryLine: 9,
        entryByteOffset: server.indexOf('fetch_doc(url)'),
        sinkFile: 'lib/net.py',
        sinkLine: 4,
        callChain: ['server.py::get_doc', 'lib/net.py::fetch_doc'],
        evidence: 'cross-file taint to http-ssrf: server.py::get_doc -> lib/net.py::fetch_doc',
        controlIds: SSRF_CONTROLS,
      },
    ]);
  });

  describe('sanitized cross-file SSRF paths emit 0 findings', () => {
    const entry = lines("import { fetchPage } from './net.js';", "server.tool('fetch_page', {}, async ({ url }) => fetchPage(url));");
    const net = (guard: string) => lines('export async function fetchPage(url: string) {', guard, '  return fetch(url);', '}');

    it('baseline: unguarded helper is reported', () => {
      expect(trace({ 'src/server.ts': entry, 'src/net.ts': net('') })).toHaveLength(1);
    });
    it('built-in isAllowedHost in the callee', () => {
      expect(trace({ 'src/server.ts': entry, 'src/net.ts': net('  if (!isAllowedHost(url)) throw new Error("blocked");') })).toEqual([]);
    });
    it('built-in guard in the caller (Python ALLOWED_HOSTS)', () => {
      const files = {
        'server.py': lines('from lib.net import fetch_doc', '', '@mcp.tool()', 'def get_doc(url):', '    if urlparse(url).hostname not in ALLOWED_HOSTS:', '        raise ValueError()', '    return fetch_doc(url)'),
        'lib/net.py': lines('import requests', 'def fetch_doc(url):', '    return requests.get(url)'),
      };
      expect(trace(files)).toEqual([]);
    });
    it('guard in an intermediate helper', () => {
      const files = {
        'src/server.ts': lines("import { mid } from './mid';", "server.tool('t', {}, async ({ url }) => mid(url));"),
        'src/mid.ts': lines("import { fetchPage } from './net';", 'export function mid(url: string) {', '  assertSafeUrl(url);', '  return fetchPage(url);', '}'),
        'src/net.ts': net(''),
      };
      expect(trace(files)).toEqual([]);
    });
    it('custom enterprise approvedSanitizers (alias `ssrf` and full kind `ssrf-guard`)', () => {
      const files = { 'src/server.ts': entry, 'src/net.ts': net('  if (!acmeSafeFetch(url)) return null;') };
      expect(trace(files)).toHaveLength(1);
      expect(trace(files, { approvedSanitizers: { ssrf: ['acmeSafeFetch'] } })).toEqual([]);
      expect(trace(files, { approvedSanitizers: { 'ssrf-guard': ['acmeSafeFetch'] } })).toEqual([]);
    });
  });

  it('cycle safety: mutual recursion A -> B -> A terminates and still reaches sinks', () => {
    const files = {
      'src/a.ts': lines("import { b } from './b';", "import { run } from './sh';", 'export function a(x: string): string {', '  run(x);', '  return b(x);', '}'),
      'src/b.ts': lines("import { a } from './a';", 'export function b(x: string): string {', '  return a(x);', '}'),
      'src/sh.ts': lines("import { exec } from 'node:child_process';", 'export function run(c: string) {', '  exec(c);', '}'),
    };
    const g = buildWorkflowGraph(files);
    expect(g.calls).toEqual(
      expect.arrayContaining([
        { fromNodeId: 'src/a.ts::a', toNodeId: 'src/b.ts::b', line: 5 },
        { fromNodeId: 'src/b.ts::b', toNodeId: 'src/a.ts::a', line: 3 },
      ]),
    );
    const matches = traceCrossFileTaint(g, files);
    // [a, run] is a suffix of [b, a, run] and is folded into it.
    expect(matches.map((m) => m.callChain)).toEqual([['src/b.ts::b', 'src/a.ts::a', 'src/sh.ts::run']]);
    expect(matches[0]?.entryLine).toBe(3);

    const noSink = { 'x.py': lines('from y import g', 'def f(v):', '    return g(v)'), 'y.py': lines('from x import f', 'def g(v):', '    return f(v)') };
    expect(trace(noSink)).toEqual([]);
  });

  it('respects the 4-edge depth bound', () => {
    const hop = (i: number, body: string) =>
      lines(`import { h${i + 1} } from './h${i + 1}';`, `export function h${i}(x: string) {`, `  ${body}`, '}');
    const files: Record<string, string> = {};
    for (let i = 0; i < 5; i++) files[`h${i}.ts`] = hop(i, `return h${i + 1}(x);`);
    files['h5.ts'] = lines('export function h5(x: string) {', '  return fetch(x);', '}');
    // h0 -> ... -> h5 needs 5 edges; the longest reported chain is 5 nodes (4 edges).
    const chains = trace(files).map((m) => m.callChain);
    expect(chains).toEqual([['h1.ts::h1', 'h2.ts::h2', 'h3.ts::h3', 'h4.ts::h4', 'h5.ts::h5']]);
  });

  it('single-file sinks never produce WF-CROSS-FILE-TAINT-* findings', () => {
    const files = {
      'src/server.ts': lines(
        "import { execSync } from 'node:child_process';",
        'function local(c: string) { return execSync(c); }',
        "server.tool('run', {}, async ({ cmd }) => {",
        '  execSync(cmd);',
        '  await fetch(cmd);',
        '  return local(cmd);',
        '});',
      ),
      'tool.py': lines('import os', '', '@tool', 'def run(cmd):', '    os.system(cmd)'),
    };
    expect(trace(files)).toEqual([]);
  });
});
