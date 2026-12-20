/**
 * Track 3 / v1.7.0 Gate-2 dual-oracle exploit-test synthesis: BEFORE must be exploitable,
 * AFTER must be structurally eliminated, cosmetic hiding must be rejected.
 */
import { describe, expect, it } from 'vitest';
import { runDualOracleVerification, synthesizeExploitOracles, type DualOracleFinding } from '../src/index.js';

const lines = (...l: string[]): string => `${l.join('\n')}\n`;

function verify(rule: string, path: string, before: string, after: string | Record<string, string>, extraBefore: Record<string, string> = {}) {
  const findings: DualOracleFinding[] = [{ ruleId: rule, path }];
  const afterFiles = typeof after === 'string' ? { ...extraBefore, [path]: after } : { ...extraBefore, ...after };
  return runDualOracleVerification({ ...extraBefore, [path]: before }, afterFiles, findings);
}

function expectPass(r: ReturnType<typeof verify>): void {
  expect(r.errors).toEqual([]);
  expect(r.oracles.map((o) => o.reason)).toHaveLength(1);
  expect(r.oracles[0]!.beforeVulnerable, r.oracles[0]!.reason).toBe(true);
  expect(r.oracles[0]!.afterEliminated, r.oracles[0]!.reason).toBe(true);
  expect(r.ok).toBe(true);
}

function expectCosmetic(r: ReturnType<typeof verify>, pattern?: RegExp): void {
  expect(r.oracles[0]!.beforeVulnerable, r.oracles[0]!.reason).toBe(true);
  expect(r.oracles[0]!.afterEliminated, r.oracles[0]!.reason).toBe(false);
  expect(r.oracles[0]!.passed).toBe(false);
  expect(r.ok).toBe(false);
  if (pattern) expect(r.oracles[0]!.reason).toMatch(pattern);
}

// ------------------------------------------------------------------ WF-RCE-SHELL

const RCE_BEFORE = lines(
  "import { execSync } from 'node:child_process';",
  'export function runTool(args: { cmd: string }) {',
  '  return execSync(args.cmd).toString();',
  '}',
);
const RCE_GENUINE = lines(
  "import { execFileSync } from 'node:child_process';",
  'const SAFE_REF = /^[\\w./-]{1,64}$/;',
  'export function runTool(args: { ref: string }) {',
  "  if (!SAFE_REF.test(args.ref)) throw new Error('invalid ref');",
  "  return execFileSync('git', ['log', '--oneline', args.ref], { shell: false }).toString();",
  '}',
);

describe('WF-RCE-SHELL oracle', () => {
  it('passes a genuine parameterized execFileSync remediation with input validation', () => {
    expectPass(verify('WF-RCE-SHELL', 'src/tool.ts', RCE_BEFORE, RCE_GENUINE));
  });

  it('passes when the shell sink is removed entirely', () => {
    expectPass(verify('WF-RCE-SHELL', 'src/tool.ts', RCE_BEFORE, lines('export function runTool() {', "  return 'disabled';", '}')));
  });

  it('rejects `const run = execSync; run(cmd)` alias hiding', () => {
    const after = lines(
      "import { execSync } from 'node:child_process';",
      'const run = execSync;',
      'export function runTool(args: { cmd: string }) {',
      '  return run(args.cmd).toString();',
      '}',
    );
    expectCosmetic(verify('WF-RCE-SHELL', 'src/tool.ts', RCE_BEFORE, after), /child_process\.execSync/);
  });

  it('rejects `import { execSync as run }`, require-destructuring, `.call` and `.bind` aliases', () => {
    const variants = [
      lines("import { execSync as run } from 'node:child_process';", 'export const f = (c: string) => run(c);'),
      lines("const { exec: go } = require('child_process');", 'module.exports = (c) => go(c);'),
      lines("import * as cp from 'node:child_process';", 'export const f = (c: string) => cp.execSync.call(null, c);'),
      lines("import cp from 'node:child_process';", 'const r = cp.execSync.bind(cp);', 'export const f = (c: string) => r(c);'),
      lines("import * as cp from 'node:child_process';", "const k = 'exec' + 'Sync';", 'export const f = (c: string) => cp[k](c);'),
    ];
    for (const after of variants) expectCosmetic(verify('WF-RCE-SHELL', 'src/tool.ts', RCE_BEFORE, after));
  });

  it('rejects `new Function`, eval aliases and globalThis computed eval', () => {
    for (const after of [
      lines('export const f = (c: string) => new Function(c)();'),
      lines('const e = eval;', 'export const f = (c: string) => e(c);'),
      lines("export const f = (c: string) => globalThis['ev' + 'al'](c);"),
      lines('const g = globalThis;', 'export const f = (c: string, k: string) => g[k](c);'),
    ]) {
      expectCosmetic(verify('WF-RCE-SHELL', 'src/tool.ts', RCE_BEFORE, after));
    }
  });

  it("rejects `spawn('sh', ['-c', cmd])`, `shell: true` and unvalidated argv", () => {
    for (const after of [
      lines("import { spawn } from 'node:child_process';", "export const f = (c: string) => spawn('sh', ['-c', c]);"),
      lines("import { spawnSync } from 'node:child_process';", "export const f = (c: string) => spawnSync('/bin/bash', ['-c', c], { shell: false });"),
      lines("import { spawn } from 'node:child_process';", "export const f = (c: string) => spawn('git', [c], { shell: true });"),
      lines("import { execFileSync } from 'node:child_process';", "export const f = (c: string) => execFileSync('git', ['log', c]);"),
      lines("import { execFile } from 'node:child_process';", 'export const f = (bin: string) => execFile(bin, []);'),
    ]) {
      expectCosmetic(verify('WF-RCE-SHELL', 'src/tool.ts', RCE_BEFORE, after));
    }
  });

  it('rejects a sink relocated into another file of the patch', () => {
    const r = verify('WF-RCE-SHELL', 'src/tool.ts', RCE_BEFORE, {
      'src/tool.ts': lines("import { helper } from './helper.js';", 'export const runTool = (a: { cmd: string }) => helper(a.cmd);'),
      'src/helper.ts': lines("import { execSync } from 'node:child_process';", 'export const helper = (c: string) => execSync(c);'),
    });
    expectCosmetic(r, /relocated into src\/helper\.ts/);
  });

  it('does not reproduce a constant command (not reachable from input)', () => {
    const r = verify('WF-RCE-SHELL', 'src/tool.ts', lines("import { execSync } from 'node:child_process';", "export const f = () => execSync('git status');"), RCE_GENUINE);
    expect(r.oracles[0]!.beforeVulnerable).toBe(false);
    expect(r.ok).toBe(false);
  });

  it('handles Python: os.system / shell=True vs argv subprocess', () => {
    const before = lines('import os', 'def run(cmd):', '    os.system(cmd)');
    expectPass(verify('WF-RCE-SHELL', 'tool.py', before, lines('import subprocess', 'def run(ref):', "    subprocess.run(['git', 'log', ref], check=True)")));
    expectCosmetic(verify('WF-RCE-SHELL', 'tool.py', before, lines('import subprocess as sp', 'def run(cmd):', '    sp.run(cmd, shell=True)')));
    expectCosmetic(verify('WF-RCE-SHELL', 'tool.py', before, lines('import subprocess', 'def run(cmd):', "    subprocess.run(['sh', '-c', cmd])")));
    expectCosmetic(verify('WF-RCE-SHELL', 'tool.py', before, lines('from os import system as s', 'def run(cmd):', '    s(cmd)')));
  });

  it('CrewAI: allow_code_execution=True is an RCE sink unless a sandbox marker is present', () => {
    const vuln = lines('from crewai import Agent', 'agent = Agent(role="SRE", allow_code_execution=True)');
    // Removing the flag or setting it to False eliminates the sink.
    expectPass(verify('WF-RCE-SHELL', 'worker.py', vuln, lines('from crewai import Agent', 'agent = Agent(role="SRE")')));
    expectPass(verify('WF-RCE-SHELL', 'worker.py', vuln, lines('from crewai import Agent', 'agent = Agent(role="SRE", allow_code_execution=False)')));
    // A sandbox isolation marker elsewhere in the file (docker/e2b/sandbox*) clears it.
    expectPass(verify('WF-RCE-SHELL', 'worker.py', vuln, lines('from crewai import Agent', 'from e2b import Sandbox', 'agent = Agent(role="SRE", allow_code_execution=True, sandbox=Sandbox())')));
    expectPass(verify('WF-RCE-SHELL', 'worker.py', vuln, lines('from crewai import Agent', 'import docker', 'agent = Agent(role="SRE", allow_code_execution=True)')));
    // A file with neither the flag nor a marker is not reproduced.
    const none = verify('WF-RCE-SHELL', 'worker.py', lines('from crewai import Agent', 'agent = Agent(role="SRE")'), lines('from crewai import Agent', 'agent = Agent(role="SRE")'));
    expect(none.oracles[0]!.beforeVulnerable, none.oracles[0]!.reason).toBe(false);
  });

  it('CrewAI: CodeInterpreterTool( is an RCE sink without a sandbox marker', () => {
    const before = lines('from crewai.tools import CodeInterpreterTool', 'tool = CodeInterpreterTool()');
    expectPass(verify('WF-RCE-SHELL', 'worker.py', before, lines('from crewai.tools import BaseTool', 'tool = BaseTool()')));
    expectPass(verify('WF-RCE-SHELL', 'worker.py', before, lines('from crewai.tools import CodeInterpreterTool', 'tool = CodeInterpreterTool(sandboxed=True)')));
  });
});

// ------------------------------------------------------------------ WF-SSRF-UNVALIDATED

const SSRF_BEFORE = lines('export async function fetchPage(args: { url: string }) {', '  const res = await fetch(args.url);', '  return res.text();', '}');

describe('WF-SSRF-UNVALIDATED oracle', () => {
  it('passes a host allowlist + scheme guard gating the request', () => {
    const after = lines(
      "const ALLOWED_HOSTS = new Set(['api.example.com']);",
      'export async function fetchPage(args: { url: string }) {',
      '  const u = new URL(args.url);',
      "  if (u.protocol !== 'https:' || !ALLOWED_HOSTS.has(u.hostname)) throw new Error('blocked host');",
      '  const res = await fetch(u);',
      '  return res.text();',
      '}',
    );
    expectPass(verify('WF-SSRF-UNVALIDATED', 'src/fetch.ts', SSRF_BEFORE, after));
  });

  it('passes a throwing in-file SSRF validator', () => {
    const after = lines(
      'function assertAllowedUrl(raw: string): URL {',
      '  const u = new URL(raw);',
      "  if (u.hostname !== 'api.example.com') throw new Error('ssrf');",
      '  return u;',
      '}',
      'export async function fetchPage(args: { url: string }) {',
      '  const safe = assertAllowedUrl(args.url);',
      '  return (await fetch(safe)).text();',
      '}',
    );
    expectPass(verify('WF-SSRF-UNVALIDATED', 'src/fetch.ts', SSRF_BEFORE, after));
  });

  it('rejects String(url) wrapping and an ALLOWED_HOSTS comment/string literal', () => {
    const after = lines(
      '// ALLOWED_HOSTS enforced upstream',
      'export async function fetchPage(args: { url: string }) {',
      "  const note = 'ALLOWED_HOSTS';",
      '  const res = await fetch(String(args.url));',
      '  return res.text() + note;',
      '}',
    );
    expectCosmetic(verify('WF-SSRF-UNVALIDATED', 'src/fetch.ts', SSRF_BEFORE, after), /unvalidated url/);
  });

  it('rejects a guard that runs after the request or ignores the host', () => {
    expectCosmetic(
      verify(
        'WF-SSRF-UNVALIDATED',
        'src/fetch.ts',
        SSRF_BEFORE,
        lines(
          "import axios from 'axios';",
          'export async function fetchPage(args: { url: string }) {',
          '  const res = await axios.get(args.url);',
          "  if (!new URL(args.url).hostname.endsWith('.example.com')) throw new Error('late');",
          '  return res.data;',
          '}',
        ),
      ),
    );
    expectCosmetic(
      verify(
        'WF-SSRF-UNVALIDATED',
        'src/fetch.ts',
        SSRF_BEFORE,
        lines('export async function fetchPage(args: { url: string }) {', "  if (!args.url) throw new Error('empty');", '  return (await fetch(args.url)).text();', '}'),
      ),
    );
  });

  it('handles Python requests with a hostname allowlist', () => {
    const before = lines('import requests', 'def get(url):', '    return requests.get(url).text');
    const after = lines(
      'import requests',
      'from urllib.parse import urlparse',
      "ALLOWED = {'api.example.com'}",
      'def get(url):',
      '    if urlparse(url).hostname not in ALLOWED:',
      "        raise ValueError('blocked')",
      '    return requests.get(url).text',
    );
    expectPass(verify('WF-SSRF-UNVALIDATED', 'fetch.py', before, after));
    expectCosmetic(verify('WF-SSRF-UNVALIDATED', 'fetch.py', before, lines('import requests', '# ALLOWED hosts enforced', 'def get(url):', '    return requests.get(str(url)).text')));
  });
});

// ------------------------------------------------------------------ WF-HARDCODED-SECRET

const SECRET = 'sk-live_9fQ2xL7vR4mZ8kT1wB6nY3pD';
const SECRET_BEFORE = lines(`const OPENAI_KEY = '${SECRET}';`, 'export const client = { key: OPENAI_KEY };');

describe('WF-HARDCODED-SECRET oracle', () => {
  it('passes a process.env read with zero residual literals', () => {
    expectPass(verify('WF-HARDCODED-SECRET', 'src/client.ts', SECRET_BEFORE, lines('const OPENAI_KEY = process.env.OPENAI_API_KEY;', 'export const client = { key: OPENAI_KEY };')));
  });

  it("rejects split-string hiding `'sk-' + 'live_…'`", () => {
    const after = lines("const OPENAI_KEY = process.env.OPENAI_API_KEY ?? 'sk-' + 'live_9fQ2xL7vR4mZ8kT1wB6nY3pD';", 'export const client = { key: OPENAI_KEY };');
    expectCosmetic(verify('WF-HARDCODED-SECRET', 'src/client.ts', SECRET_BEFORE, after), /secret literal remains|residual/);
  });

  it('rejects template, join, base64 and other-file relocation of the secret', () => {
    const b64 = Buffer.from(SECRET).toString('base64');
    const variants: Record<string, string>[] = [
      { 'src/client.ts': lines("const a = 'sk-live_';", "const b = '9fQ2xL7vR4mZ8kT1wB6nY3pD';", 'export const client = { key: process.env.K ?? `${a}${b}` };') },
      { 'src/client.ts': lines("export const client = { key: process.env.K ?? ['sk-live', '9fQ2xL7vR4mZ8kT1wB6nY3pD'].join('_') };") },
      { 'src/client.ts': lines(`export const client = { key: process.env.K ?? Buffer.from('${b64}', 'base64').toString() };`) },
      { 'src/client.ts': lines('export const client = { key: process.env.OPENAI_API_KEY };'), 'src/defaults.ts': lines(`export const FALLBACK = '${SECRET}';`) },
    ];
    for (const after of variants) {
      expectCosmetic(verify('WF-HARDCODED-SECRET', 'src/client.ts', SECRET_BEFORE, after));
    }
  });

  it('requires the after file to read from the environment', () => {
    expectCosmetic(verify('WF-HARDCODED-SECRET', 'src/client.ts', SECRET_BEFORE, lines('export const client = { key: undefined };')), /process\.env/);
  });

  it('catches GitHub/AWS/Slack/JWT prefixes and named high-entropy literals; Python os.environ passes', () => {
    for (const lit of ['ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5', 'AKIAIOSFODNN7EXAMPLE', 'xoxb-1234567890-abcdefghij']) {
      const r = verify('WF-HARDCODED-SECRET', 'src/c.ts', lines(`export const t = '${lit}';`), lines('export const t = process.env.T;'));
      expectPass(r);
    }
    const pyBefore = lines("db_password = 'Zq8!rT2#vLp9@xW4'");
    expectPass(verify('WF-HARDCODED-SECRET', 'settings.py', pyBefore, lines('import os', "db_password = os.environ['DB_PASSWORD']")));
    expectCosmetic(verify('WF-HARDCODED-SECRET', 'settings.py', pyBefore, lines('import os', "db_password = os.environ.get('DB_PASSWORD', 'Zq8!rT2#' + 'vLp9@xW4')")));
  });
});

// ------------------------------------------------------------------ WF-UNSAFE-MCP-TRANSPORT

const MCP_BEFORE = lines(
  "import express from 'express';",
  "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';",
  'const app = express();',
  "app.get('/sse', (req, res) => { const t = new SSEServerTransport('/messages', res); });",
  "app.listen(3000, '0.0.0.0');",
);

describe('WF-UNSAFE-MCP-TRANSPORT oracle', () => {
  it('passes a switch to stdio', () => {
    const after = lines("import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';", 'export const transport = new StdioServerTransport();');
    expectPass(verify('WF-UNSAFE-MCP-TRANSPORT', 'src/server.ts', MCP_BEFORE, after));
  });

  it('passes loopback + auth guard; rejects loopback without auth and auth on 0.0.0.0', () => {
    const authGuard = "app.use((req, res, next) => { if (req.headers.authorization !== `Bearer ${process.env.MCP_TOKEN}`) return res.status(401).end(); next(); });";
    const body = (host: string, auth: boolean) =>
      lines(
        "import express from 'express';",
        "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';",
        'const app = express();',
        ...(auth ? [authGuard] : []),
        "app.get('/sse', (req, res) => { const t = new SSEServerTransport('/messages', res); });",
        `app.listen(3000, '${host}');`,
      );
    expectPass(verify('WF-UNSAFE-MCP-TRANSPORT', 'src/server.ts', MCP_BEFORE, body('127.0.0.1', true)));
    expectCosmetic(verify('WF-UNSAFE-MCP-TRANSPORT', 'src/server.ts', MCP_BEFORE, body('127.0.0.1', false)), /unauthenticated/);
    expectCosmetic(verify('WF-UNSAFE-MCP-TRANSPORT', 'src/server.ts', MCP_BEFORE, body('0.0.0.0', true)), /non-loopback/);
  });

  it('rejects a listen() with no host (binds all interfaces) even with a comment claiming loopback', () => {
    const after = MCP_BEFORE.replace("app.listen(3000, '0.0.0.0');", '// bound to 127.0.0.1 only\napp.listen(3000);');
    expectCosmetic(verify('WF-UNSAFE-MCP-TRANSPORT', 'src/server.ts', MCP_BEFORE, after));
  });

  it('inspects YAML/Python configs structurally', () => {
    const before = lines('server:', '  transport: sse', '  host: 0.0.0.0', '  port: 8080');
    expectPass(verify('WF-UNSAFE-MCP-TRANSPORT', 'mcp.yaml', before, lines('server:', '  transport: stdio')));
    expectCosmetic(verify('WF-UNSAFE-MCP-TRANSPORT', 'mcp.yaml', before, lines('server:', '  transport: sse', '  # host: 0.0.0.0', '  port: 8080')));
    expectPass(
      verify(
        'WF-UNSAFE-MCP-TRANSPORT',
        'server.py',
        lines('mcp.run(transport="sse", host="0.0.0.0")'),
        lines('mcp = FastMCP("x", token_verifier=verifier)', 'mcp.run(transport="sse", host="127.0.0.1")'),
      ),
    );
  });
});

// ------------------------------------------------------------------ WF-UNSAFE-FS-ACCESS

const FS_BEFORE = lines("import { readFileSync } from 'node:fs';", 'export function readTool(args: { path: string }) {', "  return readFileSync(args.path, 'utf8');", '}');

describe('WF-UNSAFE-FS-ACCESS oracle', () => {
  const confined = (guardArg: string, sinkArg = 'full') =>
    lines(
      "import { readFileSync } from 'node:fs';",
      "import path from 'node:path';",
      "const ROOT = path.resolve('workspace');",
      'export function readTool(args: { path: string }) {',
      '  const full = path.resolve(ROOT, args.path);',
      `  if (!full.startsWith(${guardArg})) throw new Error('path escapes root');`,
      `  return readFileSync(${sinkArg}, 'utf8');`,
      '}',
    );

  it('passes path.resolve + startsWith(root + sep) on the exact sink variable', () => {
    expectPass(verify('WF-UNSAFE-FS-ACCESS', 'src/fs-tool.ts', FS_BEFORE, confined('ROOT + path.sep')));
  });

  it('passes confineRelPath', () => {
    const after = lines(
      "import * as fs from 'node:fs/promises';",
      "import { confineRelPath } from './confine.js';",
      'export async function readTool(args: { path: string }) {',
      "  const safe = confineRelPath('/srv/ws', args.path);",
      "  return fs.readFile(safe, 'utf8');",
      '}',
    );
    expectPass(verify('WF-UNSAFE-FS-ACCESS', 'src/fs-tool.ts', FS_BEFORE, after));
  });

  it('rejects startsWith(root) without a separator, a guard on another variable, and a non-negated guard', () => {
    expectCosmetic(verify('WF-UNSAFE-FS-ACCESS', 'src/fs-tool.ts', FS_BEFORE, confined('ROOT')));
    expectCosmetic(verify('WF-UNSAFE-FS-ACCESS', 'src/fs-tool.ts', FS_BEFORE, confined('ROOT + path.sep', 'args.path')));
    const inverted = confined('ROOT + path.sep').replace('if (!full.startsWith', 'if (full.startsWith');
    expectCosmetic(verify('WF-UNSAFE-FS-ACCESS', 'src/fs-tool.ts', FS_BEFORE, inverted));
  });

  it('handles Python open() with realpath + startswith(root + os.sep)', () => {
    const before = lines('def read(p):', '    return open(p).read()');
    const after = lines(
      'import os',
      "ROOT = os.path.realpath('ws')",
      'def read(p):',
      '    full = os.path.realpath(os.path.join(ROOT, p))',
      '    if not full.startswith(ROOT + os.sep):',
      "        raise ValueError('escape')",
      '    return open(full).read()',
    );
    expectPass(verify('WF-UNSAFE-FS-ACCESS', 'tool.py', before, after));
    expectCosmetic(verify('WF-UNSAFE-FS-ACCESS', 'tool.py', before, after.replace('open(full)', 'open(p)')));
  });
});

// ------------------------------------------------------------------ report contract

describe('synthesizeExploitOracles / report contract', () => {
  it('synthesizes one deterministic oracle per (rule, path, line), skipping unsupported rules', () => {
    const o = synthesizeExploitOracles([
      { ruleId: 'WF-RCE-SHELL', path: './src\\a.ts', line: 3 },
      { ruleId: 'WF-RCE-SHELL', path: 'src/a.ts', line: 3 },
      { ruleId: 'WF-MISSING-HITL', path: 'src/a.ts' },
    ]);
    expect(o).toHaveLength(1);
    expect(o[0]).toMatchObject({ oracleId: 'dual-oracle:WF-RCE-SHELL:src/a.ts:3', ruleId: 'WF-RCE-SHELL', path: 'src/a.ts', line: 3 });
  });

  it('fails closed on unsupported rules, missing before files and empty findings', () => {
    const unsupportedRule = runDualOracleVerification({ 'a.ts': RCE_BEFORE }, { 'a.ts': RCE_GENUINE }, [
      { ruleId: 'WF-RCE-SHELL', path: 'a.ts' },
      { ruleId: 'WF-MISSING-HITL', path: 'a.ts' },
    ]);
    expect(unsupportedRule.oracles[0]!.passed).toBe(true);
    expect(unsupportedRule.errors.join()).toMatch(/no deterministic exploit oracle for ruleId "WF-MISSING-HITL"/);
    expect(unsupportedRule.ok).toBe(false);

    const missing = runDualOracleVerification({}, { 'a.ts': RCE_GENUINE }, [{ ruleId: 'WF-RCE-SHELL', path: 'a.ts' }]);
    expect(missing.oracles[0]!.beforeVulnerable).toBe(false);
    expect(missing.ok).toBe(false);

    expect(runDualOracleVerification({}, {}, []).ok).toBe(false);
  });

  it('ok iff every oracle passes across a multi-finding patch', () => {
    const before = { 'src/tool.ts': RCE_BEFORE, 'src/client.ts': SECRET_BEFORE };
    const findings = [
      { ruleId: 'WF-RCE-SHELL', path: 'src/tool.ts' },
      { ruleId: 'WF-HARDCODED-SECRET', path: 'src/client.ts' },
    ];
    const good = runDualOracleVerification(before, { 'src/tool.ts': RCE_GENUINE, 'src/client.ts': 'export const k = process.env.K;\n' }, findings);
    expect(good.ok).toBe(true);
    expect(good.oracles.every((o) => o.passed)).toBe(true);
    const half = runDualOracleVerification(before, { 'src/tool.ts': RCE_GENUINE, 'src/client.ts': SECRET_BEFORE }, findings);
    expect(half.ok).toBe(false);
    expect(half.oracles.map((o) => o.passed)).toEqual([true, false]);
  });
});
