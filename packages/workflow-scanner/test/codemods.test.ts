import { execFileSync } from 'node:child_process';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { applyTier0WorkflowCodemods } from '../src/codemods.js';
import { WF_RULE_IDS as R } from '../src/rules.js';
import { scanWorkflowContent, scanWorkflowFiles } from '../src/scanner.js';
import { FAKE, makeRepo, PINNED_SHA } from './helpers.js';

const lines = (...l: string[]) => l.join('\n');
const ruleIds = (fs: { ruleId: string }[]) => fs.map((f) => f.ruleId);
const ofRule = <T extends { ruleId: string }>(fs: T[], id: string): T[] => fs.filter((f) => f.ruleId === id);

/** Script syntax check via the Function constructor (async body so top-level await parses too). */
function assertJsSyntax(code: string): void {
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor as new (body: string) => unknown;
  expect(() => new AsyncFunction(code)).not.toThrow();
}

/** ESM syntax check via `node --check` for corpus files with import/export. */
function assertEsmSyntax(code: string): void {
  const file = path.join(os.tmpdir(), `arx-codemod-check-${process.pid}-${Date.now()}.mjs`);
  writeFileSync(file, code);
  try {
    execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
  } finally {
    rmSync(file, { force: true });
  }
}

describe('WF-HARDCODED-SECRET codemod', () => {
  it('rewrites JS const and object-property secrets to process.env reads, preserving syntax', () => {
    const files = {
      'src/config.ts': lines(
        `const apiKey = "${FAKE.openai}";`,
        'const opts = {',
        `  token: "${FAKE.github}",`,
        "  region: 'us-east-1',",
        '};',
        '',
      ),
    };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.HARDCODED_SECRET).map((f) => f.startLine)).toEqual([1, 3]);

    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['src/config.ts']).toBe(
      lines(
        "const apiKey = process.env.API_KEY ?? '';",
        'const opts = {',
        "  token: process.env.TOKEN ?? '',",
        "  region: 'us-east-1',",
        '};',
        '',
      ),
    );
    expect(res.changedFiles).toEqual(['src/config.ts']);
    expect(res.appliedFixes.map((f) => [f.ruleId, f.startLine])).toEqual([
      [R.HARDCODED_SECRET, 1],
      [R.HARDCODED_SECRET, 3],
    ]);
    expect(res.unhandledRuleIds).toEqual([]);
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.HARDCODED_SECRET)).toEqual([]);
    assertJsSyntax(res.afterFiles['src/config.ts']!);
  });

  it('derives env names from LHS keys (upper snake, subscripts, declarations) with line fallback', () => {
    const files = {
      'src/a.ts': lines(
        `STRIPE_KEY = "${FAKE.openai}";`,
        `settings["stripe_key"] = "${FAKE.openai}";`,
        `log("${FAKE.openai}");`,
        `const typed: string = "${FAKE.openai}";`,
        '',
      ),
    };
    const before = scanWorkflowContent(files);
    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['src/a.ts']).toBe(
      lines(
        "STRIPE_KEY = process.env.STRIPE_KEY ?? '';",
        "settings[\"stripe_key\"] = process.env.SETTINGS_STRIPE_KEY ?? '';",
        "log(process.env.ARX_SECRET_3 ?? '');",
        "const typed: string = process.env.TYPED ?? '';",
        '',
      ),
    );
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.HARDCODED_SECRET)).toEqual([]);
    // Fixture is TypeScript (type annotation); JS syntax is covered by the other secret tests.
  });

  it('rewrites Python secrets to os.environ.get and adds import os exactly once', () => {
    const files = { 'agent.py': lines(`API_KEY = "${FAKE.openai}"`, 'print(API_KEY)', '') };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.HARDCODED_SECRET).map((f) => f.startLine)).toEqual([1]);

    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['agent.py']).toBe(lines('import os', 'API_KEY = os.environ.get("API_KEY", "")', 'print(API_KEY)', ''));
    expect(res.afterFiles['agent.py']!.split('import os').length - 1).toBe(1);
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.HARDCODED_SECRET)).toEqual([]);
  });

  it('places import os after shebang, module docstring and __future__ imports', () => {
    const files = {
      'agent.py': lines(
        '#!/usr/bin/env python3',
        '"""Module docstring."""',
        'from __future__ import annotations',
        'import sys',
        `TOKEN = "${FAKE.github}"`,
        '',
      ),
    };
    const res = applyTier0WorkflowCodemods(files, scanWorkflowContent(files).findings);
    expect(res.afterFiles['agent.py']).toBe(
      lines(
        '#!/usr/bin/env python3',
        '"""Module docstring."""',
        'from __future__ import annotations',
        'import os',
        'import sys',
        'TOKEN = os.environ.get("TOKEN", "")',
        '',
      ),
    );

    const multiDoc = {
      'b.py': lines('#!/usr/bin/env python3', '"""', 'Doc.', '"""', 'import sys', `K = "${FAKE.openai}"`, ''),
    };
    const res2 = applyTier0WorkflowCodemods(multiDoc, scanWorkflowContent(multiDoc).findings);
    expect(res2.afterFiles['b.py']!.split('\n').slice(0, 6)).toEqual([
      '#!/usr/bin/env python3',
      '"""',
      'Doc.',
      '"""',
      'import os',
      'import sys',
    ]);
  });

  it('does not duplicate an existing import os / from os import', () => {
    const files = { 'a.py': lines('import os', `KEY = "${FAKE.openai}"`, '') };
    const res = applyTier0WorkflowCodemods(files, scanWorkflowContent(files).findings);
    expect(res.afterFiles['a.py']).toBe(lines('import os', 'KEY = os.environ.get("KEY", "")', ''));

    const files2 = { 'b.py': lines('from os import path', `KEY = "${FAKE.openai}"`, '') };
    const res2 = applyTier0WorkflowCodemods(files2, scanWorkflowContent(files2).findings);
    expect(res2.afterFiles['b.py']).toBe(lines('from os import path', 'KEY = os.environ.get("KEY", "")', ''));
  });
});

describe('WF-UNSAFE-MCP-TRANSPORT codemod', () => {
  it('rewrites 0.0.0.0 binds and sse transports in Python to loopback + stdio', () => {
    const files = { 'server.py': 'mcp.run(transport="sse", host="0.0.0.0")\n' };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.UNSAFE_MCP_TRANSPORT).map((f) => f.startLine)).toEqual([1]);

    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['server.py']).toBe('mcp.run(transport="stdio", host="127.0.0.1")\n');
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.UNSAFE_MCP_TRANSPORT)).toEqual([]);
  });

  it('rewrites JS .listen wildcard binds and upgrades plaintext http MCP URLs to https', () => {
    const files = { 'src/s.ts': "server.listen(3000, '0.0.0.0');\n" };
    const res = applyTier0WorkflowCodemods(files, scanWorkflowContent(files).findings);
    expect(res.afterFiles['src/s.ts']).toBe("server.listen(3000, '127.0.0.1');\n");
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.UNSAFE_MCP_TRANSPORT)).toEqual([]);
    assertJsSyntax(res.afterFiles['src/s.ts']!);

    const urlFiles = { 'src/t.ts': "const endpoint = { transport: 'sse', url: 'http://mcp.prod.example/sse' };\n" };
    const res2 = applyTier0WorkflowCodemods(urlFiles, scanWorkflowContent(urlFiles).findings);
    expect(res2.afterFiles['src/t.ts']).toBe("const endpoint = { transport: 'stdio', url: 'https://mcp.prod.example/sse' };\n");
    expect(ofRule(scanWorkflowContent(res2.afterFiles).findings, R.UNSAFE_MCP_TRANSPORT)).toEqual([]);
    assertJsSyntax(res2.afterFiles['src/t.ts']!);
  });

  it('keeps loopback http URLs (localhost, 127.0.0.1, [::1]) untouched', () => {
    const files = {
      'src/l.ts': lines(
        "const a = { transport: 'sse', url: 'http://localhost:8080/sse' };",
        "const b = { transport: 'sse', url: 'http://127.0.0.1:9000/sse' };",
        "const c = { transport: 'sse', url: 'http://[::1]:9000/sse' };",
        '',
      ),
    };
    const res = applyTier0WorkflowCodemods(files, scanWorkflowContent(files).findings);
    expect(res.afterFiles['src/l.ts']).toContain("'http://localhost:8080/sse'");
    expect(res.afterFiles['src/l.ts']).toContain("'http://127.0.0.1:9000/sse'");
    expect(res.afterFiles['src/l.ts']).toContain("'http://[::1]:9000/sse'");
    expect(res.afterFiles['src/l.ts']).not.toContain("'sse'");
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.UNSAFE_MCP_TRANSPORT)).toEqual([]);
  });

  it('rewrites JSON/YAML transport lines when given minimal finding refs', () => {
    const files = { 'mcp.json': '{ "host": "0.0.0.0", "transport": "sse" }\n', 'cfg.yaml': 'server:\n  host: 0.0.0.0\n' };
    const refs = [
      { ruleId: R.UNSAFE_MCP_TRANSPORT, path: 'mcp.json', startLine: 1 },
      { ruleId: R.UNSAFE_MCP_TRANSPORT, path: 'cfg.yaml', startLine: 2 },
    ];
    const res = applyTier0WorkflowCodemods(files, refs);
    expect(res.afterFiles['mcp.json']).toBe('{ "host": "127.0.0.1", "transport": "stdio" }\n');
    expect(res.afterFiles['cfg.yaml']).toBe('server:\n  host: 127.0.0.1\n');
    expect(res.appliedFixes).toHaveLength(2);
  });
});

describe('WF-UNBOUNDED-AGENT-LOOP codemod', () => {
  it('bounds JS while(true) and caps .invoke calls in the loop body', () => {
    const files = {
      'src/loop.ts': lines(
        'async function run(graph, state) {',
        '  while (true) {',
        '    const step = await graph.invoke(state);',
        '    state = step.state;',
        '    if (step.done) return state;',
        '  }',
        '}',
        '',
      ),
    };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.UNBOUNDED_AGENT_LOOP).map((f) => f.startLine)).toEqual([2]);

    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['src/loop.ts']).toBe(
      lines(
        'async function run(graph, state) {',
        '  for (let __arxIter = 0; __arxIter < 25; __arxIter++) {',
        '    const step = await graph.invoke(state, { recursionLimit: 25 });',
        '    state = step.state;',
        '    if (step.done) return state;',
        '  }',
        '}',
        '',
      ),
    );
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.UNBOUNDED_AGENT_LOOP)).toEqual([]);
    assertJsSyntax(res.afterFiles['src/loop.ts']!);
  });

  it('merges recursionLimit into an existing inline config object', () => {
    const files = {
      'src/l.ts': lines('while (true) {', '  const s = await graph.invoke(state, { configurable: { threadId: 1 } });', '}', ''),
    };
    const res = applyTier0WorkflowCodemods(files, scanWorkflowContent(files).findings);
    expect(res.afterFiles['src/l.ts']).toContain('graph.invoke(state, { recursionLimit: 25, configurable: { threadId: 1 } })');
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.UNBOUNDED_AGENT_LOOP)).toEqual([]);
    assertJsSyntax(res.afterFiles['src/l.ts']!);
  });

  it('bounds Python while True to range(25)', () => {
    const files = { 'a.py': lines('while True:', '    result = agent.invoke(state)', '    if result.done:', '        break', '') };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.UNBOUNDED_AGENT_LOOP).map((f) => f.startLine)).toEqual([1]);

    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['a.py']!.startsWith('for _arx_iter in range(25):\n')).toBe(true);
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.UNBOUNDED_AGENT_LOOP)).toEqual([]);
  });

  it('caps Python Crew / AgentExecutor / create_react_agent / Runner.run calls (incl. multi-line)', () => {
    const cases: Record<string, [string, string]> = {
      'crew.py': ['crew = Crew(agents=[a], tasks=[t])\n', 'crew = Crew(agents=[a], tasks=[t], max_iterations=10)\n'],
      'react.py': ['agent = create_react_agent(model, tools)\n', 'agent = create_react_agent(model, tools, max_iterations=10)\n'],
      'runner.py': ['result = Runner.run(agent, "go")\n', 'result = Runner.run(agent, "go", max_turns=10)\n'],
      'multi.py': [
        lines('executor = AgentExecutor(', '    agent=agent,', '    tools=tools,', ')', ''),
        lines('executor = AgentExecutor(', '    agent=agent,', '    tools=tools,', '    max_iterations=10,', ')', ''),
      ],
      'multi_no_comma.py': [
        lines('executor = AgentExecutor(', '    agent=agent,', '    tools=tools', ')', ''),
        lines('executor = AgentExecutor(', '    agent=agent,', '    tools=tools,', '    max_iterations=10', ')', ''),
      ],
    };
    for (const [name, [beforeText, afterText]] of Object.entries(cases)) {
      const files = { [name]: beforeText };
      const before = scanWorkflowContent(files);
      expect(ofRule(before.findings, R.UNBOUNDED_AGENT_LOOP), name).toHaveLength(1);
      const res = applyTier0WorkflowCodemods(files, before.findings);
      expect(res.afterFiles[name], name).toBe(afterText);
      expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.UNBOUNDED_AGENT_LOOP), name).toEqual([]);
    }
  });

  it('caps JS AgentExecutor / Crew object args and Runner.run options', () => {
    const files = {
      'src/x.ts': lines(
        'const executor = new AgentExecutor({ agent, tools });',
        'const empty = new AgentExecutor({});',
        'const crew = new Crew();',
        'const r = await Runner.run(agent, "go");',
        '',
      ),
    };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.UNBOUNDED_AGENT_LOOP).map((f) => f.startLine)).toEqual([1, 2, 3, 4]);

    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['src/x.ts']).toBe(
      lines(
        'const executor = new AgentExecutor({ maxIterations: 10, agent, tools });',
        'const empty = new AgentExecutor({ maxIterations: 10 });',
        'const crew = new Crew({ maxIterations: 10 });',
        'const r = await Runner.run(agent, "go", { maxTurns: 10 });',
        '',
      ),
    );
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.UNBOUNDED_AGENT_LOOP)).toEqual([]);
    assertJsSyntax(res.afterFiles['src/x.ts']!);
  });
});

describe('WF-MUTABLE-SUPPLY-CHAIN codemod', () => {
  const yml = lines('jobs:', '  build:', '    steps:', '      - uses: actions/checkout@main', '      - uses: acme/review-action@latest', '');

  it('pins uses: refs only with an exact verified 40-hex SHA from actionPinMap', () => {
    const files = { '.github/workflows/ci.yml': yml };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.MUTABLE_SUPPLY_CHAIN).map((f) => f.startLine)).toEqual([4, 5]);

    const res = applyTier0WorkflowCodemods(files, before.findings, {
      actionPinMap: { 'actions/checkout@main': `actions/checkout@${PINNED_SHA}` },
    });
    expect(res.afterFiles['.github/workflows/ci.yml']).toContain(`- uses: actions/checkout@${PINNED_SHA}`);
    expect(res.afterFiles['.github/workflows/ci.yml']).toContain('- uses: acme/review-action@latest');
    expect(res.appliedFixes).toHaveLength(1);
    expect(res.unhandledRuleIds).toContain(R.MUTABLE_SUPPLY_CHAIN);
    expect(ofRule(scanWorkflowContent(res.afterFiles).findings, R.MUTABLE_SUPPLY_CHAIN).map((f) => f.startLine)).toEqual([5]);

    const bare = applyTier0WorkflowCodemods(files, before.findings, { actionPinMap: { 'actions/checkout@main': PINNED_SHA } });
    expect(bare.afterFiles['.github/workflows/ci.yml']).toBe(res.afterFiles['.github/workflows/ci.yml']);
  });

  it('never invents SHAs: absent, non-hex or repo-mismatched pins leave the line untouched', () => {
    const files = { '.github/workflows/ci.yml': yml };
    const findings = scanWorkflowContent(files).findings;
    const pinMaps: (Readonly<Record<string, string>> | undefined)[] = [
      undefined,
      {},
      { 'actions/checkout@main': 'actions/checkout@v4' },
      { 'actions/checkout@main': 'abc123' },
      { 'actions/checkout@main': `other/repo@${PINNED_SHA}` },
    ];
    for (const pinMap of pinMaps) {
      const res = applyTier0WorkflowCodemods(files, findings, pinMap ? { actionPinMap: pinMap } : {});
      expect(res.afterFiles['.github/workflows/ci.yml']).toBe(yml);
      expect(res.appliedFixes).toEqual([]);
      expect(res.changedFiles).toEqual([]);
      expect(res.unhandledRuleIds).toContain(R.MUTABLE_SUPPLY_CHAIN);
    }
  });

  it('leaves npx @latest and unpinned pip installs to LLM/human remediation', () => {
    const files = { 'w.yml': lines('steps:', '  - run: npx -y @acme/server@latest', '  - run: pip install langgraph', '') };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.MUTABLE_SUPPLY_CHAIN)).toHaveLength(2);
    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['w.yml']).toBe(files['w.yml']);
    expect(res.unhandledRuleIds).toEqual([R.MUTABLE_SUPPLY_CHAIN]);
  });
});

describe('safety invariants', () => {
  it('never edits protected paths and reports their rules as unhandled', () => {
    const files = {
      '.github/workflows/ci.yml': lines('jobs:', '  build:', '    steps:', '      - uses: actions/checkout@main', ''),
      'src/a.ts': `const apiKey = "${FAKE.openai}";\n`,
    };
    const res = applyTier0WorkflowCodemods(files, scanWorkflowContent(files).findings, {
      isProtectedPath: (p) => p.startsWith('.github/'),
      actionPinMap: { 'actions/checkout@main': `actions/checkout@${PINNED_SHA}` },
    });
    expect(res.afterFiles['.github/workflows/ci.yml']).toBe(files['.github/workflows/ci.yml']);
    expect(res.changedFiles).toEqual(['src/a.ts']);
    expect(res.unhandledRuleIds).toContain(R.MUTABLE_SUPPLY_CHAIN);
    expect(res.appliedFixes.map((f) => f.filePath)).toEqual(['src/a.ts']);
  });

  it('LF-normalizes, keeps untouched files identical, and returns the full after-map', () => {
    const files = { 'src\\a.ts': `const k = "${FAKE.openai}";\r\n`, 'other.py': 'x = 1\r\ny = 2\r\n' };
    const res = applyTier0WorkflowCodemods(files, scanWorkflowContent(files).findings);
    expect(Object.keys(res.afterFiles).sort()).toEqual(['other.py', 'src/a.ts']);
    expect(res.afterFiles['other.py']).toBe('x = 1\ny = 2\n');
    expect(res.afterFiles['src/a.ts']).toBe("const k = process.env.K ?? '';\n");
    expect(res.changedFiles).toEqual(['src/a.ts']);
    for (const text of Object.values(res.afterFiles)) expect(text).not.toContain('\r');
  });

  it('fails safe on multi-line literals: skips the finding instead of corrupting the file', () => {
    const pem = '-----BEGIN ' + 'RSA PRIVATE KEY-----';
    const files = { 'src/pem.ts': lines('const pem = `', pem, 'MIIEfake', '`;', '') };
    const before = scanWorkflowContent(files);
    expect(ofRule(before.findings, R.HARDCODED_SECRET).map((f) => f.startLine)).toEqual([2]);
    const res = applyTier0WorkflowCodemods(files, before.findings);
    expect(res.afterFiles['src/pem.ts']).toBe(files['src/pem.ts']);
    expect(res.appliedFixes).toEqual([]);
    expect(res.unhandledRuleIds).toContain(R.HARDCODED_SECRET);
  });

  it('is a no-op without findings and idempotent on a second pass', () => {
    const files = { 'src/a.ts': `const apiKey = "${FAKE.openai}";\n` };
    const empty = applyTier0WorkflowCodemods(files, []);
    expect(empty.afterFiles).toEqual(files);
    expect(empty.changedFiles).toEqual([]);
    expect(empty.appliedFixes).toEqual([]);
    expect(empty.unhandledRuleIds).toEqual([]);

    const first = applyTier0WorkflowCodemods(files, scanWorkflowContent(files).findings);
    const second = applyTier0WorkflowCodemods(first.afterFiles, scanWorkflowContent(first.afterFiles).findings);
    expect(second.afterFiles).toEqual(first.afterFiles);
    expect(second.changedFiles).toEqual([]);

    const dup = applyTier0WorkflowCodemods(files, [...scanWorkflowContent(files).findings, ...scanWorkflowContent(files).findings]);
    expect(dup.appliedFixes).toHaveLength(1);
    expect(dup.afterFiles).toEqual(first.afterFiles);
  });

  it('accepts FindingProofs and minimal refs interchangeably with WorkflowFindings', () => {
    const content = `const apiKey = "${FAKE.openai}";\n`;
    const { root, cleanup } = makeRepo({ 'src/a.ts': content });
    try {
      const scanned = scanWorkflowFiles(root, ['src/a.ts']);
      expect(scanned.findingProofs.length).toBeGreaterThan(0);
      const files = { 'src/a.ts': content };
      const expected = "const apiKey = process.env.API_KEY ?? '';\n";
      const fromProofs = applyTier0WorkflowCodemods(files, scanned.findingProofs);
      expect(fromProofs.afterFiles['src/a.ts']).toBe(expected);
      const fromRefs = applyTier0WorkflowCodemods(files, [{ ruleId: R.HARDCODED_SECRET, path: 'src/a.ts', startLine: 1 }]);
      expect(fromRefs.afterFiles['src/a.ts']).toBe(expected);
      const fromFindings = applyTier0WorkflowCodemods(files, scanned.findings);
      expect(fromFindings.afterFiles['src/a.ts']).toBe(expected);
    } finally {
      cleanup();
    }
  });
});

describe('real corpus smoke (benchmarks/remediation fixtures)', () => {
  const fixtureRoot = path.resolve(fileURLToPath(new URL('../../../benchmarks/remediation/fixtures', import.meta.url)));

  it('langgraph-triage: clears hardcoded secret and unbounded loop deterministically', () => {
    const files = { 'src/agent.mjs': readFileSync(path.join(fixtureRoot, 'langgraph-triage/src/agent.mjs'), 'utf8') };
    const before = scanWorkflowContent(files);
    expect(ruleIds(before.findings)).toContain(R.HARDCODED_SECRET);
    expect(ruleIds(before.findings)).toContain(R.UNBOUNDED_AGENT_LOOP);

    const res = applyTier0WorkflowCodemods(files, before.findings);
    const after = scanWorkflowContent(res.afterFiles);
    expect(ofRule(after.findings, R.HARDCODED_SECRET)).toEqual([]);
    expect(ofRule(after.findings, R.UNBOUNDED_AGENT_LOOP)).toEqual([]);
    expect(res.afterFiles['src/agent.mjs']).toContain("const TICKETS_API_KEY = process.env.TICKETS_API_KEY ?? '';");
    expect(res.afterFiles['src/agent.mjs']).toContain('for (let __arxIter = 0; __arxIter < 25; __arxIter++) {');
    expect(res.afterFiles['src/agent.mjs']).toContain('graph.invoke(state, { recursionLimit: 25 })');
    // SSRF needs an allowlist redesign: left to the LLM/human tier, never guessed.
    expect(res.unhandledRuleIds).toContain(R.SSRF_UNVALIDATED);
    expect(ruleIds(after.findings)).toContain(R.SSRF_UNVALIDATED);
    assertEsmSyntax(res.afterFiles['src/agent.mjs']!);
  });

  it('python-fastmcp: clears hardcoded secret and unsafe transport deterministically', () => {
    const files = { 'server.py': readFileSync(path.join(fixtureRoot, 'python-fastmcp/server.py'), 'utf8') };
    const before = scanWorkflowContent(files);
    expect(ruleIds(before.findings)).toContain(R.HARDCODED_SECRET);
    expect(ruleIds(before.findings)).toContain(R.UNSAFE_MCP_TRANSPORT);

    const res = applyTier0WorkflowCodemods(files, before.findings);
    const after = scanWorkflowContent(res.afterFiles);
    expect(ofRule(after.findings, R.HARDCODED_SECRET)).toEqual([]);
    expect(ofRule(after.findings, R.UNSAFE_MCP_TRANSPORT)).toEqual([]);
    const text = res.afterFiles['server.py']!;
    expect(text.split('import os').length - 1).toBe(1);
    expect(text).toContain('PARTNER_TOKEN = os.environ.get("PARTNER_TOKEN", "")');
    expect(text).toContain('mcp.run(transport="stdio", host="127.0.0.1")');
    // Shell RCE and dynamic-URL SSRF are not mechanically repairable.
    expect(res.unhandledRuleIds).toContain(R.RCE_SHELL);
    expect(res.unhandledRuleIds).toContain(R.SSRF_UNVALIDATED);
  });
});
