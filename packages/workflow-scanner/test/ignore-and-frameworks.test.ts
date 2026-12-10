import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { FindingProofSchema, verifyFindingGrounding } from '@arx-sec/verifier-kernel';
import { compileIgnoreMatcher, loadArxIgnore, parseIgnoreText } from '../src/ignore.js';
import { ruleById, WF_RULE_IDS as R } from '../src/rules.js';
import {
  buildWorkflowRepoIr,
  draftCatalogLookup,
  listWorkflowFiles,
  scanWorkflowContent,
  scanWorkflowFiles,
  scanWorkflowRepo,
  type WorkflowScanResult,
} from '../src/scanner.js';
import { detect, makeRepo } from './helpers.js';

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

function withRepo<T>(files: Record<string, string>, fn: (root: string, r: WorkflowScanResult) => T): T {
  const repo = makeRepo(files);
  try {
    return fn(repo.root, scanWorkflowRepo(repo.root));
  } finally {
    repo.cleanup();
  }
}

// ------------------------------------------------------------------------------------------
// .arxignore parsing & matching
// ------------------------------------------------------------------------------------------
describe('parseIgnoreText / loadArxIgnore', () => {
  it('skips blanks and comments; parses negation, trailing / and anchoring', () => {
    const rules = parseIgnoreText('# comment\n\nspike/results/\n!keep.py\n/root-only\n**/dump.json\n');
    expect(rules.map((r) => r.pattern)).toEqual(['spike/results/', '!keep.py', '/root-only', '**/dump.json']);
    expect(rules.map((r) => r.negated)).toEqual([false, true, false, false]);
    expect(rules.map((r) => r.dirOnly)).toEqual([true, false, false, false]);
  });

  it('loadArxIgnore returns [] when absent and LF-normalizes CRLF files', () => {
    withRepo({ 'src/app.py': 'x = 1\n' }, (root) => {
      expect(loadArxIgnore(root)).toEqual([]);
    });
    withRepo({ '.arxignore': '# benchmark dumps\r\nspike/results/\r\n' }, (root) => {
      expect(loadArxIgnore(root).map((r) => r.pattern)).toEqual(['spike/results/']);
    });
  });
});

describe('compileIgnoreMatcher', () => {
  it('honors directory prefixes, *, **, ?, leading / and ! negation (last match wins)', () => {
    const m = compileIgnoreMatcher([
      'spike/results/',
      '*.log',
      '**/dump.json',
      'temp?.py',
      '/build',
      '!build/keep.py',
      '!spike/results/keep.py',
    ]);
    expect(m('spike/results/bench.json')).toBe(true);
    expect(m('spike/results/deep/nested.json')).toBe(true);
    expect(m('spike/other.json')).toBe(false);
    expect(m('a/b/debug.log')).toBe(true);
    expect(m('x/dump.json')).toBe(true);
    expect(m('dump.json')).toBe(true);
    expect(m('temp1.py')).toBe(true);
    expect(m('temp12.py')).toBe(false);
    expect(m('build/out.js')).toBe(true);
    expect(m('src/build/out.js')).toBe(false);
    expect(m('build/keep.py')).toBe(false);
    expect(m('spike/results/keep.py')).toBe(false);
    expect(m('src\\app.py')).toBe(false);
  });

  it('CLI patterns are applied after .arxignore file rules and override them', () => {
    const m = compileIgnoreMatcher(['!src/app.py'], parseIgnoreText('*.py\n'));
    expect(m('src/app.py')).toBe(false);
    expect(m('src/other.py')).toBe(true);
    expect(compileIgnoreMatcher([])('anything.ts')).toBe(false);
  });
});

describe('.arxignore / --ignore wiring', () => {
  const FILES = {
    '.arxignore': '# benchmark dumps\nspike/results/\n',
    'spike/results/dump.py': 'import os\nos.system(cmd)\n',
    'src/app.py': 'import os\nos.system(cmd)\n',
  };

  it('listWorkflowFiles and scanWorkflowRepo exclude ignored directories', () => {
    withRepo(FILES, (root, r) => {
      expect(listWorkflowFiles(root)).toEqual(['src/app.py']);
      expect(r.filesScanned).toBe(1);
      expect(r.findings.map((f) => f.path)).toEqual(['src/app.py']);
      expectGrounded(root, r);
    });
  });

  it('respectArxignore: false scans the ignored files again', () => {
    withRepo(FILES, (root) => {
      expect(listWorkflowFiles(root, { respectArxignore: false })).toEqual(['spike/results/dump.py', 'src/app.py']);
      const r = scanWorkflowRepo(root, { respectArxignore: false });
      expect(r.filesScanned).toBe(2);
      expect(r.findings.some((f) => f.path === 'spike/results/dump.py')).toBe(true);
    });
  });

  it('ignorePatterns (CLI --ignore) filters files and can re-include via negation', () => {
    withRepo(FILES, (root) => {
      expect(scanWorkflowRepo(root, { ignorePatterns: ['src/'] }).filesScanned).toBe(0);
      const r = scanWorkflowRepo(root, { ignorePatterns: ['!spike/results/dump.py'] });
      expect(r.filesScanned).toBe(2);
      expect(r.findings.some((f) => f.path === 'spike/results/dump.py')).toBe(true);
      expectGrounded(root, r);
    });
  });

  it('scanWorkflowFiles filters explicitly passed paths too', () => {
    withRepo(FILES, (root) => {
      const r = scanWorkflowFiles(root, ['spike/results/dump.py', 'src/app.py']);
      expect(r.filesScanned).toBe(1);
      expect(r.findings.map((f) => f.path)).toEqual(['src/app.py']);
      const r2 = scanWorkflowFiles(root, ['spike/results/dump.py', 'src/app.py'], { respectArxignore: false });
      expect(r2.filesScanned).toBe(2);
    });
  });

  it('scanWorkflowContent honors ignorePatterns', () => {
    const files = { 'spike/results/dump.py': 'os.system(cmd)\n', 'src/app.py': 'os.system(cmd)\n' };
    expect(scanWorkflowContent(files).findings).toHaveLength(2);
    const r = scanWorkflowContent(files, { ignorePatterns: ['spike/'] });
    expect(r.findings.map((f) => f.path)).toEqual(['src/app.py']);
  });

  it('buildWorkflowRepoIr excludes ignored artifacts and honors respectArxignore: false', () => {
    const files = { ...FILES, 'package.json': '{"name":"demo"}\n' };
    withRepo(files, (root) => {
      const ir = buildWorkflowRepoIr(root);
      expect(ir.source.entrypoint.path).toBe('package.json');
      expect(ir.artifacts.map((a) => a.path)).toEqual(['src/app.py']);
      const ir2 = buildWorkflowRepoIr(root, { respectArxignore: false });
      expect(ir2.artifacts.map((a) => a.path)).toEqual(['spike/results/dump.py', 'src/app.py']);
      const ir3 = buildWorkflowRepoIr(root, { ignorePatterns: ['src/'] });
      expect(ir3.artifacts.map((a) => a.path)).toEqual([]);
    });
  });
});

// ------------------------------------------------------------------------------------------
// Framework coverage: vulnerable (detected + 100% grounded) vs hardened (0 findings, PASS)
// ------------------------------------------------------------------------------------------
const VULN_FASTMCP = lines(
  'from mcp.server.fastmcp import FastMCP',
  'mcp = FastMCP("ops")',
  '',
  '@mcp.tool()',
  'def read_status() -> str:',
  '    return "ok"',
  '',
  'mcp.run(transport="sse", host="0.0.0.0")',
  '',
);
const SAFE_FASTMCP = lines(
  'from mcp.server.fastmcp import FastMCP',
  'mcp = FastMCP("ops")',
  '',
  '@mcp.tool()',
  'def read_status() -> str:',
  '    return "ok"',
  '',
  'def authenticate(request):',
  '    return verifyToken(request.headers.get("authorization"))',
  '',
  'mcp.run(transport="sse", host="0.0.0.0")',
  '',
);
const VULN_LANGGRAPH = lines(
  'from langgraph.prebuilt import create_react_agent',
  'agent = create_react_agent(model, tools)',
  'result = agent.invoke({"messages": [("user", "go")]})',
  '',
);
const SAFE_LANGGRAPH = lines(
  'from langgraph.prebuilt import create_react_agent',
  'agent = create_react_agent(model, tools)',
  'result = agent.invoke({"messages": [("user", "go")]}, config={"recursion_limit": 25})',
  '',
);
const VULN_CREWAI = lines(
  'from crewai import Agent',
  'from crewai_tools import CodeInterpreterTool',
  'researcher = Agent(role="ops", allow_code_execution=True)',
  'analyst = Agent(role="data", tools=[CodeInterpreterTool()])',
  '',
);
const SAFE_CREWAI = lines(
  'from crewai import Agent',
  'from crewai_tools import CodeInterpreterTool',
  'researcher = Agent(role="ops", allow_code_execution=True, code_execution_config={"sandbox": "docker"})',
  'analyst = Agent(role="data", tools=[CodeInterpreterTool(sandbox="e2b")])',
  '',
);
const VULN_OPENAI_AGENTS = lines(
  'from agents import function_tool, Runner',
  '@function_tool',
  'def delete_user(user_id: str) -> str:',
  '    db.users.delete(user_id)',
  '    return "deleted"',
  'result = Runner.run(agent, "clean up inactive accounts")',
  '',
);
const SAFE_OPENAI_AGENTS = lines(
  'from agents import function_tool, Runner',
  '@function_tool',
  'def delete_user(user_id: str, approval_token: str) -> str:',
  '    require_approval(approval_token)',
  '    db.users.delete(user_id)',
  '    record_audit("delete_user", user_id)',
  '    return "deleted"',
  'result = Runner.run(agent, "clean up inactive accounts", max_turns=5)',
  '',
);

describe('agent framework coverage (disk-grounded e2e)', () => {
  it('Python FastMCP: sse on 0.0.0.0 without auth is detected and grounded; auth middleware passes', () => {
    withRepo({ 'server.py': VULN_FASTMCP }, (root, r) => {
      expect(r.findings.map((f) => f.ruleId)).toEqual([R.UNSAFE_MCP_TRANSPORT]);
      expect(r.findings[0]?.startLine).toBe(8);
      expect(r.verdict).toBe('FAIL_L1');
      expectGrounded(root, r);
    });
    withRepo({ 'server.py': SAFE_FASTMCP }, (_root, r) => {
      expect(r.findings).toEqual([]);
      expect(r.verdict).toBe('PASS');
      expect(r.exitCode).toBe(0);
    });
  });

  it('LangGraph: create_react_agent without recursion_limit is detected and grounded; with cap passes', () => {
    withRepo({ 'agent.py': VULN_LANGGRAPH }, (root, r) => {
      expect(r.findings.map((f) => f.ruleId)).toEqual([R.UNBOUNDED_AGENT_LOOP]);
      expect(r.findings[0]?.startLine).toBe(2);
      expectGrounded(root, r);
    });
    withRepo({ 'agent.py': SAFE_LANGGRAPH }, (_root, r) => {
      expect(r.findings).toEqual([]);
      expect(r.verdict).toBe('PASS');
    });
  });

  it('CrewAI: allow_code_execution / CodeInterpreterTool without sandbox is detected and grounded; sandbox passes', () => {
    withRepo({ 'crew.py': VULN_CREWAI }, (root, r) => {
      expect(r.findings.map((f) => f.ruleId)).toEqual([R.RCE_SHELL, R.RCE_SHELL]);
      expect(startLines(r.findings)).toEqual([3, 4]);
      expect(r.verdict).toBe('FAIL_L1');
      expectGrounded(root, r);
    });
    withRepo({ 'crew.py': SAFE_CREWAI }, (_root, r) => {
      expect(r.findings).toEqual([]);
      expect(r.verdict).toBe('PASS');
    });
  });

  it('CrewAI: allow_delegation=True with wildcard tools is over-privileged; scoped tools pass', () => {
    withRepo({ 'crew.py': 'boss = Agent(role="lead", allow_delegation=True, allowed_tools=["*"])\n' }, (root, r) => {
      expect(r.findings.map((f) => f.ruleId)).toEqual([R.OVERPRIVILEGED_AGENT]);
      expectGrounded(root, r);
    });
    withRepo({ 'crew.py': 'boss = Agent(role="lead", allow_delegation=True, allowed_tools=["search", "read_file"])\n' }, (_root, r) => {
      expect(r.findings).toEqual([]);
      expect(r.verdict).toBe('PASS');
    });
  });

  it('OpenAI Agents: @function_tool destructive handler + Runner.run without max_turns is detected and grounded; hardened passes', () => {
    withRepo({ 'agent.py': VULN_OPENAI_AGENTS }, (root, r) => {
      expect(new Set(r.findings.map((f) => f.ruleId))).toEqual(
        new Set([R.MISSING_HITL, R.MISSING_AUDIT_LOG, R.UNBOUNDED_AGENT_LOOP]),
      );
      expect(r.verdict).toBe('FAIL_L1');
      expectGrounded(root, r);
    });
    withRepo({ 'agent.py': SAFE_OPENAI_AGENTS }, (_root, r) => {
      expect(r.findings).toEqual([]);
      expect(r.verdict).toBe('PASS');
      expect(r.exitCode).toBe(0);
    });
  });
});

describe('new rule detection details', () => {
  it('WF-UNSAFE-MCP-TRANSPORT: 0.0.0.0 binds, sse/streamable-http transports, auth guards exempt', () => {
    expect(startLines(detect(R.UNSAFE_MCP_TRANSPORT, 'a.py', 'mcp.run(transport="streamable-http")'))).toEqual([1]);
    expect(startLines(detect(R.UNSAFE_MCP_TRANSPORT, 's.ts', "server.listen(3000, '0.0.0.0');"))).toEqual([1]);
    expect(startLines(detect(R.UNSAFE_MCP_TRANSPORT, 'c.json', '{ "host": "0.0.0.0" }'))).toEqual([]); // config-only kinds are not server code
    expect(startLines(detect(R.UNSAFE_MCP_TRANSPORT, 'a.py', 'config = {"host": "0.0.0.0", "port": 8080}'))).toEqual([1]);
    expect(detect(R.UNSAFE_MCP_TRANSPORT, 'a.py', lines('headers = {"x-api-key": key}', 'mcp.run(transport="sse")'))).toEqual([]);
    expect(detect(R.UNSAFE_MCP_TRANSPORT, 'test/a.py', 'mcp.run(transport="sse")')).toEqual([]);
  });

  it('WF-UNBOUNDED-AGENT-LOOP: AgentExecutor/Crew/while loops, any documented cap exempts', () => {
    expect(startLines(detect(R.UNBOUNDED_AGENT_LOOP, 'a.py', 'executor = AgentExecutor(agent=agent, tools=tools)'))).toEqual([1]);
    expect(startLines(detect(R.UNBOUNDED_AGENT_LOOP, 'a.py', 'crew = Crew(agents=[a], tasks=[t])'))).toEqual([1]);
    expect(startLines(detect(R.UNBOUNDED_AGENT_LOOP, 'a.py', lines('while True:', '    result = agent.invoke(state)')))).toEqual([1]);
    expect(startLines(detect(R.UNBOUNDED_AGENT_LOOP, 'a.ts', lines('while (true) {', '  await runner.run(step);', '}')))).toEqual([1]);
    expect(detect(R.UNBOUNDED_AGENT_LOOP, 'a.py', lines('while True:', '    result = agent.invoke(state)', '    if steps > max_steps: break'))).toEqual([]);
    expect(detect(R.UNBOUNDED_AGENT_LOOP, 'a.py', lines('crew = Crew(agents=[a])', 'crew.kickoff(max_rpm=10)'))).toEqual([]);
    expect(detect(R.UNBOUNDED_AGENT_LOOP, 'a.py', lines('while True:', '    time.sleep(1)'))).toEqual([]);
  });

  it('WF-RCE-SHELL: pickle.loads and yaml.load without SafeLoader; SafeLoader/safe_load exempt', () => {
    expect(startLines(detect(R.RCE_SHELL, 'a.py', lines('data = pickle.loads(blob)', 'cfg = yaml.load(stream)')))).toEqual([1, 2]);
    expect(detect(R.RCE_SHELL, 'a.py', lines('cfg = yaml.load(stream, Loader=yaml.SafeLoader)', 'safe = yaml.safe_load(stream)'))).toEqual([]);
    expect(detect(R.RCE_SHELL, 'a.py', lines('cfg = yaml.load(', '    stream,', '    Loader=yaml.SafeLoader,', ')'))).toEqual([]);
  });

  it('WF-OVERPRIVILEGED-AGENT: tool_choice required and shell tools without allowlist', () => {
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, 'a.py', 'llm.bind_tools(tools, tool_choice="required")'))).toEqual([1]);
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, 'a.ts', "const opts = { tool_choice: 'required' };"))).toEqual([1]);
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, 'a.py', 'shell = BashTool()'))).toEqual([1]);
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, 'a.py', 'tools = [ShellTool(), TerminalTool()]'))).toEqual([1]);
    expect(detect(R.OVERPRIVILEGED_AGENT, 'a.py', lines('ALLOWED_COMMANDS = ["ls", "git"]', 'shell = BashTool()'))).toEqual([]);
    expect(detect(R.OVERPRIVILEGED_AGENT, 'a.py', lines('allowed_tools=["read_file"]', 'shell = BashTool()'))).toEqual([]);
  });

  it('WF-MISSING-HITL: @mcp.tool / @tool / @function_tool destructive handlers need a guard', () => {
    const vuln = lines('@tool', 'def deploy_prod_release(tag):', '    subprocess.run(["deploy", tag])');
    expect(startLines(detect(R.MISSING_HITL, 'a.py', vuln))).toEqual([2]);
    const safe = lines('@tool', 'def deploy_prod_release(tag, approval):', '    require_approval(approval)', '    subprocess.run(["deploy", tag])');
    expect(detect(R.MISSING_HITL, 'a.py', safe)).toEqual([]);
    const interrupt = lines('@mcp.tool()', 'def drop_database(name):', '    interrupt(f"confirm drop {name}")', '    db.drop(name)');
    expect(detect(R.MISSING_HITL, 'a.py', interrupt)).toEqual([]);
  });

  it('new rules declare the specified risk classes on the frozen ProductionRisk enum', () => {
    const transport = ruleById(R.UNSAFE_MCP_TRANSPORT)!;
    expect(transport.riskClass).toBe('unsafe-transport');
    expect(transport.severity).toBe('high');
    // 'unauthorized-egress' is not a member of the frozen enum; closest valid member is used.
    expect(transport.productionRisk).toBe('destructive-agency');
    const loop = ruleById(R.UNBOUNDED_AGENT_LOOP)!;
    expect(loop.riskClass).toBe('unbounded-autonomy');
    expect(loop.severity).toBe('medium');
    expect(loop.productionRisk).toBe('destructive-agency');
  });
});

// ------------------------------------------------------------------------------------------
// Zero-regression pin on the shipped non-compliant example
// ------------------------------------------------------------------------------------------
describe('examples/non-compliant-mcp-server regression', () => {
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
