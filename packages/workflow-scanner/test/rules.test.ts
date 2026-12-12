import { describe, expect, it } from 'vitest';
import { ProductionRiskSchema } from '@arx-sec/verifier-kernel';
import { WF_RULE_IDS as R, WF_RULES } from '../src/rules.js';
import { draftCatalogLookup } from '../src/scanner.js';
import {
  detect,
  FAKE,
  PINNED_SHA,
  SAFE_PY_AGENT,
  SAFE_TS_SERVER,
  SAFE_WORKFLOW_YML,
  VULN_PY_AGENT,
  VULN_TS_SERVER,
  VULN_WORKFLOW_YML,
} from './helpers.js';

const lines = (...l: string[]) => l.join('\n');
const startLines = (ms: { startLine: number }[]) => ms.map((m) => m.startLine);

describe('WF_RULES registry', () => {
  it('declares the 10 canonical rules with valid risks and resolvable catalog controls', () => {
    expect(WF_RULES.map((r) => r.id)).toEqual(Object.values(R));
    const lookup = draftCatalogLookup();
    for (const rule of WF_RULES) {
      expect(ProductionRiskSchema.safeParse(rule.productionRisk).success).toBe(true);
      expect(rule.controlIds.length).toBeGreaterThan(0);
      for (const id of rule.controlIds) expect(lookup.getControl(id), `${rule.id} -> ${id}`).not.toBeNull();
    }
    expect(Object.fromEntries(WF_RULES.map((r) => [r.id, r.severity]))).toEqual({
      [R.RCE_SHELL]: 'critical',
      [R.MISSING_HITL]: 'high',
      [R.SSRF_UNVALIDATED]: 'high',
      [R.HARDCODED_SECRET]: 'critical',
      [R.OVERPRIVILEGED_AGENT]: 'high',
      [R.MUTABLE_SUPPLY_CHAIN]: 'medium',
      [R.MISSING_AUDIT_LOG]: 'medium',
      [R.UNSAFE_MCP_TRANSPORT]: 'high',
      [R.UNBOUNDED_AGENT_LOOP]: 'medium',
      [R.PROMPT_INJECTION_SINK]: 'high',
    });
  });
});

describe('WF-RCE-SHELL', () => {
  it('catches execSync, spawn(shell:true), eval and new Function in TS/JS', () => {
    expect(startLines(detect(R.RCE_SHELL, 'src/server.ts', VULN_TS_SERVER))).toEqual([8]);
    const spawnSrc = lines("import { spawn } from 'node:child_process';", 'spawn(cmd, {', '  shell: true,', '});');
    expect(detect(R.RCE_SHELL, 'src/run.mjs', spawnSrc)).toMatchObject([{ startLine: 2, endLine: 3 }]);
    expect(startLines(detect(R.RCE_SHELL, 'src/x.js', lines('const v = eval(input.code);', 'const f = new Function(args.body);')))).toEqual([1, 2]);
    expect(startLines(detect(R.RCE_SHELL, 'src/x.js', lines("const cp = require('child_process');", 'cp.exec(cmd);')))).toEqual([2]);
  });

  it('catches subprocess shell=True, os.system and exec in Python', () => {
    expect(startLines(detect(R.RCE_SHELL, 'agent/tools.py', VULN_PY_AGENT))).toEqual([9]);
    expect(startLines(detect(R.RCE_SHELL, 'a.py', lines('import os', 'os.system("rm " + path)', 'exec(code)')))).toEqual([2, 3]);
    const multi = lines('subprocess.check_output(', '    cmd,', '    shell=True,', ')');
    expect(detect(R.RCE_SHELL, 'a.py', multi)).toMatchObject([{ startLine: 1, endLine: 3 }]);
  });

  it('has zero false positives on execFileSync allowlists, RegExp.exec, comments and test files', () => {
    expect(detect(R.RCE_SHELL, 'src/server.ts', SAFE_TS_SERVER)).toEqual([]);
    expect(detect(R.RCE_SHELL, 'agent/tools.py', SAFE_PY_AGENT)).toEqual([]);
    expect(detect(R.RCE_SHELL, 'src/re.ts', 'const m = /x/.exec(s); const n = pattern.exec(s);')).toEqual([]);
    expect(detect(R.RCE_SHELL, 'test/server.test.ts', VULN_TS_SERVER)).toEqual([]);
    expect(detect(R.RCE_SHELL, 'src/a.ts', lines("import cp from 'node:child_process';", '/* execSync(cmd) */', '/* * eval(x) */'))).toEqual([]);
  });
});

describe('WF-MISSING-HITL', () => {
  it('catches destructive handlers without a confirmation guard', () => {
    expect(startLines(detect(R.MISSING_HITL, 'src/server.ts', VULN_TS_SERVER))).toEqual([16]);
    expect(startLines(detect(R.MISSING_HITL, 'agent/tools.py', VULN_PY_AGENT))).toEqual([15, 16]);
    expect(startLines(detect(R.MISSING_HITL, 'src/t.ts', "export const tool = { name: 'wipe', annotations: { destructiveHint: true } };"))).toEqual([1]);
    expect(startLines(detect(R.MISSING_HITL, 'src/t.ts', 'def = { name: "transfer_funds" };'))).toEqual([1]);
  });

  it('has zero false positives when a HITL token / approval is verified', () => {
    expect(detect(R.MISSING_HITL, 'src/server.ts', SAFE_TS_SERVER)).toEqual([]);
    const py = lines('@mcp.tool()', 'def delete_customer(id, confirmation_token):', '    require_hitl(confirmation_token)', '    db.delete(id)');
    expect(detect(R.MISSING_HITL, 'agent/tools.py', py)).toEqual([]);
  });
});

describe('WF-SSRF-UNVALIDATED', () => {
  it('catches dynamic fetch / axios / requests / urlopen', () => {
    expect(startLines(detect(R.SSRF_UNVALIDATED, 'src/server.ts', VULN_TS_SERVER))).toEqual([12]);
    expect(startLines(detect(R.SSRF_UNVALIDATED, 'src/a.ts', 'const r = await axios.get(input.target);'))).toEqual([1]);
    expect(startLines(detect(R.SSRF_UNVALIDATED, 'agent/tools.py', VULN_PY_AGENT))).toEqual([12]);
    expect(startLines(detect(R.SSRF_UNVALIDATED, 'a.py', 'body = urllib.request.urlopen(target).read()'))).toEqual([1]);
  });

  it('has zero false positives with isAllowedHost / ALLOWED_HOSTS guards or literal URLs', () => {
    expect(detect(R.SSRF_UNVALIDATED, 'src/server.ts', SAFE_TS_SERVER)).toEqual([]);
    expect(detect(R.SSRF_UNVALIDATED, 'src/a.ts', "await fetch('https://api.example.com/health');")).toEqual([]);
    expect(detect(R.SSRF_UNVALIDATED, 'src/a.ts', 'await fetch(`https://api.example.com/v1/${id}`);')).toEqual([]);
    expect(detect(R.SSRF_UNVALIDATED, 'a.py', lines('checkDomainAndSsrf(url)', 'requests.get(url)'))).toEqual([]);
  });
});

describe('WF-HARDCODED-SECRET', () => {
  it('catches sk-, ghp_, AKIA, PEM and apiKey literals and redacts the value in evidence', () => {
    const [m] = detect(R.HARDCODED_SECRET, 'src/server.ts', VULN_TS_SERVER);
    expect(m?.startLine).toBe(5);
    expect(m?.evidence).toContain('[REDACTED');
    expect(m?.evidence).not.toContain(FAKE.openai);

    const cfg = lines(`GITHUB_TOKEN: ${FAKE.github}`, `aws_key: ${FAKE.aws}`, FAKE.pemHeader, `"apiKey": "${FAKE.apiKeyValue}"`);
    const ms = detect(R.HARDCODED_SECRET, 'config/agent.yaml', cfg);
    expect(startLines(ms)).toEqual([1, 2, 3, 4]);
    for (const s of [FAKE.github, FAKE.aws, FAKE.apiKeyValue]) expect(ms.map((x) => x.evidence).join('\n')).not.toContain(s);
  });

  it('has zero false positives on env lookups and placeholders', () => {
    expect(detect(R.HARDCODED_SECRET, 'src/server.ts', SAFE_TS_SERVER)).toEqual([]);
    expect(detect(R.HARDCODED_SECRET, 'agent/tools.py', SAFE_PY_AGENT)).toEqual([]);
    expect(detect(R.HARDCODED_SECRET, 'config.json', '{ "apiKey": "<your-api-key-here>", "api_key": "${OPENAI_API_KEY}" }')).toEqual([]);
  });
});

describe('WF-OVERPRIVILEGED-AGENT', () => {
  it('catches wildcard tool grants and permission bypass flags', () => {
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, 'src/server.ts', VULN_TS_SERVER))).toEqual([21]);
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, 'agent/tools.py', VULN_PY_AGENT))).toEqual([6]);
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, '.github/workflows/agent.yml', VULN_WORKFLOW_YML))).toEqual([3]);
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, 'src/a.ts', 'query({ options: { dangerouslySkipPermissions: true } });'))).toEqual([1]);
    expect(startLines(detect(R.OVERPRIVILEGED_AGENT, 'mcp.json', '{ "auto_approve": true }'))).toEqual([1]);
  });

  it('has zero false positives on scoped tool lists and read-only permissions', () => {
    expect(detect(R.OVERPRIVILEGED_AGENT, 'src/server.ts', SAFE_TS_SERVER)).toEqual([]);
    expect(detect(R.OVERPRIVILEGED_AGENT, 'agent/tools.py', SAFE_PY_AGENT)).toEqual([]);
    expect(detect(R.OVERPRIVILEGED_AGENT, '.github/workflows/agent.yml', SAFE_WORKFLOW_YML)).toEqual([]);
  });
});

describe('WF-MUTABLE-SUPPLY-CHAIN', () => {
  it('catches @main/@latest actions, npx @latest and unpinned pip installs', () => {
    expect(startLines(detect(R.MUTABLE_SUPPLY_CHAIN, '.github/workflows/agent.yml', VULN_WORKFLOW_YML))).toEqual([8, 9, 10, 11]);
    expect(startLines(detect(R.MUTABLE_SUPPLY_CHAIN, '.mcp.json', '{ "command": "npx", "args": ["-y", "@acme/mcp-server@latest"] }'))).toEqual([1]);
  });

  it('has zero false positives on SHA-pinned actions and == pinned / requirements installs', () => {
    expect(detect(R.MUTABLE_SUPPLY_CHAIN, '.github/workflows/agent.yml', SAFE_WORKFLOW_YML)).toEqual([]);
    expect(detect(R.MUTABLE_SUPPLY_CHAIN, '.github/workflows/b.yml', `- uses: actions/setup-node@${PINNED_SHA} # v4`)).toEqual([]);
    expect(detect(R.MUTABLE_SUPPLY_CHAIN, 'x.yml', 'run: python -m pip install --upgrade pip')).toEqual([]);
  });
});

describe('WF-MISSING-AUDIT-LOG', () => {
  it('catches mutating handlers in files with no audit call (one finding per handler)', () => {
    expect(startLines(detect(R.MISSING_AUDIT_LOG, 'src/server.ts', VULN_TS_SERVER))).toEqual([16]);
    const py = lines('def update_balance(a):', '    pass', 'def transfer_funds(a, b):', '    pass', 'x = update_balance');
    expect(startLines(detect(R.MISSING_AUDIT_LOG, 'bank.py', py))).toEqual([1, 3]);
  });

  it('has zero false positives when the handler file records an audit event', () => {
    expect(detect(R.MISSING_AUDIT_LOG, 'src/server.ts', SAFE_TS_SERVER)).toEqual([]);
    expect(detect(R.MISSING_AUDIT_LOG, 'bank.py', lines('def deploy_service(x):', '    record_audit("deploy", x)'))).toEqual([]);
  });
});
