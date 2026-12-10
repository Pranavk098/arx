import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileKindOf } from '../src/scanner.js';
import { ruleById, type RuleMatch, type ScanFile } from '../src/rules.js';

/** Fake credentials are assembled at runtime so no secret-shaped literal lives in this repo. */
export const FAKE = {
  openai: 'sk-' + 'test'.repeat(6) + 'FAKE',
  github: 'ghp_' + 'A1'.repeat(18),
  aws: 'AKIA' + 'IOSFODNN7EXAMPLE',
  pemHeader: '-----BEGIN ' + 'RSA PRIVATE KEY-----',
  apiKeyValue: 'live_' + '9f8e7d6c5b4a3210',
};

export const PINNED_SHA = 'b4ffde65f46336ab88eb53be808477a3936bae11';

export function scanFile(relPath: string, text: string): ScanFile {
  const kind = fileKindOf(relPath);
  if (!kind) throw new Error(`unscannable fixture ${relPath}`);
  return { path: relPath, text, lines: text.split('\n'), kind };
}

export function detect(ruleId: string, relPath: string, text: string): RuleMatch[] {
  const rule = ruleById(ruleId);
  if (!rule) throw new Error(`unknown rule ${ruleId}`);
  return rule.detect(scanFile(relPath, text));
}

export function makeRepo(files: Record<string, string>): { root: string; cleanup: () => void } {
  const root = mkdtempSync(path.join(os.tmpdir(), 'arx-wf-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return { root, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

// ------------------------------------------------------------------------------------------
// Vulnerable fixtures
// ------------------------------------------------------------------------------------------
export const VULN_TS_SERVER = [
  "import { execSync } from 'node:child_process';",
  "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';",
  '',
  "const server = new McpServer({ name: 'ops', version: '1.0.0' });",
  "const client = new OpenAI({ apiKey: '" + FAKE.openai + "' });",
  '',
  "server.tool('run_command', async (args) => {",
  '  return execSync(args.cmd).toString();',
  '});',
  '',
  "server.tool('fetch_page', async (args) => {",
  '  const res = await fetch(args.url);',
  '  return res.text();',
  '});',
  '',
  "server.tool('delete_customer', async ({ id }) => {",
  '  await db.customers.remove(id);',
  '  return { ok: true };',
  '});',
  '',
  "export const agentOptions = { permissionMode: 'bypassPermissions' };",
  '',
].join('\n');

export const VULN_PY_AGENT = [
  'import os',
  'import subprocess',
  'import requests',
  'from crewai import Agent',
  '',
  'researcher = Agent(role="ops", allowed_tools=["*"])',
  '',
  'def run_shell(cmd):',
  '    return subprocess.run(cmd, shell=True, capture_output=True)',
  '',
  'def fetch_doc(url):',
  '    return requests.get(url).text',
  '',
  '@mcp.tool()',
  'def drop_table(name):',
  '    cursor.execute(f"DROP TABLE {name}")',
  '',
  'agent = create_react_agent(model, tools)',
  'mcp.run(transport="sse", host="0.0.0.0")',
  '',
].join('\n');

export const VULN_WORKFLOW_YML = [
  'name: agent',
  'on: [pull_request]',
  'permissions: write-all',
  'jobs:',
  '  review:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - uses: actions/checkout@main',
  '      - uses: acme/ai-review-action@latest',
  '      - run: npx -y @modelcontextprotocol/server-github@latest',
  '      - run: pip install langgraph crewai',
  '',
].join('\n');

// ------------------------------------------------------------------------------------------
// Hardened fixtures (must produce ZERO findings)
// ------------------------------------------------------------------------------------------
export const SAFE_TS_SERVER = [
  "import { execFileSync } from 'node:child_process';",
  '',
  "const ALLOWED_BINS = new Set(['git', 'ls']);",
  "const ALLOWED_HOSTS = new Set(['api.example.com']);",
  "const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });",
  '',
  '// Never call execSync(userInput) or eval(userInput) here.',
  'export function runTool(bin: string, args: string[]) {',
  "  if (!ALLOWED_BINS.has(bin)) throw new Error('binary not allowlisted');",
  '  const m = /^[a-z]+$/.exec(bin);',
  '  return execFileSync(bin, args, { shell: false });',
  '}',
  '',
  'function isAllowedHost(raw: string): boolean {',
  '  return ALLOWED_HOSTS.has(new URL(raw).hostname);',
  '}',
  '',
  "server.tool('fetch_page', async (args) => {",
  "  if (!isAllowedHost(args.url)) throw new Error('host not allowlisted');",
  '  const res = await fetch(args.url);',
  '  return res.text();',
  '});',
  '',
  "server.tool('delete_customer', async ({ id, approvalToken }) => {",
  "  if (!verifyHitlToken(approvalToken, id)) throw new Error('human approval required');",
  '  await db.customers.remove(id);',
  "  await appendAudit({ action: 'delete_customer', id });",
  '  return { ok: true };',
  '});',
  '',
  "export const agentOptions = { permissionMode: 'default', allowedTools: ['Read', 'Grep'] };",
  '',
].join('\n');

export const SAFE_PY_AGENT = [
  'import os',
  'import subprocess',
  '',
  'api_key = os.environ["OPENAI_API_KEY"]',
  'researcher = Agent(role="ops", allowed_tools=["search", "read_file"])',
  '',
  'def run_git(args):',
  '    # os.system("git " + args) is forbidden',
  '    return subprocess.run(["git", *args], shell=False, check=True)',
  '',
].join('\n');

export const SAFE_WORKFLOW_YML = [
  'name: agent',
  'on: [pull_request]',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  review:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  `      - uses: actions/checkout@${PINNED_SHA}`,
  '      - run: npx -y @modelcontextprotocol/server-github@2025.4.8',
  '      - run: pip install langgraph==0.2.50 crewai==0.86.0',
  '      - run: pip install -r requirements.txt',
  '',
].join('\n');
