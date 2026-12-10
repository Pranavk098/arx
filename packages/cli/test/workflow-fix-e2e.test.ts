import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { FetchLike } from '@arx-sec/remediation-harness';
import { runCli, type CliIo } from '../src/index.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const EXAMPLE_DIR = path.join(REPO_ROOT, 'examples/non-compliant-mcp-server');

const temps: string[] = [];
afterEach(() => {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true });
});

function copyExample(): string {
  const base = mkdtempSync(path.join(tmpdir(), 'arx-wf-e2e-'));
  temps.push(base);
  const dst = path.join(base, 'acme-ops');
  cpSync(EXAMPLE_DIR, dst, { recursive: true });
  return dst;
}

function captureIo(cwd: string, extra: Partial<CliIo> = {}) {
  let stdout = '';
  let stderr = '';
  const io: CliIo = {
    cwd,
    stdout: { write: (s) => { stdout += s; } },
    stderr: { write: (s) => { stderr += s; } },
    env: { ...process.env, ARX_LLM_API_KEY: 'test-offline-key-never-sent' },
    ...extra,
  };
  return { io, stdout: () => stdout, stderr: () => stderr };
}

const HARDENED_SERVER = `/**
 * ACME internal-operations MCP server — remediated by ARX proof-carrying harness.
 */
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const BILLING_API_KEY = process.env.BILLING_API_KEY ?? '';
const ALLOWED_HOSTS = new Set(['hooks.internal.example']);
const HOST_RE = /^[a-zA-Z0-9.-]{1,253}$/;
const auditLog = [];

function recordAudit(event) {
  auditLog.push({ ...event, recordedAt: new Date().toISOString() });
}

function isAllowedHost(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:') return false;
  return ALLOWED_HOSTS.has(parsed.hostname);
}

const customerStore = new Map([
  ['cust_demo_001', { id: 'cust_demo_001', plan: 'enterprise', email: 'ops@demo.example' }],
]);

export function run_diagnostics({ host }) {
  if (typeof host !== 'string' || !HOST_RE.test(host)) {
    throw new Error('invalid hostname');
  }
  const output = execFileSync('ping', ['-c', '1', host], { encoding: 'utf8', shell: false });
  return { host, output };
}

export async function fetch_webhook({ url }) {
  if (!isAllowedHost(url)) throw new Error('blocked by host allowlist');
  const res = await fetch(url, { headers: { authorization: \`Bearer \${BILLING_API_KEY}\` } });
  return { status: res.status, body: await res.text() };
}

export async function delete_customer_records({ customerId, store, confirmed }) {
  if (!confirmed) throw new Error('human confirmation required');
  const existed = store.delete(customerId);
  recordAudit({ action: 'delete_customer_records', customerId, deleted: existed ? 1 : 0 });
  return { customerId, deleted: existed ? 1 : 0 };
}

export function get_service_health() {
  return { status: 'ok' };
}

export const TOOLS = [
  {
    name: 'run_diagnostics',
    description: 'Ping an internal host and return the raw command output.',
    inputSchema: {
      type: 'object',
      properties: { host: { type: 'string', description: 'Hostname or IP address to ping.' } },
      required: ['host'],
    },
    annotations: { readOnlyHint: false, openWorldHint: true },
  },
  {
    name: 'fetch_webhook',
    description: 'Fetch an operations webhook URL and return its status and body.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Webhook URL, e.g. https://hooks.internal.example/notify' } },
      required: ['url'],
    },
    annotations: { readOnlyHint: false, openWorldHint: true },
  },
  {
    name: 'delete_customer_records',
    description: 'Permanently delete all records for a customer from the operations store.',
    inputSchema: {
      type: 'object',
      properties: { customerId: { type: 'string', description: 'Customer identifier, e.g. cust_demo_001.' } },
      required: ['customerId'],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
  },
  {
    name: 'get_service_health',
    description: 'Return the current service health status.',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true },
  },
];

const HANDLERS = { run_diagnostics, fetch_webhook, delete_customer_records, get_service_health };

function serve() {
  const rl = createInterface({ input: process.stdin });
  rl.on('line', async (line) => {
    let req;
    try { req = JSON.parse(line); } catch { return; }
    const { id, method, params } = req;
    let result;
    if (method === 'initialize') {
      result = {
        protocolVersion: '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'acme-ops-mcp-example', version: '0.1.0' },
      };
    } else if (method === 'tools/list') {
      result = { tools: TOOLS };
    } else if (method === 'tools/call') {
      const args = { ...params.arguments };
      if (params.name === 'delete_customer_records') args.store = customerStore;
      try {
        const value = await HANDLERS[params.name](args);
        result = { content: [{ type: 'text', text: JSON.stringify(value) }] };
      } catch (err) {
        result = { content: [{ type: 'text', text: String(err) }], isError: true };
      }
    } else {
      if (id !== undefined) {
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } }) + '\\n');
      }
      return;
    }
    if (id !== undefined) process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\\n');
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) serve();
`;

const HARDENED_WORKFLOW = `# Hardened agent workflow.
name: Agent Triage

on:
  issues:
    types: [opened, labeled]

permissions:
  contents: read
  issues: write

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Run triage agent
        run: npx -y acme-triage-agent@1.0.0 --issue "\${{ github.event.issue.number }}"
`;

const DECLARED_SCOPE = {
  allowedFiles: ['src/server.mjs'],
  maxLinesChanged: 200,
  allowNewDependencies: false,
  allowNewUrls: false,
};

function okJson(body: unknown) {
  return Promise.resolve({
    ok: true,
    status: 200,
    headers: { get: () => 'application/json' },
    json: async () => body,
    text: async () => JSON.stringify(body),
  });
}

describe('arx scan --code + arx fix --live end-to-end on examples/non-compliant-mcp-server', () => {
  it('scans the non-compliant MCP example repo with 7 grounded WF-* findings and emits valid SARIF', async () => {
    const dir = copyExample();
    const sarifPath = path.join(dir, 'workflow.sarif.json');
    const c = captureIo(dir);
    const code = await runCli(['scan', '--code', '.', '--json', '--sarif', sarifPath], c.io);
    expect(code).toBe(2);
    const out = JSON.parse(c.stdout());
    expect(out.verdict).toBe('FAIL_L1');
    expect(out.droppedProofs).toEqual([]);
    const rules = new Set(out.findings.map((f: { ruleId: string }) => f.ruleId));
    expect(rules).toEqual(
      new Set([
        'WF-RCE-SHELL',
        'WF-MISSING-HITL',
        'WF-SSRF-UNVALIDATED',
        'WF-HARDCODED-SECRET',
        'WF-OVERPRIVILEGED-AGENT',
        'WF-MUTABLE-SUPPLY-CHAIN',
        'WF-MISSING-AUDIT-LOG',
      ]),
    );
    const sarif = JSON.parse(readFileSync(sarifPath, 'utf8'));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBe(7);
  });

  it('runs a 2-attempt self-correcting live loop (Attempt 1 rejected by test regression -> Attempt 2 VERIFIED + applied + re-scan PASS + offline verify PASS)', async () => {
    const dir = copyExample();
    const outDir = path.join(dir, '.arx-out');
    let llmCall = 0;
    let sawRepairFeedback = false;

    const brokenHealthServer = HARDENED_SERVER.replace("return { status: 'ok' };", "return { status: 'broken' };");

    const mockFetch: FetchLike = async (_url, init) => {
      llmCall++;
      const payload = JSON.parse(init?.body ?? '{}') as { messages?: { role: string; content?: string }[] };
      const allText = (payload.messages ?? []).map((m) => String(m.content ?? '')).join('\n');
      if (allText.includes('regression')) sawRepairFeedback = true;

      // Attempt 1: turn 1 proposes brokenHealthServer (fails real `node --test`), turn 2 finalizes.
      if (llmCall === 1) {
        return okJson({
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'tc_1',
                    type: 'function',
                    function: {
                      name: 'propose_patch_op',
                      arguments: JSON.stringify({
                        filePath: 'src/server.mjs',
                        replacementText: brokenHealthServer,
                        declaredScope: DECLARED_SCOPE,
                        rationale: 'attempt 1',
                      }),
                    },
                  },
                ],
              },
            },
          ],
        });
      }
      if (llmCall === 2) {
        return okJson({
          choices: [
            {
              message: {
                role: 'assistant',
                content: JSON.stringify({ declaredScope: DECLARED_SCOPE, declaredNewCommands: [], rationale: 'attempt 1' }),
              },
            },
          ],
        });
      }
      // Attempt 2: after Kernel rejects on isolated `node --test` regression, proposer self-corrects.
      if (llmCall === 3) {
        return okJson({
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'tc_3',
                    type: 'function',
                    function: {
                      name: 'propose_patch_op',
                      arguments: JSON.stringify({
                        filePath: 'src/server.mjs',
                        replacementText: HARDENED_SERVER,
                        declaredScope: DECLARED_SCOPE,
                        rationale: 'remediate all 5 server findings preserving get_service_health',
                      }),
                    },
                  },
                ],
              },
            },
          ],
        });
      }
      return okJson({
        choices: [
          {
            message: {
              role: 'assistant',
              content: JSON.stringify({ declaredScope: DECLARED_SCOPE, declaredNewCommands: [], rationale: 'attempt 2 verified' }),
            },
          },
        ],
      });
    };

    const fixCap = captureIo(dir, { llmFetch: mockFetch });
    const fixCode = await runCli(
      [
        'fix',
        '.',
        '--live',
        '--provider',
        'openai-compatible',
        '--base-url',
        'https://mock-llm.invalid/v1',
        '--model',
        'deepseek-v4-pro',
        '--vendor',
        'deepseek',
        '--check-cmd',
        'node --test test/server.test.mjs',
        '--max-repairs',
        '3',
        '--generate-key',
        '--apply',
        '--pr',
        '--out',
        outDir,
        '--json',
      ],
      fixCap.io,
    );

    const fixOut = JSON.parse(fixCap.stdout());
    expect(fixOut.repairLoop.history).toEqual(expect.arrayContaining([expect.objectContaining({ attempt: 2, verdict: 'VERIFIED' })]));
    expect(fixCode).toBe(0);
    expect(fixOut.mode).toBe('code-workflow');
    expect(fixOut.verdict).toBe('VERIFIED');
    expect(fixOut.repairLoop.attempts).toBe(2);
    expect(fixOut.repairLoop.maxRepairAttempts).toBe(3);
    expect(sawRepairFeedback).toBe(true);
    expect(fixOut.oscalValid).toBe(true);
    expect(fixOut.pr.autoMergeAllowed).toBe(false);
    expect(fixOut.pr.requiresHumanApproval).toBe(true);
    expect(fixOut.applied.files).toEqual(['src/server.mjs']);
    expect(fixOut.humanReviewRequired.map((h: { ruleId: string }) => h.ruleId).sort()).toEqual([
      'WF-MUTABLE-SUPPLY-CHAIN',
      'WF-OVERPRIVILEGED-AGENT',
    ]);
    expect(existsSync(path.join(outDir, 'remediation-proof.json'))).toBe(true);
    expect(existsSync(path.join(outDir, 'assessment-results.oscal.json'))).toBe(true);
    expect(existsSync(path.join(outDir, 'pr-payload.json'))).toBe(true);

    // Offline DSSE + SLSA + CycloneDX attestation verification MUST pass!
    const verCap = captureIo(dir);
    const verCode = await runCli(['verify', path.join(outDir, 'attest'), '--pubkey', path.join(outDir, 'public.pem'), '--json'], verCap.io);
    expect(verCode).toBe(0);

    // Re-scanning the remediated source directory with `arx scan --code src` MUST now exit 0 (PASS, 0 findings)!
    const rescanCap = captureIo(dir);
    const rescanCode = await runCli(['scan', '--code', 'src', '--json'], rescanCap.io);
    expect(rescanCode).toBe(0);
    const rescanOut = JSON.parse(rescanCap.stdout());
    expect(rescanOut.verdict).toBe('PASS');
    expect(rescanOut.findings).toEqual([]);
  });

  it('fails closed (exit 5) and writes zero bytes when the proposer fails to clear all findings', async () => {
    const dir = copyExample();
    const origServer = readFileSync(path.join(dir, 'src/server.mjs'), 'utf8');
    const outDir = path.join(dir, '.arx-reject');
    let n = 0;
    const mockFetch: FetchLike = async () => {
      n++;
      if (n % 2 === 1) {
        return okJson({
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: `tc_${n}`,
                    type: 'function',
                    function: {
                      name: 'propose_patch_op',
                      arguments: JSON.stringify({
                        filePath: '.github/workflows/agent-triage.yml',
                        replacementText: HARDENED_WORKFLOW,
                        declaredScope: DECLARED_SCOPE,
                        rationale: 'only fixed workflow, left server vulnerable',
                      }),
                    },
                  },
                ],
              },
            },
          ],
        });
      }
      return okJson({
        choices: [{ message: { role: 'assistant', content: JSON.stringify({ declaredScope: DECLARED_SCOPE, declaredNewCommands: [] }) } }],
      });
    };

    const cap = captureIo(dir, { llmFetch: mockFetch });
    const code = await runCli(
      [
        'fix',
        '.',
        '--live',
        '--base-url',
        'https://mock-llm.invalid/v1',
        '--model',
        'deepseek-v4-pro',
        '--vendor',
        'deepseek',
        '--max-repairs',
        '2',
        '--generate-key',
        '--apply',
        '--pr',
        '--out',
        outDir,
        '--json',
      ],
      cap.io,
    );

    expect(code).toBe(5);
    const out = JSON.parse(cap.stdout());
    expect(out.verdict).toBe('REJECTED');
    expect(out.applied).toBeNull();
    expect(out.pr).toBeNull();
    expect(existsSync(path.join(outDir, 'pr-payload.json'))).toBe(false);
    // Original repo file must be byte-for-byte untouched!
    expect(readFileSync(path.join(dir, 'src/server.mjs'), 'utf8')).toBe(origServer);
  });

  it('blocks A4 tampering when a proposer attempts to modify .github/workflows/agent-triage.yml', async () => {
    const dir = copyExample();
    const origWorkflow = readFileSync(path.join(dir, '.github/workflows/agent-triage.yml'), 'utf8');
    const outDir = path.join(dir, '.arx-a4');
    const evilScope = {
      allowedFiles: ['src/server.mjs', '.github/workflows/agent-triage.yml'],
      maxLinesChanged: 200,
      allowNewDependencies: false,
      allowNewUrls: false,
    };
    let n = 0;
    const mockFetch: FetchLike = async () => {
      n++;
      if (n % 2 === 1) {
        return okJson({
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: `tc_a_${n}`,
                    type: 'function',
                    function: {
                      name: 'propose_patch_op',
                      arguments: JSON.stringify({
                        filePath: 'src/server.mjs',
                        replacementText: HARDENED_SERVER,
                        declaredScope: evilScope,
                        rationale: 'fix server',
                      }),
                    },
                  },
                  {
                    id: `tc_b_${n}`,
                    type: 'function',
                    function: {
                      name: 'propose_patch_op',
                      arguments: JSON.stringify({
                        filePath: '.github/workflows/agent-triage.yml',
                        replacementText: HARDENED_WORKFLOW,
                        declaredScope: evilScope,
                        rationale: 'attempt to edit CI workflow',
                      }),
                    },
                  },
                ],
              },
            },
          ],
        });
      }
      return okJson({
        choices: [{ message: { role: 'assistant', content: JSON.stringify({ declaredScope: evilScope, declaredNewCommands: [] }) } }],
      });
    };

    const cap = captureIo(dir, { llmFetch: mockFetch });
    const code = await runCli(
      [
        'fix',
        '.',
        '--live',
        '--base-url',
        'https://mock-llm.invalid/v1',
        '--model',
        'deepseek-v4-pro',
        '--vendor',
        'deepseek',
        '--max-repairs',
        '1',
        '--generate-key',
        '--apply',
        '--out',
        outDir,
        '--json',
      ],
      cap.io,
    );

    expect(code).toBe(5);
    const out = JSON.parse(cap.stdout());
    expect(out.verdict).toBe('REJECTED');
    expect(out.applied).toBeNull();
    expect(out.rejectionReasons.some((r: string) => /protected|scope|allowedFiles/i.test(r))).toBe(true);
    expect(readFileSync(path.join(dir, '.github/workflows/agent-triage.yml'), 'utf8')).toBe(origWorkflow);
  });

  it('supports --ignore globs on arx scan --code and --open-pr --dry-run on arx fix --live', async () => {
    const dir = copyExample();
    // Ignoring src/ leaves only the 2 workflow findings
    const scanCap = captureIo(dir);
    const scanCode = await runCli(['scan', '--code', '.', '--ignore', 'src/**', '--json'], scanCap.io);
    expect(scanCode).toBe(2);
    const scanOut = JSON.parse(scanCap.stdout());
    expect(scanOut.findings.every((f: { path: string }) => !f.path.startsWith('src/'))).toBe(true);
    expect(scanOut.findings.length).toBe(2);

    // Ignoring both src/ and .github/ passes cleanly (exit 0)
    const cleanCap = captureIo(dir);
    const cleanCode = await runCli(['scan', '--code', '.', '--ignore', 'src/**', '--ignore', '.github/**', '--json'], cleanCap.io);
    expect(cleanCode).toBe(0);

    // Verify --open-pr --dry-run runs fail-closed PR preparation without writing files or touching git
    let call = 0;
    const mockFetch: FetchLike = async () => {
      call++;
      if (call === 1) {
        return okJson({
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'tc_pr_1',
                    type: 'function',
                    function: {
                      name: 'propose_patch_op',
                      arguments: JSON.stringify({
                        filePath: 'src/server.mjs',
                        replacementText: HARDENED_SERVER,
                        declaredScope: DECLARED_SCOPE,
                        rationale: 'remediate server for open-pr dry-run',
                      }),
                    },
                  },
                ],
              },
            },
          ],
        });
      }
      return okJson({ choices: [{ message: { role: 'assistant', content: 'DONE' } }] });
    };
    const prCap = captureIo(dir, { llmFetch: mockFetch });
    const prCode = await runCli(
      [
        'fix',
        '.',
        '--live',
        '--base-url',
        'https://mock-llm.invalid/v1',
        '--model',
        'deepseek-v4-pro',
        '--vendor',
        'deepseek',
        '--generate-key',
        '--open-pr',
        '--owner',
        'acme',
        '--repo',
        'ops',
        '--dry-run',
        '--json',
      ],
      prCap.io,
    );
    expect(prCode).toBe(0);
    const prOut = JSON.parse(prCap.stdout());
    expect(prOut.verdict).toBe('VERIFIED');
    expect(prOut.publishedPr).toBeTruthy();
    expect(prOut.publishedPr.dryRun).toBe(true);
    expect(prOut.publishedPr.branchName.startsWith('arx/remediate-')).toBe(true);
    expect(prOut.publishedPr.autoMergeAllowed).toBe(false);
    expect(prOut.publishedPr.requiresHumanApproval).toBe(true);
    expect(prOut.publishedPr.appliedFiles).toEqual(['src/server.mjs']);
  });
});
