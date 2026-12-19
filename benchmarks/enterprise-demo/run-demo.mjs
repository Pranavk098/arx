#!/usr/bin/env node
/**
 * One-shot ARX enterprise demo orchestration (used by docker-compose.yml).
 *
 * Verifies:
 *   1. Self-hosted control plane /healthz + dashboard reachable
 *   2. `arx scan --code` catches intentional WF-* flaws in the sample MCP server (exit 2 / FAIL_L1)
 *   3. `arx mcp scan` + TOFU `mcp pin` / `check-drift` on the sample server manifest
 *   4. Cedar runtime proxy permits a read-only tool and requires HITL (-32004) for a destructive tool;
 *      the hash-chained audit log verifies offline
 *   5. OSCAL 1.1.2 assessment-results export + validation for a sample skill
 *
 * Zero third-party dependencies; Node.js 24+ built-ins only.
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const CLI = process.env.ARX_CLI_BIN ?? '/app/packages/cli/dist/bin.js';
const EXAMPLE = process.env.ARX_DEMO_EXAMPLE ?? '/demo/example';
const SAMPLE_SKILL = process.env.ARX_DEMO_SAMPLE_SKILL ?? '/demo/sample-skill';
const HARNESS = process.env.ARX_DEMO_HARNESS ?? '/demo/harness';
const OUT = process.env.ARX_DEMO_OUT ?? '/tmp/arx-demo';
const CP_URL = process.env.ARX_CP_URL ?? 'http://control-plane:8080';

function fail(message) {
  process.stderr.write(`\nDEMO FAIL: ${message}\n`);
  process.exit(1);
}

function arx(args, options = {}) {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    ...options,
  });
  if (res.error) fail(`could not run arx: ${res.error.message}`);
  return res;
}

async function waitForControlPlane() {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      const health = await fetch(`${CP_URL}/healthz`);
      if (health.ok) {
        const ui = await fetch(`${CP_URL}/`);
        if (!ui.ok) fail(`control-plane dashboard returned HTTP ${ui.status}`);
        return (await health.text()).trim().slice(0, 120);
      }
    } catch {
      /* retry until healthy */
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  fail(`control plane not healthy at ${CP_URL}/healthz`);
}

function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

async function main() {
  rmSync(OUT, { recursive: true, force: true });
  mkdirSync(OUT, { recursive: true });
  console.log('ARX Enterprise Demo — self-hosted control plane + MCP sample + Cedar proxy + OSCAL export\n');

  console.log('[1/5] Control plane health');
  const health = await waitForControlPlane();
  console.log(`  OK  ${CP_URL}/healthz -> ${health} (dashboard HTTP 200)`);

  console.log('[2/5] Static code/workflow scan of the intentionally non-compliant MCP server');
  const scanFile = path.join(OUT, 'scan-code.json');
  const scan = arx(['scan', '--code', EXAMPLE, '--json', '--out', scanFile]);
  if (scan.status !== 2 || !existsSync(scanFile)) fail(`expected exit 2 (FAIL_L1), got ${scan.status}: ${scan.stderr.trim()}`);
  const scanReport = readJson(scanFile);
  if (scanReport.verdict !== 'FAIL_L1' || !Array.isArray(scanReport.findings) || scanReport.findings.length === 0) {
    fail('scan did not report FAIL_L1 findings for the sample server');
  }
  const rules = [...new Set(scanReport.findings.map((f) => f.ruleId))].sort();
  console.log(`  OK  found ${scanReport.findings.length} grounded finding(s) across ${rules.length} WF-* rule(s): ${rules.join(', ')}`);

  console.log('[3/5] MCP manifest scan + TOFU pin / drift check');
  const mcpConfig = path.join(EXAMPLE, 'mcp.json');
  const toolsSnapshot = path.join(EXAMPLE, 'tools-snapshot.json');
  const mcpScan = arx(['mcp', 'scan', mcpConfig, '--tools', toolsSnapshot, '--json']);
  if (mcpScan.status !== 0) fail(`mcp scan expected exit 0, got ${mcpScan.status}: ${mcpScan.stderr.trim()}`);
  const mcpReport = JSON.parse(mcpScan.stdout);
  const lockFile = path.join(OUT, 'arx.mcp.lock.json');
  const pin = arx(['mcp', 'pin', mcpConfig, '--tools', toolsSnapshot, '--out', lockFile]);
  if (pin.status !== 0 || !existsSync(lockFile)) fail(`mcp pin failed (exit ${pin.status}): ${pin.stderr.trim()}`);
  const drift = arx(['mcp', 'check-drift', mcpConfig, '--tools', toolsSnapshot, '--lock', lockFile]);
  if (drift.status !== 0) fail(`mcp check-drift expected exit 0, got ${drift.status}: ${drift.stderr.trim()}`);
  console.log(`  OK  mcp scan ${mcpReport.verdict} (${mcpReport.irs?.length ?? 0} server, ${mcpReport.findings?.length ?? 0} finding); TOFU lock pinned and verified intact`);

  console.log('[4/5] Cedar runtime proxy around the sample MCP server');
  const auditLog = path.join(OUT, 'audit.ndjson');
  const proxy = arx([
    'proxy',
    '--policy', path.join(HARNESS, 'proxy-policy.json'),
    '--audit-log', auditLog,
    '--input-file', path.join(HARNESS, 'requests.ndjson'),
    '--',
    process.execPath,
    path.join(EXAMPLE, 'src', 'server.mjs'),
  ]);
  if (proxy.status !== 0) fail(`proxy expected exit 0, got ${proxy.status}: ${proxy.stderr.trim()}`);
  const responses = proxy.stdout.split(/\r?\n/).filter((l) => l.trim() !== '').map((l) => JSON.parse(l));
  const allowed = responses.find((r) => r.id === 3);
  const blocked = responses.find((r) => r.id === 4);
  if (!allowed?.result || allowed.result.isError) fail('read-only tool call was not permitted by the proxy');
  if (blocked?.error?.code !== -32004) fail(`destructive tool call was not held for HITL (got ${JSON.stringify(blocked?.error ?? blocked)})`);
  const verify = arx(['proxy', 'verify-audit', auditLog]);
  if (verify.status !== 0) fail(`audit chain verification failed: ${verify.stderr.trim()}`);
  console.log(`  OK  get_service_health PERMIT; delete_customer_records REQUIRE_HITL (-32004); ${verify.stdout.trim()}`);

  console.log('[5/5] NIST OSCAL 1.1.2 assessment-results export + validation');
  const oscalFile = path.join(OUT, 'assessment-results.oscal.json');
  const exp = arx(['oscal', 'export', SAMPLE_SKILL, '--out', oscalFile]);
  if (exp.status !== 0 || !existsSync(oscalFile) || statSync(oscalFile).size === 0) fail(`oscal export failed (exit ${exp.status}): ${exp.stderr.trim()}`);
  const val = arx(['oscal', 'validate', oscalFile]);
  if (val.status !== 0) fail(`oscal validate failed (exit ${val.status}): ${val.stderr.trim()}`);
  const doc = readJson(oscalFile);
  const results = doc['assessment-results']?.results?.length ?? 0;
  console.log(`  OK  ${exp.stdout.trim()}`);
  console.log(`  OK  ${val.stdout.trim()} (${results} result)`);

  console.log(`\nENTERPRISE DEMO PASS — artifacts written under ${OUT}`);
}

main().catch((err) => fail(err instanceof Error ? err.stack : String(err)));
