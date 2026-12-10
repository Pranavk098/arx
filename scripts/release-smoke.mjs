#!/usr/bin/env node
/**
 * ARX release smoke: clean-room verification of the built CLI binary and the SBOM.
 *
 * Runs `node packages/cli/dist/bin.js` (shell: false) across the frozen command
 * surface and asserts exit codes, JSON shape, and zero stderr bytes on every
 * non-eval command; then regenerates and structurally checks the CycloneDX SBOM.
 *
 * Usage: node scripts/release-smoke.mjs
 * Exit 0 iff every check passes; exit 1 with diagnostics otherwise.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_BIN = 'packages/cli/dist/bin.js';

const rootPkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));

function run(args) {
  const r = spawnSync(process.execPath, args, { cwd: root, encoding: 'utf8', shell: false });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', error: r.error };
}

function parseJson(s) {
  try {
    return { ok: true, value: JSON.parse(s) };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

function publicPackages() {
  const pkgs = path.join(root, 'packages');
  const out = [];
  for (const name of readdirSync(pkgs)) {
    const manifest = path.join(pkgs, name, 'package.json');
    if (!existsSync(manifest)) continue;
    const pkg = JSON.parse(readFileSync(manifest, 'utf8'));
    if (pkg.private !== true) out.push(pkg.name);
  }
  return out.sort();
}

const results = [];
function check(label, ok, detail) {
  results.push({ label, ok, detail });
}

// 1. --version
{
  const r = run([CLI_BIN, '--version']);
  check('version', r.status === 0 && r.stdout.includes(rootPkg.version) && r.stderr.length === 0,
    `exit ${r.status}, version "${rootPkg.version}", stderr ${r.stderr.length}B`);
}

// 2. --help
{
  const r = run([CLI_BIN, '--help']);
  const missing = ['doctor', 'proxy', 'fix', 'scan', 'skill', 'hook'].filter((c) => !r.stdout.includes(c));
  check('help', r.status === 0 && missing.length === 0 && r.stderr.length === 0,
    `exit ${r.status}, stderr ${r.stderr.length}B${missing.length ? `, missing: ${missing.join(', ')}` : ''}`);
}

// 3. doctor --json
{
  const r = run([CLI_BIN, 'doctor', '--json']);
  const json = parseJson(r.stdout);
  check('doctor', r.status === 0 && json.ok && r.stderr.length === 0,
    `exit ${r.status}, json=${json.ok}, stderr ${r.stderr.length}B`);
}

// 4. scan --code ... --json  (exit 2 + 7 grounded findings + 0 dropped)
{
  const r = run([CLI_BIN, 'scan', '--code', 'examples/non-compliant-mcp-server', '--json']);
  const json = parseJson(r.stdout);
  const findings = json.ok ? json.value.findings?.length : null;
  const grounded = json.ok ? json.value.findingProofs?.length : null;
  const dropped = json.ok ? json.value.droppedProofs?.length : null;
  check('scan-code',
    r.status === 2 && json.ok && findings === 7 && grounded === 7 && dropped === 0 && r.stderr.length === 0,
    `exit ${r.status}, findings ${findings}, grounded ${grounded}, dropped ${dropped}, stderr ${r.stderr.length}B`);
}

// 5a. controls list --json  (>= 32 controls)
{
  const r = run([CLI_BIN, 'controls', 'list', '--json']);
  const json = parseJson(r.stdout);
  const count = json.ok ? json.value.count ?? json.value.controls?.length ?? 0 : 0;
  check('controls-list', r.status === 0 && json.ok && count >= 32 && r.stderr.length === 0,
    `exit ${r.status}, controls ${count}, stderr ${r.stderr.length}B`);
}

// 5b. controls list --rule WF-RCE-SHELL --json
{
  const r = run([CLI_BIN, 'controls', 'list', '--rule', 'WF-RCE-SHELL', '--json']);
  const json = parseJson(r.stdout);
  const count = json.ok ? json.value.count ?? json.value.controls?.length ?? 0 : 0;
  check('controls-list-wf-rce-shell', r.status === 0 && json.ok && count >= 2 && r.stderr.length === 0,
    `exit ${r.status}, controls ${count}, stderr ${r.stderr.length}B`);
}

// 6. mcp scan ... --json
{
  const r = run([CLI_BIN, 'mcp', 'scan',
    'examples/non-compliant-mcp-server/mcp.json',
    '--tools', 'examples/non-compliant-mcp-server/tools-snapshot.json',
    '--json']);
  const json = parseJson(r.stdout);
  check('mcp-scan', r.status === 0 && json.ok && r.stderr.length === 0,
    `exit ${r.status}, json=${json.ok}, stderr ${r.stderr.length}B`);
}

// 7. regenerate + verify the CycloneDX 1.6 SBOM
{
  const tmp = path.join(os.tmpdir(), 'arx-release-smoke-sbom.json');
  let ok = false;
  let detail = '';
  try {
    const r = run(['scripts/generate-sbom.mjs', '--out', tmp]);
    if (r.status !== 0 || r.stderr.length !== 0) {
      detail = `generate-sbom exit ${r.status}, stderr ${r.stderr.length}B`;
    } else {
      const bom = JSON.parse(readFileSync(tmp, 'utf8'));
      const names = new Set(bom.components.map((c) => c.name));
      const missing = publicPackages().filter((n) => !names.has(n));
      ok = bom.specVersion === '1.6' && missing.length === 0;
      detail = ok
        ? `specVersion ${bom.specVersion}, ${publicPackages().length} public packages present`
        : `specVersion ${bom.specVersion}, missing: ${missing.join(', ') || 'none'}`;
    }
  } catch (e) {
    detail = e.message;
  } finally {
    rmSync(tmp, { force: true });
  }
  check('sbom', ok, detail);
}

let failed = 0;
for (const { label, ok, detail } of results) {
  if (ok) console.log(`ok   ${label}`);
  else {
    failed++;
    console.error(`FAIL ${label}${detail ? ` — ${detail}` : ''}`);
  }
}
if (failed > 0) {
  console.error(`release-smoke: ${failed} check(s) failed`);
  process.exit(1);
}
console.log('release-smoke: all checks passed');
