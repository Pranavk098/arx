#!/usr/bin/env node
/**
 * Deterministic regression tests for the H1-FACTORY-LOCK hardening:
 * verify-pr.mjs self-hash pin / freeze-tag gate / skip-scope gate semantics /
 * factory-script diff integrity, precheck.mjs non-overridable budget RED,
 * dag-engine.mjs L-007 Flash-first heavy-model gate, budget-guard Flash hint.
 *
 * Pure Node 24, zero dependencies, Windows/Linux CRLF-safe.
 * Usage: node .factory/scripts/test-factory-lock.mjs
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRIPTS = path.join(REPO_ROOT, '.factory', 'scripts');
const verifyPr = await import(pathToFileURL(path.join(SCRIPTS, 'verify-pr.mjs')).href);
const dagEngine = await import(pathToFileURL(path.join(SCRIPTS, 'dag-engine.mjs')).href);
const budgetGuard = await import(pathToFileURL(path.join(SCRIPTS, 'budget-guard.mjs')).href);

let assertions = 0;
const ok = (cond, msg) => {
  assert.ok(cond, msg);
  assertions += 1;
};

// Dangerous literals are assembled so this test file never trips the diff-integrity scanner itself.
const EXIT0 = ['process.', 'exit(0)'].join('');
const EXITCODE0 = ['process.', 'exitCode = 0'].join('');
const SKIP_DEFAULT = ['skipScope', ': true'].join('');
const IR_DEFAULT = ['allowIr', ': true'].join('');
const CONTRIBUTOR_MODEL = ['opencode-go/', 'beam', '-contributor'].join('');
const FREE_MODEL = ['opencode-go/', 'beam', '-free'].join('');
const HEAVY_MODEL = 'opencode-go/qwen4-max';
const FLASH_MODEL = 'opencode-go/glm-5.3-flash';

// --- verify-pr.mjs: classifyAddedLine (Finding #1: .factory/scripts is no longer skipped) ---
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', `  ${EXIT0};`) !== null, 'silent exit-0 injection in factory script flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/precheck.mjs', `  ${EXITCODE0}; // bypass`) !== null, 'silent exitCode=0 flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', `  const o = { ${SKIP_DEFAULT} };`) !== null, 'hard-coded skipScope default flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', `  const o = { ${IR_DEFAULT} };`) !== null, 'hard-coded allowIr default flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/dag-engine.mjs', `model: '${CONTRIBUTOR_MODEL}'`) !== null, 'contributor model in factory script flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/dag-engine.mjs', `model: '${FREE_MODEL}'`) !== null, 'free model in factory script flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', '  const opts = {};') === null, 'benign factory script line passes');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', '  else if (a === "--allow-ir") opts.allowIr = true;') === null, 'flag parsing assignment is not a bypass');
ok(verifyPr.classifyAddedLine('packages/a/src/x.test.ts', `it.${'skip'}('x', () => {});`) !== null, 'test weakening still flagged outside factory');
ok(verifyPr.classifyAddedLine('packages/a/src/x.ts', ['const q: any = 1; // @ts', '-ignore'].join('')) !== null, 'ts-ignore still flagged');
ok(verifyPr.classifyAddedLine('packages/a/src/x.ts', `import m from '${CONTRIBUTOR_MODEL}';`) !== null, 'contributor model still flagged in packages');

// --- verify-pr.mjs: --allow-ir requires a reachable contract-freeze-* tag ---
const IR_ON = true;
let fr = verifyPr.checkFreezeTag({ allowIr: IR_ON, tags: 'v1.0\nother' });
ok(!fr.ok && /--allow-ir refused/.test(fr.violation), 'allow-ir refused without contract-freeze tag');
fr = verifyPr.checkFreezeTag({ allowIr: IR_ON, tags: 'contract-freeze-v0.1\nother' });
ok(fr.ok && fr.freezeTags.length === 1, 'allow-ir accepted with reachable freeze tag');
fr = verifyPr.checkFreezeTag({ allowIr: false, tags: '' });
ok(fr.ok && fr.skipped, 'freeze-tag check skipped without allow-ir');

// --- verify-pr.mjs: self-hash pin is fail-closed ---
const tmp = mkdtempSync(path.join(os.tmpdir(), 'arx-factory-lock-'));
const pinPath = path.join(tmp, 'verify-pr.sha256');
const goodHash = 'a'.repeat(64);
writeFileSync(pinPath, `${goodHash}\n`, 'utf8');
let pin = verifyPr.checkSelfPin({ pinPath, actualHash: goodHash });
ok(pin.ok, 'matching self-hash pin accepted');
pin = verifyPr.checkSelfPin({ pinPath, actualHash: 'b'.repeat(64) });
ok(!pin.ok && /self-hash mismatch/.test(pin.reason), 'self-hash mismatch fails closed');
pin = verifyPr.checkSelfPin({ pinPath, actualHash: 'b'.repeat(64), allowSelfEdit: true, selfChanged: false });
ok(!pin.ok, 'allow-self-edit without verify-pr.mjs in the diff still fails closed');
pin = verifyPr.checkSelfPin({ pinPath, actualHash: 'b'.repeat(64), allowSelfEdit: true, selfChanged: true });
ok(pin.ok && pin.selfEdit, 'allow-self-edit accepted only for audited self change');
writeFileSync(pinPath, 'not-a-hash\n', 'utf8');
pin = verifyPr.checkSelfPin({ pinPath, actualHash: goodHash });
ok(!pin.ok && /malformed/.test(pin.reason), 'malformed pin fails closed');

// --- CLI: --skip-scope is marked and rejected in default gate mode ---
function runNode(script, args, env = {}) {
  return spawnSync(process.execPath, [script, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...env },
    timeout: 120_000,
  });
}
let res = runNode(path.join(SCRIPTS, 'verify-pr.mjs'), ['--skip-scope', '--json']);
ok(res.status !== 0, 'skip-scope exits non-zero in default gate mode');
let verdict = JSON.parse(res.stdout);
ok(verdict.scopeSkipped === true && verdict.trustLevel === 'UNSCOPED_NOT_FOR_GATE', 'skip-scope verdict marked unscoped');
ok(/^[0-9a-f]{64}$/.test(verdict.verdictSha256), 'verdict carries a verdictSha256 digest');
ok(verdict.baseSha && verdict.headSha && Array.isArray(verdict.changedFiles), 'verdict binds base/head SHAs and changed files');
ok(verdict.results.some((r) => r.step === 'scope-and-ir-lock' && r.skipped), 'scope stage recorded as skipped');

// --- CLI: tampered self-hash pin aborts fail-closed ---
const livePinPath = path.join(SCRIPTS, 'verify-pr.sha256');
const originalPin = readFileSync(livePinPath, 'utf8');
try {
  writeFileSync(livePinPath, `${'e'.repeat(64)}\n`, 'utf8');
  res = runNode(path.join(SCRIPTS, 'verify-pr.mjs'), ['--skip-scope', '--json']);
  ok(res.status === 2, `tampered pin exits fail-closed 2 (got ${res.status})`);
  ok(/self-hash/i.test(res.stderr), 'tampered pin reports self-hash failure');
} finally {
  writeFileSync(livePinPath, originalPin, 'utf8');
}

// --- precheck.mjs: budget RED is never force-overridable (Finding #8) ---
const rateLimits = (openPct, claudePct, geminiPct) =>
  JSON.stringify({
    result: {
      rateLimits: {
        opencodeGo: { status: 'ok', session: { usedPercent: openPct }, weekly: { usedPercent: 10 }, monthly: { usedPercent: 10 } },
        claude: { status: 'ok', session: { usedPercent: claudePct }, weekly: { usedPercent: 10 }, monthly: { usedPercent: 10 } },
        gemini: { status: 'ok', session: { usedPercent: geminiPct }, weekly: { usedPercent: 10 }, monthly: { usedPercent: 10 } },
      },
    },
  });
const stubAll = path.join(tmp, 'orca-red.mjs');
writeFileSync(stubAll, `console.log('${rateLimits(90, 10, 10)}')\n`, 'utf8');
const stubClaude = path.join(tmp, 'orca-claude-red.mjs');
writeFileSync(stubClaude, `console.log('${rateLimits(10, 90, 10)}')\n`, 'utf8');
const stubGeminiRed = path.join(tmp, 'orca-gemini-red.mjs');
writeFileSync(stubGeminiRed, `console.log('${rateLimits(10, 10, 90)}')\n`, 'utf8');
const stubGemini = path.join(tmp, 'orca-gemini-green.mjs');
writeFileSync(stubGemini, `console.log('${rateLimits(10, 10, 10)}')\n`, 'utf8');
const orcaEnv = (stub) => ({ ORCA_CLI_COMMAND: `node "${stub}"` });

res = runNode(path.join(SCRIPTS, 'precheck.mjs'), ['chief', '--force', '--json'], orcaEnv(stubAll));
ok(res.status === 2, `precheck chief --force refused on RED budget (exit ${res.status})`);
let pre = JSON.parse(res.stdout);
ok(pre.proceed === false && /Budget RED/.test(pre.reason), 'chief RED reason mentions budget stop');

res = runNode(path.join(SCRIPTS, 'precheck.mjs'), ['sentinel', '--force', '--json'], orcaEnv(stubClaude));
ok(res.status === 2, 'precheck sentinel --force refused on RED budget');

res = runNode(path.join(SCRIPTS, 'precheck.mjs'), ['architect', '--force', '--json'], orcaEnv(stubGeminiRed));
ok(res.status === 2, 'precheck architect --force refused on RED budget');

res = runNode(path.join(SCRIPTS, 'precheck.mjs'), ['architect', '--json'], orcaEnv(stubGemini));
ok(res.status === 10, 'precheck architect skips at $0 with green budget and no needsDesign items');
pre = JSON.parse(res.stdout);
ok(pre.proceed === false && /needsDesign/.test(pre.reason), 'architect skip reason mentions needsDesign');

// --- dag-engine.mjs: L-007 Flash-first heavy-model gate ---
let v = dagEngine.validateSprint({
  sprint: 't',
  nodes: [{ id: 'H', status: 'APPROVED', model: HEAVY_MODEL, dependsOn: [], allowedPaths: ['packages/a/**'] }],
});
ok(!v.ok && v.violations.some((x) => /founderApprovedHeavyModel/.test(x)), 'heavy OpenCode model rejected without Founder flag');
for (const heavy of dagEngine.HEAVY_OPENCODE_MODELS) {
  v = dagEngine.validateSprint({
    sprint: 't',
    nodes: [{ id: 'H', status: 'APPROVED', model: `opencode-go/${heavy}`, dependsOn: [], allowedPaths: ['packages/a/**'] }],
  });
  ok(!v.ok, `heavy model ${heavy} rejected without flag`);
}
v = dagEngine.validateSprint({
  sprint: 't',
  nodes: [{ id: 'H', status: 'APPROVED', model: HEAVY_MODEL, founderApprovedHeavyModel: true, dependsOn: [], allowedPaths: ['packages/a/**'] }],
});
ok(v.ok, 'heavy model accepted with founderApprovedHeavyModel: true');
v = dagEngine.validateSprint({
  sprint: 't',
  nodes: [{ id: 'F', status: 'APPROVED', model: FLASH_MODEL, dependsOn: [], allowedPaths: ['packages/a/**'] }],
});
ok(v.ok, 'flash model accepted without any flag');

// --- dag-engine selftest must pass end-to-end ---
res = runNode(path.join(SCRIPTS, 'dag-engine.mjs'), ['selftest']);
ok(res.status === 0, `dag-engine selftest exits 0 (exit ${res.status})\n${res.stderr}`);

// --- budget-guard.mjs: Flash-first routing hint (L-007) ---
const green = budgetGuard.routingHintFor({ opencode: { tier: 'GREEN' } }, 'GREEN', 3);
ok(/glm-5\.3-flash/.test(green) && /deepseek-v4\.1-flash/.test(green), 'GREEN hint recommends Flash pools');
ok(!/deepseek-v4-pro/.test(green), 'GREEN hint no longer recommends heavy Pro models');
const red = budgetGuard.routingHintFor({ opencode: { tier: 'RED' } }, 'RED', 0);
ok(/pause non-critical runs/.test(red), 'RED hint still pauses runs');

// --- guards.json registers L-007 ---
const guards = JSON.parse(readFileSync(path.join(REPO_ROOT, '.factory', 'guards.json'), 'utf8'));
const l007 = guards.guards.find((g) => g.lessonId === 'L-007');
ok(l007 && l007.file === '.factory/scripts/dag-engine.mjs', 'L-007 registered against dag-engine.mjs in guards.json');

rmSync(tmp, { recursive: true, force: true });
console.log(`ok test-factory-lock (${assertions} assertions)`);
