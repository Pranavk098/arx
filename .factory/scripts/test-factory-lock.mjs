#!/usr/bin/env node
/**
 * Deterministic regression tests for the H1-FACTORY-LOCK hardening (bounce 1):
 * verify-pr.mjs base-ref self-edit detection / forced-pass diff integrity /
 * freeze-tag gate / skip-scope gate semantics / plain canonical digest + optional
 * external Ed25519 verdict signature; precheck.mjs non-overridable budget RED;
 * dag-engine.mjs L-007 heavy-model gate on active nodes (DONE rows exempt);
 * budget-guard Flash hint.
 *
 * Pure Node 24, zero dependencies, Windows/Linux CRLF-safe.
 * Usage: node .factory/scripts/test-factory-lock.mjs
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, verify as cryptoVerify } from 'node:crypto';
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
const EXITCODE0 = ['process.', 'exitCode', ' = 0'].join('');
const SKIP_DEFAULT = ['skipScope', ': true'].join('');
const IR_DEFAULT = ['allowIr', ': true'].join('');
const FORCED_ALLPASSED = ['allPassed', ' = true'].join('');
const FORCED_OK = ['ok', ' = true'].join('');
const FORCED_EXITCODE = ['exitCode', ' = 0'].join('');
const CONTRIBUTOR_MODEL = ['opencode-go/', 'beam', '-contributor'].join('');
const FREE_MODEL = ['opencode-go/', 'beam', '-free'].join('');
const HEAVY_MODEL = 'opencode-go/qwen4-max';
const FLASH_MODEL = 'opencode-go/glm-5.3-flash';

// --- verify-pr.mjs: classifyAddedLine (Finding #1: .factory/scripts is no longer skipped) ---
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', `  ${EXIT0};`) !== null, 'silent exit-0 injection in factory script flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/precheck.mjs', `  ${EXITCODE0}; // bypass`) !== null, 'silent forced-zero exit flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', `  const o = { ${SKIP_DEFAULT} };`) !== null, 'hard-coded skipScope default flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', `  const o = { ${IR_DEFAULT} };`) !== null, 'hard-coded allowIr default flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', `  ${FORCED_ALLPASSED}; // never mind`) !== null, 'forced all-pass flip flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/precheck.mjs', `  result ${FORCED_OK}; // flip gate`) !== null, 'forced gate-result flip flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', `  r.${FORCED_EXITCODE}; // hide failure`) !== null, 'forced zero-exit code flagged');
ok(verifyPr.classifyAddedLine('.factory/scripts/verify-pr.mjs', '  return { ok: true, steps: [] };') === null, 'legit ok:true object literal passes');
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

// --- verify-pr.mjs: self-edit detection against the BASE ref (bounce 1) ---
const selfFiles = [verifyPr.SELF_REL, verifyPr.SELF_PIN_REL];
let pin = verifyPr.checkSelfPin({ basePinContent: null, localPinContent: null, actualHash: 'a'.repeat(64), changedFiles: ['docs/x.md'] });
ok(pin.ok && !pin.selfEdit, 'bootstrap: harness untouched vs base passes');
pin = verifyPr.checkSelfPin({ basePinContent: null, localPinContent: null, actualHash: 'a'.repeat(64), changedFiles: selfFiles });
ok(!pin.ok && pin.selfEdit, 'no base pin + harness touched fails closed');
pin = verifyPr.checkSelfPin({ basePinContent: null, localPinContent: null, actualHash: 'a'.repeat(64), changedFiles: selfFiles, allowSelfEdit: true });
ok(pin.ok && pin.selfEdit, 'no base pin + harness touched passes only with --allow-self-edit');
pin = verifyPr.checkSelfPin({ basePinContent: `${'a'.repeat(64)}\n`, localPinContent: `${'a'.repeat(64)}\n`, actualHash: 'a'.repeat(64), changedFiles: selfFiles });
ok(pin.ok && !pin.selfEdit, 'matching base pin and unchanged pin file passes');
pin = verifyPr.checkSelfPin({ basePinContent: `${'a'.repeat(64)}\n`, localPinContent: `${'a'.repeat(64)}\n`, actualHash: 'b'.repeat(64), changedFiles: selfFiles });
ok(!pin.ok && pin.selfEdit, 'harness hash differing from base pin fails closed');
pin = verifyPr.checkSelfPin({ basePinContent: `${'a'.repeat(64)}\n`, localPinContent: `${'c'.repeat(64)}\n`, actualHash: 'a'.repeat(64), changedFiles: selfFiles });
ok(!pin.ok && pin.selfEdit, 're-pinned pin differing from base pin fails closed');
pin = verifyPr.checkSelfPin({ basePinContent: `${'a'.repeat(64)}\n`, localPinContent: `${'c'.repeat(64)}\n`, actualHash: 'a'.repeat(64), changedFiles: selfFiles, allowSelfEdit: true });
ok(pin.ok && pin.selfEdit, 're-pinned harness accepted only with --allow-self-edit');
pin = verifyPr.checkSelfPin({ basePinContent: `${'a'.repeat(64)}\n`, localPinContent: null, actualHash: 'a'.repeat(64), changedFiles: selfFiles });
ok(!pin.ok && pin.selfEdit, 'deleted local pin vs base pin fails closed');

// --- CLI: un-allowed self-edit fails closed; allowed self-edit is marked ---
function runNode(script, args, env = {}) {
  return spawnSync(process.execPath, [script, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...env },
    timeout: 120_000,
  });
}
const VERIFY = path.join(SCRIPTS, 'verify-pr.mjs');
let res = runNode(VERIFY, ['--skip-scope', '--json']);
ok(res.status === 1 || res.status === 2, `verify-pr --skip-scope fails closed in gate mode (got ${res.status})`);
const isSelfEditBranch = res.status === 2 && /self-edit/i.test(res.stderr);

res = runNode(VERIFY, ['--skip-scope', '--advisory', '--allow-self-edit', '--quick', '--json']);
ok(res.status === 0, `verify-pr --allow-self-edit advisory run exits 0 (got ${res.status})`);
let verdict = JSON.parse(res.stdout);
if (isSelfEditBranch) {
  ok(verdict.selfEdit === true && verdict.selfEditAllowed === true, 'self-edit allowed is recorded in the verdict');
  ok(verdict.trustLevel === 'SELF_EDIT_REQUIRES_FOUNDER', 'trustLevel marks SELF_EDIT_REQUIRES_FOUNDER');
} else {
  ok(verdict.selfEdit === false, 'clean main checkout reports selfEdit === false');
  ok(verdict.trustLevel === 'UNSCOPED_NOT_FOR_GATE', 'advisory --skip-scope marks UNSCOPED_NOT_FOR_GATE');
}
ok(/^[0-9a-f]{64}$/.test(verdict.verdictSha256), 'verdict carries a verdictSha256 digest');
ok(/NOT a cryptographic signature/.test(verdict.verdictSha256Kind), 'digest honestly labeled as not a signature');
ok(verdict.verdictSignature === null, 'verdictSignature is null without a signing key');
ok(verdict.baseSha && verdict.headSha && Array.isArray(verdict.changedFiles), 'verdict binds base/head SHAs and changed files');
ok(verdict.results.some((r) => r.step === 'scope-and-ir-lock' && r.skipped), 'scope stage recorded as skipped');

// --- CLI: external Ed25519 signing via ARX_VERDICT_SIGNING_KEY_PEM ---
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
res = runNode(VERIFY, ['--skip-scope', '--advisory', '--allow-self-edit', '--quick', '--json'], { ARX_VERDICT_SIGNING_KEY_PEM: privPem });
ok(res.status === 0, 'signed advisory run exits 0');
verdict = JSON.parse(res.stdout);
ok(typeof verdict.verdictSignature === 'string' && verdict.verdictSignature.length > 0, 'verdictSignature present when signing key env is set');
const sigOk = cryptoVerify(
  null,
  Buffer.from(verdict.verdictSha256, 'utf8'),
  pubPem,
  Buffer.from(verdict.verdictSignature, 'base64'),
);
ok(sigOk, 'verdictSignature is a real Ed25519 signature over verdictSha256');
res = runNode(VERIFY, ['--skip-scope', '--advisory', '--allow-self-edit', '--quick', '--json'], { ARX_VERDICT_SIGNING_KEY_PEM: 'not-a-pem' });
ok(res.status === 2, 'invalid signing key fails closed');

// --- CLI: tampered local pin (re-pin without --allow-self-edit) still fails closed ---
const livePinPath = path.join(SCRIPTS, 'verify-pr.sha256');
const originalPin = readFileSync(livePinPath, 'utf8');
try {
  writeFileSync(livePinPath, `${'e'.repeat(64)}\n`, 'utf8');
  res = runNode(VERIFY, ['--skip-scope', '--json']);
  ok(res.status === 2, `tampered pin exits fail-closed 2 (got ${res.status})`);
  ok(/self-edit/i.test(res.stderr), 'tampered pin reported as self-edit vs base');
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
const tmp = mkdtempSync(path.join(os.tmpdir(), 'arx-factory-lock-'));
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

// --- dag-engine.mjs: L-007 Flash-first heavy-model gate on ACTIVE nodes only ---
let v = dagEngine.validateSprint({
  sprint: 't',
  nodes: [{ id: 'H', status: 'APPROVED', model: HEAVY_MODEL, dependsOn: [], allowedPaths: ['packages/a/**'] }],
});
ok(!v.ok && v.violations.some((x) => /founderApprovedHeavyModel/.test(x)), 'active heavy OpenCode model rejected without Founder flag');
for (const heavy of dagEngine.HEAVY_OPENCODE_MODELS) {
  v = dagEngine.validateSprint({
    sprint: 't',
    nodes: [{ id: 'H', status: 'APPROVED', model: `opencode-go/${heavy}`, dependsOn: [], allowedPaths: ['packages/a/**'] }],
  });
  ok(!v.ok, `active heavy model ${heavy} rejected without flag`);
}
v = dagEngine.validateSprint({
  sprint: 't',
  nodes: [{ id: 'H', status: 'APPROVED', model: HEAVY_MODEL, founderApprovedHeavyModel: true, dependsOn: [], allowedPaths: ['packages/a/**'] }],
});
ok(v.ok, 'active heavy model accepted with founderApprovedHeavyModel: true');
v = dagEngine.validateSprint({
  sprint: 't',
  nodes: [{ id: 'H', status: 'DONE', model: HEAVY_MODEL, dependsOn: [], allowedPaths: ['packages/a/**'] }],
});
ok(v.ok, 'historical DONE heavy-model row passes without the flag');
v = dagEngine.validateSprint({
  sprint: 't',
  nodes: [{ id: 'F', status: 'APPROVED', model: FLASH_MODEL, dependsOn: [], allowedPaths: ['packages/a/**'] }],
});
ok(v.ok, 'flash model accepted without any flag');

// --- live sprint-01.json carries no grandfathered heavy-model flags and validates ---
const liveSprint = JSON.parse(readFileSync(path.join(REPO_ROOT, '.factory', 'sprints', 'sprint-01.json'), 'utf8'));
ok(liveSprint.nodes.every((n) => n.founderApprovedHeavyModel !== true), 'sprint-01.json has no founderApprovedHeavyModel flags');
v = dagEngine.validateSprint(liveSprint);
ok(v.ok, `live sprint-01.json validates after flag revert: ${v.violations.join('; ')}`);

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

// --- committed verify-pr.sha256 matches live verify-pr.mjs LF SHA-256 ---
const committedPin = readFileSync(path.join(SCRIPTS, 'verify-pr.sha256'), 'utf8').trim();
const actualVerifyPrHash = verifyPr.lfSha256(readFileSync(path.join(SCRIPTS, 'verify-pr.mjs'), 'utf8'));
ok(committedPin === actualVerifyPrHash, `committed verify-pr.sha256 (${committedPin}) must equal lfSha256(verify-pr.mjs) (${actualVerifyPrHash})`);

rmSync(tmp, { recursive: true, force: true });
console.log(`ok test-factory-lock (${assertions} assertions)`);
