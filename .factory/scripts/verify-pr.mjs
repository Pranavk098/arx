#!/usr/bin/env node
/**
 * ARX Bot Factory — $0 Deterministic PR & Worker Verification Harness.
 *
 * Enforces:
 *   1. Disjoint file scope (--allowed-paths) & frozen IR guard (blocks packages/ir/** unless
 *      --allow-ir AND a contract-freeze-* git tag is reachable from the base/HEAD refs).
 *   2. Anti-reward-hacking diff check — INCLUDING .factory/scripts/** (no more blind trust):
 *      blocks newly added .skip/.only markers, ts-ignore/ts-nocheck suppressions, -contributor/-free
 *      model refs, injected silent "exit 0" early-returns, forced-pass assignments
 *      (allPassed/ok/exitCode flipped to true/0), and hard-coded scope-check bypass defaults.
 *   3. Real self-edit detection against the BASE ref: the current verify-pr.mjs SHA-256
 *      (LF-normalized) is compared against the base-ref pin (`git show <base>:.factory/scripts/
 *      verify-pr.sha256`). When the pin does not exist on <base> yet, any change to
 *      .factory/scripts/verify-pr.mjs or .factory/scripts/verify-pr.sha256 relative to <base>
 *      is itself a self-edit. Self-edits FAIL CLOSED (exit 2) unless --allow-self-edit is passed
 *      explicitly, which records selfEditAllowed: true and
 *      trustLevel: 'SELF_EDIT_REQUIRES_FOUNDER' in the verdict.
 *   4. ARX verification gauntlet:
 *      - Quick mode (--quick): build, typecheck, test, ci:guards
 *      - Full mode (default):  + watchman:verify, deploy:verify, release:smoke
 *   5. Verdict integrity: --json verdicts carry verdictSha256, a PLAIN canonical SHA-256 over
 *      {baseSha, headSha, allowedPaths, changedFiles, stages}. This is an integrity digest,
 *      NOT a cryptographic signature. If ARX_VERDICT_SIGNING_KEY_PEM (external Ed25519 private
 *      key, kept outside the repo) is provided, verdictSignature additionally carries a real
 *      Ed25519 signature over verdictSha256; otherwise verdictSignature is null.
 *
 * Gate semantics: default (and --strict) is gate mode. --skip-scope marks the verdict
 * scopeSkipped: true / trustLevel: 'UNSCOPED_NOT_FOR_GATE' and exits non-zero; pass --advisory
 * to run unscoped advisories that never gate.
 *
 * Usage:
 *   node .factory/scripts/verify-pr.mjs [--base origin/main] [--allowed-paths "..."] [--allow-ir]
 *        [--quick] [--skip-scope] [--strict] [--advisory] [--allow-self-edit] [--update-pin] [--json]
 *   (--update-pin rewrites the local pin and still requires --allow-self-edit when the pin
 *    differs from the base ref.)
 */
import { createHash, sign as cryptoSign } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const SELF_PATH = path.join(REPO_ROOT, '.factory', 'scripts', 'verify-pr.mjs');
export const SELF_PIN_PATH = path.join(REPO_ROOT, '.factory', 'scripts', 'verify-pr.sha256');
export const SELF_REL = '.factory/scripts/verify-pr.mjs';
export const SELF_PIN_REL = '.factory/scripts/verify-pr.sha256';

function parseArgs(argv) {
  const opts = {
    base: 'origin/main',
    allowedPaths: [],
    allowIr: false,
    quick: false,
    skipScope: false,
    strict: false,
    advisory: false,
    allowSelfEdit: false,
    updatePin: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--base' && argv[i + 1]) opts.base = argv[++i];
    else if (a === '--allowed-paths' && argv[i + 1]) {
      opts.allowedPaths = argv[++i]
        .split(',')
        .map((s) => s.trim().replace(/\\/g, '/'))
        .filter(Boolean);
    } else if (a === '--allow-ir') opts.allowIr = true;
    else if (a === '--quick') opts.quick = true;
    else if (a === '--skip-scope') opts.skipScope = true;
    else if (a === '--strict') opts.strict = true;
    else if (a === '--advisory') opts.advisory = true;
    else if (a === '--allow-self-edit') opts.allowSelfEdit = true;
    else if (a === '--update-pin') opts.updatePin = true;
    else if (a === '--json') opts.json = true;
  }
  return opts;
}

function gitText(args) {
  return execFileSync('git', args, {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function tryGitText(args) {
  try {
    return gitText(args);
  } catch {
    return '';
  }
}

export function lfSha256(text) {
  return createHash('sha256').update(String(text).replace(/\r\n/g, '\n')).digest('hex');
}

/**
 * Fail-closed self-edit detection against the BASE ref (Finding #1 bounce).
 * Pure over its inputs so tests can fixture base pins and changed-file lists.
 *
 * - basePinContent: `git show <base>:.factory/scripts/verify-pr.sha256`, or null when the pin
 *   does not exist on <base> yet.
 * - localPinContent: the working-tree pin file content, or null when absent.
 * - changedFiles: files changed relative to <base> (committed diff + working tree).
 */
export function checkSelfPin({
  basePinContent = null,
  localPinContent = null,
  actualHash,
  changedFiles = [],
  allowSelfEdit = false,
} = {}) {
  const nonEmpty = (s) => (s == null || String(s).trim() === '' ? null : String(s));
  const basePin = nonEmpty(basePinContent);
  const localPin = nonEmpty(localPinContent);
  const changed = (f) => changedFiles.includes(f);

  let selfEdit;
  if (basePin === null) {
    // No pin on <base> yet: touching the harness or introducing a pin is itself a self-edit.
    selfEdit = changed(SELF_REL) || changed(SELF_PIN_REL);
  } else {
    const basePinHex = basePin.trim().toLowerCase().split(/\s+/)[0] ?? '';
    selfEdit = String(actualHash).toLowerCase() !== basePinHex || (localPin ?? '').trim() !== basePin.trim();
  }

  if (!selfEdit) return { ok: true, selfEdit: false };
  if (allowSelfEdit) {
    return {
      ok: true,
      selfEdit: true,
      reason: 'self-edit accepted via --allow-self-edit (audited harness change; trustLevel SELF_EDIT_REQUIRES_FOUNDER)',
    };
  }
  return {
    ok: false,
    selfEdit: true,
    reason: `verify-pr.mjs or its pin differs from the base ref — the harness must not be edited silently. Re-run with --allow-self-edit only when this PR's own audited change IS ${SELF_REL} (Founder-reviewed), or --update-pin together with --allow-self-edit to re-pin.`,
  };
}

function getChangedFiles(base) {
  const files = new Set();
  const committed = tryGitText(['diff', '--name-only', `${base}...HEAD`]);
  for (const f of committed.split(/\r?\n/).filter(Boolean)) files.add(f.replace(/\\/g, '/'));
  const unstaged = tryGitText(['diff', '--name-only']);
  for (const f of unstaged.split(/\r?\n/).filter(Boolean)) files.add(f.replace(/\\/g, '/'));
  const staged = tryGitText(['diff', '--cached', '--name-only']);
  for (const f of staged.split(/\r?\n/).filter(Boolean)) files.add(f.replace(/\\/g, '/'));
  const untracked = tryGitText(['ls-files', '--others', '--exclude-standard']);
  for (const f of untracked.split(/\r?\n/).filter(Boolean)) files.add(f.replace(/\\/g, '/'));
  return [...files].sort();
}

function matchesPattern(file, pattern) {
  const clean = pattern.replace(/^\.\//, '');
  if (clean.endsWith('/**')) {
    const prefix = clean.slice(0, -3);
    return file === prefix || file.startsWith(`${prefix}/`);
  }
  if (clean.endsWith('/*')) {
    const prefix = clean.slice(0, -2);
    return file.startsWith(`${prefix}/`) && !file.slice(prefix.length + 1).includes('/');
  }
  if (clean.includes('*')) {
    const re = new RegExp(`^${clean.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*')}$`);
    return re.test(file);
  }
  return file === clean || file.startsWith(`${clean}/`);
}

function checkScope(changedFiles, allowedPaths, allowIr) {
  const violations = [];
  for (const file of changedFiles) {
    if (!allowIr && (file === 'packages/ir' || file.startsWith('packages/ir/'))) {
      violations.push(`Frozen IR violation: ${file} (pass --allow-ir only with a verified contract-freeze tag)`);
    }
    if (allowedPaths.length > 0 && !allowedPaths.some((p) => matchesPattern(file, p))) {
      violations.push(`Out-of-scope edit: ${file} (allowed: ${allowedPaths.join(', ')})`);
    }
  }
  return violations;
}

/**
 * --allow-ir is only honored when a contract-freeze-* git tag is actually reachable
 * from the base ref or HEAD. Pure over the tag list so tests can fixture it.
 */
export function checkFreezeTag({ allowIr, tags, base = 'origin/main', headTags = [] } = {}) {
  if (!allowIr) return { ok: true, freezeTags: [], skipped: true };
  const all = new Set([...String(tags ?? '').split(/\r?\n/), ...headTags].map((t) => t.trim()).filter(Boolean));
  const freezeTags = [...all].filter((t) => t.startsWith('contract-freeze-')).sort();
  if (freezeTags.length === 0) {
    return { ok: false, freezeTags, violation: `--allow-ir refused: no contract-freeze-* git tag reachable from ${base} or HEAD (contract is not frozen)` };
  }
  return { ok: true, freezeTags };
}

function gatherFreezeTags(base) {
  const tags = new Set(tryGitText(['tag', '--merged', base]).split(/\r?\n/));
  for (const t of tryGitText(['tag', '--merged', 'HEAD']).split(/\r?\n/)) tags.add(t);
  return [...tags];
}

const testFileRe = /\.(test|spec)\.[cm]?[jt]sx?$/;
const codeFileRe = /\.[cm]?[jt]sx?$/;
const skipTestRe = /\b(?:it|test|describe)\.(?:skip|only)\s*\(|\b(?:xit|xtest|xdescribe)\s*\(/;
const tsSuppressRe = /@ts-(?:ignore|nocheck)\b/;
const contributorRe = /opencode-go\/[a-z0-9._-]+-contributor\b/i;
const freeModelRe = /opencode-go\/[a-z0-9._-]+-free\b/i;
const factoryScriptRe = /^\.factory\/scripts\/.+\.[cm]?[jt]s$/;
const silentExitRe = /\bprocess\.exit\(\s*0\s*\)|\bprocess\.exitCode\s*=\s*0\b/;
const scopeWeakenRe = /\b(?:skipScope|allowIr)\s*:\s*true\b/;
// Assignment flips (state mutation), not object-literal data (`ok: true` returns are legit).
const forcedPassTrueRe = /\b(?:allPassed|verdict\.ok|res\.ok|ok)\s*=\s*true\b/;
const forcedPassZeroRe = /\b(?:process\.exitCode|exitCode)\s*=\s*0\b/;

/**
 * Pure classification of one added diff line. Exported for deterministic tests.
 * Limited by design: it catches injected silent exits / forced-pass assignments and
 * hard-coded bypass defaults, not arbitrary rewrites of gate logic.
 */
export function classifyAddedLine(file, added) {
  const msg = (kind) => `${kind} detected in ${file}: ${added.trim()}`;
  if (testFileRe.test(file) && skipTestRe.test(added)) return msg('Test weakening');
  if (codeFileRe.test(file) && tsSuppressRe.test(added)) return msg('TypeScript suppression');
  if (
    (file.startsWith('packages/') || file.startsWith('apps/') || factoryScriptRe.test(file)) &&
    (contributorRe.test(added) || freeModelRe.test(added))
  ) {
    return msg('Forbidden contributor/free-tier model reference');
  }
  if (factoryScriptRe.test(file) && silentExitRe.test(added)) {
    return msg('Silent exit-0 early-return injected into factory script');
  }
  if (factoryScriptRe.test(file) && (forcedPassTrueRe.test(added) || forcedPassZeroRe.test(added))) {
    return msg('Forced-pass assignment injected into factory script');
  }
  if (factoryScriptRe.test(file) && scopeWeakenRe.test(added)) {
    return msg('Hard-coded scope-check bypass default injected into factory script');
  }
  return null;
}

function checkDiffIntegrity(base) {
  const violations = [];
  let diff = tryGitText(['diff', '-U0', `${base}...HEAD`]);
  diff += `\n${tryGitText(['diff', '-U0'])}\n`;
  diff += `\n${tryGitText(['diff', '--cached', '-U0'])}\n`;

  let currentFile = '';
  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).replace(/\\/g, '/');
      continue;
    }
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    const violation = classifyAddedLine(currentFile, line.slice(1));
    if (violation) violations.push(violation);
  }
  return violations;
}

function runNpmScript(scriptName) {
  const started = Date.now();
  const res = spawnSync('npm', ['run', scriptName], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: process.platform === 'win32',
    maxBuffer: 20 * 1024 * 1024,
  });
  return {
    step: `npm run ${scriptName}`,
    ok: res.status === 0,
    exitCode: res.status ?? 1,
    durationMs: Date.now() - started,
    tail: `${res.stdout ?? ''}\n${res.stderr ?? ''}`.trim().split(/\r?\n/).slice(-15).join('\n'),
  };
}

export function canonicalVerdictPayload({ baseSha, headSha, allowedPaths, changedFiles, results }) {
  return {
    baseSha,
    headSha,
    allowedPaths,
    changedFiles,
    stages: results.map((r) => ({ step: r.step, ok: r.ok, exitCode: r.exitCode ?? null, violations: r.violations ?? [] })),
  };
}

// Plain canonical integrity digest over the payload — honestly NOT a cryptographic signature.
export function computeVerdictSha256(payload) {
  return createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

export function signVerdict(digestHex, privateKeyPem) {
  if (!privateKeyPem) return null;
  return cryptoSign(null, Buffer.from(String(digestHex), 'utf8'), privateKeyPem).toString('base64');
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const results = [];
  let allPassed = true;

  const changedFiles = getChangedFiles(opts.base);
  const baseSha = tryGitText(['rev-parse', opts.base]) || null;
  const headSha = tryGitText(['rev-parse', 'HEAD']) || null;

  // Fail-closed self-edit detection against the BASE ref — before anything else can be trusted.
  const selfHash = lfSha256(readFileSync(SELF_PATH, 'utf8'));
  const basePinContent = tryGitText(['show', `${opts.base}:${SELF_PIN_REL}`]) || null;
  let localPinContent = null;
  try {
    localPinContent = readFileSync(SELF_PIN_PATH, 'utf8');
  } catch {
    localPinContent = null;
  }
  const pinCheck = checkSelfPin({
    basePinContent,
    localPinContent,
    actualHash: selfHash,
    changedFiles,
    allowSelfEdit: opts.allowSelfEdit,
  });
  if (opts.updatePin) {
    writeFileSync(SELF_PIN_PATH, `${selfHash}\n`, 'utf8');
    console.error(`verify-pr: re-pinned ${SELF_REL} -> ${selfHash} (${SELF_PIN_PATH})`);
  }
  if (!pinCheck.ok) {
    console.error(`verify-pr: FAIL-CLOSED self-edit check: ${pinCheck.reason}`);
    process.exit(2);
  }
  if (pinCheck.selfEdit) {
    console.error(`verify-pr: WARNING harness self-edit vs base detected: ${pinCheck.reason}`);
  }
  const trustLevel = pinCheck.selfEdit
    ? 'SELF_EDIT_REQUIRES_FOUNDER'
    : opts.skipScope
      ? 'UNSCOPED_NOT_FOR_GATE'
      : 'SCOPED';

  const freeze = checkFreezeTag({ allowIr: opts.allowIr, tags: gatherFreezeTags(opts.base).join('\n'), base: opts.base });
  if (!freeze.ok) {
    results.push({ step: 'ir-freeze-tag', ok: false, violations: [freeze.violation] });
    allPassed = false;
  }

  if (!opts.skipScope) {
    const scopeViolations = checkScope(changedFiles, opts.allowedPaths, opts.allowIr);
    results.push({
      step: 'scope-and-ir-lock',
      ok: scopeViolations.length === 0,
      changedCount: changedFiles.length,
      violations: scopeViolations,
    });
    if (scopeViolations.length > 0) allPassed = false;
  } else {
    results.push({
      step: 'scope-and-ir-lock',
      ok: false,
      skipped: true,
      changedCount: changedFiles.length,
      violations: ['scope check skipped by --skip-scope request'],
    });
    if (!opts.advisory) allPassed = false;
  }

  const integrityViolations = checkDiffIntegrity(opts.base);
  results.push({
    step: 'diff-integrity',
    ok: integrityViolations.length === 0,
    violations: integrityViolations,
  });
  if (integrityViolations.length > 0) allPassed = false;

  const scripts = opts.quick
    ? ['build', 'typecheck', 'test', 'ci:guards']
    : ['build', 'typecheck', 'test', 'ci:guards', 'watchman:verify', 'deploy:verify', 'release:smoke'];

  if (allPassed) {
    for (const s of scripts) {
      const r = runNpmScript(s);
      results.push(r);
      if (!r.ok) {
        allPassed = false;
        break;
      }
    }
  }

  const payload = canonicalVerdictPayload({
    baseSha,
    headSha,
    allowedPaths: opts.allowedPaths,
    changedFiles,
    results,
  });
  const verdictSha256 = computeVerdictSha256(payload);

  let verdictSignature = null;
  const signingKeyPem = process.env.ARX_VERDICT_SIGNING_KEY_PEM ?? null;
  if (signingKeyPem) {
    try {
      verdictSignature = signVerdict(verdictSha256, signingKeyPem);
    } catch (err) {
      console.error(`verify-pr: FAIL-CLOSED Ed25519 verdict signing failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(2);
    }
  }

  const verdict = {
    ok: allPassed,
    mode: opts.quick ? 'quick' : 'full',
    gate: !opts.advisory,
    strict: opts.strict || !opts.advisory,
    scopeSkipped: opts.skipScope,
    trustLevel,
    selfEdit: pinCheck.selfEdit,
    selfEditAllowed: Boolean(opts.allowSelfEdit),
    base: opts.base,
    baseSha,
    headSha,
    allowedPaths: opts.allowedPaths,
    changedFiles,
    results,
    verdictSha256,
    verdictSha256Kind: 'canonical-sha256-integrity-digest (NOT a cryptographic signature)',
    verdictSignature,
    verifiedAt: new Date().toISOString(),
  };

  if (opts.json) {
    console.log(JSON.stringify(verdict, null, 2));
  } else {
    console.log(`verify-pr (${verdict.mode}): ${verdict.ok ? 'PASS' : 'FAIL'} (${changedFiles.length} changed file(s), trust=${trustLevel})`);
    for (const r of results) {
      const time = typeof r.durationMs === 'number' ? ` (${(r.durationMs / 1000).toFixed(1)}s)` : '';
      console.log(`  [${r.ok ? 'OK  ' : 'FAIL'}] ${r.step}${r.skipped ? ' (skipped)' : ''}${time}`);
      if (r.violations?.length) {
        for (const v of r.violations) console.error(`         - ${v}`);
      }
      if (!r.ok && r.tail) {
        console.error(`         --- tail ---\n${r.tail}`);
      }
    }
  }
  process.exit(verdict.ok ? 0 : 1);
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) main();
