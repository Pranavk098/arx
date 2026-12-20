#!/usr/bin/env node
/**
 * ARX Bot Factory — $0 Deterministic PR & Worker Verification Harness.
 *
 * Enforces:
 *   1. Disjoint file scope (--allowed-paths) & frozen IR guard (blocks packages/ir/** unless
 *      --allow-ir AND a contract-freeze-* git tag is reachable from the base/HEAD refs).
 *   2. Anti-reward-hacking diff check — INCLUDING .factory/scripts/** (no more blind trust):
 *      blocks newly added .skip/.only markers, ts-ignore/ts-nocheck suppressions, -contributor/-free model refs,
 *      injected silent "exit 0" early-returns, and hard-coded scope-check bypass defaults.
 *   3. Self-hash integrity: SHA-256 of verify-pr.mjs normalized to LF is pinned in
 *      .factory/scripts/verify-pr.sha256; a mismatch aborts fail-closed (exit 2) unless
 *      --update-pin is run explicitly, or --allow-self-edit is passed while
 *      .factory/scripts/verify-pr.mjs itself is the PR's audited change.
 *   4. ARX verification gauntlet:
 *      - Quick mode (--quick): build, typecheck, test, ci:guards
 *      - Full mode (default):  + watchman:verify, deploy:verify, release:smoke
 *   5. --json verdicts carry a verdictSha256 HMAC-SHA256 digest over the canonical payload
 *      {base, baseSha, headSha, allowedPaths, changedFiles, stages}, keyed with the self-hash
 *      pin when present (constant salt otherwise).
 *
 * Gate semantics: default (and --strict) is gate mode. --skip-scope marks the verdict
 * scopeSkipped: true / trustLevel: 'UNSCOPED_NOT_FOR_GATE' and exits non-zero; pass --advisory
 * to run unscoped advisories that never gate.
 *
 * Usage:
 *   node .factory/scripts/verify-pr.mjs [--base origin/main] [--allowed-paths "..."] [--allow-ir]
 *        [--quick] [--skip-scope] [--strict] [--advisory] [--allow-self-edit] [--update-pin] [--json]
 */
import { createHash, createHmac } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const SELF_PATH = path.join(REPO_ROOT, '.factory', 'scripts', 'verify-pr.mjs');
export const SELF_PIN_PATH = path.join(REPO_ROOT, '.factory', 'scripts', 'verify-pr.sha256');
const SELF_REL = '.factory/scripts/verify-pr.mjs';
const VERDICT_DIGEST_SALT = 'arx-verify-pr-v1';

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
 * Fail-closed self-hash pin check. Returns { ok, selfEdit?, reason? }.
 */
export function checkSelfPin({ pinPath = SELF_PIN_PATH, actualHash, allowSelfEdit = false, selfChanged = false } = {}) {
  if (!existsSync(pinPath)) return { ok: true, reason: 'no pin file (bootstrap)' };
  const pin = readFileSync(pinPath, 'utf8').trim().split(/\s+/)[0]?.toLowerCase() ?? '';
  if (!/^[0-9a-f]{64}$/.test(pin)) {
    if (allowSelfEdit) return { ok: true, selfEdit: true, reason: 'malformed pin accepted via --allow-self-edit' };
    return { ok: false, reason: `self-hash pin is malformed: ${pinPath}` };
  }
  if (pin === String(actualHash).toLowerCase()) return { ok: true };
  if (allowSelfEdit && selfChanged) {
    return { ok: true, selfEdit: true, reason: 'self-hash pin mismatch accepted via --allow-self-edit (audited self change)' };
  }
  return {
    ok: false,
    reason: `self-hash mismatch: pinned ${pin.slice(0, 12)}… but verify-pr.mjs hashes to ${String(actualHash).slice(0, 12)}… — pass --update-pin to re-pin explicitly, or --allow-self-edit when this PR's own audited change is ${SELF_REL}`,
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

/**
 * Pure classification of one added diff line. Exported for deterministic tests.
 * Limited by design: it catches injected silent exits and hard-coded bypass defaults,
 * not arbitrary rewrites of gate logic.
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

function verdictDigest({ baseSha, headSha, allowedPaths, changedFiles, results, pinPath = SELF_PIN_PATH }) {
  const canonical = {
    baseSha,
    headSha,
    allowedPaths,
    changedFiles,
    stages: results.map((r) => ({ step: r.step, ok: r.ok, exitCode: r.exitCode ?? null, violations: r.violations ?? [] })),
  };
  const key = existsSync(pinPath)
    ? readFileSync(pinPath, 'utf8').trim().split(/\s+/)[0] || VERDICT_DIGEST_SALT
    : VERDICT_DIGEST_SALT;
  return createHmac('sha256', key).update(JSON.stringify(canonical)).digest('hex');
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const results = [];
  let allPassed = true;
  const trustLevel = opts.skipScope ? 'UNSCOPED_NOT_FOR_GATE' : 'SCOPED';

  const changedFiles = getChangedFiles(opts.base);
  const baseSha = tryGitText(['rev-parse', opts.base]) || null;
  const headSha = tryGitText(['rev-parse', 'HEAD']) || null;

  // Fail-closed self-hash pin check (Finding #1) — before anything else can be trusted.
  const selfHash = lfSha256(readFileSync(SELF_PATH, 'utf8'));
  const pinCheck = checkSelfPin({
    actualHash: selfHash,
    allowSelfEdit: opts.allowSelfEdit,
    selfChanged: changedFiles.includes(SELF_REL),
  });
  if (opts.updatePin) {
    writeFileSync(SELF_PIN_PATH, `${selfHash}\n`, 'utf8');
    console.error(`verify-pr: re-pinned ${SELF_REL} -> ${selfHash} (${SELF_PIN_PATH})`);
  } else if (!pinCheck.ok) {
    console.error(`verify-pr: FAIL-CLOSED self-hash integrity check: ${pinCheck.reason}`);
    process.exit(2);
  } else if (pinCheck.selfEdit) {
    console.error(`verify-pr: WARNING self-hash pin bypassed: ${pinCheck.reason}`);
  }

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

  const verdict = {
    ok: allPassed,
    mode: opts.quick ? 'quick' : 'full',
    gate: !opts.advisory,
    strict: opts.strict || !opts.advisory,
    scopeSkipped: opts.skipScope,
    trustLevel,
    selfEdit: Boolean(pinCheck.selfEdit) || Boolean(opts.updatePin),
    base: opts.base,
    baseSha,
    headSha,
    allowedPaths: opts.allowedPaths,
    changedFiles,
    results,
    verdictSha256: verdictDigest({
      baseSha,
      headSha,
      allowedPaths: opts.allowedPaths,
      changedFiles,
      results,
    }),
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
