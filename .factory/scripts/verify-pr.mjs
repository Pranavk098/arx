#!/usr/bin/env node
/**
 * ARX Bot Factory — $0 Deterministic PR & Worker Verification Harness.
 *
 * Enforces:
 *   1. Disjoint file scope (--allowed-paths) & frozen IR guard (blocks packages/ir/** unless --allow-ir)
 *   2. Anti-reward-hacking diff check (blocks newly added .skip/.only/@ts-ignore/@ts-nocheck and -contributor models)
 *   3. ARX verification gauntlet:
 *      - Quick mode (--quick): build, typecheck, test, ci:guards
 *      - Full mode (default):  + watchman:verify, deploy:verify, release:smoke
 *
 * Usage:
 *   node .factory/scripts/verify-pr.mjs [--base origin/main] [--allowed-paths "packages/foo/**,docs/**"] [--allow-ir] [--quick] [--json]
 */
import { execFileSync, spawnSync } from 'node:child_process';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function parseArgs(argv) {
  const opts = {
    base: 'origin/main',
    allowedPaths: [],
    allowIr: false,
    quick: false,
    skipScope: false,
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

function getChangedFiles(base) {
  const files = new Set();
  try {
    const committed = gitText(['diff', '--name-only', `${base}...HEAD`]);
    for (const f of committed.split(/\r?\n/).filter(Boolean)) files.add(f.replace(/\\/g, '/'));
  } catch {
    // base ref may not exist in detached/shallow checkouts; fall back to working tree
  }
  const unstaged = gitText(['diff', '--name-only']);
  for (const f of unstaged.split(/\r?\n/).filter(Boolean)) files.add(f.replace(/\\/g, '/'));
  const staged = gitText(['diff', '--cached', '--name-only']);
  for (const f of staged.split(/\r?\n/).filter(Boolean)) files.add(f.replace(/\\/g, '/'));
  const untracked = gitText(['ls-files', '--others', '--exclude-standard']);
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
      violations.push(`Frozen IR violation: ${file} (pass --allow-ir only with an explicit contract-freeze tag)`);
    }
    if (allowedPaths.length > 0 && !allowedPaths.some((p) => matchesPattern(file, p))) {
      violations.push(`Out-of-scope edit: ${file} (allowed: ${allowedPaths.join(', ')})`);
    }
  }
  return violations;
}

function checkDiffIntegrity(base) {
  const violations = [];
  let diff = '';
  try {
    diff += `${gitText(['diff', '-U0', `${base}...HEAD`])}\n`;
  } catch {
    // ignore if base missing
  }
  diff += `${gitText(['diff', '-U0'])}\n`;
  diff += `${gitText(['diff', '--cached', '-U0'])}\n`;

  let currentFile = '';
  const testFileRe = /\.(test|spec)\.[cm]?[jt]sx?$/;
  const codeFileRe = /\.[cm]?[jt]sx?$/;
  const skipTestRe = /\b(?:it|test|describe)\.(?:skip|only)\s*\(|\b(?:xit|xtest|xdescribe)\s*\(/;
  const tsSuppressRe = /@ts-(?:ignore|nocheck)\b/;
  const contributorRe = /opencode-go\/[a-z0-9._-]+-contributor\b/i;

  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).replace(/\\/g, '/');
      continue;
    }
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    const added = line.slice(1);
    if (currentFile.startsWith('.factory/')) continue;

    if (testFileRe.test(currentFile) && skipTestRe.test(added)) {
      violations.push(`Test weakening detected in ${currentFile}: ${added.trim()}`);
    }
    if (codeFileRe.test(currentFile) && tsSuppressRe.test(added)) {
      violations.push(`TypeScript suppression added in ${currentFile}: ${added.trim()}`);
    }
    if ((currentFile.startsWith('packages/') || currentFile.startsWith('apps/')) && contributorRe.test(added)) {
      violations.push(`Forbidden contributor-tier model reference in ${currentFile}: ${added.trim()}`);
    }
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

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const results = [];
  let allPassed = true;

  const changedFiles = getChangedFiles(opts.base);

  if (!opts.skipScope) {
    const scopeViolations = checkScope(changedFiles, opts.allowedPaths, opts.allowIr);
    results.push({
      step: 'scope-and-ir-lock',
      ok: scopeViolations.length === 0,
      changedCount: changedFiles.length,
      violations: scopeViolations,
    });
    if (scopeViolations.length > 0) allPassed = false;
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
    base: opts.base,
    changedFiles,
    results,
    verifiedAt: new Date().toISOString(),
  };

  if (opts.json) {
    console.log(JSON.stringify(verdict, null, 2));
  } else {
    console.log(`verify-pr (${verdict.mode}): ${verdict.ok ? 'PASS' : 'FAIL'} (${changedFiles.length} changed file(s))`);
    for (const r of results) {
      const time = typeof r.durationMs === 'number' ? ` (${(r.durationMs / 1000).toFixed(1)}s)` : '';
      console.log(`  [${r.ok ? 'OK  ' : 'FAIL'}] ${r.step}${time}`);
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

main();
