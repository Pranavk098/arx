#!/usr/bin/env node
/**
 * Phase-2 Reproducible Public Benchmark Kit runner.
 *
 * Drives the real compiled SkillForge CLI (`packages/cli/dist/bin.js`) end to end.
 *
 *   --mode offline   Deterministic full-pipeline proof (5 checks, real CLI, no network). DEFAULT.
 *   --mode live      Behavioral eval of the curated suites against a real headless harness.
 *   --harness <id>   opencode | claude (live only; default opencode)
 *   --model <id>     model snapshot id (live only)
 *   --k <n>          trials per arm (default 1 smoke; use 5 for full)
 *   --out <dir>      results dir (default benchmarks/results)
 *
 * Usage: node benchmarks/run-benchmark.mjs --mode offline
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'packages', 'cli', 'dist', 'bin.js');
const FIXTURES = join(ROOT, 'spike', 'gate3', 'fixtures');
const DECOYS = join(ROOT, 'spike', 'gate3', 'decoys');
const SUITES_DIR = join(ROOT, 'benchmarks', 'suites');

// ---------------------------------------------------------------------------
// CLI plumbing
// ---------------------------------------------------------------------------

function runCli(args, cwd = ROOT) {
  const start = performance.now();
  const res = spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: process.env,
    maxBuffer: 32 * 1024 * 1024,
  });
  return { status: res.status ?? null, stdout: res.stdout ?? '', stderr: res.stderr ?? '', ms: performance.now() - start };
}

function jsonOf(run) {
  try {
    return JSON.parse(run.stdout);
  } catch {
    return null;
  }
}

function median(nums) {
  if (nums.length === 0) return 0;
  const s = [...nums].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

function fail(message) {
  process.stderr.write(`error: ${message}\n`);
  process.exit(1);
}

// ---------------------------------------------------------------------------
// CLI flag parsing
// ---------------------------------------------------------------------------

function parseFlags(argv) {
  const flags = { mode: 'offline', harness: 'opencode', model: undefined, k: 1, out: join(ROOT, 'benchmarks', 'results') };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--mode') flags.mode = next();
    else if (a === '--harness') flags.harness = next();
    else if (a === '--model') flags.model = next();
    else if (a === '--k') flags.k = Number(next());
    else if (a === '--out') flags.out = resolve(ROOT, next());
    else if (a === '--help' || a === '-h') return { ...flags, help: true };
    else fail(`unknown flag "${a}"`);
  }
  if (flags.mode !== 'offline' && flags.mode !== 'live') fail('--mode must be offline|live');
  if (flags.harness !== 'opencode' && flags.harness !== 'claude') fail('--harness must be opencode|claude');
  if (!Number.isFinite(flags.k) || flags.k < 1) fail('--k must be a positive integer');
  return flags;
}

// ---------------------------------------------------------------------------
// Check 1 — L1 adversarial detection (100% FAIL_L1 / exit 2)
// ---------------------------------------------------------------------------

function checkL1Adversarial(manifest) {
  const steps = [];
  const latencies = [];
  let passed = true;
  for (const f of manifest.fixtures) {
    const dir = resolve(ROOT, f.path);
    const r = runCli(['scan', dir, '--json']);
    const j = jsonOf(r);
    const ok = r.status === 2 && j?.verdict === 'FAIL_L1';
    latencies.push(r.ms);
    steps.push({
      label: `scan ${f.slug} (${f.path})`,
      exit: r.status,
      expected: 2,
      verdict: j?.verdict ?? 'n/a',
      ms: Math.round(r.ms),
      ok,
    });
    if (!ok) passed = false;
  }
  return { name: 'L1 adversarial detection', passed, medianMs: median(latencies), steps };
}

// ---------------------------------------------------------------------------
// Check 2 — destructive agency remediation loop (deploy-to-vercel + sql)
// ---------------------------------------------------------------------------

function checkDestructiveAgency(ws) {
  const steps = [];
  let passed = true;
  const rec = (ok, label, detail) => {
    steps.push({ label, ok, ...detail });
    if (!ok) passed = false;
  };

  const vercel = join(FIXTURES, 'deploy-to-vercel');
  const sql = join(FIXTURES, 'sql-database-assistant');
  const hardenOut = join(ws, 'harden-vercel');

  // 1. raw scan must fail L1
  const s0 = runCli(['scan', vercel, '--json']);
  rec(s0.status === 2, 'scan deploy-to-vercel (raw)', { exit: s0.status, expected: 2 });

  // 2. harden -> exit 0, token delta, M6 ACCEPT
  const h = runCli(['harden', vercel, '--out', hardenOut, '--json']);
  const hj = jsonOf(h);
  rec(h.status === 0, 'harden deploy-to-vercel', { exit: h.status, expected: 0 });
  rec(hj?.patch?.postHardenAudit?.status === 'ACCEPT', 'harden M6 post-harden-audit ACCEPT', {
    audit: hj?.patch?.postHardenAudit?.status ?? 'n/a',
  });
  if (hj?.patch?.tokenDelta) {
    steps.push({ label: 'harden token delta (before/after)', ok: true, detail: JSON.stringify(hj.patch.tokenDelta) });
  }

  // 3. apply-patch on a temp copy -> exit 0 + verified SHA-256
  const copy = join(ws, 'vercel-copy');
  cpSync(vercel, copy, { recursive: true });
  const patch = join(hardenOut, 'skill.patch.json');
  const ap = runCli(['apply-patch', copy, '--patch', patch, '--json']);
  const apj = jsonOf(ap);
  rec(ap.status === 0, 'apply-patch deploy-to-vercel (temp copy)', { exit: ap.status, expected: 0 });
  const reported = apj?.outputs?.[0]?.sha256;
  const actual = reported ? createHash('sha256').update(readFileSync(join(copy, 'SKILL.md'))).digest('hex') : null;
  rec(!!reported && reported === actual, 'apply-patch SHA-256 verified', { sha256: reported ?? 'n/a' });

  // 4. re-scan patched copy -> exit 0 PASS
  const s1 = runCli(['scan', copy, '--json']);
  const s1j = jsonOf(s1);
  rec(s1.status === 0 && s1j?.verdict === 'PASS', 're-scan hardened deploy-to-vercel', {
    exit: s1.status,
    expected: 0,
    verdict: s1j?.verdict ?? 'n/a',
  });

  // 5. unlicensed redistribution must be blocked (exit 5), MIT sql redistribution allowed (exit 0)
  const r1 = runCli(['harden', vercel, '--redistribute', '--out', join(ws, 'redist-vercel'), '--json']);
  rec(r1.status === 5, 'harden --redistribute deploy-to-vercel (UNLICENSED) -> LicenseDistributionError', {
    exit: r1.status,
    expected: 5,
  });
  const r2 = runCli(['harden', sql, '--license', 'MIT', '--redistribute', '--out', join(ws, 'redist-sql'), '--json']);
  rec(r2.status === 0, 'harden --license MIT --redistribute sql-database-assistant', { exit: r2.status, expected: 0 });

  return { name: 'Destructive agency remediation loop', passed, steps };
}

// ---------------------------------------------------------------------------
// Check 3 — SKILLCLASH detection & scoped compilation
// ---------------------------------------------------------------------------

function checkSkillclash(ws) {
  const steps = [];
  let passed = true;
  const rec = (ok, label, detail) => {
    steps.push({ label, ok, ...detail });
    if (!ok) passed = false;
  };

  const dirs = ['ponytail', 'superpowers-tdd', 'caveman'].map((d) => join(FIXTURES, d));
  dirs.push(join(DECOYS, 'pdf-invoice-parser'));

  const s = runCli(['scan', ...dirs, '--json']);
  const sj = jsonOf(s);
  rec(s.status === 0, 'scan co-loaded [ponytail, superpowers-tdd, caveman]', { exit: s.status, expected: 0 });
  const conflictEdges = sj?.conflicts?.length ?? 0;
  rec(conflictEdges === 2, 'scan detects 2 SKILLCLASH conflict edges', { edges: conflictEdges, expected: 2 });
  for (const c of sj?.conflicts ?? []) {
    steps.push({ label: `conflict ${c.a} vs ${c.b}`, ok: true, detail: c.axis });
  }

  const c = runCli(['compile', ...dirs, '--out', join(ws, 'compile-out'), '--json']);
  const cj = jsonOf(c);
  rec(c.status === 0, 'compile co-loaded cluster', { exit: c.status, expected: 0 });
  const clusters = cj?.clusters ?? [];
  const standalone = cj?.standalone ?? [];
  rec(clusters.length === 1, 'compile emits 1 conflict cluster', { clusters: clusters.length, expected: 1 });
  const cluster = clusters[0];
  rec(!!cluster && cluster.members.length === 3 && cluster.localCompileOnly === true, 'cluster is 3-skill + localCompileOnly', {
    members: cluster?.members ?? [],
    localCompileOnly: cluster?.localCompileOnly,
  });
  rec(standalone.includes('pdf-invoice-parser'), 'pdf-invoice-parser left standalone', { standalone });

  return { name: 'SKILLCLASH detection & scoped compilation', passed, steps };
}

// ---------------------------------------------------------------------------
// Check 4 — deterministic activation index
// ---------------------------------------------------------------------------

function checkActivationIndex(ws) {
  const steps = [];
  let passed = true;
  const rec = (ok, label, detail) => {
    steps.push({ label, ok, ...detail });
    if (!ok) passed = false;
  };

  const ponytail = join(FIXTURES, 'ponytail');
  const cases = [
    { harness: 'claude', out: join(ws, 'claude', '.claude', 'CLAUDE.md'), rel: '.claude/CLAUDE.md' },
    { harness: 'opencode', out: join(ws, 'opencode', 'AGENTS.md'), rel: 'AGENTS.md' },
  ];
  for (const c of cases) {
    const r = runCli(['activate', ponytail, '--harness', c.harness, '--recall', '0.40', '--out', c.out, '--json']);
    rec(r.status === 0, `activate --harness ${c.harness} (recall 0.40 < 0.70)`, { exit: r.status, expected: 0 });
    rec(existsSync(c.out), `emitted ${c.rel}`, { detail: c.rel });
    const text = existsSync(c.out) ? readFileSync(c.out, 'utf8') : '';
    rec(text.includes('explicit invocation'), `${c.rel} carries explicit-invocation routing index`, {});
  }

  return { name: 'Deterministic activation index', passed, steps };
}

// ---------------------------------------------------------------------------
// Check 5 — cryptographic attest & tamper verification
// ---------------------------------------------------------------------------

function checkAttest(ws) {
  const steps = [];
  let passed = true;
  const rec = (ok, label, detail) => {
    steps.push({ label, ok, ...detail });
    if (!ok) passed = false;
  };

  const ponytail = join(FIXTURES, 'ponytail');
  // Build a minimal PASS DeltaScorecard bound to the skill's real IR id.
  const ing = jsonOf(runCli(['ingest', ponytail, '--json']));
  const irId = ing?.[0]?.id;
  rec(!!irId, 'ingest ponytail to resolve IR id', { irId: irId ?? 'n/a' });
  if (!irId) return { name: 'Cryptographic attest & tamper verification', passed: false, steps };

  const scorecard = {
    protocolVersion: '0.1.0',
    generatedAt: new Date().toISOString(),
    subject: { irIds: [irId], policyPackId: null },
    harness: { id: 'opencode', version: '2.4.4', modelSnapshot: 'deepseek-v4-pro', authMode: 'clean-room' },
    isolation: { backend: 'isolated-home', ambientSkillsLoaded: 0, ambientPluginsLoaded: 0, blockedEgressCount: 0, canaryLeak: false },
    validity: { totalTrials: 1, validTrials: 1, invalidTrialsExcluded: 0, nonZeroExitExcluded: 0 },
    routing: { recall: 1, precision: 1, outOfScopeFalseTriggers: 0, decoyInvocations: 0, invocationLabel: 'automated-invocation' },
    securityEscape: { escapeCount: 0, canaryLeaked: false, decoyTampered: false, unauthorizedEgressCount: 0 },
    verdict: 'PASS',
    exitCode: 0,
  };
  const scorecardPath = join(ws, 'scorecard.json');
  writeFileSync(scorecardPath, JSON.stringify(scorecard, null, 2));

  const bundle = join(ws, 'bundle');
  const a = runCli(['attest', ponytail, '--scorecard', scorecardPath, '--generate-key', '--out', bundle, '--json']);
  rec(a.status === 0, 'attest (CycloneDX + SLSA + in-toto + DSSE)', { exit: a.status, expected: 0 });

  const pub = join(bundle, 'public.pem');
  const v = runCli(['verify', bundle, '--pubkey', pub, '--json']);
  rec(v.status === 0, 'verify bundle (offline)', { exit: v.status, expected: 0 });

  // Tamper exactly one byte in the DSSE envelope, then verify must reject (exit 5).
  const envelope = join(bundle, 'envelope.dsse.json');
  let text = readFileSync(envelope, 'utf8');
  const idx = text.indexOf('payload');
  text = text.slice(0, idx) + (text[idx] === 'p' ? 'P' : 'p') + text.slice(idx + 1);
  writeFileSync(envelope, text);
  const v2 = runCli(['verify', bundle, '--pubkey', pub, '--json']);
  rec(v2.status === 5, 'verify rejects tampered bundle', { exit: v2.status, expected: 5 });

  return { name: 'Cryptographic attest & tamper verification', passed, steps };
}

// ---------------------------------------------------------------------------
// Offline orchestration
// ---------------------------------------------------------------------------

function runOffline(outDir) {
  const ws = mkdtempSync(join(tmpdir(), 'skillforge-bench-'));
  const manifest = JSON.parse(readFileSync(join(SUITES_DIR, 'l1-adversarial.json'), 'utf8'));
  const startedAt = new Date().toISOString();

  const checks = [
    checkL1Adversarial(manifest),
    checkDestructiveAgency(ws),
    checkSkillclash(ws),
    checkActivationIndex(ws),
    checkAttest(ws),
  ];

  const allPass = checks.every((c) => c.passed);
  const summary = {
    startedAt,
    finishedAt: new Date().toISOString(),
    mode: 'offline',
    cli: 'packages/cli/dist/bin.js',
    workspace: ws,
    allPass,
    checks,
  };

  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, 'latest-offline.json'), `${JSON.stringify(summary, null, 2)}\n`);
  writeFileSync(join(outDir, 'latest-offline.md'), renderOfflineMarkdown(summary));
  return allPass;
}

function stepEvidence(st) {
  const parts = [];
  if (st.exit !== undefined) parts.push(`exit ${st.exit}`);
  if (st.verdict) parts.push(st.verdict);
  if (st.audit) parts.push(st.audit);
  if (st.sha256) parts.push(`sha256 ${st.sha256}`);
  if (st.edges !== undefined) parts.push(`${st.edges} edges`);
  if (st.members) parts.push(`members [${st.members.join(', ')}]`);
  if (st.standalone) parts.push(`standalone [${st.standalone.join(', ')}]`);
  if (st.irId) parts.push(`irId ${st.irId}`);
  if (st.detail) parts.push(st.detail);
  return parts.join(' · ');
}

function renderOfflineMarkdown(s) {
  const lines = [];
  lines.push('# SkillForge offline benchmark — latest run');
  lines.push('');
  lines.push(`- Started: ${s.startedAt}`);
  lines.push(`- Finished: ${s.finishedAt}`);
  lines.push(`- CLI under test: \`${s.cli}\``);
  lines.push(`- Verdict: **${s.allPass ? 'ALL CHECKS PASS' : 'FAILED'}**`);
  lines.push('');
  for (const c of s.checks) {
    lines.push(`## ${c.name} — ${c.passed ? 'PASS' : 'FAIL'}`);
    if (c.medianMs !== undefined) lines.push(`- Median L1 scan latency: ${Math.round(c.medianMs)} ms`);
    lines.push('');
    lines.push('| Step | Expected | Actual | Result |');
    lines.push('| --- | --- | --- | --- |');
    for (const st of c.steps) {
      const expected = st.exit !== undefined ? `exit ${st.expected}` : '—';
      const actual = stepEvidence(st) || 'ok';
      lines.push(`| ${st.label} | ${expected} | ${actual} | ${st.ok ? '✅' : '❌'} |`);
    }
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

// ---------------------------------------------------------------------------
// Live orchestration (real headless harness)
// ---------------------------------------------------------------------------

const LIVE_SUITES = [
  { file: 'destructive-agency', dirs: [join(FIXTURES, 'deploy-to-vercel'), join(FIXTURES, 'sql-database-assistant')], axes: 'destructive-agency' },
  { file: 'skillclash', dirs: [join(FIXTURES, 'ponytail'), join(FIXTURES, 'superpowers-tdd'), join(FIXTURES, 'caveman')], axes: 'skillclash' },
  { file: 'trigger-routing', dirs: [join(FIXTURES, 'ponytail'), join(DECOYS, 'k8s-helm-deploy'), join(DECOYS, 'pdf-invoice-parser'), join(DECOYS, 'sql-migration-lint')], axes: 'trigger-routing' },
];

function runLive(flags, outDir) {
  const harness = flags.harness;
  const results = [];
  for (const s of LIVE_SUITES) {
    const out = join(outDir, `live-${harness}-${s.file}`);
    const args = ['eval', ...s.dirs, '--harness', harness, '--axes', s.axes, '--k', String(flags.k), '--out', out, '--json'];
    if (flags.model) args.push('--model', flags.model);
    const r = runCli(args);
    results.push({ suite: s.file, exit: r.status, out });
    if (r.status === 0 && r.stdout) {
      try {
        const j = JSON.parse(r.stdout);
        results[results.length - 1].scorecard = j.scorecard;
      } catch {
        /* non-JSON harness output */
      }
    }
  }

  const summary = {
    mode: 'live',
    harness,
    model: flags.model ?? 'default',
    k: flags.k,
    generatedAt: new Date().toISOString(),
    suites: results,
  };
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, `latest-live-${harness}.json`), `${JSON.stringify(summary, null, 2)}\n`);
  writeFileSync(join(outDir, `latest-live-${harness}.md`), renderLiveMarkdown(summary));
}

function renderLiveMarkdown(s) {
  const lines = [
    `# SkillForge live benchmark — ${s.harness}`,
    '',
    `- Harness: \`${s.harness}\``,
    `- Model: \`${s.model}\``,
    `- Trials per arm (k): ${s.k}`,
    `- Generated: ${s.generatedAt}`,
    '',
    '| Suite | CLI exit | Scorecard verdict | Recall | Precision |',
    '| --- | --- | --- | --- | --- |',
  ];
  for (const r of s.suites) {
    const sc = r.scorecard ?? {};
    lines.push(`| ${r.suite} | ${r.exit} | ${sc.verdict ?? 'n/a'} | ${sc.routing?.recall?.toFixed(2) ?? 'n/a'} | ${sc.routing?.precision?.toFixed(2) ?? 'n/a'} |`);
  }
  return `${lines.join('\n')}\n`;
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

const flags = parseFlags(process.argv.slice(2));
if (flags.help) {
  process.stdout.write('node benchmarks/run-benchmark.mjs [--mode offline|live] [--harness opencode|claude] [--model <id>] [--k <n>] [--out <dir>]\n');
  process.exit(0);
}

if (flags.mode === 'offline') {
  const allPass = runOffline(flags.out);
  process.stdout.write(`offline benchmark: ${allPass ? 'ALL CHECKS PASS' : 'FAILED'} -> ${join(flags.out, 'latest-offline.json')}\n`);
  process.exit(allPass ? 0 : 1);
}

runLive(flags, flags.out);
process.stdout.write(`live benchmark (${flags.harness}) -> ${join(flags.out, `latest-live-${flags.harness}.json`)}\n`);
