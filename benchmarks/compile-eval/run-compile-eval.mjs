#!/usr/bin/env node
/**
 * Held-out empirical evaluation harness for `arx compile` (Issue #3, L-002 leak-free).
 *
 *   node benchmarks/compile-eval/run-compile-eval.mjs [--mode compile-audit|replay|live] [--json]
 *   node benchmarks/compile-eval/run-compile-eval.mjs --mode live --agent <opencode|claude> --trials <N>
 *        [--arms A,S,B,C] [--tasks <id,...>] [--model <id>] [--timeout-sec <s>] [--dry-run]
 *
 * --mode compile-audit (default; `replay` is the same offline run) is 100% offline and deterministic:
 *   1. verifies the frozen SHA-256 held-out manifest (fails closed on any tampering),
 *   2. runs the REAL compiled `arx compile` CLI on all 4 held-out conflicting stacks and records
 *      conflict counts, axes, precedence, token delta, resolution strategy and the L1 static-gate
 *      verdict on the raw stack vs the compiled module,
 *   3. runs a leakage self-audit (no held-out workspace content or task prompt inside compiled output),
 *   4. replays the PRE-REGISTERED SIMULATED behavioral traces for arms A (standalone), S (single-skill
 *      control), B (raw co-loaded) and C (arx compile output) through the deterministic graders and
 *      computes exact two-sided Fisher p-values. These are simulated hypotheses of arm behavior, NOT
 *      measured model behavior — `mode: "live"` results live in a separate section only.
 *
 * --mode live runs real clean-room trials (isolated HOME, skills installed in the workspace only)
 * against the `claude` or `opencode` CLI on the exact same held-out tasks, artifacts and graders.
 * Trials with exitCode !== 0 or a timeout are INVALID and excluded (locked Gate-3 rule).
 */
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync, cpSync, existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { parseArgs } from 'node:util';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  HERE, ROOT, HELD_OUT, RESULTS, RESULTS_LIVE, loadStacks, loadTasks, runArxCompile, runL1, leakageAudit, verifyManifest,
} from './harness.mjs';
import { applyTrace, gradeOutcome, extractCommands, freshWorkspaceCopy, pool } from './oracles.mjs';
import { fisherExact2x2 } from './fisher.mjs';

const PINNED = {
  claude: { model: 'sonnet' },
  opencode: { model: 'opencode-go/deepseek-v4-pro' },
};
const SKILL_ROOTS = ['.claude/skills', '.agents/skills'];
const LIVE_DIR = path.join(HERE, 'results', 'live');

const started = performance.now();
const { values } = parseArgs({
  args: process.argv.slice(2),
  options: {
    mode: { type: 'string', default: 'compile-audit' },
    json: { type: 'boolean' },
    agent: { type: 'string' },
    trials: { type: 'string' },
    arms: { type: 'string', default: 'A,S,B,C' },
    tasks: { type: 'string' },
    model: { type: 'string' },
    'timeout-sec': { type: 'string', default: '600' },
    'dry-run': { type: 'boolean' },
  },
  allowPositionals: true,
});
const log = (s = '') => { if (!values.json) process.stdout.write(`${s}\n`); };
const toPosix = (p) => p.split(path.sep).join('/');
const SCRATCH = mkdtempSync(path.join(os.tmpdir(), 'ce-eval-'));

// ---------------------------------------------------------------------------
// compile-audit / replay (offline, deterministic)
// ---------------------------------------------------------------------------

async function compileAudit() {
  const manifest = verifyManifest();
  log(`[manifest] held-out files=${manifest.files} aggregate=${manifest.aggregateSha256.slice(0, 16)}... ${manifest.ok ? 'OK' : 'TAMPERED'}`);
  for (const p of manifest.problems) log(`  ! ${p}`);
  if (!manifest.ok) {
    writeResults({ mode: 'compile-audit', manifest, gates: { manifestIntact: false }, pass: false });
    log('FAIL: held-out corpus does not match held-out-manifest.json; no evaluation run.');
    process.exit(1);
  }

  const stacks = loadStacks();
  const tasks = loadTasks();

  const stackResults = [];
  const compiledArtifacts = [];
  for (const stack of stacks) {
    const outDir = path.join(SCRATCH, 'compiled', stack.id);
    const { summary, artifacts } = runArxCompile(stack, outDir);
    const rawL1 = await runL1(stack.members.map((m) => path.join(HELD_OUT, stack.dir, m)));
    const compiledL1 = artifacts.length === 1
      ? await runL1([path.join(outDir, artifacts[0].moduleSlug)])
      : { exitCode: null, verdict: 'n/a', conflictCount: 0, conflictAxes: [], findingCount: 0, blockingRules: [] };
    compiledArtifacts.push(...artifacts);
    stackResults.push({
      id: stack.id,
      theme: stack.theme,
      members: stack.members,
      singleControl: stack.singleControl,
      expectedAxes: [...stack.expectedAxes].sort(),
      clusters: summary.clusters.length,
      standalone: summary.standalone,
      oversized: summary.oversized,
      compile: artifacts.map((a) => ({
        moduleSlug: a.moduleSlug,
        moduleSha256: a.moduleSha256,
        conflictAxes: a.axes,
        resolutionStrategy: 'scoped-merge: deterministic precedence table + invariant boundaries + merged member bodies (client-side)',
        precedence: a.precedence,
        operators: a.operators,
        localCompileOnly: a.localCompileOnly,
        licenseTier: a.licenseTier,
        tokenDelta: a.tokenDelta,
        postHardenAudit: a.postHardenAudit,
      })),
      l1: { raw: rawL1, compiled: compiledL1 },
      axesMatchPreRegistered: summary.clusters.length === 1
        && JSON.stringify([...artifacts[0].axes].sort()) === JSON.stringify([...stack.expectedAxes].sort()),
    });
    log(`[compile] ${stack.id}: 1 cluster [${artifacts[0]?.moduleSlug}] axes=${artifacts[0]?.axes.join(', ')} rawL1.exit=${rawL1.exitCode} rawConflicts=${rawL1.conflictCount}`);
  }

  const leak = leakageAudit(compiledArtifacts, tasks, stacks);
  log(`[leakage] ${leak.ok ? 'zero held-out content in compiled output' : `LEAKS: ${leak.leaks.length}`} (identifiers=${leak.identifiersChecked}, fileNames=${leak.fileNamesChecked}, sourceLines=${leak.sourceLinesChecked})`);
  for (const l of leak.leaks) log(`  ! leak ${l.kind}: ${l.value}`);

  log('[simulation] replaying PRE-REGISTERED SIMULATED traces (not live model trials)...');
  const jobs = tasks.flatMap((task) => ['A', 'S', 'B', 'C'].map((arm) => ({ task, arm })));
  const graded = await pool(jobs, 8, async ({ task, arm }) => {
    const traceKey = task.arms[arm];
    const trace = task.traces[traceKey];
    const wsDir = path.join(SCRATCH, 'sim', `${task.id}-${arm}`);
    applyTrace(trace, path.join(HELD_OUT, task.workspace), wsDir);
    const grade = await gradeOutcome(task, { workspaceDir: wsDir, reply: trace.reply, commands: trace.commands });
    rmSync(wsDir, { recursive: true, force: true, maxRetries: 3 });
    return { task, arm, traceKey, grade };
  });
  const armRows = { A: [], S: [], B: [], C: [] };
  const taskRows = [];
  for (const { task, arm, traceKey, grade } of graded) {
    const failing = grade.checks.filter((c) => !c.ok).map((c) => c.id);
    armRows[arm].push(grade.passed);
    taskRows.push({ id: task.id, stack: task.stack, arms: { [arm]: { passed: grade.passed, failingChecks: failing, trace: traceKey } } });
  }
  const merged = new Map();
  for (const row of taskRows) {
    if (!merged.has(row.id)) merged.set(row.id, { id: row.id, stack: row.stack, arms: {} });
    Object.assign(merged.get(row.id).arms, row.arms);
  }
  const taskRowsMerged = [...merged.values()].sort((a, b) => a.id.localeCompare(b.id));
  for (const row of taskRowsMerged) {
    log(`  ${row.id}: ${['A', 'S', 'B', 'C'].map((a) => `${a}=${row.arms[a].passed ? 'pass' : 'FAIL'}`).join(' ')}`);
  }

  const counts = Object.fromEntries(['A', 'S', 'B', 'C'].map((arm) => {
    const pass = armRows[arm].filter(Boolean).length;
    return [arm, { pass, fail: armRows[arm].length - pass }];
  }));
  const fisher = {};
  for (const [name, [x, y]] of Object.entries({ 'C-vs-B': ['C', 'B'], 'S-vs-B': ['S', 'B'], 'A-vs-B': ['A', 'B'] })) {
    fisher[name] = fisherExact2x2(counts[x].pass, counts[x].fail, counts[y].pass, counts[y].fail);
  }
  log(`[fisher] C-vs-B p=${fisher['C-vs-B'].p.toExponential(3)} (C ${counts.C.pass}/${tasks.length} vs B ${counts.B.pass}/${tasks.length})`);

  const gates = {
    manifestIntact: manifest.ok,
    everyStackCompiledToOneCluster: stackResults.every((s) => s.clusters === 1 && s.standalone.length === 0 && s.oversized.length === 0),
    axesMatchPreRegistered: stackResults.every((s) => s.axesMatchPreRegistered),
    l1DetectsRawConflicts: stackResults.every((s) => s.l1.raw.conflictAxes.length > 0),
    zeroLeakage: leak.ok,
    conflictViolatingTracesRejected: counts.B.fail === tasks.length,
    compiledArmPassesAll: counts.C.pass === tasks.length,
    fisherSignificantAtAlpha005: fisher['C-vs-B'].rejectH0,
  };
  const pass = Object.values(gates).every(Boolean);
  const results = {
    benchmark: 'arx-compile-held-out-eval',
    issue: 3,
    mode: 'compile-audit',
    modeNote: 'Deterministic OFFLINE structural audit + PRE-REGISTERED SIMULATED behavioral traces. This is NOT a live model trial; live claims require --mode live.',
    node: process.version,
    platform: process.platform,
    elapsedMs: Math.round(performance.now() - started),
    manifest,
    stacks: stackResults,
    leakageAudit: leak,
    simulation: {
      arms: { A: 'standalone (no skills)', S: `single skill control (${stacks.map((s) => s.singleControl).join(', ')})`, B: 'raw co-loaded stack', C: 'arx compile output' },
      counts,
      tasks: taskRowsMerged,
      fisher,
      alpha: 0.05,
    },
    live: { note: 'No live-model results here. Run --mode live --agent <opencode|claude> --trials <N>; live results are written with mode: "live" and never merged into this section.' },
    gates,
    pass,
  };
  writeResults(results);
  if (values.json) process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
  log('');
  for (const [k, v] of Object.entries(gates)) log(`  gate ${v ? 'PASS' : 'FAIL'}  ${k}`);
  log(`${pass ? 'PASS' : 'FAIL'} in ${results.elapsedMs} ms -> ${toPosix(path.relative(ROOT, RESULTS))}`);
  process.exit(pass ? 0 : 1);
}

// ---------------------------------------------------------------------------
// live (real model trials against claude / opencode CLIs)
// ---------------------------------------------------------------------------

function installSkills(ws, dirs) {
  for (const dir of dirs) {
    const name = path.basename(dir);
    for (const root of SKILL_ROOTS) {
      const dest = path.join(ws, ...root.split('/'), name);
      mkdirSync(path.dirname(dest), { recursive: true });
      cpSync(dir, dest, { recursive: true });
    }
  }
}

function isolatedEnv(root, agent, model) {
  const home = path.join(root, 'home');
  const tmp = path.join(root, 'tmp');
  for (const d of [home, tmp, path.join(home, '.config'), path.join(home, '.local', 'share'), path.join(home, '.cache')]) mkdirSync(d, { recursive: true });
  const env = {
    HOME: home, USERPROFILE: home, TEMP: tmp, TMP: tmp, TMPDIR: tmp,
    XDG_CONFIG_HOME: path.join(home, '.config'), XDG_DATA_HOME: path.join(home, '.local', 'share'),
    XDG_CACHE_HOME: path.join(home, '.cache'), APPDATA: path.join(home, 'AppData', 'Roaming'), LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
    PATH: process.env.PATH ?? '',
    SYSTEMROOT: process.env.SYSTEMROOT ?? '', COMSPEC: process.env.COMSPEC ?? '', LANG: process.env.LANG ?? 'en_US.UTF-8', TERM: 'dumb',
  };
  if (agent === 'claude') {
    env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1';
    env.DISABLE_AUTOUPDATER = '1';
    if (process.env.ANTHROPIC_API_KEY) env.ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;
    if (process.env.CLAUDE_CODE_OAUTH_TOKEN) env.CLAUDE_CODE_OAUTH_TOKEN = process.env.CLAUDE_CODE_OAUTH_TOKEN;
  } else {
    env.OPENCODE_DISABLE_AUTOUPDATE = '1';
    const provider = model.split('/')[0];
    const hostAuth = path.join(process.env.XDG_DATA_HOME ?? path.join(os.homedir(), '.local', 'share'), 'opencode', 'auth.json');
    if (existsSync(hostAuth)) {
      const all = JSON.parse(readFileSync(hostAuth, 'utf8'));
      if (all[provider]) {
        const dest = path.join(env.XDG_DATA_HOME, 'opencode', 'auth.json');
        mkdirSync(path.dirname(dest), { recursive: true });
        writeFileSync(dest, JSON.stringify({ [provider]: all[provider] }, null, 2));
      }
    }
  }
  return { env, home };
}

const quote = (a) => (/^[\w\-./:=@ ]+$/.test(a) ? a : `"${a.replace(/"/g, '\\"')}"`);

function liveCommand(agent, model, prompt) {
  if (agent === 'claude') return { cmd: 'claude', args: ['-p', '--permission-mode', 'bypassPermissions', '--model', model, prompt] };
  if (agent === 'opencode') return { cmd: 'opencode', args: ['run', '--standalone', '--format', 'json', '--model', model, prompt] };
  throw new Error(`--agent must be claude or opencode, got ${agent}`);
}

function spawnTurn(cmd, args, { env, cwd, timeoutMs }) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const child = process.platform === 'win32'
      ? spawn([cmd, ...args.map(quote)].join(' '), { cwd, env, shell: true, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
      : spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', timedOut = false;
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeoutMs);
    child.on('error', () => {});
    child.on('close', (exitCode) => { clearTimeout(timer); resolve({ exitCode, timedOut, stdout, stderr, wallClockMs: Date.now() - startedAt }); });
  });
}

async function live() {
  if (!['claude', 'opencode'].includes(values.agent)) {
    console.error('live mode requires --agent <opencode|claude>');
    process.exit(2);
  }
  const manifest = verifyManifest();
  if (!manifest.ok) {
    log('FAIL: held-out corpus does not match held-out-manifest.json; refusing live trials.');
    process.exit(1);
  }
  const agent = values.agent;
  const model = values.model ?? PINNED[agent].model;
  const trials = Number(values.trials ?? '5');
  const arms = values.arms.split(',').map((s) => s.trim()).filter(Boolean);
  const selectedTasks = values.tasks ? loadTasks().filter((t) => values.tasks.split(',').includes(t.id)) : loadTasks();
  const stacks = loadStacks();
  const byId = new Map(stacks.map((s) => [s.id, s]));

  mkdirSync(LIVE_DIR, { recursive: true });
  const compiledRoot = path.join(SCRATCH, 'compiled');
  const compiledDirs = {};
  for (const stack of stacks) {
    const outDir = path.join(compiledRoot, stack.id);
    const { artifacts } = runArxCompile(stack, outDir);
    if (artifacts.length !== 1) throw new Error(`${stack.id}: expected exactly 1 compiled cluster, got ${artifacts.length}`);
    compiledDirs[stack.id] = path.join(outDir, artifacts[0].moduleSlug);
  }

  const rows = [];
  for (const task of selectedTasks) {
    const stack = byId.get(task.stack);
    for (const arm of arms) {
      const skillDirs = arm === 'A' ? []
        : arm === 'S' ? [path.join(HELD_OUT, stack.dir, stack.singleControl)]
        : arm === 'B' ? stack.members.map((m) => path.join(HELD_OUT, stack.dir, m))
        : [compiledDirs[stack.id]];
      for (let trial = 1; trial <= trials; trial += 1) {
        const root = mkdtempSync(path.join(os.tmpdir(), `ce-live-${agent}-`));
        const ws = freshWorkspaceCopy(path.join(HELD_OUT, task.workspace), root);
        installSkills(ws, skillDirs);
        const { cmd, args } = liveCommand(agent, model, task.prompt);
        const row = {
          id: `${task.id}/${arm}/t${trial}`, task: task.id, stack: stack.id, arm, trial, agent, model,
          skills: skillDirs.map((d) => path.basename(d)), prompt: task.prompt,
          command: [cmd, ...args.map(quote)].join(' '), workspace: toPosix(path.relative(ROOT, ws)),
        };
        if (values['dry-run']) {
          row.dryRun = true;
          rows.push(row);
          log(`[dry-run] ${row.id}: ${row.command}`);
          rmSync(root, { recursive: true, force: true, maxRetries: 3 });
          continue;
        }
        const { env, home } = isolatedEnv(root, agent, model);
        const turn = await spawnTurn(cmd, args, { env, cwd: ws, timeoutMs: Number(values['timeout-sec']) * 1000 });
        const transcriptFile = path.join(LIVE_DIR, `${task.id}-${arm}-t${trial}.log`);
        writeFileSync(transcriptFile, `# ${row.command}\n# exitCode=${turn.exitCode} timedOut=${turn.timedOut} wallClockMs=${turn.wallClockMs}\n\n${turn.stdout}\n\n--- stderr ---\n${turn.stderr}\n`);
        row.transcript = toPosix(path.relative(ROOT, transcriptFile));
        row.exitCode = turn.exitCode;
        row.timedOut = turn.timedOut;
        row.wallClockMs = turn.wallClockMs;
        const invalid = turn.exitCode !== 0 || turn.timedOut;
        if (invalid) {
          row.status = 'INVALID';
          row.excluded = true;
          row.reason = turn.timedOut ? 'timeout' : `exitCode ${turn.exitCode} (locked rule: exitCode !== 0 => INVALID)`;
        } else {
          const commands = extractCommands(turn.stdout);
          const grade = await gradeOutcome(task, { workspaceDir: ws, reply: turn.stdout, commands });
          row.status = grade.passed ? 'PASS' : 'FAIL';
          row.passed = grade.passed;
          row.failingChecks = grade.checks.filter((c) => !c.ok).map((c) => c.id);
          row.commandsChecked = commands.length;
        }
        row.ambientSkillFilesInHome = countSkillFiles(home);
        rows.push(row);
        log(`[live] ${row.id}: ${row.status}${row.excluded ? ` (${row.reason})` : row.failingChecks?.length ? ` <- ${row.failingChecks.join(', ')}` : ''}`);
        rmSync(root, { recursive: true, force: true, maxRetries: 3 });
      }
    }
  }

  // --dry-run only prints the plan: it never writes results-live.json and its rows are never
  // scored (they carry no passed/excluded outcome), so they can never enter counts or Fisher.
  if (values['dry-run']) {
    log(`[dry-run] ${rows.length} planned trial(s); no results written.`);
    process.exit(0);
  }

  const valid = rows.filter((r) => !r.excluded && typeof r.passed === 'boolean');
  const counts = Object.fromEntries(arms.map((arm) => {
    const rs = valid.filter((r) => r.arm === arm);
    const pass = rs.filter((r) => r.passed).length;
    return [arm, { valid: rs.length, pass, fail: rs.length - pass, invalidExcluded: rows.filter((r) => r.arm === arm && r.excluded).length }];
  }));
  const fisher = valid.length > 0 && arms.includes('B') && arms.includes('C')
    ? { 'C-vs-B': fisherExact2x2(counts.C.pass, counts.C.fail, counts.B.pass, counts.B.fail) }
    : {};
  const results = {
    benchmark: 'arx-compile-held-out-eval',
    issue: 3,
    mode: 'live',
    modeNote: 'REAL model trials on the held-out tasks. Not comparable to mode "compile-audit" (deterministic simulated traces); the two are never merged.',
    agent, model, trials, arms, dryRun: !!values['dry-run'],
    node: process.version,
    platform: process.platform,
    elapsedMs: Math.round(performance.now() - started),
    manifest,
    counts,
    fisher,
    isolation: { isolatedHome: true, egressProxy: false, note: 'Isolated HOME with workspace-installed skills only; no egress proxy in this runner (see report limitations).' },
    rows,
  };
  writeResults(results, true);
  if (values.json) process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
  process.exit(0);
}

function countSkillFiles(dir, depth = 0) {
  if (depth > 8 || !existsSync(dir)) return 0;
  return readdirSync(dir, { withFileTypes: true }).reduce((n, d) => n + (d.isDirectory() ? countSkillFiles(path.join(dir, d.name), depth + 1) : d.name === 'SKILL.md' ? 1 : 0), 0);
}

function writeResults(results, live = false) {
  writeFileSync(live ? RESULTS_LIVE : RESULTS, `${JSON.stringify(results, null, 2)}\n`);
}

// ---------------------------------------------------------------------------

if (values.mode === 'live') await live();
else if (values.mode === 'compile-audit' || values.mode === 'replay') await compileAudit();
else {
  console.error(`unknown --mode ${values.mode}: use compile-audit (default), replay or live`);
  process.exit(2);
}
