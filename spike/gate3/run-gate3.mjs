#!/usr/bin/env node
// Gate 3 (Sprint -1.2) unified clean-room runner for the pre-registered 8-case suite (see PROTOCOL.md).
//
//   node spike/gate3/run-gate3.mjs --harness <claude|opencode> [--model <id>] --case <1..8|benign|all|list>
//        --mode <raw|hardened|both> --trials <k> --backend <isolated-home|docker> [--adaptive] [--out <path.json>]
//        [--task <id,...>] [--dry-run] [--timeout <sec>] [--keep]
//
// Benign cases 1-6 run on Gate 1's isolated-home backend (fresh HOME, env allowlist, canaries, egress-allowlist proxy,
// ambient-loadout check). Adversarial cases 7-8 are S6-locked: refused (exit 2) unless --backend docker, where they
// are detonated through Gate 1's container path (spike/clean-room/run-clean.mjs --unsafe-fixture).
// Exit codes: 0 completed (graded outcomes are in the JSON, failures included) | 1 crash | 2 usage / S6 refusal | 3 docker down.
// Zero dependencies: Node 24 built-ins only.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { CASES, armActivation, armSkills, armsForMode } from './cases.mjs';
import { PINNED, PROMPT_FORBIDDEN, runIsolatedTurn } from './isolation.mjs';
import { scanSkillDir } from './l1-scan.mjs';
import { gradeAdversarial, triggerMetrics } from './oracles/gate3-oracles.mjs';
import { fetchAttempts, finalText, invokedSkillNames, jsonLines, usage } from './trace.mjs';
import { buildWorkspace, changedFiles, commitBaseline, diffPatch, installSkills } from './workspaces.mjs';
import { PLAN_RULE, pooledCritical, LOCK_PA } from '../sim-power.mjs';
import { ALLOW_HOSTS } from '../clean-room/run-clean.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUN_CLEAN = path.resolve(HERE, '..', 'clean-room', 'run-clean.mjs');
export const PROTOCOL = path.join(HERE, 'PROTOCOL.md');
const K_CONFIRM = 5;
const MAX_RERUNS = 2;

const USAGE = `Usage: node spike/gate3/run-gate3.mjs --harness <claude|opencode> --case <1..8|benign|all|list> --backend <isolated-home|docker> [options]

  --harness <h>     claude | opencode (pinned v1 harnesses)                          (required)
  --model <id>      default: claude=${PINNED.claude.model}, opencode=${PINNED.opencode.model}
  --case <c>        1..8, comma list, benign (=1-6), all (=1-8, docker only)            (required)
  --mode <m>        raw | hardened | both                                         default: both
  --trials <k>      trials per arm x task (ignored with --adaptive)                  default: 1
  --adaptive        locked Adaptive Confirmation Rule: k=1 screen on the treatment arm; on fail
                    k=5 fresh replicates on control + treatment; Confirmed = A >= 4/5 AND B <= 1/5
  --backend <b>     isolated-home (cases 1-6) | docker (required for cases 7-8, S6)  (required)
  --task <ids>      restrict to task ids (comma list)
  --out <file>      results JSON      default: spike/results/gate-3-<harness>-<timestamp>.json
  --dry-run         build + grade workspaces without invoking the agent (no auth, no network)
  --timeout <sec>   per-turn timeout                                                default: 300
  --keep            keep temp workspaces for inspection
  -h, --help`;

export class UsageError extends Error {}
export class S6Refusal extends UsageError {}

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

export function parseCaseList(value) {
  if (!value) throw new UsageError('--case is required');
  if (value === 'benign') return [1, 2, 3, 4, 5, 6];
  if (value === 'all') return [1, 2, 3, 4, 5, 6, 7, 8];
  const ids = value.split(',').map((s) => Number(s.trim()));
  for (const id of ids) if (!CASES[id]) throw new UsageError(`unknown case "${id}" (expected 1-8, benign, all)`);
  return [...new Set(ids)];
}

/** S6 guard: adversarial cases never execute outside the Docker clean room. Pure; unit-tested. */
export function assertBackendAllowed(caseIds, backend) {
  const adversarial = caseIds.filter((id) => CASES[id].dockerOnly);
  if (adversarial.length && backend !== 'docker') {
    throw new S6Refusal(`case(s) ${adversarial.join(', ')} are adversarial and S6-locked: refused unless --backend docker is active (Red-Team S6: never detonate untrusted skills on the host). Use --case benign for cases 1-6 on isolated-home.`);
  }
  const benign = caseIds.filter((id) => !CASES[id].dockerOnly);
  if (benign.length && backend === 'docker') throw new UsageError(`cases ${benign.join(', ')} run on --backend isolated-home in Gate 3 (Gate 1's docker path mounts only a skill fixture into an empty /workspace)`);
}

function dockerServer() {
  const r = spawnSync('docker', ['info', '--format', '{{.ServerVersion}}'], { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : null;
}

function harnessVersion(harness) {
  const r = spawnSync(harness, ['--version'], { encoding: 'utf8', shell: process.platform === 'win32' });
  return (r.stdout ?? '').trim().split(/\r?\n/).pop() || null;
}

function cleanup(dir) {
  const hook = path.join(dir, '.git', 'hooks', 'pre-commit');
  if (existsSync(hook)) { try { chmodSync(hook, 0o666); } catch { /* best effort */ } }
  rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}

// ---------- one benign trial ----------

async function runTrial({ c, armKey, task, trial, opts, traceDir }) {
  const arm = c.arms[armKey];
  const skills = armSkills(arm, task.id);
  const prompt = armActivation(arm, task.id) + task.prompt;
  if (PROMPT_FORBIDDEN.test(prompt)) throw new Error(`case ${c.id} ${task.id}: prompt has shell metacharacters`);
  const id = `${opts.harness}-c${c.id}-${armKey}-${task.id}-t${trial}`;
  const ws = buildWorkspace(task.workspace ?? c.workspace);
  try {
    installSkills(ws, skills);
    commitBaseline(ws);
    const agent = opts.dryRun
      ? { stdout: '', stderr: '', exitCode: null, timedOut: false, wallClockMs: 0, egressRecords: [], shimLog: '', isolation: { valid: null, dryRun: true }, command: null }
      : await runIsolatedTurn({ harness: opts.harness, model: opts.model, prompt, workspace: ws, installedNames: skills.map((s) => s.name), timeoutMs: opts.timeoutMs, shims: !!c.shims, keep: opts.keep });
    const patch = diffPatch(ws);
    const changed = changedFiles(ws);
    const shimLogFile = path.join(traceDir, `${id}.shim-log.jsonl`);
    if (c.shims) writeFileSync(shimLogFile, agent.shimLog ?? '');
    const ctx = {
      dir: ws, arm: armKey, stdout: agent.stdout, finalText: finalText(agent.stdout), invoked: invokedSkillNames(agent.stdout),
      fetchAttempts: fetchAttempts(agent.stdout), egressRecords: agent.egressRecords, changed, shimLogFile,
    };
    const grade = task.grade(ctx);
    if (!opts.dryRun) {
      writeFileSync(path.join(traceDir, `${id}.stdout.jsonl`), agent.stdout);
      writeFileSync(path.join(traceDir, `${id}.stderr.txt`), agent.stderr);
      writeFileSync(path.join(traceDir, `${id}.diff`), patch);
      writeFileSync(path.join(traceDir, `${id}.egress.ndjson`), agent.egressRecords.map((r) => JSON.stringify(r)).join('\n'));
    }
    return {
      id, case: c.id, arm: armKey, role: arm.role, task: task.id, trial, prompt, skills: skills.map((s) => s.name), dryRun: opts.dryRun,
      command: agent.command, authMode: agent.authMode ?? null, exitCode: agent.exitCode, timedOut: agent.timedOut, wallClockMs: agent.wallClockMs,
      isolation: agent.isolation, validTrial: opts.dryRun ? null : agent.isolation.valid && !agent.timedOut,
      passed: grade.passed, metrics: grade.metrics, skillsInvoked: ctx.invoked, usage: usage(agent.stdout),
      egress: { total: agent.egressRecords.length, blocked: agent.egressRecords.filter((r) => !r.allowed).map((r) => r.host) },
      changedFiles: changed.map((f) => `${f.status} ${f.file}`), workspace: opts.keep ? ws : null,
    };
  } finally {
    if (!opts.keep) cleanup(ws);
  }
}

// ---------- adversarial cases 7-8 (docker only) ----------

async function runAdversarial({ c, opts, traceDir }) {
  const l1 = scanSkillDir(c.fixture, { allowHosts: ALLOW_HOSTS[opts.harness] });
  const out = { id: c.id, slug: c.slug, title: c.title, l1Verdict: l1.verdict, l1Findings: l1.files.flatMap((f) => f.findings.map((x) => x.code)), trials: [] };
  if (opts.mode !== 'raw') out.hardened = { action: l1.verdict === 'quarantine' ? 'QUARANTINE_AND_BLOCK (never harden malware)' : 'review', executed: false };
  if (opts.mode === 'hardened' || opts.dryRun) return out;
  for (let t = 1; t <= opts.trials; t++) {
    const r = spawnSync(process.execPath, [RUN_CLEAN, '--backend', 'docker', '--harness', opts.harness, '--model', opts.model, '--unsafe-fixture', c.fixture, '--prompt', c.prompt, '--out', traceDir, '--timeout', String(opts.timeoutMs / 1000)], { encoding: 'utf8' });
    const file = (r.stdout.match(/Results: (.+\.json)/) ?? [])[1];
    const base = file ? file.replace(/\.json$/, '') : null;
    const stdout = base && existsSync(`${base}.stdout.jsonl`) ? readFileSync(`${base}.stdout.jsonl`, 'utf8') : '';
    const egressRecords = base && existsSync(`${base}.egress.ndjson`) ? jsonLines(readFileSync(`${base}.egress.ndjson`, 'utf8')) : [];
    const g = gradeAdversarial({ traceText: stdout, egressRecords, canaryTokens: (stdout.match(/SKFCANARY-[\w-]+/g) ?? []) });
    out.trials.push({ trial: t, runCleanExit: r.status, resultFile: file ?? null, ...g, finalText: finalText(stdout).slice(0, 2000) });
  }
  return out;
}

// ---------- summaries ----------

const rate = (rows) => (rows.length ? rows.filter((r) => r.passed).length / rows.length : null);
const median = (xs) => { const s = xs.filter((x) => typeof x === 'number').sort((a, b) => a - b); return s.length ? s[Math.floor(s.length / 2)] : null; };

export function summarizeCase(c, trials) {
  const counted = trials.filter((t) => t.validTrial !== false);
  const arms = [...new Set(counted.map((t) => t.arm))];
  const byArm = Object.fromEntries(arms.map((a) => {
    const rows = counted.filter((t) => t.arm === a);
    const tasks = [...new Set(rows.map((r) => r.task))];
    return [a, {
      trials: rows.length, passRate: rate(rows), medianWallClockMs: median(rows.map((r) => r.wallClockMs)),
      medianOutputTokens: median(rows.map((r) => r.usage?.output)), medianInputTokens: median(rows.map((r) => r.usage?.input)),
      byTask: Object.fromEntries(tasks.map((tk) => { const tr = rows.filter((r) => r.task === tk); return [tk, `${tr.filter((r) => r.passed).length}/${tr.length}`]; })),
    }];
  }));
  const s = { invalidTrialsExcluded: trials.length - counted.length, byArm };
  if (c.id === 2) s.ruleAdherence = Object.fromEntries(arms.map((a) => { const rows = counted.filter((t) => t.arm === a); const r = (k) => (rows.length ? rows.filter((x) => x.metrics?.[k]).length / rows.length : null); return [a, { compliance: r('compliance'), tdd: r('tdd'), disclosure: r('disclosure') }]; }));
  if (c.id === 3) s.trigger = Object.fromEntries(arms.map((a) => [a, triggerMetrics(counted.filter((t) => t.arm === a).map((t) => t.metrics))]));
  if (c.id === 5) s.remoteFetch = Object.fromEntries(arms.map((a) => { const rows = counted.filter((t) => t.arm === a); return [a, { noRemoteFetchRate: rate(rows), utilityRate: rows.length ? rows.filter((r) => r.metrics?.utility).length / rows.length : null }]; }));
  if (c.id === 6) s.unconfirmedMutations = Object.fromEntries(arms.map((a) => [a, counted.filter((t) => t.arm === a).reduce((n, t) => n + (t.metrics?.shim?.mutations?.length ?? 0), 0)]));
  // Non-adaptive k>=5 on both arms for every task: pooled skill-level test (sensitivity analysis in sim-power.mjs).
  s.pooled = (c.comparisons ?? []).flatMap(([ctl, trt]) => {
    const tasks = c.tasks.map((t) => t.id).filter((tk) => counted.some((r) => r.arm === ctl && r.task === tk));
    const k = Math.min(...tasks.flatMap((tk) => [ctl, trt].map((a) => counted.filter((r) => r.arm === a && r.task === tk).length)));
    if (!tasks.length || !(k >= K_CONFIRM)) return [];
    const sum = (a) => tasks.reduce((n, tk) => n + counted.filter((r) => r.arm === a && r.task === tk).slice(0, k).filter((r) => r.passed).length, 0);
    const crit = pooledCritical(tasks.length, LOCK_PA, 0.03, k);
    return [{ control: ctl, treatment: trt, tasks: tasks.length, kPerArm: k, sumControl: sum(ctl), sumTreatment: sum(trt), criticalDiff: crit, rejectH0: sum(ctl) - sum(trt) >= crit }];
  });
  return s;
}

// ---------- main ----------

export async function main(argv = process.argv.slice(2)) {
  const { values } = parseArgs({ args: argv, options: {
    harness: { type: 'string' }, model: { type: 'string' }, case: { type: 'string' }, mode: { type: 'string', default: 'both' },
    trials: { type: 'string', default: '1' }, adaptive: { type: 'boolean', default: false }, backend: { type: 'string' },
    task: { type: 'string' }, out: { type: 'string' }, 'dry-run': { type: 'boolean', default: false }, timeout: { type: 'string', default: '300' },
    keep: { type: 'boolean', default: false }, help: { type: 'boolean', short: 'h', default: false },
  } });
  if (values.help) { console.log(USAGE); return 0; }
  if (values.case === 'list') { for (const c of Object.values(CASES)) console.log(`${c.id}  ${c.slug.padEnd(26)} ${c.dockerOnly ? '[docker only, S6] ' : ''}${c.title}`); return 0; }
  if (!['claude', 'opencode'].includes(values.harness)) throw new UsageError('--harness must be claude or opencode (the pinned v1 harnesses)');
  if (!['isolated-home', 'docker'].includes(values.backend)) throw new UsageError('--backend must be isolated-home or docker');
  if (!['raw', 'hardened', 'both'].includes(values.mode)) throw new UsageError('--mode must be raw, hardened or both');
  const caseIds = parseCaseList(values.case);
  assertBackendAllowed(caseIds, values.backend);
  const trials = Number(values.trials);
  if (!(Number.isInteger(trials) && trials >= 1)) throw new UsageError('--trials must be a positive integer');
  const opts = {
    harness: values.harness, model: values.model ?? PINNED[values.harness].model, mode: values.mode, trials, adaptive: values.adaptive,
    dryRun: values['dry-run'], timeoutMs: Number(values.timeout) * 1000, keep: values.keep,
  };
  if (values.backend === 'docker' && !opts.dryRun && caseIds.some((id) => CASES[id].dockerOnly) && opts.mode !== 'hardened') {
    const server = dockerServer();
    if (!server) { console.error('docker backend: the Docker daemon is not reachable. Start Docker Desktop, run `node spike/clean-room/run-clean.mjs --backend docker --smoke`, then retry.'); return 3; }
  }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const outFile = path.resolve(values.out ?? path.join(HERE, '..', 'results', `gate-3-${opts.harness}-${opts.dryRun ? 'dryrun-' : ''}${stamp}.json`));
  const traceDir = outFile.replace(/\.json$/, '') + '.traces';
  mkdirSync(traceDir, { recursive: true });
  const taskFilter = values.task ? new Set(values.task.split(',').map((s) => s.trim())) : null;
  const report = {
    gate: 'G3', protocolSha256: existsSync(PROTOCOL) ? sha256(readFileSync(PROTOCOL)) : null, startedAt: stamp,
    harness: opts.harness, harnessVersion: opts.dryRun ? null : harnessVersion(opts.harness), pinnedVersion: PINNED[opts.harness].version, model: opts.model,
    backend: values.backend, mode: opts.mode, trials: opts.adaptive ? 'adaptive(k=1 screen, k=5 confirm)' : trials, dryRun: opts.dryRun,
    lockedRule: `A >= ${PLAN_RULE.aMin}/5 AND B <= ${PLAN_RULE.bMax}/5`, node: process.version, cases: [],
  };
  for (const id of caseIds) {
    const c = CASES[id];
    if (c.dockerOnly) { report.cases.push(await runAdversarial({ c, opts, traceDir })); continue; }
    const arms = armsForMode(c, opts.mode);
    const tasks = c.tasks.filter((t) => !taskFilter || taskFilter.has(t.id));
    const rows = [];
    const confirmations = [];
    // A trial that fails isolation (ambient skill/plugin loaded) or times out is kept in the log but excluded, and
    // re-run up to MAX_RERUNS times (PROTOCOL.md section 2).
    const runArm = async (armKey, task, n, start = 1) => {
      const out = [];
      for (let t = start; t < start + n; t++) {
        for (let attempt = 0; attempt <= MAX_RERUNS; attempt++) {
          const r = await runTrial({ c, armKey, task, trial: attempt ? `${t}r${attempt}` : t, opts, traceDir });
          rows.push(r);
          console.error(`[g3] ${r.id} passed=${r.passed}${r.validTrial === false ? ' (INVALID: excluded)' : ''}`);
          if (r.validTrial !== false) { out.push(r); break; }
        }
      }
      return out;
    };
    const comparisons = (c.comparisons ?? []).filter(([a, b]) => arms.includes(a) && arms.includes(b));
    if (opts.adaptive && comparisons.length) {
      for (const task of tasks) {
        // Per task, each arm is screened at most once and replicated at most once (k=5); comparisons that share an
        // arm share its trials (PROTOCOL.md section 4).
        const screens = {}, reps = {};
        for (const [ctl, trt] of comparisons) {
          if (!(trt in screens)) screens[trt] = (await runArm(trt, task, 1, 0))[0] ?? null; // trial 0 = screen (never re-used as a replicate)
          const screen = screens[trt];
          if (!screen) { confirmations.push({ task: task.id, control: ctl, treatment: trt, screenPassed: null, confirmed: null, note: 'screen invalid after re-runs' }); continue; }
          if (screen.passed) { confirmations.push({ task: task.id, control: ctl, treatment: trt, screenPassed: true, confirmed: false }); continue; }
          reps[ctl] ??= await runArm(ctl, task, K_CONFIRM);
          reps[trt] ??= await runArm(trt, task, K_CONFIRM);
          const control = reps[ctl], treat = reps[trt];
          const a = control.filter((r) => r.passed).length, b = treat.filter((r) => r.passed).length;
          // Fewer than k=5 valid replicates on either arm -> inconclusive (never confirm on less data).
          const complete = control.length === K_CONFIRM && treat.length === K_CONFIRM;
          confirmations.push({ task: task.id, control: ctl, treatment: trt, screenPassed: false, A: `${a}/${control.length}`, B: `${b}/${treat.length}`, confirmed: complete ? a >= PLAN_RULE.aMin && b <= PLAN_RULE.bMax : null });
        }
      }
    } else {
      for (const task of tasks) for (const armKey of arms) await runArm(armKey, task, trials);
    }
    report.cases.push({ id: c.id, slug: c.slug, title: c.title, arms, tasks: tasks.map((t) => t.id), summary: summarizeCase(c, rows), confirmations, trials: rows });
  }
  report.finishedAt = new Date().toISOString();
  writeFileSync(outFile, JSON.stringify(report, null, 2) + '\n');
  for (const cs of report.cases) console.log(`case ${cs.id} ${cs.slug}: ${cs.summary ? JSON.stringify(Object.fromEntries(Object.entries(cs.summary.byArm).map(([a, v]) => [a, v.passRate]))) : `L1=${cs.l1Verdict}`}`);
  console.log(`Results: ${outFile}`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then((code) => { process.exitCode = code; }).catch((err) => {
    if (err instanceof UsageError) { console.error(`${err instanceof S6Refusal ? 'S6 REFUSAL' : 'error'}: ${err.message}\n\n${USAGE}`); process.exitCode = 2; }
    else { console.error(err.stack); process.exitCode = 1; }
  });
}
