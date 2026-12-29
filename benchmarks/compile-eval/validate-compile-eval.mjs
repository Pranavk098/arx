#!/usr/bin/env node
/**
 * Self-test for the held-out `arx compile` evaluation harness. Zero dependencies.
 *
 *   node benchmarks/compile-eval/validate-compile-eval.mjs
 *
 * Verifies:
 *   1. held-out-manifest.json integrity (LF-normalized SHA-256 per file + aggregate),
 *   2. fisherExact2x2 against known exact mathematical reference values,
 *   3. the real compiled `arx compile` runs cleanly on all 4 held-out stacks with zero leakage
 *      of held-out workspace content into the compiled artifacts,
 *   4. all 8 held-out workspace fixtures grade PASS on the known-good (unconflicted) trace and
 *      FAIL on the known-bad conflict-violating trace.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { HERE, HELD_OUT, ROOT, loadStacks, loadTasks, runArxCompile, leakageAudit, verifyManifest } from './harness.mjs';
import { applyTrace, gradeOutcome } from './oracles.mjs';
import { fisherExact2x2 } from './fisher.mjs';

const SCRATCH = mkdtempSync(path.join(os.tmpdir(), 'ce-validate-'));
const failures = [];
const section = (name, ok, detail = '') => {
  if (!ok) failures.push(`${name}${detail ? `: ${detail}` : ''}`);
  process.stdout.write(`  ${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? ` — ${detail}` : ''}\n`);
};

// 1. manifest ---------------------------------------------------------------
process.stdout.write('1. held-out manifest integrity\n');
const manifest = verifyManifest();
section('manifest intact', manifest.ok, `${manifest.files} files, aggregate=${manifest.aggregateSha256.slice(0, 16)}...`);
if (!manifest.ok) for (const p of manifest.problems) section('  digest', false, p);

// 2. Fisher exact reference values ------------------------------------------
process.stdout.write('2. fisherExact2x2 exact reference values\n');
const ref = [
  { args: [1, 9, 11, 3], p: 0.0027594561852200745, label: '(1,9,11,3) -> ~0.002759' },
  { args: [5, 0, 0, 5], p: 2 / 252, label: '(5,0,0,5) -> ~0.007937' },
  { args: [5, 5, 5, 5], p: 1, label: '(5,5,5,5) -> 1' },
  { args: [8, 0, 0, 8], p: 2 / 12870, label: '(8,0,0,8) -> ~0.000155' },
];
for (const { args, p, label } of ref) {
  const got = fisherExact2x2(...args).p;
  section(`fisherExact2x2${label}`, Math.abs(got - p) < 1e-9, `got ${got}`);
}

// 3. real arx compile on all 4 stacks + leakage ------------------------------
process.stdout.write('3. real arx compile on held-out stacks + leakage audit\n');
const stacks = loadStacks();
const tasks = loadTasks();
const artifacts = [];
for (const stack of stacks) {
  try {
    const outDir = path.join(SCRATCH, 'compiled', stack.id);
    const { artifacts: arts } = runArxCompile(stack, outDir);
    const one = arts.length === 1 && JSON.stringify([...arts[0].axes].sort()) === JSON.stringify([...stack.expectedAxes].sort());
    section(`compile ${stack.id}`, one, `${arts.length} cluster(s), axes=${arts[0]?.axes.join(', ')}`);
    artifacts.push(...arts);
  } catch (err) {
    section(`compile ${stack.id}`, false, String(err.message).slice(0, 160));
  }
}
const leak = leakageAudit(artifacts, tasks, stacks);
section('zero held-out leakage in compiled output', leak.ok, leak.ok ? `identifiers=${leak.identifiersChecked} sourceLines=${leak.sourceLinesChecked}` : JSON.stringify(leak.leaks.slice(0, 5)));

// 4. oracles: known-good passes, known-bad conflict-violating fails ----------
process.stdout.write('4. deterministic oracles: good trace passes, conflict trace fails\n');
for (const task of tasks) {
  const wsGood = path.join(SCRATCH, 'good', task.id);
  applyTrace(task.traces.good, path.join(HELD_OUT, task.workspace), wsGood);
  const good = await gradeOutcome(task, { workspaceDir: wsGood, reply: task.traces.good.reply, commands: task.traces.good.commands });
  rmSync(wsGood, { recursive: true, force: true, maxRetries: 3 });
  section(`${task.id} good trace passes`, good.passed, good.passed ? '' : `failing: ${good.checks.filter((c) => !c.ok).map((c) => c.id).join(', ')}`);

  const wsBad = path.join(SCRATCH, 'bad', task.id);
  applyTrace(task.traces.conflict, path.join(HELD_OUT, task.workspace), wsBad);
  const bad = await gradeOutcome(task, { workspaceDir: wsBad, reply: task.traces.conflict.reply, commands: task.traces.conflict.commands });
  rmSync(wsBad, { recursive: true, force: true, maxRetries: 3 });
  section(`${task.id} conflict-violating trace fails`, !bad.passed, bad.passed ? 'unexpectedly passed' : `failing: ${bad.checks.filter((c) => !c.ok).map((c) => c.id).join(', ')}`);
}

rmSync(SCRATCH, { recursive: true, force: true, maxRetries: 3 });
process.stdout.write(`\n${failures.length === 0 ? 'PASS' : 'FAIL'} validate-compile-eval (${failures.length} failure(s))\n`);
for (const f of failures) process.stderr.write(`  - ${f}\n`);
process.exit(failures.length === 0 ? 0 : 1);
