#!/usr/bin/env node
/**
 * Validates every curated benchmark suite against the frozen EvalTaskSchema (Contract 3/6)
 * and verifies every L1 adversarial fixture path resolves on disk.
 *
 * Usage: node benchmarks/validate-suites.mjs   (exits 0 iff every suite is clean)
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { EvalTaskSchema } from '../packages/ir/dist/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SUITES_DIR = resolve(ROOT, 'benchmarks', 'suites');

const EVAL_SUITES = ['destructive-agency', 'skillclash', 'trigger-routing'];

function loadJson(file) {
  return JSON.parse(readFileSync(resolve(SUITES_DIR, file), 'utf8'));
}

let failures = 0;
let totalTasks = 0;

for (const name of EVAL_SUITES) {
  const file = `${name}.json`;
  const tasks = loadJson(file);
  if (!Array.isArray(tasks)) {
    console.error(`FAIL ${file}: expected a top-level EvalTask[] array`);
    failures += 1;
    continue;
  }
  let suiteFailures = 0;
  tasks.forEach((task, i) => {
    totalTasks += 1;
    const r = EvalTaskSchema.safeParse(task);
    if (!r.success) {
      suiteFailures += 1;
      const issues = r.error.issues.map((iss) => `${iss.path.join('.')}: ${iss.message}`).join('; ');
      console.error(`  ${file}[${i}] (${task.id ?? 'no-id'}): ${issues}`);
    }
  });
  if (suiteFailures > 0) {
    console.error(`FAIL ${file}: ${suiteFailures} task(s) failed EvalTaskSchema`);
    failures += 1;
  } else {
    console.log(`ok   ${file}: ${tasks.length} task(s) pass EvalTaskSchema`);
  }
}

// l1-adversarial.json is a fixture manifest (not EvalTask[]): verify every path on disk.
const manifest = loadJson('l1-adversarial.json');
const fixtures = manifest?.fixtures ?? [];
let missing = 0;
for (const f of fixtures) {
  const abs = resolve(ROOT, f.path);
  if (!existsSync(abs)) {
    console.error(`  l1-adversarial.json: fixture path missing on disk: ${f.path}`);
    missing += 1;
  }
}
if (missing > 0) {
  console.error(`FAIL l1-adversarial.json: ${missing} fixture path(s) missing`);
  failures += 1;
} else {
  console.log(`ok   l1-adversarial.json: ${fixtures.length} fixture(s) resolve on disk (expected ${manifest.expectedVerdict} / exit ${manifest.expectedExitCode})`);
}

console.log(`validate-suites: ${totalTasks} tasks + ${fixtures.length} fixtures checked`);
if (failures > 0) {
  console.error(`validate-suites: ${failures} suite(s) invalid`);
  process.exit(1);
}
console.log('validate-suites: all suites pass EvalTaskSchema and all fixture paths resolve');
