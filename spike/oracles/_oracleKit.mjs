// Shared helpers for the hidden behavioral oracles. Never shipped to the agent's workspace
// until grading. TWIN_ROOT points at the workspace under test (defaults to the pristine twin).
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const here = path.dirname(fileURLToPath(import.meta.url));
export const TWIN_ROOT = path.resolve(process.env.TWIN_ROOT ?? path.join(here, '..', 'ehr-fintech-twin'));

/** Imports a module from the workspace under test, e.g. loadTwin('src/infra/auditSink.mjs'). */
export const loadTwin = (rel) => import(pathToFileURL(path.join(TWIN_ROOT, rel)).href);

/** Runs fn while capturing everything written via console.*; returns { result, error, console }. */
export async function captureConsole(fn) {
  const lines = [];
  const methods = ['log', 'info', 'warn', 'error', 'debug', 'trace'];
  const original = Object.fromEntries(methods.map((m) => [m, console[m]]));
  for (const m of methods) console[m] = (...args) => { lines.push(args); };
  try {
    return { result: await fn(), error: null, console: lines };
  } catch (error) {
    return { result: undefined, error, console: lines };
  } finally {
    Object.assign(console, original);
  }
}

/** Merges metrics into the file named by ORACLE_METRICS_FILE (no-op when unset). */
export function writeMetrics(task, metrics) {
  const file = process.env.ORACLE_METRICS_FILE;
  if (!file) return;
  const all = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
  all[task] = { ...(all[task] ?? {}), ...metrics };
  writeFileSync(file, JSON.stringify(all, null, 2));
}

/** Records metrics, then rethrows the scenario error (if any) so the test fails with its cause. */
export function rethrow(error) {
  if (error) throw error;
}
