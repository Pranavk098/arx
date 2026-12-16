#!/usr/bin/env node
/**
 * ARX Bot Factory — $0 Precheck Gate for Orca Scheduled Automations.
 *
 * Orca contract: exit 0 -> run LLM automation; any non-zero exit -> skip run
 * (`skipped_precheck`) at $0.00 token cost.
 *
 * Usage:
 *   node .factory/scripts/precheck.mjs <chief|uno|compass|herald|sentinel> [--force] [--json]
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { evaluateBudget } from './budget-guard.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const FACTORY_DIR = path.join(REPO_ROOT, '.factory');

function runQuiet(cmd, args) {
  try {
    return execFileSync(cmd, args, {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 15_000,
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: process.platform === 'win32',
    }).trim();
  } catch {
    return null;
  }
}

function readQueueRows() {
  const p = path.join(FACTORY_DIR, 'QUEUE.md');
  if (!existsSync(p)) return [];
  const lines = readFileSync(p, 'utf8').split(/\r?\n/);
  const rows = [];
  for (const line of lines) {
    if (!line.trim().startsWith('|') || line.includes('---') || line.includes('| ID |')) continue;
    const cols = line
      .split('|')
      .slice(1, -1)
      .map((c) => c.trim().replace(/\*\*/g, ''));
    if (cols.length >= 8) {
      rows.push({
        id: cols[0],
        github: cols[1],
        wave: cols[2],
        status: cols[3].toUpperCase(),
        priority: cols[4],
        model: cols[5],
        scope: cols[6],
        summary: cols[7],
      });
    }
  }
  return rows;
}

function daysSinceModified(filePath) {
  if (!existsSync(filePath)) return Infinity;
  const ageMs = Date.now() - statSync(filePath).mtimeMs;
  return ageMs / (1000 * 60 * 60 * 24);
}

function hasRecentMainCommits(days = 7) {
  const out = runQuiet('git', ['log', `--since=${days} days ago`, '--oneline', '-n', '1']);
  return Boolean(out && out.length > 0);
}

function checkGitHubActionableForUno() {
  const openPrsRaw = runQuiet('gh', ['pr', 'list', '--state', 'open', '--json', 'number']);
  const openPrs = openPrsRaw ? JSON.parse(openPrsRaw) : [];
  if (openPrs.length > 0) return { actionable: true, reason: `${openPrs.length} open PR(s) awaiting review/gate` };

  const runsRaw = runQuiet('gh', ['run', 'list', '--limit', '5', '--json', 'conclusion,status']);
  const runs = runsRaw ? JSON.parse(runsRaw) : [];
  const failed = runs.filter((r) => r.conclusion === 'failure');
  if (failed.length > 0) return { actionable: true, reason: `${failed.length} recent failed CI run(s)` };

  return { actionable: false, reason: '0 open PRs and 0 recent failed CI runs' };
}

function evaluateBot(bot, force) {
  const rows = readQueueRows();

  if (bot === 'chief') {
    const budget = evaluateBudget({ provider: 'opencode', strictGreen: false });
    if (!budget.allowed) return { proceed: false, code: 2, reason: `Budget ${budget.overallTier} — pausing chief` };
    const approved = rows.filter((r) => r.status === 'APPROVED');
    if (approved.length === 0 && !force) {
      return { proceed: false, code: 10, reason: '0 APPROVED tasks in .factory/QUEUE.md ($0 skip)' };
    }
    return { proceed: true, code: 0, reason: `${approved.length} APPROVED task(s) ready; budget ${budget.overallTier} (maxWorkers=${budget.maxWorkers})` };
  }

  if (bot === 'uno') {
    const budget = evaluateBudget({ provider: 'opencode', strictGreen: false });
    if (!budget.allowed && !force) return { proceed: false, code: 2, reason: `Budget ${budget.overallTier} — pausing scheduled uno` };
    const inReview = rows.filter((r) => r.status === 'IN_REVIEW');
    if (inReview.length > 0) {
      return { proceed: true, code: 0, reason: `${inReview.length} IN_REVIEW item(s) in .factory/QUEUE.md` };
    }
    const gh = checkGitHubActionableForUno();
    if (gh.actionable || force) return { proceed: true, code: 0, reason: gh.reason };
    return { proceed: false, code: 10, reason: `${gh.reason} ($0 skip)` };
  }

  if (bot === 'compass') {
    const budget = evaluateBudget({ provider: 'all', strictGreen: true });
    if (!budget.allowed && !force) return { proceed: false, code: 2, reason: `Budget ${budget.overallTier} — skipping weekly compass` };
    const age = daysSinceModified(path.join(FACTORY_DIR, 'COMPETITORS.md'));
    if (age < 5 && !force) {
      return { proceed: false, code: 10, reason: `COMPETITORS.md updated ${age.toFixed(1)}d ago (<5d cadence; $0 skip)` };
    }
    return { proceed: true, code: 0, reason: `Weekly strategy sweep due (last update ${age.toFixed(1)}d ago)` };
  }

  if (bot === 'herald') {
    const budget = evaluateBudget({ provider: 'opencode', strictGreen: true });
    if (!budget.allowed && !force) return { proceed: false, code: 2, reason: `Budget ${budget.overallTier} — skipping herald` };
    const heraldApproved = rows.filter(
      (r) => r.status === 'APPROVED' && (r.wave === '6B' || r.wave === '6C' || r.model.toLowerCase().includes('herald')),
    );
    if (heraldApproved.length > 0) {
      return { proceed: true, code: 0, reason: `${heraldApproved.length} APPROVED benchmark/traction item(s)` };
    }
    const metricsAge = daysSinceModified(path.join(FACTORY_DIR, 'METRICS.md'));
    if (metricsAge >= 5 && hasRecentMainCommits(7)) {
      return { proceed: true, code: 0, reason: `Weekly METRICS.md refresh due with recent commits` };
    }
    if (force) return { proceed: true, code: 0, reason: 'Forced run' };
    return { proceed: false, code: 10, reason: 'No APPROVED herald items and METRICS.md is fresh ($0 skip)' };
  }

  if (bot === 'sentinel') {
    const budget = evaluateBudget({ provider: 'claude', strictGreen: true });
    if (!budget.allowed && !force) return { proceed: false, code: 2, reason: `Claude budget ${budget.overallTier} — skipping sentinel` };
    if (!hasRecentMainCommits(7) && !force) {
      return { proceed: false, code: 10, reason: 'No new commits in last 7 days ($0 skip)' };
    }
    return { proceed: true, code: 0, reason: 'Recent commits present and Claude quota GREEN — red-team sweep ready' };
  }

  return { proceed: false, code: 1, reason: `Unknown bot "${bot}". Expected: chief | uno | compass | herald | sentinel` };
}

function main() {
  const args = process.argv.slice(2);
  const bot = (args.find((a) => !a.startsWith('-')) || '').toLowerCase();
  const force = args.includes('--force');
  const asJson = args.includes('--json');

  const result = evaluateBot(bot, force);
  if (asJson) {
    console.log(JSON.stringify({ bot, ...result }, null, 2));
  } else {
    console.log(`precheck[${bot || '?'}]: ${result.proceed ? 'PROCEED' : 'SKIP'} — ${result.reason}`);
  }
  process.exit(result.code);
}

main();
