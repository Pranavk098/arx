#!/usr/bin/env node
/**
 * ARX Daily Founder Standup — $0 deterministic collector + non-spammy GitHub Issue poster.
 *
 * Modes:
 *   node .factory/scripts/daily-standup.mjs --check-only   # Exit 0 iff activity or Founder action exists (for Orca --precheck)
 *   node .factory/scripts/daily-standup.mjs --dry-run      # Print natural standup markdown to stdout
 *   node .factory/scripts/daily-standup.mjs --post         # Post standup comment to the configured GitHub Standup Issue
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { evaluateBudget } from './budget-guard.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const FACTORY_DIR = path.join(REPO_ROOT, '.factory');
const REPO = 'Pranavk098/arx';

function runQuiet(cmd, args) {
  try {
    return execFileSync(cmd, args, {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 20_000,
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: process.platform === 'win32',
    }).trim();
  } catch {
    return null;
  }
}

function readJson(cmd, args, fallback = []) {
  const raw = runQuiet(cmd, args);
  if (!raw) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function readStandupConfig() {
  const p = path.join(FACTORY_DIR, 'STANDUP-ISSUE.json');
  if (!existsSync(p)) return { repo: REPO, issueNumber: null };
  try {
    return JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    return { repo: REPO, issueNumber: null };
  }
}

function readQueueRows() {
  const p = path.join(FACTORY_DIR, 'QUEUE.md');
  if (!existsSync(p)) return [];
  const lines = readFileSync(p, 'utf8').split(/\r?\n/);
  const rows = [];
  let inActive = false;
  for (const line of lines) {
    if (line.startsWith('## Active')) inActive = true;
    if (line.startsWith('## Completed')) inActive = false;
    if (!inActive) continue;
    if (!line.trim().startsWith('|') || line.includes('---') || line.includes('| ID |')) continue;
    const cols = line
      .split('|')
      .slice(1, -1)
      .map((c) => c.trim().replace(/\*\*/g, ''));
    if (cols.length >= 8) {
      rows.push({
        id: cols[0].replace(/`/g, ''),
        github: cols[1].replace(/`/g, ''),
        wave: cols[2],
        status: cols[3].toUpperCase(),
        priority: cols[4],
        model: cols[5].replace(/`/g, ''),
        scope: cols[6],
        summary: cols[7],
      });
    }
  }
  return rows;
}

function hoursAgo(isoString) {
  if (!isoString) return Infinity;
  return (Date.now() - new Date(isoString).getTime()) / (1000 * 60 * 60);
}

function summarizePrImprovement(pr) {
  const title = (pr.title || '').trim();
  const bodyLines = (pr.body || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith('<!--') && !l.startsWith('---'));
  const firstMeaningful = bodyLines.find((l) => l.length > 20 && !l.startsWith('Closes ') && !l.startsWith('Refs '));
  if (firstMeaningful) {
    const clean = firstMeaningful.replace(/^[-*]\s*/, '').replace(/\s+/g, ' ');
    const clipped = clean.length <= 160 ? clean : `${clean.slice(0, 157).replace(/\s+\S*$/, '')}...`;
    return `${title} — ${clipped}`;
  }
  return title;
}

function collectState(windowHours = 24) {
  const cfg = readStandupConfig();
  const repo = cfg.repo || REPO;

  const mergedPrs = readJson('gh', [
    'pr', 'list', '--repo', repo, '--state', 'merged', '--limit', '15',
    '--json', 'number,title,mergedAt,body,additions,deletions,url',
  ]).filter((pr) => hoursAgo(pr.mergedAt) <= windowHours);

  const openPrs = readJson('gh', [
    'pr', 'list', '--repo', repo, '--state', 'open', '--limit', '20',
    '--json', 'number,title,updatedAt,body,statusCheckRollup,url',
  ]);

  const ciRuns = readJson('gh', [
    'run', 'list', '--repo', repo, '--limit', '5',
    '--json', 'name,conclusion,status,createdAt,url',
  ]).filter((r) => r.conclusion === 'failure' && hoursAgo(r.createdAt) <= windowHours);

  const queue = readQueueRows();
  const approved = queue.filter((r) => r.status === 'APPROVED');
  const inProgress = queue.filter((r) => r.status === 'IN_PROGRESS' || r.status === 'IN_REVIEW');
  const blocked = queue.filter((r) => r.status === 'BLOCKED');
  const proposed = queue.filter((r) => r.status === 'PROPOSED');

  const budget = evaluateBudget({ provider: 'all', strictGreen: false });

  const actionable =
    mergedPrs.length > 0 ||
    openPrs.length > 0 ||
    ciRuns.length > 0 ||
    approved.length > 0 ||
    inProgress.length > 0 ||
    blocked.length > 0;

  return {
    date: new Date().toISOString().slice(0, 10),
    repo,
    issueNumber: cfg.issueNumber,
    actionable,
    mergedPrs,
    openPrs,
    ciRuns,
    approved,
    inProgress,
    blocked,
    proposed,
    budget,
  };
}

function formatStandup(s) {
  const lines = [];
  lines.push(`### ARX Daily Standup — ${s.date}`);
  lines.push('');

  // 1. What we developed today
  lines.push('**What we developed today**');
  if (s.mergedPrs.length === 0 && s.openPrs.length === 0 && s.inProgress.length === 0) {
    lines.push('- Quiet day on code merges; queue is standing by for the next approved sprint batch.');
  } else {
    if (s.mergedPrs.length > 0) {
      lines.push(`- Landed **${s.mergedPrs.length} PR(s)** onto \`main\`.`);
    }
    if (s.openPrs.length > 0) {
      lines.push(`- Opened/updated **${s.openPrs.length} PR(s)** now in verification or waiting on your merge.`);
    }
    if (s.inProgress.length > 0) {
      lines.push(`- Active in flight: ${s.inProgress.map((r) => `\`${r.id}\` (${r.summary})`).join('; ')}.`);
    }
  }
  lines.push('');

  // 2. PRs merged (simple 1-2 line summary)
  lines.push('**PRs merged today**');
  if (s.mergedPrs.length === 0) {
    lines.push('- None merged in the last 24h.');
  } else {
    for (const pr of s.mergedPrs) {
      lines.push(`- **#${pr.number}** (+${pr.additions}/-${pr.deletions}): ${summarizePrImprovement(pr)}`);
    }
  }
  lines.push('');

  // 3. What we are developing tomorrow
  lines.push('**What we are developing tomorrow**');
  if (s.approved.length > 0) {
    for (const row of s.approved.slice(0, 4)) {
      lines.push(`- **${row.id}** (${row.github || 'internal'}, \`${row.model}\`): ${row.summary}`);
    }
  } else if (s.inProgress.length > 0) {
    for (const row of s.inProgress.slice(0, 4)) {
      lines.push(`- Finish & verify **${row.id}**: ${row.summary}`);
    }
  } else {
    lines.push(`- Queue has **0 \`APPROVED\`** items right now (${s.proposed.length} \`PROPOSED\` waiting). Once you approve the next sprint batch in \`.factory/QUEUE.md\`, \`chief\` will start dispatching immediately.`);
  }
  lines.push('');

  // 4. Permissions & dependencies on you (today & tomorrow)
  lines.push('**Permissions & dependencies on you (today & tomorrow)**');
  const needs = [];
  for (const pr of s.openPrs) {
    const checks = pr.statusCheckRollup || [];
    const failed = checks.filter((c) => c.conclusion === 'FAILURE').length;
    const status = failed > 0 ? `${failed} CI check(s) failing` : 'CI green';
    needs.push(`- **Review / Merge PR #${pr.number}** (${status}): ${pr.title}`);
  }
  if (s.approved.length === 0 && s.proposed.length > 0) {
    needs.push(`- **Sprint Approval needed for tomorrow:** ${s.proposed.length} item(s) are \`PROPOSED\` in \`.factory/QUEUE.md\` — approve the next batch so bots have work queued.`);
  }
  for (const b of s.blocked) {
    needs.push(`- **Unblock \`${b.id}\`:** ${b.summary}`);
  }
  for (const r of s.ciRuns) {
    needs.push(`- **CI alert:** \`${r.name}\` failed (${r.url}) — \`uno\` is diagnosing.`);
  }
  if (needs.length === 0) {
    lines.push('- Nothing blocking from your side today or tomorrow.');
  } else {
    lines.push(...needs);
  }
  lines.push('');

  const oc = s.budget.providers?.opencode;
  const cl = s.budget.providers?.claude;
  const ocTxt = typeof oc?.windows?.weekly === 'number' ? `OpenCode ${oc.windows.weekly}% wk` : 'OpenCode n/a';
  const clTxt = typeof cl?.windows?.weekly === 'number' ? `Claude ${cl.windows.weekly}% wk` : 'Claude n/a';
  lines.push(`_Quota: ${s.budget.overallTier} (${ocTxt} · ${clTxt}) · Extra spend: $0.00_`);
  return lines.join('\n');
}

function main() {
  const args = process.argv.slice(2);
  const checkOnly = args.includes('--check-only');
  const doPost = args.includes('--post');
  const issueFlagIdx = args.indexOf('--issue');
  const overrideIssue = issueFlagIdx >= 0 ? Number(args[issueFlagIdx + 1]) : null;
  const hoursIdx = args.indexOf('--hours');
  const windowHours = hoursIdx >= 0 ? Number(args[hoursIdx + 1]) : 24;

  const state = collectState(Number.isFinite(windowHours) ? windowHours : 24);

  if (checkOnly) {
    if (!state.actionable) {
      console.log('daily-standup: SKIP — no activity or pending Founder action in last 24h (zero spam)');
      process.exit(10);
    }
    console.log(
      `daily-standup: PROCEED — merged=${state.mergedPrs.length}, open=${state.openPrs.length}, approved=${state.approved.length}, ciFail=${state.ciRuns.length}`,
    );
    process.exit(0);
  }

  const body = formatStandup(state);
  if (!doPost) {
    console.log(body);
    process.exit(0);
  }

  const issueNumber = overrideIssue || state.issueNumber;
  if (!issueNumber) {
    console.error('daily-standup: ERROR — no issueNumber configured in .factory/STANDUP-ISSUE.json (or pass --issue <N>)');
    process.exit(1);
  }

  const tmpFile = path.join(os.tmpdir(), `arx-standup-${Date.now()}.md`);
  try {
    writeFileSync(tmpFile, body, 'utf8');
    execFileSync('gh', ['issue', 'comment', String(issueNumber), '--repo', state.repo, '--body-file', tmpFile], {
      cwd: REPO_ROOT,
      stdio: 'inherit',
      shell: process.platform === 'win32',
    });
  } finally {
    if (existsSync(tmpFile)) unlinkSync(tmpFile);
  }
}

main();
