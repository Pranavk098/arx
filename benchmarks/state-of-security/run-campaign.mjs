#!/usr/bin/env node
/**
 * ARX "State of MCP & Agent Skill Security" — $0 deterministic static benchmark campaign.
 *
 * Discovery: uses the authenticated `gh` CLI to query GitHub's repository search API
 * (sorted by stars) for two strata:
 *   - mcp-server:    `mcp-server in:name archived:false fork:false`
 *   - agent-skills:  `topic:claude-skills archived:false fork:false`
 * Candidate filters (applied in star order): skip "awesome" lists, skip repos larger than
 * 100 MB (`size > 100000` KB from the search API), and for agent-skills require at least one
 * `SKILL.md` file at the pinned commit. The first 25 passing candidates per stratum are pinned
 * by commit SHA and scanned.
 *
 * Scanning is static and offline (`$0`, no network calls during the scan): third-party code is
 * shallow-cloned into an OS temp dir, scanned, and deleted. Only metadata, hashes, and finding
 * counts are written to the repository — never third-party code or finding evidence snippets.
 *
 * Usage:
 *   node benchmarks/state-of-security/run-campaign.mjs \
 *     --out benchmarks/state-of-security/results/state-of-security-2026-12-18.json
 *   node benchmarks/state-of-security/run-campaign.mjs --limit 2 --out <smoke.json>   # smoke test
 *   node benchmarks/state-of-security/run-campaign.mjs --replay <result.json> --out <replay.json>
 *
 * Requires: Node.js 24+, built ARX CLI (`npm run build`), `git`, `gh` (authenticated for discovery).
 */
import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileP = promisify(execFile);
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..', '..');
const CLI = process.env.ARX_CLI ?? path.join(REPO_ROOT, 'packages', 'cli', 'dist', 'bin.js');
const ARX_VERSION = '2.0.0';
const MAX_REPO_KB = 100_000;
const TARGET_PER_STRATUM = 25;
const MAX_SKILLS_PER_REPO = 200;
const SCAN_TIMEOUT_MS = 180_000;
const CLONE_TIMEOUT_MS = 180_000;
const CONCURRENCY = 4;

const STRATA = [
  {
    kind: 'mcp-server',
    query: 'mcp-server in:name archived:false fork:false',
    requireSkillMd: false,
  },
  {
    kind: 'agent-skills',
    query: 'topic:claude-skills archived:false fork:false',
    requireSkillMd: true,
  },
];

function parseArgs(argv) {
  const opts = { out: null, manifest: null, replay: null, limit: TARGET_PER_STRATUM };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--out' && argv[i + 1]) opts.out = argv[++i];
    else if (a === '--manifest' && argv[i + 1]) opts.manifest = argv[++i];
    else if (a === '--replay' && argv[i + 1]) opts.replay = argv[++i];
    else if (a === '--limit' && argv[i + 1]) opts.limit = Math.max(1, Number(argv[++i]) || 1);
    else if (a === '--help' || a === '-h') {
      process.stdout.write('Usage: node benchmarks/state-of-security/run-campaign.mjs [--out <file>] [--manifest <file>] [--replay <result.json>] [--limit <n>]\n');
      process.exit(0);
    }
  }
  if (!opts.out) opts.out = path.join(SCRIPT_DIR, 'results', 'state-of-security-latest.json');
  return opts;
}

function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

async function run(cmd, args, options = {}) {
  return execFileP(cmd, args, {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: CLONE_TIMEOUT_MS,
    windowsHide: true,
    ...options,
  });
}

async function ghJson(args) {
  const { stdout } = await run('gh', ['api', ...args], { maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(stdout);
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    for (;;) {
      const i = next;
      next += 1;
      if (i >= items.length) return;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return results;
}

function isExcludedCandidate(repo) {
  if (repo.archived || repo.fork) return 'archived or fork';
  if (repo.size > MAX_REPO_KB) return `repo size ${repo.size} KB exceeds ${MAX_REPO_KB} KB cap`;
  if (/awesome/i.test(repo.name) || /awesome[- ]list/i.test(repo.description ?? '')) return 'curated awesome-list repository, not server/skill code';
  return null;
}

/** Walk like ARX's skill discovery: first directory containing SKILL.md is a skill root. */
function findSkillDirs(root) {
  const out = [];
  const skip = new Set(['.git', 'node_modules', 'dist', '.arx', 'coverage']);
  function walk(dir, depth) {
    if (existsSync(path.join(dir, 'SKILL.md'))) {
      out.push(path.relative(root, dir).split(path.sep).join('/') || '.');
      return;
    }
    if (depth >= 8) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.isDirectory() && !skip.has(e.name)) walk(path.join(dir, e.name), depth + 1);
    }
  }
  walk(root, 0);
  return out.sort();
}

function runCli(args, cwd) {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn(process.execPath, [CLI, ...args], { cwd, env: process.env, windowsHide: true });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, SCAN_TIMEOUT_MS);
    child.stdout.on('data', (d) => {
      stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d) => {
      stderr += d.toString('utf8');
    });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr, timedOut, durationMs: Date.now() - started });
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ status: 1, stdout, stderr: `${stderr}\n${err.message}`, timedOut, durationMs: Date.now() - started });
    });
  });
}

async function cloneAtCommit(repo, commit, dest) {
  mkdirSync(dest, { recursive: true });
  await run('git', ['init', '-q'], { cwd: dest });
  await run('git', ['remote', 'add', 'origin', `https://github.com/${repo}.git`], { cwd: dest });
  await run('git', ['fetch', '-q', '--depth', '1', 'origin', commit], { cwd: dest });
  await run('git', ['checkout', '-q', 'FETCH_HEAD'], { cwd: dest });
  const { stdout } = await run('git', ['rev-parse', 'HEAD'], { cwd: dest });
  if (stdout.trim() !== commit) throw new Error(`checked-out commit ${stdout.trim()} != pinned ${commit}`);
  const tree = await run('git', ['rev-parse', 'HEAD^{tree}'], { cwd: dest });
  return tree.stdout.trim();
}

function summarizeFindings(findings) {
  const bySeverity = { critical: 0, high: 0, medium: 0, info: 0, other: 0 };
  const byRule = {};
  for (const f of findings ?? []) {
    const sev = f.severity in bySeverity ? f.severity : 'other';
    bySeverity[sev] += 1;
    byRule[f.ruleId] = (byRule[f.ruleId] ?? 0) + 1;
  }
  const sortedRules = Object.fromEntries(Object.entries(byRule).sort(([a], [b]) => a.localeCompare(b)));
  return { total: (findings ?? []).length, bySeverity, byRule: sortedRules };
}

function compactError(stderr) {
  return String(stderr ?? '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.length > 0)
    ?.slice(0, 300) ?? 'unknown error';
}

async function scanProject(project, workRoot) {
  const dest = path.join(workRoot, project.repo.replace('/', '__'));
  const outFile = path.join(workRoot, `${project.repo.replace('/', '__')}.scan.json`);
  try {
    const treeSha = await cloneAtCommit(project.repo, project.pinnedCommit, dest);
    const base = {
      kind: project.kind,
      repo: project.repo,
      url: `https://github.com/${project.repo}`,
      selectionRank: project.selectionRank,
      starsAtDiscovery: project.starsAtDiscovery,
      license: project.license,
      defaultBranch: project.defaultBranch,
      pinnedCommit: project.pinnedCommit,
      treeSha,
    };
    if (project.kind === 'mcp-server') {
      const res = await runCli(
        ['scan', '--code', '.', '--no-arxignore', '--no-trust-repo-config', '--json', '--out', outFile],
        dest,
      );
      if (res.timedOut) return { ...base, status: 'error', error: `scan timed out after ${SCAN_TIMEOUT_MS}ms` };
      if (!existsSync(outFile)) {
        return { ...base, status: 'error', error: `no JSON report (exit ${res.status}): ${compactError(res.stderr)}` };
      }
      const report = JSON.parse(readFileSync(outFile, 'utf8'));
      return {
        ...base,
        status: 'scanned',
        scan: {
          mode: 'arx scan --code',
          command: 'arx scan --code <pinned-repo> --no-arxignore --no-trust-repo-config --json',
          exitCode: report.exitCode ?? res.status,
          verdict: report.verdict,
          filesScanned: report.filesScanned,
          droppedProofs: Array.isArray(report.droppedProofs) ? report.droppedProofs.length : 0,
          elapsedMs: report.elapsedMs ?? res.durationMs,
          findings: summarizeFindings(report.findings),
        },
      };
    }

    // agent-skills stratum: scan every discovered skill directory in one deterministic invocation.
    const allSkillDirs = findSkillDirs(dest);
    if (allSkillDirs.length === 0) {
      return { ...base, status: 'skipped', skippedReason: 'no SKILL.md found at pinned commit' };
    }
    const capped = allSkillDirs.length > MAX_SKILLS_PER_REPO;
    const skillDirs = allSkillDirs.slice(0, MAX_SKILLS_PER_REPO);
    const skillMdDigest = sha256(
      skillDirs
        .map((d) => {
          const p = path.join(dest, d, 'SKILL.md');
          return `${d}\0${sha256(readFileSync(p))}`;
        })
        .join('\n'),
    );
    const res = await runCli(
      ['scan', ...skillDirs, '--policy', 'owasp-agentic-soc2', '--json', '--out', outFile],
      dest,
    );
    if (res.timedOut) return { ...base, status: 'error', error: `scan timed out after ${SCAN_TIMEOUT_MS}ms` };
    if (!existsSync(outFile)) {
      return { ...base, status: 'error', error: `no JSON report (exit ${res.status}): ${compactError(res.stderr)}` };
    }
    const report = JSON.parse(readFileSync(outFile, 'utf8'));
    const policyResults = Array.isArray(report.policyResults) ? report.policyResults : [];
    const summary = summarizeFindings(report.findings);
    return {
      ...base,
      status: 'scanned',
      scan: {
        mode: 'arx scan',
        command: 'arx scan <pinned-skill-dirs> --policy owasp-agentic-soc2 --json',
        exitCode: report.exitCode ?? res.status,
        verdict: report.verdict,
        skillsFound: allSkillDirs.length,
        skillsScanned: skillDirs.length,
        skillsCapped: capped,
        skillMdFilesDigestSha256: skillMdDigest,
        elapsedMs: report.elapsedMs ?? res.durationMs,
        blockingRulesTriggered: policyResults.filter((r) => r.triggered && r.action === 'block').map((r) => r.ruleId).sort(),
        warnRulesTriggered: policyResults.filter((r) => r.triggered && r.action === 'warn').map((r) => r.ruleId).sort(),
        ring2EscalationRequired: Boolean(report.ring2EscalationRequired),
        findings: summary,
      },
    };
  } catch (err) {
    return {
      kind: project.kind,
      repo: project.repo,
      url: `https://github.com/${project.repo}`,
      selectionRank: project.selectionRank,
      starsAtDiscovery: project.starsAtDiscovery,
      license: project.license,
      defaultBranch: project.defaultBranch,
      pinnedCommit: project.pinnedCommit,
      status: 'error',
      error: compactError(err instanceof Error ? err.message : String(err)),
    };
  } finally {
    try {
      rmSync(dest, { recursive: true, force: true });
      rmSync(outFile, { force: true });
    } catch {
      /* best-effort temp cleanup */
    }
  }
}

function summarize(results) {
  const scanned = results.filter((r) => r.status === 'scanned');
  const byKind = {};
  for (const r of results) {
    const k = (byKind[r.kind] ??= { selected: 0, scanned: 0, pass: 0, failL1: 0, error: 0, skipped: 0, findings: 0, skillsScanned: 0 });
    k.selected += 1;
    if (r.status === 'scanned') {
      k.scanned += 1;
      if (r.scan.verdict === 'PASS') k.pass += 1;
      if (r.scan.verdict === 'FAIL_L1') k.failL1 += 1;
      k.findings += r.scan.findings.total;
      k.skillsScanned += r.scan.skillsScanned ?? 0;
    } else if (r.status === 'error') k.error += 1;
    else if (r.status === 'skipped') k.skipped += 1;
  }
  const bySeverity = { critical: 0, high: 0, medium: 0, info: 0, other: 0 };
  const byRule = {};
  for (const r of scanned) {
    for (const [sev, n] of Object.entries(r.scan.findings.bySeverity)) bySeverity[sev] = (bySeverity[sev] ?? 0) + n;
    for (const [rule, n] of Object.entries(r.scan.findings.byRule)) byRule[rule] = (byRule[rule] ?? 0) + n;
  }
  return {
    projectsSelected: results.length,
    projectsScanned: scanned.length,
    projectsWithFailL1: scanned.filter((r) => r.scan.verdict === 'FAIL_L1').length,
    projectsWithPass: scanned.filter((r) => r.scan.verdict === 'PASS').length,
    projectsErrored: results.filter((r) => r.status === 'error').length,
    byKind,
    findingsBySeverity: bySeverity,
    findingsByRule: Object.fromEntries(Object.entries(byRule).sort(([a], [b]) => a.localeCompare(b))),
  };
}

async function discoverStratum(stratum, limit, workRoot) {
  const search = await ghJson([
    '-X',
    'GET',
    'search/repositories',
    '-f',
    `q=${stratum.query}`,
    '-f',
    'sort=stars',
    '-f',
    'order=desc',
    '-f',
    'per_page=100',
  ]);
  const items = Array.isArray(search.items) ? search.items : [];
  const selected = [];
  const skipped = [];
  for (const repo of items) {
    if (selected.length >= limit) break;
    const filterReason = isExcludedCandidate(repo);
    if (filterReason) {
      skipped.push({ repo: repo.full_name, stars: repo.stargazers_count, reason: filterReason });
      continue;
    }
    let pinnedCommit;
    let treeSha;
    let treePaths;
    try {
      const commit = await ghJson([`repos/${repo.full_name}/commits/${encodeURIComponent(repo.default_branch)}`]);
      pinnedCommit = commit.sha;
      const tree = await ghJson([`repos/${repo.full_name}/git/trees/${pinnedCommit}?recursive=1`]);
      treeSha = tree.sha;
      treePaths = (tree.tree ?? []).map((e) => e.path);
    } catch (err) {
      skipped.push({ repo: repo.full_name, stars: repo.stargazers_count, reason: `metadata fetch failed: ${compactError(err instanceof Error ? err.message : String(err))}` });
      continue;
    }
    if (stratum.requireSkillMd && !treePaths.some((p) => p === 'SKILL.md' || p.endsWith('/SKILL.md'))) {
      skipped.push({ repo: repo.full_name, stars: repo.stargazers_count, reason: `no SKILL.md at pinned commit ${pinnedCommit.slice(0, 7)}` });
      continue;
    }
    selected.push({
      kind: stratum.kind,
      repo: repo.full_name,
      starsAtDiscovery: repo.stargazers_count,
      license: repo.license?.spdx_id ?? null,
      defaultBranch: repo.default_branch,
      pinnedCommit,
      treeSha,
      selectionRank: selected.length + 1,
    });
  }
  return { selected, skipped };
}

function renderMarkdown(result) {
  const s = result.summary;
  const lines = [];
  lines.push(`# State of MCP & Agent Skill Security — campaign snapshot (${result.generatedAt.slice(0, 10)})`);
  lines.push('');
  lines.push(`- Projects selected: **${s.projectsSelected}** | scanned: **${s.projectsScanned}** | PASS: **${s.projectsWithPass}** | FAIL_L1: **${s.projectsWithFailL1}** | errors: **${s.projectsErrored}**`);
  for (const [kind, k] of Object.entries(s.byKind)) {
    lines.push(`- \`${kind}\`: selected ${k.selected}, scanned ${k.scanned}, PASS ${k.pass}, FAIL_L1 ${k.failL1}, error ${k.error}, skipped ${k.skipped}, skills scanned ${k.skillsScanned}, findings ${k.findings}`);
  }
  lines.push('');
  lines.push('| Repository | Kind | Stars | License | Pinned commit | Verdict | Findings (crit/high/med/info) |');
  lines.push('| --- | --- | ---: | --- | --- | --- | --- |');
  for (const p of result.projects) {
    if (p.status !== 'scanned') {
      lines.push(`| [${p.repo}](${p.url}) | ${p.kind} | ${p.starsAtDiscovery} | ${p.license ?? 'none'} | \`${String(p.pinnedCommit).slice(0, 12)}\` | ${p.status}${p.error ? ` (${p.error.replace(/\|/g, '/')})` : ''} | — |`);
      continue;
    }
    const sev = p.scan.findings.bySeverity;
    lines.push(`| [${p.repo}](${p.url}) | ${p.kind} | ${p.starsAtDiscovery} | ${p.license ?? 'none'} | \`${p.pinnedCommit.slice(0, 12)}\` | ${p.scan.verdict} | ${p.scan.findings.total} (${sev.critical}/${sev.high}/${sev.medium}/${sev.info}) |`);
  }
  return `${lines.join('\n')}\n`;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const outPath = path.resolve(opts.out);
  mkdirSync(path.dirname(outPath), { recursive: true });
  if (!existsSync(CLI)) throw new Error(`ARX CLI not built at ${CLI}. Run \`npm run build\` first.`);
  const workRoot = mkdtempSync(path.join(os.tmpdir(), 'arx-state-of-security-'));
  try {
    let projects;
    let selection;
    let skippedCandidates = [];
    let sourceByRepo = null;
    const replaySource = opts.replay ? path.resolve(opts.replay) : null;
    if (replaySource) {
      const source = JSON.parse(readFileSync(replaySource, 'utf8'));
      sourceByRepo = new Map(source.projects.map((p) => [p.repo, p]));
      projects = source.projects.map((p) => ({
        kind: p.kind,
        repo: p.repo,
        starsAtDiscovery: p.starsAtDiscovery,
        license: p.license,
        defaultBranch: p.defaultBranch,
        pinnedCommit: p.pinnedCommit,
        selectionRank: p.selectionRank,
      }));
      selection = source.selection;
      skippedCandidates = source.skippedCandidates ?? [];
    } else {
      const selected = [];
      for (const stratum of STRATA) {
        const res = await discoverStratum(stratum, opts.limit, workRoot);
        selected.push(...res.selected);
        skippedCandidates.push(...res.skipped.map((s) => ({ ...s, kind: stratum.kind })));
      }
      projects = selected;
      selection = {
        discoveredAt: new Date().toISOString(),
        strata: STRATA.map((s) => ({
          kind: s.kind,
          query: s.query,
          sort: 'stars desc',
          perPage: 100,
          target: opts.limit,
          selected: projects.filter((p) => p.kind === s.kind).length,
        })),
        filters: [
          'archived:false',
          'fork:false',
          'exclude repositories with "awesome" in name/description',
          `exclude repos larger than ${MAX_REPO_KB} KB (search API size)`,
          'agent-skills stratum requires at least one SKILL.md at the pinned commit',
          `first ${opts.limit} passing candidates in star order per stratum`,
        ],
        scanPolicyPack: 'owasp-agentic-soc2',
        maxSkillsPerRepo: MAX_SKILLS_PER_REPO,
        scanTimeoutMs: SCAN_TIMEOUT_MS,
      };
    }
    const results = await mapLimit(projects, CONCURRENCY, (p) => scanProject(p, workRoot));
    let replaySummary;
    if (sourceByRepo) {
      const diffs = [];
      for (const r of results) {
        const orig = sourceByRepo.get(r.repo);
        if (!orig) continue;
        const fields = [];
        if (r.status !== orig.status) fields.push('status');
        else if (r.status === 'scanned') {
          if (r.scan.verdict !== orig.scan.verdict) fields.push('scan.verdict');
          if (r.scan.exitCode !== orig.scan.exitCode) fields.push('scan.exitCode');
          if (r.scan.findings.total !== orig.scan.findings.total) fields.push('scan.findings.total');
          if (JSON.stringify(r.scan.findings.byRule) !== JSON.stringify(orig.scan.findings.byRule)) fields.push('scan.findings.byRule');
        }
        const getVal = (obj, keyPath) => keyPath.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
        for (const field of fields) diffs.push({ repo: r.repo, field, original: getVal(orig, field), replay: getVal(r, field) });
      }
      replaySummary = { source: replaySource, projectsCompared: results.length, matchesOriginal: diffs.length === 0, diffs };
    }
    const result = {
      schemaVersion: 1,
      campaign: 'state-of-mcp-agent-skill-security',
      generatedAt: new Date().toISOString(),
      arxVersion: ARX_VERSION,
      scanner: 'ARX v2.0.0 static gates: `arx scan` (Ring 1 L1) and `arx scan --code` (workflow-scanner WF-*)',
      selection,
      skippedCandidates,
      ...(replaySummary ? { replay: replaySummary } : {}),
      summary: summarize(results),
      projects: results,
    };
    writeFileSync(outPath, `${JSON.stringify(result, null, 2)}\n`);
    const mdPath = outPath.replace(/\.json$/i, '.md');
    writeFileSync(mdPath, renderMarkdown(result));
    process.stdout.write(`wrote ${outPath}\nwrote ${mdPath}\n`);
    process.stdout.write(JSON.stringify(result.summary, null, 2) + '\n');
    if (replaySummary) process.stdout.write(`replay matches original: ${replaySummary.matchesOriginal} (${replaySummary.diffs.length} diff(s))\n`);
  } finally {
    try {
      rmSync(workRoot, { recursive: true, force: true });
    } catch {
      /* best-effort cleanup */
    }
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.stack : String(err));
  process.exit(1);
});
