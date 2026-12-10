#!/usr/bin/env node
/**
 * Builds the sticky PR comment for the ARX verify action from the CLI's JSON outputs.
 * Inputs arrive only through env vars (never interpolated into shell). Writes the markdown
 * to ARX_SUMMARY_OUT and `findings-count=<n>` to $GITHUB_OUTPUT. Dependency-free (Node >= 18).
 */
import { appendFileSync, existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

export const MARKER = '<!-- arx-verify-action -->';
const MAX_ROWS = 50;

function readJson(file) {
  if (!file || !existsSync(file)) return null;
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function readText(file) {
  return file && existsSync(file) ? readFileSync(file, 'utf8').trim() : '';
}

/** Neutralise table-breaking characters and @-mentions in untrusted finding text. */
const cell = (v) =>
  String(v ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .replace(/@/g, '@\u200b')
    .slice(0, 300);

const code = (v) => `\`${cell(v)}\``;
const cites = (ids) => (Array.isArray(ids) && ids.length > 0 ? ids.map(code).join(', ') : '—');

/** Rows hold already-escaped cell strings (use cell()/code()). */
function table(header, rows) {
  const out = [`| ${header.join(' | ')} |`, `| ${header.map(() => '---').join(' | ')} |`];
  for (const r of rows.slice(0, MAX_ROWS)) out.push(`| ${r.join(' | ')} |`);
  if (rows.length > MAX_ROWS) out.push(`\n_…and ${rows.length - MAX_ROWS} more (see the JSON report / SARIF)._`);
  return out.join('\n');
}

function skillSection(env) {
  const json = readJson(env.ARX_SKILL_JSON);
  const md = readText(env.ARX_SKILL_MD);
  if (!json && !md) return { count: 0, text: '' };
  const count = Array.isArray(json?.findings) ? json.findings.length : 0;
  const body = md || `Verdict: **${cell(json?.verdict ?? 'unknown')}** — ${count} finding(s).`;
  return { count, text: `### Skills & policy (\`arx scan\`)\n\n${body}` };
}

function codeSection(env) {
  const json = readJson(env.ARX_CODE_JSON);
  if (!json) return { count: 0, text: '' };
  const findings = Array.isArray(json.findings) ? json.findings : [];
  const head = `### Code & agent workflows (\`arx scan --code\`)\n\nVerdict: **${cell(json.verdict)}** — ${findings.length} grounded finding(s) across ${json.filesScanned ?? 0} file(s), ${json.droppedProofs?.length ?? 0} ungrounded match(es) dropped.`;
  if (findings.length === 0) return { count: 0, text: head };
  const rows = findings.map((f) => [cell(f.severity), code(f.ruleId), code(`${f.path}:${f.startLine}`), cell(f.title), cites(f.controlIds)]);
  return { count: findings.length, text: `${head}\n\n${table(['Severity', 'Rule', 'Location', 'Finding', 'Controls'], rows)}` };
}

function mcpSection(env) {
  const json = readJson(env.ARX_MCP_JSON);
  if (!json) return { count: 0, text: '' };
  const findings = Array.isArray(json.findings) ? json.findings : [];
  const drift = Array.isArray(json.driftEvents) ? json.driftEvents : [];
  const servers = Array.isArray(json.irs) ? json.irs.length : 0;
  const parts = [
    `### MCP servers (\`arx mcp scan\`)\n\nVerdict: **${cell(json.verdict)}** — ${servers} server(s), ${findings.length} finding(s), ${drift.length} TOFU drift event(s).`,
  ];
  const target = (x) => code(`${x.serverSlug}${x.toolName ? `/${x.toolName}` : ''}`);
  if (findings.length > 0) {
    parts.push(table(['Severity', 'Rule', 'Server/tool', 'Finding'], findings.map((f) => [cell(f.severity), code(f.ruleId), target(f), cell(f.message)])));
  }
  if (drift.length > 0) {
    const rows = drift.map((d) => [cell(d.severity), code(d.kind), target(d), cell(d.message)]);
    parts.push(`**Drift vs. pinned lock**\n\n${table(['Severity', 'Kind', 'Server/tool', 'Detail'], rows)}`);
  }
  return { count: findings.length + drift.length, text: parts.join('\n\n') };
}

function fixSection(env) {
  const dir = env.ARX_FIX_DIR;
  if (!dir || !existsSync(dir)) return '';
  const reports = readdirSync(dir)
    .filter((n) => n.endsWith('.json'))
    .sort()
    .map((n) => ({ name: n, json: readJson(path.join(dir, n)) }));
  if (reports.length === 0) return '';
  const rows = [];
  const protectedRows = [];
  for (const { name, json } of reports) {
    if (!json) {
      rows.push([code(name.replace(/\.json$/, '')), 'error', '—', '—', 'no JSON produced (see job log)']);
      continue;
    }
    const files = json.applied?.files ?? [];
    rows.push([code(json.slug ?? name), cell(json.verdict), String(json.groundedFindings ?? 0), String(files.length), files.map(code).join(', ') || '—']);
    for (const h of json.humanReviewRequired ?? []) protectedRows.push([code(h.ruleId), code(`${h.path}:${h.startLine}`), cell(h.reason)]);
  }
  const parts = [
    '### Remediation preview (`arx fix --dry-run`)',
    'Proof-carrying dry run: nothing was written, committed, or pushed.',
    table(['Target', 'Verdict', 'Grounded findings', 'Files it would change', 'Files'], rows),
  ];
  if (protectedRows.length > 0) {
    parts.push(`**A4-protected — human edit required** (CI, tests, policy and verifier paths are never auto-patched)\n\n${table(['Rule', 'Location', 'Reason'], protectedRows)}`);
  }
  return parts.join('\n\n');
}

export function buildSummary(env) {
  const sections = [skillSection(env), codeSection(env), mcpSection(env)];
  const count = sections.reduce((n, s) => n + s.count, 0);
  const verdict = env.ARX_VERDICT || 'unknown';
  const icon = verdict === 'PASS' ? '✅' : '❌';
  const blocks = [
    MARKER,
    `## ${icon} ARX verify — ${verdict} (exit ${env.ARX_EXIT_CODE ?? '?'})`,
    `Mode: \`${cell(env.ARX_MODE || 'skill')}\` · ${count} finding(s)`,
    ...sections.map((s) => s.text).filter(Boolean),
    fixSection(env),
    '<sub>Deterministic, self-hosted ARX gate. Control citations are mappings for reviewer evidence, not a compliance attestation.</sub>',
  ].filter(Boolean);
  return { markdown: `${blocks.join('\n\n')}\n`, count };
}

if (process.env.ARX_SUMMARY_OUT) {
  const { markdown, count } = buildSummary(process.env);
  if (process.env.ARX_SUMMARY_OUT) writeFileSync(process.env.ARX_SUMMARY_OUT, markdown);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `findings-count=${count}\n`);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown);
}
