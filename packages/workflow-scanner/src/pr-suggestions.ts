/**
 * Lane 2 — Tier-0 inline GitHub PR suggestions. Runs the deterministic Tier-0 codemods in memory
 * (the repository is only read, never written) and turns each changed region into a minimal
 * GitHub "suggested change" review comment plus a markdown summary of the one-click fixes.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { normalizeLf } from '@arx-sec/verifier-kernel';
import { applyTier0WorkflowCodemods, type Tier0CodemodFix } from './codemods.js';
import { WF_RULE_IDS } from './rules.js';
import type { WorkflowFinding } from './scanner.js';

/** One entry of the `comments` array of GitHub's "create a review" API (or a single review comment). */
export interface InlinePrSuggestion {
  path: string;
  /** First line of a multi-line range; omitted for single-line suggestions (GitHub rejects start_line === line). */
  start_line?: number;
  start_side?: 'RIGHT';
  line: number;
  side: 'RIGHT';
  body: string;
}

export interface InlinePrSuggestionFix {
  ruleId: string;
  path: string;
  startLine: number;
  description: string;
  findingId?: string;
  severity?: string;
  controlIds: string[];
}

export interface InlinePrUnfixable {
  findingId: string;
  ruleId: string;
  path: string;
  startLine: number;
  reason: string;
}

export interface InlinePrSuggestionReport {
  suggestions: InlinePrSuggestion[];
  /** Human-readable PR summary table of the one-click fixes. */
  markdown: string;
  appliedFixes: InlinePrSuggestionFix[];
  /** Findings with no mechanical Tier-0 fix (need agent or human remediation). */
  unfixable: InlinePrUnfixable[];
}

const MECHANICAL: ReadonlySet<string> = new Set([
  WF_RULE_IDS.HARDCODED_SECRET,
  WF_RULE_IDS.UNSAFE_MCP_TRANSPORT,
  WF_RULE_IDS.UNBOUNDED_AGENT_LOOP,
  WF_RULE_IDS.MUTABLE_SUPPLY_CHAIN,
]);

const MAX_EDIT_DISTANCE = 500;

// ---------------------------------------------------------------------------------------------
// Line diff (Myers O((N+M)D), bounded D) -> hunks
// ---------------------------------------------------------------------------------------------
type Op = 'eq' | 'del' | 'ins';

function myers(a: readonly string[], b: readonly string[], maxD: number): Op[] | null {
  const n = a.length;
  const m = b.length;
  const max = Math.min(n + m, maxD);
  const off = max + 1;
  const v = new Int32Array(2 * max + 3);
  const trace: Int32Array[] = [];
  for (let d = 0; d <= max; d++) {
    trace.push(v.slice());
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[k - 1 + off]! < v[k + 1 + off]!) ? v[k + 1 + off]! : v[k - 1 + off]! + 1;
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) { x++; y++; }
      v[k + off] = x;
      if (x >= n && y >= m) {
        const ops: Op[] = [];
        let cx = n;
        let cy = m;
        for (let dd = d; dd >= 0; dd--) {
          const tv = trace[dd]!;
          const ck = cx - cy;
          const prevK = ck === -dd || (ck !== dd && tv[ck - 1 + off]! < tv[ck + 1 + off]!) ? ck + 1 : ck - 1;
          const prevX = tv[prevK + off]!;
          const prevY = prevX - prevK;
          while (cx > prevX && cy > prevY) { ops.push('eq'); cx--; cy--; }
          if (dd > 0) {
            if (cx === prevX) { ops.push('ins'); cy--; } else { ops.push('del'); cx--; }
          }
          cx = prevX;
          cy = prevY;
        }
        return ops.reverse();
      }
    }
  }
  return null;
}

interface Hunk {
  /** 0-based, end-exclusive range in the BEFORE (PR head) file. */
  aStart: number;
  aEnd: number;
  bStart: number;
  bEnd: number;
}

function diffHunks(a: readonly string[], b: readonly string[]): Hunk[] | null {
  let pre = 0;
  while (pre < a.length && pre < b.length && a[pre] === b[pre]) pre++;
  let suf = 0;
  while (suf < a.length - pre && suf < b.length - pre && a[a.length - 1 - suf] === b[b.length - 1 - suf]) suf++;
  const ops = myers(a.slice(pre, a.length - suf), b.slice(pre, b.length - suf), MAX_EDIT_DISTANCE);
  if (!ops) return null;
  const hunks: Hunk[] = [];
  let ai = pre;
  let bi = pre;
  let i = 0;
  while (i < ops.length) {
    if (ops[i] === 'eq') { ai++; bi++; i++; continue; }
    const h: Hunk = { aStart: ai, aEnd: ai, bStart: bi, bEnd: bi };
    while (i < ops.length && ops[i] !== 'eq') {
      if (ops[i] === 'del') ai++;
      else bi++;
      i++;
    }
    h.aEnd = ai;
    h.bEnd = bi;
    hunks.push(h);
  }
  // A suggestion must replace at least one existing line: anchor pure insertions to a neighbour.
  for (const h of hunks) {
    if (h.aStart !== h.aEnd) continue;
    if (h.aStart > 0) { h.aStart--; h.bStart--; } else { h.aEnd++; h.bEnd++; }
  }
  const merged: Hunk[] = [];
  for (const h of hunks) {
    const last = merged[merged.length - 1];
    if (last && h.aStart <= last.aEnd) {
      last.aEnd = Math.max(last.aEnd, h.aEnd);
      last.bEnd = Math.max(last.bEnd, h.bEnd);
    } else merged.push({ ...h });
  }
  return merged;
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------
function fenceFor(text: string): string {
  let longest = 0;
  for (const m of text.matchAll(/`+/g)) longest = Math.max(longest, m[0].length);
  return '`'.repeat(Math.max(3, longest + 1));
}

function cell(s: string): string {
  return s.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function confined(rel: string): boolean {
  const p = rel.replace(/\\/g, '/');
  return p.length > 0 && !path.isAbsolute(p) && !/^[A-Za-z]:/.test(p) && !p.split('/').includes('..');
}

const findingKey = (ruleId: string, p: string, line: number) => `${ruleId}|${p}|${line}`;

/**
 * Computes GitHub review-comment suggestions for every mechanically fixable `WF-*` finding.
 * Files are read from `repoRoot` and transformed in memory only.
 */
export function generateInlinePrSuggestions(repoRoot: string, findings: readonly WorkflowFinding[]): InlinePrSuggestionReport {
  const root = path.resolve(repoRoot);
  const unfixable: InlinePrUnfixable[] = [];
  const candidates: WorkflowFinding[] = [];
  for (const f of findings) {
    const rel = f.path.replace(/\\/g, '/');
    if (!MECHANICAL.has(f.ruleId)) {
      unfixable.push({ findingId: f.findingId, ruleId: f.ruleId, path: rel, startLine: f.startLine, reason: 'no deterministic Tier-0 codemod for this rule' });
    } else if (!confined(rel)) {
      unfixable.push({ findingId: f.findingId, ruleId: f.ruleId, path: rel, startLine: f.startLine, reason: 'path escapes the repository root' });
    } else {
      candidates.push({ ...f, path: rel });
    }
  }

  const beforeFiles: Record<string, string> = {};
  for (const f of candidates) {
    if (f.path in beforeFiles) continue;
    const abs = path.join(root, f.path);
    if (existsSync(abs) && statSync(abs).isFile()) beforeFiles[f.path] = normalizeLf(readFileSync(abs, 'utf8'));
  }

  const res = applyTier0WorkflowCodemods(beforeFiles, candidates.filter((f) => f.path in beforeFiles));
  const byKey = new Map(candidates.map((f) => [findingKey(f.ruleId, f.path, f.startLine), f]));
  const appliedKeys = new Set(res.appliedFixes.map((x) => findingKey(x.ruleId, x.filePath, x.startLine)));
  for (const f of candidates) {
    if (!appliedKeys.has(findingKey(f.ruleId, f.path, f.startLine))) {
      unfixable.push({
        findingId: f.findingId,
        ruleId: f.ruleId,
        path: f.path,
        startLine: f.startLine,
        reason: f.path in beforeFiles ? 'Tier-0 codemod declined (no provably safe line-local rewrite)' : 'file not readable',
      });
    }
  }

  const toFix = (x: Tier0CodemodFix): InlinePrSuggestionFix => {
    const f = byKey.get(findingKey(x.ruleId, x.filePath, x.startLine));
    return {
      ruleId: x.ruleId,
      path: x.filePath,
      startLine: x.startLine,
      description: x.description,
      ...(f ? { findingId: f.findingId, severity: f.severity } : {}),
      controlIds: f ? [...f.controlIds] : [],
    };
  };
  const appliedFixes = res.appliedFixes.map(toFix);

  const suggestions: InlinePrSuggestion[] = [];
  for (const file of res.changedFiles) {
    const a = beforeFiles[file]!.split('\n');
    const b = res.afterFiles[file]!.split('\n');
    const fileFixes = appliedFixes.filter((x) => x.path === file);
    const hunks = diffHunks(a, b);
    if (!hunks) {
      for (const x of fileFixes) {
        unfixable.push({ findingId: x.findingId ?? '', ruleId: x.ruleId, path: file, startLine: x.startLine, reason: 'edit too large for an inline suggestion' });
      }
      continue;
    }
    for (const h of hunks) {
      const startLine = h.aStart + 1;
      const endLine = h.aEnd;
      let covered = fileFixes.filter((x) => x.startLine >= startLine && x.startLine <= endLine);
      if (covered.length === 0 && fileFixes.length > 0) {
        // Supporting edit away from the finding line (e.g. an inserted `import os`): attribute to the nearest fix.
        const nearest = [...fileFixes].sort((p, q) => Math.abs(p.startLine - startLine) - Math.abs(q.startLine - startLine))[0]!;
        covered = [nearest];
      }
      const replacement = b.slice(h.bStart, h.bEnd).join('\n');
      const fence = fenceFor(replacement);
      const ruleIds = [...new Set(covered.map((x) => x.ruleId))];
      const controls = [...new Set(covered.flatMap((x) => x.controlIds))];
      const body = [
        `**ARX Tier-0 fix** — ${ruleIds.map((r) => `\`${r}\``).join(', ')}`,
        '',
        ...covered.map((x) => `- ${x.severity ? `[${x.severity}] ` : ''}line ${x.startLine}: ${x.description}`),
        ...(controls.length > 0 ? ['', `Controls: ${controls.join(', ')}`] : []),
        '',
        `${fence}suggestion`,
        ...(replacement.length > 0 || h.bEnd > h.bStart ? [replacement] : []),
        fence,
      ].join('\n');
      suggestions.push({
        path: file,
        ...(startLine < endLine ? { start_line: startLine, start_side: 'RIGHT' as const } : {}),
        line: endLine,
        side: 'RIGHT',
        body,
      });
    }
  }

  return { suggestions, markdown: renderSuggestionMarkdown(appliedFixes, suggestions.length, unfixable), appliedFixes, unfixable };
}

function renderSuggestionMarkdown(fixes: readonly InlinePrSuggestionFix[], suggestionCount: number, unfixable: readonly InlinePrUnfixable[]): string {
  const lines: string[] = [`### ARX Tier-0 one-click fixes (${fixes.length} fix(es), ${suggestionCount} inline suggestion(s))`, ''];
  if (fixes.length === 0) {
    lines.push('No mechanically fixable `WF-*` findings.');
  } else {
    lines.push('| # | Rule | Severity | Location | Fix | Controls |', '|---|---|---|---|---|---|');
    fixes.forEach((x, i) => {
      lines.push(`| ${i + 1} | \`${x.ruleId}\` | ${x.severity ?? '-'} | \`${cell(x.path)}:${x.startLine}\` | ${cell(x.description)} | ${cell(x.controlIds.join(', ') || '-')} |`);
    });
    lines.push('', 'Apply each inline suggestion with **Commit suggestion**, then re-run `arx scan --code`.');
  }
  if (unfixable.length > 0) lines.push('', `_${unfixable.length} finding(s) need agent or human remediation (no deterministic Tier-0 fix)._`);
  return `${lines.join('\n')}\n`;
}
