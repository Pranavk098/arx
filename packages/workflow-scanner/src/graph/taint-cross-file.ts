/**
 * Deterministic multi-hop cross-file taint over a `WorkflowGraphIR`.
 *
 * Walks simple call paths (cycle-safe, at most `MAX_DEPTH` call edges) from every
 * entrypoint and reports shell-RCE / unguarded SSRF sinks that live in a different file than
 * the entrypoint. Same-file sinks are left to the single-file `WF-RCE-SHELL` /
 * `WF-SSRF-UNVALIDATED` rules, so nothing is reported twice.
 */
import { normalizeLf } from '@arx-sec/verifier-kernel';
import { lineStartOffsets, normalizeGraphPath } from './builder.js';
import type { CrossFileTaintMatch, WorkflowGraphIR, WorkflowGraphNode, WorkflowSinkKind } from './types.js';

export const MAX_DEPTH = 4;

const RCE_CONTROLS = ['OWASP-ASI02', 'OWASP-ASI05', 'NIST-SP-800-218A-PW.4', 'EU-AI-ACT-ART-15', 'PCI-DSS-4.0.1-6.3'] as const;
const SSRF_CONTROLS = ['SOC2-CC6.1', 'EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32'] as const;

const ENTRY_KINDS: ReadonlySet<WorkflowGraphNode['kind']> = new Set(['tool-handler', 'mcp-server', 'agent']);
const TRACKED: ReadonlySet<WorkflowSinkKind> = new Set(['shell-rce', 'http-ssrf']);

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** True when the function's parameter list (after `self`/`cls`) is non-empty. */
function acceptsParams(node: WorkflowGraphNode, text: string | undefined): boolean {
  if (text === undefined) return false;
  const lines = text.split('\n').slice(node.startLine - 1, node.endLine).join('\n');
  const name = escapeRe(node.symbolName);
  const sig = new RegExp(
    `(?:\\bfunction\\s*\\*?\\s*${name}|\\bdef\\s+${name}|\\b${name}\\s*(?::[^=\\n]+)?=\\s*(?:async\\s+)?(?:function\\b[^(]*)?)\\s*(?:<[^>(]*>)?\\s*\\(([^)]*)\\)`,
  ).exec(lines);
  if (sig) return (sig[1] ?? '').replace(/\b(?:self|cls)\b\s*,?/g, '').trim() !== '';
  // `const name = arg => ...`
  return new RegExp(`\\b${name}\\s*=\\s*(?:async\\s+)?[A-Za-z_$][\\w$]*\\s*=>`).test(lines);
}

interface Candidate {
  path: string[];
  sink: WorkflowGraphNode['sinks'][number];
  sinkNode: WorkflowGraphNode;
}

export function traceCrossFileTaint(
  graph: WorkflowGraphIR,
  files: Readonly<Record<string, string>>,
): CrossFileTaintMatch[] {
  const texts = new Map<string, string>();
  for (const [p, t] of Object.entries(files)) texts.set(normalizeGraphPath(p), normalizeLf(t));

  const byId = new Map(graph.nodes.map((n) => [n.id, n] as const));
  const out = new Map<string, Map<string, number>>(); // from -> (to -> min call line)
  for (const e of graph.calls) {
    if (!byId.has(e.fromNodeId) || !byId.has(e.toNodeId)) continue;
    const m = out.get(e.fromNodeId) ?? new Map<string, number>();
    m.set(e.toNodeId, Math.min(m.get(e.toNodeId) ?? Number.POSITIVE_INFINITY, e.line));
    out.set(e.fromNodeId, m);
  }

  const entries = graph.nodes.filter(
    (n) => ENTRY_KINDS.has(n.kind) || (n.exported && acceptsParams(n, texts.get(n.filePath))),
  );

  // Best path per (entry, sink): RCE = shortest; SSRF = shortest path with no ssrf-guard on it.
  const best = new Map<string, Candidate>();
  const better = (a: Candidate, b: Candidate | undefined): boolean =>
    !b || a.path.length < b.path.length || (a.path.length === b.path.length && a.path.join('\0') < b.path.join('\0'));

  for (const entry of entries) {
    const path = [entry.id];
    const onPath = new Set(path);
    const visit = (id: string): void => {
      const node = byId.get(id) as WorkflowGraphNode;
      if (path.length > 1 && node.filePath !== entry.filePath) {
        for (const sink of node.sinks) {
          if (!TRACKED.has(sink.kind)) continue;
          if (sink.kind === 'http-ssrf' && path.some((p) => byId.get(p)?.guards.includes('ssrf-guard'))) continue;
          const key = `${entry.id}|${node.id}|${sink.kind}|${sink.line}`;
          const cand: Candidate = { path: [...path], sink, sinkNode: node };
          if (better(cand, best.get(key))) best.set(key, cand);
        }
      }
      if (path.length > MAX_DEPTH) return; // path.length - 1 edges used
      for (const next of [...(out.get(id)?.keys() ?? [])].sort()) {
        if (onPath.has(next)) continue; // cycle-safe: simple paths only
        path.push(next);
        onPath.add(next);
        visit(next);
        path.pop();
        onPath.delete(next);
      }
    };
    visit(entry.id);
  }

  const matches: CrossFileTaintMatch[] = [];
  for (const { path, sink, sinkNode } of best.values()) {
    const entry = byId.get(path[0] as string) as WorkflowGraphNode;
    const next = byId.get(path[1] as string) as WorkflowGraphNode;
    const entryLine = out.get(entry.id)?.get(next.id) ?? entry.startLine;
    const rce = sink.kind === 'shell-rce';
    matches.push({
      ruleId: rce ? 'WF-CROSS-FILE-TAINT-RCE' : 'WF-CROSS-FILE-TAINT-SSRF',
      severity: rce ? 'critical' : 'high',
      entryFile: entry.filePath,
      entryLine,
      entryByteOffset: callSiteOffset(entry, next, entryLine, texts.get(entry.filePath) ?? ''),
      sinkFile: sinkNode.filePath,
      sinkLine: sink.line,
      callChain: path,
      evidence: `cross-file taint to ${sink.kind}: ${path.join(' -> ')}`,
      controlIds: rce ? RCE_CONTROLS : SSRF_CONTROLS,
    });
  }

  // A chain that is a strict suffix of another reported chain to the same sink adds nothing.
  const sinkKey = (m: CrossFileTaintMatch): string => `${m.ruleId}|${m.sinkFile}|${m.sinkLine}`;
  const kept = matches.filter(
    (m) =>
      !matches.some(
        (o) =>
          o !== m &&
          sinkKey(o) === sinkKey(m) &&
          o.callChain.length > m.callChain.length &&
          o.callChain.slice(o.callChain.length - m.callChain.length).join('\0') === m.callChain.join('\0'),
      ),
  );

  return kept.sort(
    (a, b) =>
      cmp(a.entryFile, b.entryFile) ||
      a.entryLine - b.entryLine ||
      a.entryByteOffset - b.entryByteOffset ||
      cmp(a.sinkFile, b.sinkFile) ||
      a.sinkLine - b.sinkLine ||
      cmp(a.ruleId, b.ruleId) ||
      cmp(a.callChain.join('\0'), b.callChain.join('\0')),
  );
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** UTF-16 offset (LF-normalized text) of the callee name at the entry's first-hop call site. */
function callSiteOffset(entry: WorkflowGraphNode, next: WorkflowGraphNode, line: number, text: string): number {
  const starts = lineStartOffsets(text);
  const lineStart = starts[line - 1] ?? 0;
  const lineText = text.slice(lineStart, starts[line] ?? text.length);
  const onLine = entry.callees.filter((c) => c.line === line);
  const pick =
    onLine.find((c) => c.importedFrom === next.filePath) ??
    onLine.find((c) => c.name.split('.').pop() === next.symbolName) ??
    onLine.find((c) => c.importedFrom === undefined && next.filePath === entry.filePath) ??
    onLine[0];
  const col = pick ? new RegExp(`(?<![\\w$.])${escapeRe(pick.name)}(?![\\w$])`).exec(lineText)?.index : undefined;
  return lineStart + (col ?? lineText.length - lineText.trimStart().length);
}
