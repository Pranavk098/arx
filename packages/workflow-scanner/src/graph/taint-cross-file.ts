/**
 * Deterministic multi-hop cross-file taint over a `WorkflowGraphIR`.
 *
 * Walks simple call paths (cycle-safe, at most `MAX_DEPTH` call edges) from every
 * entrypoint and reports shell-RCE / unguarded SSRF sinks that live in a different file than
 * the entrypoint. Same-file sinks are left to the single-file `WF-RCE-SHELL` /
 * `WF-SSRF-UNVALIDATED` rules, so nothing is reported twice.
 *
 * v2: propagation is inter-procedural and argument-level. Every entry parameter starts
 * tainted; at each call site only the callee parameters whose argument actually carries a
 * tainted caller parameter (per the builder's def-use summaries) stay tainted, and a sink fires
 * only when a tainted parameter reaches its arguments. SSRF and RCE taint are tracked
 * separately, so an SSRF sanitizer / dominating host guard on the *same* value clears only SSRF.
 * Nodes or edges without an AST summary (e.g. tools passed by reference) fall back to the v1
 * conservative rule: everything flows, and an `ssrf-guard` on the node blocks SSRF.
 */
import { normalizeLf } from '@arx-sec/verifier-kernel';
import { buildWorkflowGraph, lineStartOffsets, normalizeGraphPath, type NodeTaintSummary, taintSummariesOf } from './builder.js';
import { ALL_PARAMS, EMPTY_FLOW, type FlowMask, FULL_FLOW, paramBit } from './ts-ast.js';
import type { CrossFileTaintMatch, WorkflowGraphIR, WorkflowGraphNode, WorkflowSinkKind } from './types.js';

export const MAX_DEPTH = 4;

const RCE_CONTROLS = ['OWASP-ASI02', 'OWASP-ASI05', 'NIST-SP-800-218A-PW.4', 'EU-AI-ACT-ART-15', 'PCI-DSS-4.0.1-6.3'] as const;
const SSRF_CONTROLS = ['SOC2-CC6.1', 'EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32'] as const;

const ENTRY_KINDS: ReadonlySet<WorkflowGraphNode['kind']> = new Set(['tool-handler', 'mcp-server', 'agent', 'workflow']);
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
    `(?:\\bfunction\\s*\\*?\\s*${name}|\\bdef\\s+${name}|\\bfunc\\s+(?:\\([^)]*\\)\\s*)?${name.split('\\.').pop() ?? name}|\\b${name}\\s*(?::[^=\\n]+)?=\\s*(?:async\\s+)?(?:function\\b[^(]*)?)\\s*(?:[<\\[][^>(\\]]*[>\\]])?\\s*\\(([^)]*)\\)`,
  ).exec(lines);
  if (sig) return (sig[1] ?? '').replace(/\b(?:self|cls)\b\s*,?/g, '').trim() !== '';
  // `const name = arg => ...`
  return new RegExp(`\\b${name}\\s*=\\s*(?:async\\s+)?[A-Za-z_$][\\w$]*\\s*=>`).test(lines);
}

interface Candidate {
  path: string[];
  sink: WorkflowGraphNode['sinks'][number];
  sinkNode: WorkflowGraphNode;
  /** First-hop call site (entry -> path[1]) that carried the taint. */
  entryLine: number;
  entryOffset: number | null;
}

/** Callee parameter mask fed by one call site, given the caller's tainted-parameter mask. */
function mapArgs(args: NodeTaintSummary['callSites'][number]['args'], mask: FlowMask, callee: NodeTaintSummary | undefined): FlowMask {
  let rce = 0;
  let ssrf = 0;
  args.forEach((a, j) => {
    const r = a.flow.rce & mask.rce;
    const s = a.flow.ssrf & mask.ssrf;
    if (!r && !s) return;
    let bits: number;
    if (!callee || a.star) bits = ALL_PARAMS;
    else if (a.name !== undefined) {
      const k = callee.params.indexOf(a.name);
      bits = k >= 0 ? paramBit(k) : ALL_PARAMS; // unknown keyword -> `**kwargs`
    } else if (callee.restIndex !== undefined && j >= callee.restIndex) bits = paramBit(callee.restIndex);
    else if (j < callee.params.length) bits = paramBit(j);
    else return; // surplus positional argument: never bound
    if (r) rce |= bits;
    if (s) ssrf |= bits;
  });
  return rce || ssrf ? { rce, ssrf } : EMPTY_FLOW;
}

export function traceCrossFileTaint(
  graph: WorkflowGraphIR,
  files: Readonly<Record<string, string>>,
): CrossFileTaintMatch[] {
  const texts = new Map<string, string>();
  for (const [p, t] of Object.entries(files)) texts.set(normalizeGraphPath(p), normalizeLf(t));

  const byId = new Map(graph.nodes.map((n) => [n.id, n] as const));
  const out = new Map<string, Map<string, number>>(); // from -> (to -> min call line)
  const lines = new Map<string, Map<number, true>>(); // `${from}>${to}` -> call lines
  for (const e of graph.calls) {
    if (!byId.has(e.fromNodeId) || !byId.has(e.toNodeId)) continue;
    const m = out.get(e.fromNodeId) ?? new Map<string, number>();
    m.set(e.toNodeId, Math.min(m.get(e.toNodeId) ?? Number.POSITIVE_INFINITY, e.line));
    out.set(e.fromNodeId, m);
    const k = `${e.fromNodeId}>${e.toNodeId}`;
    const l = lines.get(k) ?? new Map<number, true>();
    l.set(e.line, true);
    lines.set(k, l);
  }

  const summaries: ReadonlyMap<string, NodeTaintSummary> =
    taintSummariesOf(graph) ?? taintSummariesOf(buildWorkflowGraph(files)) ?? new Map<string, NodeTaintSummary>();

  const entries = graph.nodes.filter((n) => {
    if (ENTRY_KINDS.has(n.kind)) return true;
    if (!n.exported) return false;
    const sum = summaries.get(n.id);
    return sum ? sum.params.length > 0 : acceptsParams(n, texts.get(n.filePath));
  });

  /** Callee taint through every `from -> to` call site, and the first site that carried it. */
  const flowAlong = (fromId: string, toId: string, mask: FlowMask): { flow: FlowMask; line: number; offset: number | null } => {
    const from = byId.get(fromId) as WorkflowGraphNode;
    const sum = summaries.get(fromId);
    const callee = summaries.get(toId);
    let flow = EMPTY_FLOW;
    let line = Number.POSITIVE_INFINITY;
    let offset: number | null = null;
    for (const [edgeLine] of [...(lines.get(`${fromId}>${toId}`) ?? [])].sort((x, y) => x[0] - y[0])) {
      const sites = sum?.callSites.filter((c) => c.to === toId && c.line === edgeLine) ?? [];
      let f = EMPTY_FLOW;
      let siteOffset: number | null = null;
      if (sites.length === 0) {
        // No def-use for this edge (a reference such as `tools: [fn]`, or an unsummarized node):
        // conservative v1 rule — everything flows unless an un-summarized node carries an ssrf-guard.
        const ssrfBlocked = !sum && from.guards.includes('ssrf-guard');
        f = { rce: mask.rce ? ALL_PARAMS : 0, ssrf: mask.ssrf && !ssrfBlocked ? ALL_PARAMS : 0 };
      } else {
        for (const site of sites) {
          const m = mapArgs(site.args, mask, callee);
          if ((m.rce || m.ssrf) && siteOffset === null) siteOffset = site.offset;
          f = { rce: f.rce | m.rce, ssrf: f.ssrf | m.ssrf };
        }
      }
      if (!f.rce && !f.ssrf) continue;
      flow = { rce: flow.rce | f.rce, ssrf: flow.ssrf | f.ssrf };
      if (edgeLine < line) {
        line = edgeLine;
        offset = siteOffset;
      }
    }
    return { flow, line, offset };
  };

  // Best path per (entry, sink): shortest tainted path, ties broken lexicographically.
  const best = new Map<string, Candidate>();
  const better = (a: Candidate, b: Candidate | undefined): boolean =>
    !b || a.path.length < b.path.length || (a.path.length === b.path.length && a.path.join('\0') < b.path.join('\0'));

  for (const entry of entries) {
    const path = [entry.id];
    const onPath = new Set(path);
    let firstHop: { line: number; offset: number | null } = { line: entry.startLine, offset: null };
    const visit = (id: string, mask: FlowMask): void => {
      const node = byId.get(id) as WorkflowGraphNode;
      if (path.length > 1 && node.filePath !== entry.filePath) {
        const sum = summaries.get(id);
        for (const sink of node.sinks) {
          if (!TRACKED.has(sink.kind)) continue;
          let hit: number;
          if (sum) {
            const f = sum.sinkFlows.get(`${sink.kind}:${sink.line}`) ?? FULL_FLOW;
            hit = sink.kind === 'shell-rce' ? f.rce & mask.rce : f.ssrf & mask.ssrf;
          } else {
            hit = sink.kind === 'shell-rce' ? mask.rce : node.guards.includes('ssrf-guard') ? 0 : mask.ssrf;
          }
          if (!hit) continue;
          const key = `${entry.id}|${node.id}|${sink.kind}|${sink.line}`;
          const cand: Candidate = { path: [...path], sink, sinkNode: node, entryLine: firstHop.line, entryOffset: firstHop.offset };
          if (better(cand, best.get(key))) best.set(key, cand);
        }
      }
      if (path.length > MAX_DEPTH) return; // path.length - 1 edges used
      for (const next of [...(out.get(id)?.keys() ?? [])].sort()) {
        if (onPath.has(next)) continue; // cycle-safe: simple paths only
        const step = flowAlong(id, next, mask);
        if (!step.flow.rce && !step.flow.ssrf) continue; // no tainted argument reaches `next`
        const savedHop = firstHop;
        if (path.length === 1) firstHop = { line: step.line, offset: step.offset };
        path.push(next);
        onPath.add(next);
        visit(next, step.flow);
        path.pop();
        onPath.delete(next);
        firstHop = savedHop;
      }
    };
    visit(entry.id, FULL_FLOW);
  }

  const matches: CrossFileTaintMatch[] = [];
  for (const { path, sink, sinkNode, entryLine, entryOffset } of best.values()) {
    const entry = byId.get(path[0] as string) as WorkflowGraphNode;
    const next = byId.get(path[1] as string) as WorkflowGraphNode;
    const rce = sink.kind === 'shell-rce';
    matches.push({
      ruleId: rce ? 'WF-CROSS-FILE-TAINT-RCE' : 'WF-CROSS-FILE-TAINT-SSRF',
      severity: rce ? 'critical' : 'high',
      entryFile: entry.filePath,
      entryLine,
      entryByteOffset: entryOffset ?? callSiteOffset(entry, next, entryLine, texts.get(entry.filePath) ?? ''),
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
  const nextLeaf = next.symbolName.split('.').pop() ?? next.symbolName;
  const pick =
    onLine.find((c) => c.importedFrom === next.filePath) ??
    onLine.find((c) => c.name.split('.').pop() === next.symbolName || c.name.split('.').pop() === nextLeaf) ??
    onLine.find((c) => c.importedFrom === undefined && next.filePath === entry.filePath) ??
    onLine[0];
  const col = pick ? new RegExp(`(?<![\\w$.])${escapeRe(pick.name)}(?![\\w$])`).exec(lineText)?.index : undefined;
  return lineStart + (col ?? lineText.length - lineText.trimStart().length);
}
