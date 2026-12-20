/**
 * Static-vs-runtime workflow graph diff: compares observed MCP runtime traffic
 * (`ObservedInvocation[]`) against a static `WorkflowGraphIR` (`graphVersion: '1'`)
 * without taking a package dependency on `@arx-sec/workflow-scanner`.
 *
 * Flags:
 *   - `shadow-tool` (critical): runtime tool never declared in the static graph
 *   - `undeclared-egress-host` (high): runtime egress host absent from static sinks / declared hosts
 *   - `unobserved-dead-tool` (low): static `tool-handler` / `mcp-server` never observed at runtime
 */
import type { ObservedInvocation, ObservedTrafficCollector } from './observe.js';

export interface StaticWorkflowSinkLike {
  kind: string;
  line?: number;
  evidence?: string;
}

export interface StaticWorkflowNodeLike {
  id: string;
  filePath?: string;
  symbolName: string;
  kind: string;
  sinks?: readonly StaticWorkflowSinkLike[];
  guards?: readonly string[];
  callees?: readonly { name: string; line?: number; importedFrom?: string }[];
  [key: string]: unknown;
}

/** Structural contract matching `@arx-sec/workflow-scanner`'s `WorkflowGraphIR` (`graphVersion: '1'`). */
export interface StaticWorkflowGraphLike {
  graphVersion: '1';
  fileCount?: number;
  nodes: readonly StaticWorkflowNodeLike[];
  imports?: readonly unknown[];
  calls?: readonly unknown[];
  declaredHosts?: readonly string[];
}

export interface ObservedTrafficSummary {
  totalInvocations: number;
  observedTools: string[];
  observedHosts: string[];
  toolCounts: Record<string, number>;
  hostCounts: Record<string, number>;
}

export type GraphDiffKind = 'shadow-tool' | 'undeclared-egress-host' | 'unobserved-dead-tool';

export interface GraphDiffFinding {
  kind: GraphDiffKind;
  severity: 'critical' | 'high' | 'low';
  name: string;
  message: string;
}

export interface GraphDiffOptions {
  /**
   * Additional declared egress hosts permitted alongside hosts found in static graph sinks.
   * Hosts match exactly by default; `*.domain` entries opt in to subdomain-only wildcard matching.
   */
  declaredHosts?: Iterable<string>;
  /** Treat `unobserved-dead-tool` findings as exit code 2 (default false). */
  failOnDeadTools?: boolean;
}

export interface GraphDiffReport {
  ok: boolean;
  exitCode: 0 | 2;
  shadowTools: string[];
  undeclaredHosts: string[];
  deadTools: string[];
  findings: GraphDiffFinding[];
  summary: {
    totalInvocations: number;
    observedToolCount: number;
    observedHostCount: number;
    staticToolCount: number;
    declaredHostCount: number;
    shadowToolCount: number;
    undeclaredHostCount: number;
    deadToolCount: number;
  };
}

/** Node kinds that count as registered tool handlers for shadow-tool detection. */
export const STATIC_TOOL_NODE_KINDS: ReadonlySet<string> = new Set(['tool-handler', 'mcp-server']);
const DEAD_TOOL_NODE_KINDS = new Set(['tool-handler', 'mcp-server']);
const EVIDENCE_URL_RE = /https?:\/\/[^\s"'<>`)\]]+/gi;

/** Summarizes runtime observed invocations into unique sorted tools, hosts, and invocation counts. */
export function summarizeObservedTraffic(
  input: readonly ObservedInvocation[] | ObservedTrafficCollector,
): ObservedTrafficSummary {
  const entries = isCollector(input) ? input.entries() : input;
  const toolMap = new Map<string, number>();
  const hostMap = new Map<string, number>();

  for (const e of entries) {
    if (e.method === 'tools/call' && typeof e.toolName === 'string' && e.toolName !== '') {
      toolMap.set(e.toolName, (toolMap.get(e.toolName) ?? 0) + 1);
    }
    for (const rawHost of e.hosts ?? []) {
      const host = normalizeHost(rawHost);
      if (host !== '') {
        hostMap.set(host, (hostMap.get(host) ?? 0) + 1);
      }
    }
  }

  return {
    totalInvocations: entries.length,
    observedTools: [...toolMap.keys()].sort(),
    observedHosts: [...hostMap.keys()].sort(),
    toolCounts: mapToSafeRecord(toolMap),
    hostCounts: mapToSafeRecord(hostMap),
  };
}

/**
 * Compares observed runtime MCP traffic against a static `WorkflowGraphIR` and reports
 * shadow tools, undeclared egress hosts, and unobserved dead tools.
 */
export function diffObservedVsStaticGraph(
  observed: readonly ObservedInvocation[] | ObservedTrafficCollector | ObservedTrafficSummary,
  staticGraph: StaticWorkflowGraphLike,
  opts: GraphDiffOptions = {},
): GraphDiffReport {
  const rawSummary = isSummary(observed) ? observed : summarizeObservedTraffic(observed);
  const observedTools = [
    ...new Set(rawSummary.observedTools.filter((t): t is string => typeof t === 'string' && t !== '')),
  ].sort();
  const observedHosts = [
    ...new Set(
      rawSummary.observedHosts
        .map((h) => (typeof h === 'string' ? normalizeHost(h) : ''))
        .filter((h) => h !== ''),
    ),
  ].sort();

  const staticDeclaredToolIds = new Set<string>();
  const staticDeadCandidates = new Map<string, string[]>(); // canonical symbol -> match aliases
  const declaredHosts = new Set<string>();

  for (const h of staticGraph.declaredHosts ?? []) {
    const clean = normalizeDeclaredHost(h);
    if (clean !== '') declaredHosts.add(clean);
  }
  if (opts.declaredHosts !== undefined) {
    for (const h of opts.declaredHosts) {
      const clean = normalizeDeclaredHost(h);
      if (clean !== '') declaredHosts.add(clean);
    }
  }

  for (const node of staticGraph.nodes ?? []) {
    const aliases = nodeAliases(node);
    if (STATIC_TOOL_NODE_KINDS.has(node.kind)) {
      for (const a of aliases) staticDeclaredToolIds.add(a);
    }
    if (DEAD_TOOL_NODE_KINDS.has(node.kind) && node.symbolName !== '') {
      const existing = staticDeadCandidates.get(node.symbolName) ?? [];
      staticDeadCandidates.set(node.symbolName, [...new Set([...existing, ...aliases])]);
    }
    for (const sink of node.sinks ?? []) {
      if (typeof sink.evidence !== 'string') continue;
      for (const host of extractHostsFromEvidence(sink.evidence)) {
        declaredHosts.add(host);
      }
    }
  }

  const observedToolSet = new Set(observedTools);
  const shadowTools = observedTools.filter((t) => !staticDeclaredToolIds.has(t)).sort();
  const undeclaredHosts = observedHosts
    .filter((h) => !isHostDeclared(h, declaredHosts))
    .sort();
  const deadTools = [...staticDeadCandidates.entries()]
    .filter(([, aliases]) => !aliases.some((a) => observedToolSet.has(a)))
    .map(([symbolName]) => symbolName)
    .sort();

  const findings: GraphDiffFinding[] = [];
  for (const tool of shadowTools) {
    findings.push({
      kind: 'shadow-tool',
      severity: 'critical',
      name: tool,
      message: `runtime tool "${tool}" is not declared in the static workflow graph`,
    });
  }
  for (const host of undeclaredHosts) {
    findings.push({
      kind: 'undeclared-egress-host',
      severity: 'high',
      name: host,
      message: `runtime egress host "${host}" is not declared in static graph sinks or declaredHosts`,
    });
  }
  for (const tool of deadTools) {
    findings.push({
      kind: 'unobserved-dead-tool',
      severity: 'low',
      name: tool,
      message: `static tool "${tool}" was never observed in runtime traffic`,
    });
  }

  const hasFailure =
    shadowTools.length > 0 ||
    undeclaredHosts.length > 0 ||
    (opts.failOnDeadTools === true && deadTools.length > 0);
  const exitCode: 0 | 2 = hasFailure ? 2 : 0;

  return {
    ok: exitCode === 0,
    exitCode,
    shadowTools,
    undeclaredHosts,
    deadTools,
    findings,
    summary: {
      totalInvocations: rawSummary.totalInvocations,
      observedToolCount: observedTools.length,
      observedHostCount: observedHosts.length,
      staticToolCount: staticDeadCandidates.size,
      declaredHostCount: declaredHosts.size,
      shadowToolCount: shadowTools.length,
      undeclaredHostCount: undeclaredHosts.length,
      deadToolCount: deadTools.length,
    },
  };
}

function isCollector(v: unknown): v is ObservedTrafficCollector {
  return (
    !Array.isArray(v) &&
    v !== null &&
    typeof v === 'object' &&
    'entries' in v &&
    typeof (v as ObservedTrafficCollector).entries === 'function'
  );
}

function isSummary(v: unknown): v is ObservedTrafficSummary {
  return (
    v !== null &&
    typeof v === 'object' &&
    !Array.isArray(v) &&
    'observedTools' in v &&
    'observedHosts' in v &&
    Array.isArray((v as ObservedTrafficSummary).observedTools)
  );
}

function nodeAliases(node: StaticWorkflowNodeLike): string[] {
  const out = new Set<string>();
  if (typeof node.symbolName === 'string' && node.symbolName !== '') out.add(node.symbolName);
  if (typeof node.id === 'string' && node.id !== '') {
    out.add(node.id);
    const sep = node.id.lastIndexOf('::');
    if (sep >= 0 && sep + 2 < node.id.length) {
      out.add(node.id.slice(sep + 2));
    }
  }
  return [...out];
}

/** Normalizes an observed runtime host or evidence URL host; always a literal hostname (wildcards rejected). */
function normalizeHost(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === '' || trimmed.includes('*')) return '';
  if (trimmed.includes('://')) {
    try {
      return new URL(trimmed).hostname.toLowerCase().replace(/\.$/, '');
    } catch {
      return '';
    }
  }
  return trimmed.replace(/\.$/, '');
}

/**
 * Normalizes a declared host entry, preserving valid `*.<domain>` wildcard opt-ins.
 * Degenerate wildcards (`*`, `*.`, `*.com`, `*.*.acme.example`) are rejected (fail closed).
 */
function normalizeDeclaredHost(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.startsWith('*.')) {
    const suffix = normalizeHost(trimmed.slice(2));
    // Require at least two non-empty labels after `*.` (e.g. `acme.example`), no nested wildcards.
    if (suffix === '' || !suffix.includes('.') || suffix.split('.').some((label) => label === '')) return '';
    return `*.${suffix}`;
  }
  return normalizeHost(raw);
}

function extractHostsFromEvidence(evidence: string): string[] {
  const hosts = new Set<string>();
  for (const m of evidence.matchAll(EVIDENCE_URL_RE)) {
    try {
      const h = new URL(m[0]).hostname.toLowerCase().replace(/\.$/, '');
      if (h !== '' && !h.includes('*')) hosts.add(h);
    } catch {
      // ignore non-URL snippets
    }
  }
  return [...hosts];
}

function mapToSafeRecord(map: ReadonlyMap<string, number>): Record<string, number> {
  const out = Object.create(null) as Record<string, number>;
  for (const [k, v] of map) {
    Object.defineProperty(out, k, {
      value: v,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function isHostDeclared(host: string, declared: ReadonlySet<string>): boolean {
  if (declared.has(host)) return true;
  for (const d of declared) {
    // Explicit `*.domain` opt-in: subdomain-only, dot-boundary (never the bare domain or suffix smuggling).
    if (d.startsWith('*.') && host.endsWith(d.slice(1))) return true;
  }
  return false;
}
