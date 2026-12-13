/**
 * The Proposer's fixed grammar (Document 3 §4.2): exactly eight typed, non-destructive tools.
 *
 *   read_file_span          read-only, confined to repoRoot (no `..`, no symlink escape, no binary,
 *                           no `.env` / `.ssh` / credential material)
 *   list_files              read-only listing of repo-relative text files
 *   search_code             read-only regex search over the same confined listing as list_files
 *   get_symbol_outline      read-only function/class/const outline of one confined file
 *   get_callers             read-only cross-file caller/importer lookup over confined repo files
 *   query_control_registry  verified citations only — unknown ids return null, never invented
 *   propose_patch_op        writes ONLY into an in-memory scratchpad; repoRoot is never touched
 *   propose_hunk_edit       line-range edit composed onto the scratchpad (or original) text, in memory only
 *
 * There is no shell, no network, no filesystem write and no git primitive on this surface.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { decodeBlob, sha256Hex } from '@arx-sec/ir';
import {
  DeclaredScopeSchema,
  extractExportedSymbols,
  normalizeLf,
  normalizeRelPath,
  sanitizeUntrustedText,
  type ControlCitation,
  type ControlLookup,
  type DeclaredScope,
} from '@arx-sec/verifier-kernel';
import { buildWorkflowGraph, redactSecrets, type WorkflowGraphIR } from '@arx-sec/workflow-scanner';

/** The complete, closed set of tools any LLM Proposer is ever given. */
export const ALLOWED_PROPOSER_TOOLS = [
  'read_file_span',
  'list_files',
  'search_code',
  'get_symbol_outline',
  'get_callers',
  'query_control_registry',
  'propose_patch_op',
  'propose_hunk_edit',
] as const;
export type ProposerToolName = (typeof ALLOWED_PROPOSER_TOOLS)[number];

/** Raw execution / network / write / VCS primitives that must never reach a Proposer. */
export const FORBIDDEN_EXECUTION_PRIMITIVES = [
  'bash',
  'sh',
  'shell',
  'exec',
  'execute',
  'run_command',
  'run_shell',
  'spawn',
  'eval',
  'curl',
  'wget',
  'fetch',
  'http_request',
  'write_file',
  'delete_file',
  'git_push',
  'git_commit',
  'merge_pr',
] as const;

const FORBIDDEN_TOKEN_RE = /(?:^|_)(?:bash|sh|shell|exec|execute|spawn|eval|curl|wget|fetch|http|https|request|write|delete|rm|push|merge|commit|deploy|sudo)(?:_|$)/;

export class ToolSurfaceViolationError extends Error {
  constructor(readonly violations: string[]) {
    super(`Proposer tool surface violation: ${violations.join('; ')}`);
    this.name = 'ToolSurfaceViolationError';
  }
}

/**
 * Throws unless every name is one of the seven allowed read/propose tools and none is (or contains)
 * an execution, network, write or VCS primitive. Run on every Proposer tool manifest.
 */
export function assertNoExecutionPrimitives(toolNames: readonly string[]): void {
  const allowed = new Set<string>(ALLOWED_PROPOSER_TOOLS);
  const forbidden = new Set<string>(FORBIDDEN_EXECUTION_PRIMITIVES);
  const violations: string[] = [];
  for (const raw of toolNames) {
    const name = String(raw)
      .trim()
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toLowerCase()
      .replace(/[\s./:-]+/g, '_');
    if (forbidden.has(name) || FORBIDDEN_TOKEN_RE.test(name)) violations.push(`"${raw}" is an execution/network/write primitive`);
    else if (!allowed.has(name)) violations.push(`"${raw}" is not on the read/propose-only allowlist`);
  }
  if (violations.length > 0) throw new ToolSurfaceViolationError(violations);
}

export type ToolResult<T> = { ok: true; value: T } | { ok: false; error: string };

export interface FileSpan {
  path: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  /** sha256 of the full LF-normalized file (same digest `FindingProof.artifact.sha256` uses). */
  sha256: string;
  text: string;
}

export interface ScratchpadOp {
  filePath: string;
  replacementText: string;
  declaredScope: DeclaredScope;
  rationale: string;
}

export interface SearchCodeMatch {
  path: string;
  /** 1-based line number. */
  line: number;
  /** The matching line, truncated to 240 chars. */
  text: string;
}

export interface SymbolEntry {
  name: string;
  kind: 'function' | 'class' | 'const' | 'method';
  /** 1-based line number. */
  line: number;
  exported: boolean;
}

export interface SymbolOutline {
  path: string;
  totalLines: number;
  exports: string[];
  symbols: SymbolEntry[];
}

export interface CallerSite {
  callerFile: string;
  callerSymbol?: string;
  /** 1-based line number in callerFile. */
  line: number;
  kind: 'call' | 'import';
  /** Secret-redacted, invisible-stripped line snippet (<= 200 chars). */
  snippet: string;
}

export interface CallersResult {
  path: string;
  symbol: string;
  totalFound: number;
  truncated: boolean;
  callers: CallerSite[];
}

const CALLER_SYMBOL_RE = /^[A-Za-z_$#][\w$.-]{0,127}$/;
const CALLER_DEFAULT_RESULTS = 25;
const CALLER_MAX_RESULTS = 50;
const CALLER_SNIPPET_MAX_CHARS = 200;
const SNIPPET_BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const SNIPPET_JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const SNIPPET_PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;

const SEARCH_PATTERN_MAX_CHARS = 200;
const SEARCH_DEFAULT_MATCHES = 25;
const SEARCH_MAX_MATCHES = 50;
/** Only the first N chars of a line are ever handed to a model-supplied regex (bounds backtracking cost). */
const SEARCH_LINE_SCAN_CHARS = 1000;
const SEARCH_TEXT_MAX_CHARS = 240;

const JS_FILE_RE = /\.(?:js|mjs|cjs|ts|mts|cts|tsx|jsx)$/i;
const PY_FILE_RE = /\.py$/i;
const JS_FUNCTION_RE = /^\s*(export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/;
const JS_CLASS_RE = /^\s*(export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/;
const JS_CONST_RE = /^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)/;
const JS_METHOD_RE =
  /^\s+(?:(?:public|private|protected|static|async|override|readonly|get|set)\s+)*\*?\s*([A-Za-z_$#][\w$]*)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*(?::\s*[^{;=]+)?\{\s*$/;
const JS_NON_METHOD_WORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'with', 'else', 'do', 'try', 'new', 'await', 'typeof']);
const PY_DEF_RE = /^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/;
const PY_CLASS_RE = /^(\s*)class\s+([A-Za-z_]\w*)\b/;

/** Deterministic line scan of JS/TS or Python declarations (no parser, no execution). */
function scanSymbols(rel: string, text: string, exports: readonly string[]): SymbolEntry[] {
  const exported = new Set(exports);
  const out: SymbolEntry[] = [];
  const lines = text.split('\n');
  if (JS_FILE_RE.test(rel)) {
    lines.forEach((ln, i) => {
      let m: RegExpExecArray | null;
      if ((m = JS_FUNCTION_RE.exec(ln))) out.push({ name: m[2]!, kind: 'function', line: i + 1, exported: Boolean(m[1]) || exported.has(m[2]!) });
      else if ((m = JS_CLASS_RE.exec(ln))) out.push({ name: m[2]!, kind: 'class', line: i + 1, exported: Boolean(m[1]) || exported.has(m[2]!) });
      else if ((m = JS_CONST_RE.exec(ln))) out.push({ name: m[1]!, kind: 'const', line: i + 1, exported: true });
      else if ((m = JS_METHOD_RE.exec(ln)) && !JS_NON_METHOD_WORDS.has(m[1]!)) out.push({ name: m[1]!, kind: 'method', line: i + 1, exported: false });
    });
  } else if (PY_FILE_RE.test(rel)) {
    lines.forEach((ln, i) => {
      let m: RegExpExecArray | null;
      if ((m = PY_DEF_RE.exec(ln))) {
        const top = m[1]!.length === 0;
        out.push({ name: m[2]!, kind: top ? 'function' : 'method', line: i + 1, exported: top && exported.has(m[2]!) });
      } else if ((m = PY_CLASS_RE.exec(ln))) {
        const top = m[1]!.length === 0;
        out.push({ name: m[2]!, kind: 'class', line: i + 1, exported: top && exported.has(m[2]!) });
      }
    });
  }
  return out;
}

/** Directories never listed or read. */
const SKIPPED_DIRS = new Set(['.git', 'node_modules', 'dist', '.arx']);

/** Secret / credential material that is never readable or writable through the surface. */
const SENSITIVE_SEGMENT_RE =
  /^(?:\.env(?:\..*)?|\.ssh|\.aws|\.gnupg|\.gcloud|\.azure|\.kube|\.docker|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.pgpass|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|credentials(?:\.[a-z]+)?|secrets?(?:\.[a-z]+)?|.*\.(?:pem|key|p12|pfx|keystore|jks))$/i;

export interface ConfinedToolSurfaceOptions {
  repoRoot: string;
  controlLookup: ControlLookup;
  /** Optional prebuilt WorkflowGraphIR (fast path for get_callers; avoids re-parsing). */
  workflowGraph?: WorkflowGraphIR;
  /** Max lines one read_file_span may return (default 400). */
  maxSpanLines?: number;
  /** Max file size readable / listable (default 1 MiB). */
  maxFileBytes?: number;
  /** Max entries list_files returns (default 2000). */
  maxListEntries?: number;
}

function isInside(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/** Pure, syntax-only path confinement shared by every tool. Returns a normalized POSIX path. */
export function confineRelPath(raw: unknown): ToolResult<string> {
  if (typeof raw !== 'string' || raw.length === 0) return { ok: false, error: 'path must be a non-empty string' };
  if (raw.includes('\0')) return { ok: false, error: 'path contains NUL' };
  if (path.isAbsolute(raw) || path.posix.isAbsolute(raw) || /^[a-zA-Z]:/.test(raw) || raw.startsWith('\\\\')) {
    return { ok: false, error: `path "${raw}" must be repo-relative` };
  }
  const norm = normalizeRelPath(raw);
  const segments = norm.split('/');
  if (segments.some((s) => s === '..')) return { ok: false, error: `path "${raw}" contains ".." traversal` };
  const clean = segments.filter((s) => s !== '' && s !== '.');
  if (clean.length === 0) return { ok: false, error: `path "${raw}" is empty after normalization` };
  const skipped = clean.find((s) => SKIPPED_DIRS.has(s));
  if (skipped) return { ok: false, error: `path "${raw}" is inside excluded directory "${skipped}"` };
  const sensitive = clean.find((s) => SENSITIVE_SEGMENT_RE.test(s));
  if (sensitive) return { ok: false, error: `path "${raw}" targets sensitive credential material ("${sensitive}")` };
  return { ok: true, value: clean.join('/') };
}

export class ConfinedToolSurface {
  readonly toolNames: readonly ProposerToolName[] = ALLOWED_PROPOSER_TOOLS;
  private readonly root: string;
  private readonly realRoot: string;
  private readonly controlLookup: ControlLookup;
  private readonly maxSpanLines: number;
  private readonly maxFileBytes: number;
  private readonly maxListEntries: number;
  private workflowGraph: WorkflowGraphIR | undefined;
  private readonly scratchpad = new Map<string, string>();
  private readonly ops: ScratchpadOp[] = [];
  private calls = 0;

  constructor(opts: ConfinedToolSurfaceOptions) {
    assertNoExecutionPrimitives(this.toolNames);
    this.root = path.resolve(opts.repoRoot);
    this.realRoot = realpathSync(this.root);
    this.controlLookup = opts.controlLookup;
    this.workflowGraph = opts.workflowGraph;
    this.maxSpanLines = opts.maxSpanLines ?? 400;
    this.maxFileBytes = opts.maxFileBytes ?? 1024 * 1024;
    this.maxListEntries = opts.maxListEntries ?? 2000;
  }

  /** Number of tool invocations served (all eight tools). */
  get callCount(): number {
    return this.calls;
  }

  /** Resolves a confined path to an on-disk regular text file inside the real repoRoot. */
  private resolveExisting(raw: unknown): ToolResult<{ rel: string; text: string }> {
    const conf = confineRelPath(raw);
    if (!conf.ok) return conf;
    const full = path.join(this.root, ...conf.value.split('/'));
    if (!isInside(this.root, full)) return { ok: false, error: `path "${conf.value}" escapes repoRoot` };
    if (!existsSync(full)) return { ok: false, error: `path "${conf.value}" does not exist` };
    const real = realpathSync(full);
    if (!isInside(this.realRoot, real)) return { ok: false, error: `path "${conf.value}" resolves (via symlink) outside repoRoot` };
    // Re-confine the resolved real path so in-repo symlinks/junctions cannot reach .env/.ssh/.git/node_modules.
    const realRel = normalizeRelPath(path.relative(this.realRoot, real));
    const realConf = confineRelPath(realRel);
    if (!realConf.ok) return { ok: false, error: `path "${conf.value}" resolves (via symlink) to confined target: ${realConf.error}` };
    const st = statSync(full);
    if (!st.isFile()) return { ok: false, error: `path "${conf.value}" is not a regular file` };
    if (st.size > this.maxFileBytes) return { ok: false, error: `path "${conf.value}" exceeds ${this.maxFileBytes} bytes` };
    const decoded = decodeBlob(readFileSync(full), conf.value);
    if (decoded.binary) return { ok: false, error: `path "${conf.value}" is binary` };
    return { ok: true, value: { rel: conf.value, text: normalizeLf(decoded.text) } };
  }

  /** Original on-disk text of a repo file (harness-internal; same confinement as read_file_span). */
  readOriginal(rel: string): string | undefined {
    const r = this.resolveExisting(rel);
    return r.ok ? r.value.text : undefined;
  }

  read_file_span(args: { path: string; startLine: number; endLine: number }): ToolResult<FileSpan> {
    this.calls++;
    const { startLine, endLine } = args ?? ({} as typeof args);
    if (!Number.isInteger(startLine) || !Number.isInteger(endLine) || startLine < 1 || endLine < startLine) {
      return { ok: false, error: 'startLine/endLine must be integers with 1 <= startLine <= endLine' };
    }
    if (endLine - startLine + 1 > this.maxSpanLines) return { ok: false, error: `span exceeds maxSpanLines ${this.maxSpanLines}` };
    const r = this.resolveExisting(args.path);
    if (!r.ok) return r;
    const lines = r.value.text.split('\n');
    const end = Math.min(endLine, lines.length);
    return {
      ok: true,
      value: {
        path: r.value.rel,
        startLine,
        endLine: end,
        totalLines: lines.length,
        sha256: sha256Hex(Buffer.from(r.value.text, 'utf8')),
        text: startLine > lines.length ? '' : lines.slice(startLine - 1, end).join('\n'),
      },
    };
  }

  list_files(args: { subDir?: string } = {}): ToolResult<string[]> {
    this.calls++;
    return this.listConfined(args?.subDir);
  }

  /** Confined text-file walk shared by list_files and search_code (not counted as a separate call). */
  private listConfined(subDir: string | undefined): ToolResult<string[]> {
    let start = this.root;
    let prefix = '';
    if (subDir !== undefined && subDir !== '' && subDir !== '.') {
      const conf = confineRelPath(subDir);
      if (!conf.ok) return conf;
      start = path.join(this.root, ...conf.value.split('/'));
      prefix = conf.value;
      if (!existsSync(start) || !lstatSync(start).isDirectory()) return { ok: false, error: `subDir "${conf.value}" is not a directory` };
      const realStart = realpathSync(start);
      if (!isInside(this.realRoot, realStart)) return { ok: false, error: `subDir "${conf.value}" resolves (via symlink) outside repoRoot` };
      const realSubConf = confineRelPath(normalizeRelPath(path.relative(this.realRoot, realStart)));
      if (!realSubConf.ok) return { ok: false, error: `subDir "${conf.value}" resolves (via symlink) to confined target: ${realSubConf.error}` };
    }
    const out: string[] = [];
    const walk = (dir: string, rel: string): void => {
      for (const name of readdirSync(dir).sort()) {
        if (out.length >= this.maxListEntries) return;
        if (SKIPPED_DIRS.has(name) || SENSITIVE_SEGMENT_RE.test(name)) continue;
        const full = path.join(dir, name);
        const childRel = rel ? `${rel}/${name}` : name;
        const st = lstatSync(full);
        if (st.isSymbolicLink()) continue;
        if (st.isDirectory()) walk(full, childRel);
        else if (st.isFile() && st.size <= this.maxFileBytes && !decodeBlob(readFileSync(full), childRel).binary) out.push(childRel);
      }
    };
    walk(start, prefix);
    return { ok: true, value: out };
  }

  search_code(args: { pattern: string; subDir?: string; maxMatches?: number }): ToolResult<SearchCodeMatch[]> {
    this.calls++;
    const pattern = args?.pattern;
    if (typeof pattern !== 'string' || pattern.length === 0) return { ok: false, error: 'pattern must be a non-empty string' };
    if (pattern.length > SEARCH_PATTERN_MAX_CHARS) return { ok: false, error: `pattern exceeds ${SEARCH_PATTERN_MAX_CHARS} chars` };
    const requested = args.maxMatches ?? SEARCH_DEFAULT_MATCHES;
    if (!Number.isInteger(requested) || requested < 1) return { ok: false, error: 'maxMatches must be a positive integer' };
    const maxMatches = Math.min(requested, SEARCH_MAX_MATCHES);
    let re: RegExp;
    try {
      re = new RegExp(pattern, 'i');
    } catch (e) {
      return { ok: false, error: `invalid regex: ${(e as Error).message}` };
    }
    const listed = this.listConfined(args.subDir);
    if (!listed.ok) return listed;
    const out: SearchCodeMatch[] = [];
    for (const rel of listed.value) {
      // Re-resolve through the full read confinement (symlink / secret / binary / size checks).
      const r = this.resolveExisting(rel);
      if (!r.ok) continue;
      const lines = r.value.text.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const ln = lines[i]!;
        if (!re.test(ln.length > SEARCH_LINE_SCAN_CHARS ? ln.slice(0, SEARCH_LINE_SCAN_CHARS) : ln)) continue;
        out.push({ path: r.value.rel, line: i + 1, text: ln.slice(0, SEARCH_TEXT_MAX_CHARS) });
        if (out.length >= maxMatches) return { ok: true, value: out };
      }
    }
    return { ok: true, value: out };
  }

  get_symbol_outline(args: { path: string }): ToolResult<SymbolOutline> {
    this.calls++;
    const r = this.resolveExisting(args?.path);
    if (!r.ok) return r;
    const { rel, text } = r.value;
    const exports = extractExportedSymbols(rel, text);
    return { ok: true, value: { path: rel, totalLines: text.split('\n').length, exports, symbols: scanSymbols(rel, text, exports) } };
  }

  /** Lazily builds and caches the WorkflowGraphIR strictly from confined repo text files. */
  private getOrBuildWorkflowGraph(): ToolResult<WorkflowGraphIR> {
    if (this.workflowGraph) return { ok: true, value: this.workflowGraph };
    const listed = this.listConfined(undefined);
    if (!listed.ok) return listed;
    const files: Record<string, string> = {};
    for (const rel of listed.value) {
      const r = this.resolveExisting(rel);
      if (!r.ok) continue;
      files[r.value.rel] = r.value.text;
    }
    this.workflowGraph = buildWorkflowGraph(files);
    return { ok: true, value: this.workflowGraph };
  }

  get_callers(args: { path: string; symbol: string; maxResults?: number }): ToolResult<CallersResult> {
    this.calls++;
    const target = this.resolveExisting(args?.path);
    if (!target.ok) return target;
    const symbol = args?.symbol;
    if (typeof symbol !== 'string' || !CALLER_SYMBOL_RE.test(symbol)) {
      return { ok: false, error: 'symbol must be a valid identifier (1-128 chars matching /^[A-Za-z_$#][\\w$.-]{0,127}$/)' };
    }
    const requested = args?.maxResults ?? CALLER_DEFAULT_RESULTS;
    if (!Number.isInteger(requested) || requested < 1) {
      return { ok: false, error: 'maxResults must be a positive integer' };
    }
    const maxResults = Math.min(requested, CALLER_MAX_RESULTS);

    const graphRes = this.getOrBuildWorkflowGraph();
    if (!graphRes.ok) return graphRes;
    const graph = graphRes.value;

    const relPath = target.value.rel;
    const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
    const targetNodeIds = new Set<string>([`${relPath}::${symbol}`]);
    for (const n of graph.nodes) {
      if (normalizeRelPath(n.filePath) === relPath && n.symbolName === symbol) {
        targetNodeIds.add(n.id);
      }
    }

    const fileCache = new Map<string, string[] | null>();
    const loadCallerLines = (rawFile: string): { rel: string; lines: string[] } | null => {
      const conf = confineRelPath(rawFile);
      if (!conf.ok) return null;
      const cached = fileCache.get(conf.value);
      if (cached !== undefined) return cached ? { rel: conf.value, lines: cached } : null;
      const resolved = this.resolveExisting(conf.value);
      if (!resolved.ok) {
        fileCache.set(conf.value, null);
        return null;
      }
      const lines = resolved.value.text.split('\n');
      fileCache.set(resolved.value.rel, lines);
      return { rel: resolved.value.rel, lines };
    };

    const cleanSnippet = (lines: readonly string[], lineNum: number): string => {
      const rawLine = lines[lineNum - 1] ?? '';
      const preRedacted = rawLine
        .replace(SNIPPET_PEM_RE, '[PEM_REDACTED]')
        .replace(SNIPPET_BEARER_RE, 'Bearer [REDACTED]')
        .replace(SNIPPET_JWT_RE, '[JWT_REDACTED]');
      const redacted = redactSecrets(preRedacted);
      const { sanitized } = sanitizeUntrustedText(redacted);
      return sanitized.trim().slice(0, CALLER_SNIPPET_MAX_CHARS);
    };

    const seen = new Set<string>();
    const callers: CallerSite[] = [];

    for (const edge of graph.calls) {
      if (!targetNodeIds.has(edge.toNodeId)) continue;
      const fromNode = nodeById.get(edge.fromNodeId);
      const rawCallerFile = fromNode ? fromNode.filePath : (edge.fromNodeId.split('::')[0] ?? '');
      const callerSymbol = fromNode?.symbolName ?? edge.fromNodeId.split('::')[1];
      const loaded = loadCallerLines(rawCallerFile);
      if (!loaded) continue;
      const key = `call:${loaded.rel}:${edge.line}:${callerSymbol ?? ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      callers.push({
        callerFile: loaded.rel,
        ...(callerSymbol ? { callerSymbol } : {}),
        line: edge.line,
        kind: 'call',
        snippet: cleanSnippet(loaded.lines, edge.line),
      });
    }

    for (const edge of graph.imports) {
      if (normalizeRelPath(edge.toFile) !== relPath || edge.importedSymbol !== symbol) continue;
      const loaded = loadCallerLines(edge.fromFile);
      if (!loaded) continue;
      const key = `import:${loaded.rel}:${edge.line}:`;
      if (seen.has(key)) continue;
      seen.add(key);
      callers.push({
        callerFile: loaded.rel,
        line: edge.line,
        kind: 'import',
        snippet: cleanSnippet(loaded.lines, edge.line),
      });
    }

    callers.sort((a, b) =>
      a.callerFile.localeCompare(b.callerFile) ||
      a.line - b.line ||
      a.kind.localeCompare(b.kind) ||
      (a.callerSymbol ?? '').localeCompare(b.callerSymbol ?? ''),
    );

    const totalFound = callers.length;
    const truncated = totalFound > maxResults;
    return {
      ok: true,
      value: {
        path: relPath,
        symbol,
        totalFound,
        truncated,
        callers: callers.slice(0, maxResults),
      },
    };
  }

  query_control_registry(args: { controlId: string }): ToolResult<ControlCitation | null> {
    this.calls++;
    return { ok: true, value: verifiedCitation(this.controlLookup, args?.controlId) };
  }

  propose_patch_op(args: { filePath: string; replacementText: string; declaredScope: DeclaredScope; rationale: string }): ToolResult<{ filePath: string; bytes: number }> {
    this.calls++;
    const conf = confineRelPath(args?.filePath);
    if (!conf.ok) return conf;
    if (typeof args.replacementText !== 'string') return { ok: false, error: 'replacementText must be a string' };
    if (typeof args.rationale !== 'string') return { ok: false, error: 'rationale must be a string' };
    const scope = DeclaredScopeSchema.safeParse(args.declaredScope);
    if (!scope.success) return { ok: false, error: `declaredScope invalid: ${scope.error.issues.map((i) => i.message).join('; ')}` };
    // Scratchpad only: an in-memory map. Nothing under repoRoot is ever opened for writing.
    this.scratchpad.set(conf.value, args.replacementText);
    this.ops.push({ filePath: conf.value, replacementText: args.replacementText, declaredScope: scope.data, rationale: args.rationale });
    return { ok: true, value: { filePath: conf.value, bytes: Buffer.byteLength(args.replacementText, 'utf8') } };
  }

  propose_hunk_edit(args: {
    filePath: string;
    startLine: number;
    endLine: number;
    replacementText: string;
    expectedOriginal?: string;
    declaredScope: DeclaredScope;
    rationale: string;
  }): ToolResult<{ filePath: string; linesBefore: number; linesAfter: number; bytes: number }> {
    this.calls++;
    const conf = confineRelPath(args?.filePath);
    if (!conf.ok) return conf;
    if (typeof args.replacementText !== 'string') return { ok: false, error: 'replacementText must be a string' };
    if (typeof args.rationale !== 'string') return { ok: false, error: 'rationale must be a string' };
    if (args.expectedOriginal !== undefined && typeof args.expectedOriginal !== 'string') return { ok: false, error: 'expectedOriginal must be a string' };
    const scope = DeclaredScopeSchema.safeParse(args.declaredScope);
    if (!scope.success) return { ok: false, error: `declaredScope invalid: ${scope.error.issues.map((i) => i.message).join('; ')}` };
    // Compose onto an earlier staged edit of the same file; otherwise start from the on-disk original.
    const base = this.scratchpad.get(conf.value) ?? this.readOriginal(conf.value);
    if (base === undefined) return { ok: false, error: 'file does not exist; use propose_patch_op to create a new file' };
    const lines = normalizeLf(base).split('\n');
    const { startLine, endLine } = args;
    if (!Number.isInteger(startLine) || !Number.isInteger(endLine) || startLine < 1 || endLine < startLine || endLine > lines.length) {
      return { ok: false, error: `startLine/endLine must be integers with 1 <= startLine <= endLine <= ${lines.length}` };
    }
    if (args.expectedOriginal !== undefined) {
      const actual = lines.slice(startLine - 1, endLine).join('\n');
      if (normalizeLf(args.expectedOriginal) !== actual) {
        return { ok: false, error: `expectedOriginal mismatch at lines ${startLine}-${endLine} of "${conf.value}"; re-read the span and retry` };
      }
    }
    const replacement = normalizeLf(args.replacementText);
    const linesBefore = lines.length;
    lines.splice(startLine - 1, endLine - startLine + 1, ...(replacement === '' ? [] : replacement.split('\n')));
    const nextText = lines.join('\n');
    // Scratchpad only: an in-memory map. Nothing under repoRoot is ever opened for writing.
    this.scratchpad.set(conf.value, nextText);
    this.ops.push({ filePath: conf.value, replacementText: nextText, declaredScope: scope.data, rationale: args.rationale });
    return { ok: true, value: { filePath: conf.value, linesBefore, linesAfter: lines.length, bytes: Buffer.byteLength(nextText, 'utf8') } };
  }

  /** Immutable copy of the scratchpad (path → full proposed file text). */
  scratchpadFiles(): Record<string, string> {
    return Object.fromEntries([...this.scratchpad.entries()].sort(([a], [b]) => a.localeCompare(b)));
  }

  scratchpadOps(): readonly ScratchpadOp[] {
    return this.ops.map((o) => ({ ...o }));
  }
}

/**
 * Registry lookup that returns only the six canonical citation fields of a control that exists
 * and (when the record carries a review status) has been human-reviewed. Never fabricates.
 */
export function verifiedCitation(lookup: ControlLookup, controlId: unknown): ControlCitation | null {
  if (typeof controlId !== 'string' || controlId.length === 0) return null;
  const rec = lookup.getControl(controlId) as (ControlCitation & { reviewStatus?: string }) | null;
  if (!rec || rec.controlId !== controlId) return null;
  if (rec.reviewStatus !== undefined && rec.reviewStatus !== 'reviewed') return null;
  const { framework, version, agency, clauseRef, sourceUrl } = rec;
  return { controlId, framework, version, agency, clauseRef, sourceUrl };
}
