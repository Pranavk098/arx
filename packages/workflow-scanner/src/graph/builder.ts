/**
 * Deterministic cross-file `WorkflowGraphIR` builder.
 *
 * Operates only on the in-memory `files` map (repo-relative path -> text): imports are
 * resolved against its keys, never the filesystem. Text is LF-normalized first so every
 * line number and offset agrees with the Verifier Kernel's grounding view of the file.
 *
 * v2: JS/TS files are parsed with the TypeScript Compiler API (`ts-ast.ts`) and Python files
 * with a structured parser (`py-ast.ts`). The ASTs drive JS imports (static, `require`,
 * re-exports, dynamic `import()`, `tsconfig.json` path aliases), Python `importlib` imports,
 * class / object-literal method nodes, `registerTool(fn)` / `add_tool(fn)` registrations,
 * receiver-type call resolution (`new Shell().run(x)`, `s.run(x)`, `H.run(x)`, `self.run(x)`)
 * and per-call-site def-use summaries consumed by `traceCrossFileTaint`. Node spans, sink and
 * guard evidence keep the v1 masked-text detectors so findings stay byte-identical.
 * A `tsconfig.json` / `jsconfig.json` in `files` contributes `paths` / `baseUrl` aliases.
 */
import { normalizeLf } from '@arx-sec/verifier-kernel';
import {
  extractAnthropicAgentSdk,
  extractCloudAgentFrameworks,
  extractOpenApiManifest,
  extractTemporalWorkflows,
} from './framework-extractors.js';
import { analyzeGoFile, type GoFileFacts, parseGoModModule } from './go-ast.js';
import { extractIacFindings } from './iac-extractor.js';
import { analyzePyFile } from './py-ast.js';
import {
  analyzeTsFile,
  type AstCall,
  type AstCallArg,
  type AstUnit,
  BUILTIN_RCE_SANITIZERS,
  BUILTIN_SSRF_SANITIZERS,
  EMPTY_FLOW,
  type FileFacts,
  type FlowMask,
  FULL_FLOW,
  INVERSE_SSRF_GUARDS,
  orFlow,
  parseTsconfigPaths,
  type Sanitizers,
  type TsPathConfig,
  tsconfigCandidates,
} from './ts-ast.js';
import type {
  ApprovedSanitizers,
  WorkflowCallEdge,
  WorkflowGraphIR,
  WorkflowGraphNode,
  WorkflowGuardKind,
  WorkflowImportEdge,
  WorkflowNodeKind,
  WorkflowSinkKind,
} from './types.js';

export interface BuildWorkflowGraphOptions {
  approvedSanitizers?: ApprovedSanitizers;
}

type Lang = 'js' | 'py' | 'go';
type Framework = NonNullable<WorkflowGraphNode['framework']>;

const JS_EXTS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];

export function languageOf(filePath: string): Lang | null {
  if (filePath.endsWith('.py')) return 'py';
  if (filePath.endsWith('.go')) return 'go';
  return JS_EXTS.some((e) => filePath.endsWith(e)) && !filePath.endsWith('.d.ts') ? 'js' : null;
}

/** Repo-relative POSIX key: backslashes -> `/`, no leading `./`. */
export function normalizeGraphPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
}

export function lineStartOffsets(text: string): number[] {
  const out = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') out.push(i + 1);
  return out;
}

/** 0-based line index containing `offset`. */
function lineIndexOf(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

// ---------------------------------------------------------------------------------------
// Comment / string masking (length- and newline-preserving)
// ---------------------------------------------------------------------------------------

interface Masked {
  /** Comments blanked; string contents kept. */
  code: string;
  /** Comments and string contents blanked (quotes kept). */
  bare: string;
}

function blank(arr: string[], from: number, to: number): void {
  for (let k = from; k < to && k < arr.length; k++) if (arr[k] !== '\n') arr[k] = ' ';
}

function mask(src: string, lang: Lang): Masked {
  const code = src.split('');
  const bare = src.split('');
  const n = src.length;
  const slashComments = lang === 'js' || lang === 'go';
  let i = 0;
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    const lineComment = slashComments ? c === '/' && d === '/' : c === '#';
    if (lineComment) {
      let j = src.indexOf('\n', i);
      if (j < 0) j = n;
      blank(code, i, j);
      blank(bare, i, j);
      i = j;
      continue;
    }
    if (slashComments && c === '/' && d === '*') {
      let j = src.indexOf('*/', i + 2);
      j = j < 0 ? n : j + 2;
      blank(code, i, j);
      blank(bare, i, j);
      i = j;
      continue;
    }
    if (lang === 'go' && c === '`') {
      let j = i + 1;
      while (j < n && src[j] !== '`') j++;
      blank(bare, i + 1, Math.min(j, n));
      i = j < n ? j + 1 : n;
      continue;
    }
    if (c === '"' || c === "'" || (lang === 'js' && c === '`')) {
      const triple = lang === 'py' && src.startsWith(c.repeat(3), i);
      const close = triple ? c.repeat(3) : c;
      let j = i + close.length;
      while (j < n && !src.startsWith(close, j)) {
        if (src[j] === '\\') j++;
        else if (src[j] === '\n' && !triple && c !== '`') break;
        j++;
      }
      blank(bare, i + close.length, Math.min(j, n));
      i = j + close.length;
      continue;
    }
    i++;
  }
  return { code: code.join(''), bare: bare.join('') };
}

/** Index just past the bracket matching the opener at `open` (in masked text), or text end. */
function matchBracket(bare: string, open: number): number {
  const pairs: Record<string, string> = { '(': ')', '{': '}', '[': ']' };
  const stack: string[] = [];
  for (let i = open; i < bare.length; i++) {
    const ch = bare[i] as string;
    const want = pairs[ch];
    if (want) stack.push(want);
    else if (ch === stack[stack.length - 1]) {
      stack.pop();
      if (stack.length === 0) return i + 1;
    }
  }
  return bare.length;
}

function skipWs(s: string, i: number): number {
  while (i < s.length && /\s/.test(s[i] as string)) i++;
  return i;
}

// ---------------------------------------------------------------------------------------
// Per-file analysis
// ---------------------------------------------------------------------------------------

interface Alias {
  toFile: string;
  /** Imported symbol; `'*'` for a namespace / module import, `'default'` for a default import. */
  symbol: string;
}

interface RawNode {
  symbolName: string;
  kind: WorkflowNodeKind | null; // null = classify from body
  startOff: number;
  endOff: number;
  exported: boolean;
  /** Registrations reference handlers by name (`server.tool('x', s, handler)`), not only call them. */
  countReferences: boolean;
  /** Plain function definition (nested definitions are skipped). */
  isFunction: boolean;
}

interface FileInfo {
  path: string;
  lang: Lang;
  text: string;
  masked: Masked;
  starts: number[];
  framework: Framework;
  aliases: Map<string, Alias>;
  starExports: string[];
  defaultExport: string | null;
  rawNodes: RawNode[];
  /** Local names imported/required from `child_process` -> `exec` (always dangerous) or `shell` (shell-context). */
  cpAliases: Map<string, 'exec' | 'shell'>;
  /** AST facts (`ts-ast.ts` / `py-ast.ts` / `go-ast.ts`). */
  facts: FileFacts;
  /** Go-specific facts when `lang === 'go'`. */
  goFacts?: GoFileFacts;
  /** Go import alias -> repo-relative target package directory. */
  goDirAliases: Map<string, string>;
}

function detectFramework(code: string): Framework {
  if (/fastmcp|FastMCP/.test(code)) return 'fastmcp';
  if (/@modelcontextprotocol\/sdk|\bfrom\s+mcp(?:\.\w+)*\s+import\b|^\s*import\s+mcp\b/m.test(code)) return 'mcp';
  if (/langgraph/.test(code)) return 'langgraph';
  if (/\bcrewai\b/.test(code)) return 'crewai';
  if (/@openai\/agents|^\s*from\s+agents\s+import\b/m.test(code)) return 'openai-agents';
  if (/@anthropic-ai\/sdk|^\s*(?:import|from)\s+anthropic\b/m.test(code)) return 'anthropic-sdk';
  return 'generic';
}

function posixDirname(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? '' : p.slice(0, i);
}

function posixJoin(...parts: string[]): string {
  const out: string[] = [];
  for (const seg of parts.join('/').split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return out.join('/');
}

function resolveJsSpecifier(fromFile: string, spec: string, keys: ReadonlySet<string>): string | null {
  if (!spec.startsWith('./') && !spec.startsWith('../') && spec !== '.' && spec !== '..') return null;
  return probeJsBase(posixJoin(posixDirname(fromFile), spec), keys);
}

/** Resolves a repo-relative module base path (with or without a JS extension) to a file key. */
function probeJsBase(base: string, keys: ReadonlySet<string>): string | null {
  const stems = [base];
  const m = /^(.*)\.(?:js|jsx|mjs|cjs)$/.exec(base);
  if (m?.[1]) stems.push(m[1]);
  const candidates: string[] = [base];
  for (const stem of stems) for (const e of JS_EXTS) candidates.push(stem + e);
  for (const e of JS_EXTS) candidates.push(`${base}/index${e}`);
  return candidates.find((c) => keys.has(c)) ?? null;
}

function pyModuleFile(dir: string, keys: ReadonlySet<string>): string | null {
  for (const c of [`${dir}.py`, `${dir}/__init__.py`]) if (keys.has(posixJoin(c))) return posixJoin(c);
  return null;
}

/** Candidate base path (without extension) list for a Python module reference. */
function pyModuleBases(fromFile: string, mod: string): string[] {
  const dots = /^\.*/.exec(mod)?.[0].length ?? 0;
  const rest = mod.slice(dots).replace(/\./g, '/');
  if (dots > 0) {
    let dir = posixDirname(fromFile);
    for (let k = 1; k < dots; k++) dir = posixDirname(dir);
    return [posixJoin(dir, rest)];
  }
  const bases = [rest];
  let dir = posixDirname(fromFile);
  while (dir !== '') {
    bases.push(posixJoin(dir, rest));
    dir = posixDirname(dir);
  }
  return bases;
}

function resolvePyModule(fromFile: string, mod: string, keys: ReadonlySet<string>): string | null {
  for (const b of pyModuleBases(fromFile, mod)) {
    const f = b === '' ? null : pyModuleFile(b, keys);
    if (f) return f;
  }
  return null;
}

type SpecResolver = (fromFile: string, spec: string) => string | null;

/** JS/TS imports from the TypeScript AST: static, `require`, re-exports and dynamic `import()`. */
function applyAstImports(info: FileInfo, resolve: SpecResolver, edges: WorkflowImportEdge[]): void {
  for (const imp of info.facts.imports) {
    const toFile = resolve(info.path, imp.spec);
    if (!toFile) continue;
    edges.push({ fromFile: info.path, toFile, importedSymbol: imp.imported, localAlias: imp.local, line: imp.line });
    if (imp.kind === 'reexport-star') info.starExports.push(toFile);
    else if (imp.local !== '*') info.aliases.set(imp.local, { toFile, symbol: imp.imported });
  }
}

function parseImports(info: FileInfo, keys: ReadonlySet<string>, edges: WorkflowImportEdge[], resolve: SpecResolver): void {
  const { path: from, masked, starts } = info;
  const src = masked.code;
  const add = (toFile: string, symbol: string, local: string, offset: number): void => {
    info.aliases.set(local, { toFile, symbol });
    edges.push({ fromFile: from, toFile, importedSymbol: symbol, localAlias: local, line: lineIndexOf(starts, offset) + 1 });
  };

  if (info.lang === 'js') {
    applyAstImports(info, resolve, edges);
    return;
  }

  // Python
  const fromRe = /^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n]+)/gm;
  for (const m of src.matchAll(fromRe)) {
    const mod = m[1] ?? '';
    const offset = (m.index ?? 0) + (m[0].length - m[0].trimStart().length);
    const modFile = mod.replace(/\./g, '') === '' && mod !== '' ? null : resolvePyModule(from, mod, keys);
    const names = (m[2] ?? '').replace(/[()]/g, '').split(',');
    for (const part of names) {
      const pm = /^\s*(\w+)(?:\s+as\s+(\w+))?\s*$/.exec(part);
      if (!pm?.[1]) continue;
      const local = pm[2] ?? pm[1];
      // `from pkg import submodule` -> namespace alias to the submodule file.
      const subBases = pyModuleBases(from, mod.endsWith('.') ? mod + pm[1] : `${mod}.${pm[1]}`);
      const sub = subBases.map((b) => pyModuleFile(b, keys)).find((f) => f !== null) ?? null;
      if (modFile && sub === null) add(modFile, pm[1], local, offset);
      else if (sub) add(sub, '*', local, offset);
    }
  }
  const importRe = /^[ \t]*import[ \t]+([^\n]+)/gm;
  for (const m of src.matchAll(importRe)) {
    const offset = (m.index ?? 0) + (m[0].length - m[0].trimStart().length);
    for (const part of (m[1] ?? '').split(',')) {
      const pm = /^\s*([\w.]+)(?:\s+as\s+(\w+))?\s*$/.exec(part);
      if (!pm?.[1]) continue;
      const toFile = resolvePyModule(from, pm[1], keys);
      if (toFile) add(toFile, '*', pm[2] ?? pm[1], offset);
    }
  }
  // `importlib.import_module('x')` / `__import__('x')` bound to a name (from the Python AST).
  for (const imp of info.facts.imports) {
    const toFile = resolvePyModule(from, imp.spec, keys);
    if (!toFile) continue;
    edges.push({ fromFile: from, toFile, importedSymbol: '*', localAlias: imp.local, line: imp.line });
    if (!info.aliases.has(imp.local)) info.aliases.set(imp.local, { toFile, symbol: '*' });
  }
}

/** Records `child_process` destructured/aliased imports so renamed calls (`run(...)`) are sinks. */
function collectJsCpAliases(info: FileInfo): void {
  const src = info.masked.code;
  const add = (orig: string, local: string) => {
    if (orig === 'exec' || orig === 'execSync') info.cpAliases.set(local, 'exec');
    else if (orig === 'execFile' || orig === 'execFileSync' || orig === 'spawn' || orig === 'spawnSync') info.cpAliases.set(local, 'shell');
  };
  for (const m of src.matchAll(/import\s+(?:type\s+)?\{([^}]*)\}\s*from\s*['"](?:node:)?child_process['"]/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pm = /^\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
      if (pm?.[1]) add(pm[1], pm[2] ?? pm[1]);
    }
  }
  for (const m of src.matchAll(/\b(?:const|let|var)\s+\{([^}]*)\}\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pm = /^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$/.exec(part);
      if (pm?.[1]) add(pm[1], pm[2] ?? pm[1]);
    }
  }
}

function jsExportedNames(code: string): { names: Set<string>; defaultExport: string | null } {
  const names = new Set<string>();
  let defaultExport: string | null = null;
  for (const m of code.matchAll(/\bexport\s*\{([^}]*)\}(?!\s*from)/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pm = /^\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
      if (!pm?.[1]) continue;
      names.add(pm[1]);
      if (pm[2] === 'default') defaultExport = pm[1];
    }
  }
  for (const m of code.matchAll(/\bmodule\.exports\s*=\s*\{([^}]*)\}/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pm = /^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$/.exec(part);
      if (pm?.[1]) names.add(pm[2] ?? pm[1]);
    }
  }
  for (const m of code.matchAll(/\b(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)?/g)) {
    if (m[1]) names.add(m[1]);
    if (m[2]) names.add(m[2]);
  }
  const single = /\bmodule\.exports\s*=\s*([A-Za-z_$][\w$]*)\s*;?\s*$/m.exec(code);
  if (single?.[1]) {
    names.add(single[1]);
    defaultExport = single[1];
  }
  const def = /\bexport\s+default\s+(?:async\s+)?(?:function\s*\*?\s*)?([A-Za-z_$][\w$]*)/.exec(code);
  if (def?.[1] && def[1] !== 'function') defaultExport = def[1];
  return { names, defaultExport };
}

/** Skip an optional TS return-type annotation after a parameter list; returns the next index. */
function skipReturnType(bare: string, i: number, stopAtArrow: boolean): number {
  i = skipWs(bare, i);
  if (bare[i] !== ':') return i;
  i++;
  let depth = 0;
  let prev = ':';
  for (; i < bare.length; i++) {
    const ch = bare[i] as string;
    if (/\s/.test(ch)) continue;
    if (depth === 0 && stopAtArrow && bare.startsWith('=>', i)) return i;
    if (depth === 0 && ch === '{' && !':|&<,('.includes(prev)) return i;
    if ('<({['.includes(ch)) depth++;
    else if ('>)}]'.includes(ch) && !(ch === '>' && bare[i - 1] === '=')) depth--;
    prev = ch;
  }
  return i;
}

/** End offset of a function body that starts at `i` (a `{` block or an arrow expression). */
function bodyEnd(bare: string, i: number): number {
  i = skipWs(bare, i);
  if (bare[i] === '{') return matchBracket(bare, i);
  let depth = 0;
  for (; i < bare.length; i++) {
    const ch = bare[i] as string;
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) {
      if (depth === 0) return i;
      depth--;
    } else if (depth === 0 && (ch === ';' || ch === '\n' || ch === ',')) return i;
  }
  return i;
}

function extractJsNodes(info: FileInfo): void {
  const { bare, code } = info.masked;
  const { names: exportNames, defaultExport } = jsExportedNames(code);
  info.defaultExport = defaultExport;
  const out: RawNode[] = [];

  // `export (default) (async) function name(`
  for (const m of bare.matchAll(/^[ \t]*((?:export\s+)?(?:default\s+)?)(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>(]*>)?\s*\(/gm)) {
    const name = m[2] ?? '';
    const start = (m.index ?? 0) + (m[0].length - m[0].trimStart().length);
    const paramsOpen = (m.index ?? 0) + m[0].length - 1;
    const afterParams = matchBracket(bare, paramsOpen);
    const bodyStart = skipReturnType(bare, afterParams, false);
    if (bare[bodyStart] !== '{') continue; // overload signature / declaration
    out.push({
      symbolName: name,
      kind: null,
      startOff: start,
      endOff: matchBracket(bare, bodyStart),
      exported: /export/.test(m[1] ?? '') || exportNames.has(name),
      countReferences: false,
      isFunction: true,
    });
  }

  // `(export) const name = (async) (...) => ...` / `= (async) function (...) {...}` / `= x => ...`
  const arrowRe =
    /^[ \t]*(export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:async\s+)?(function\b[^(]*\(|\(|[A-Za-z_$][\w$]*\s*=>)/gm;
  for (const m of bare.matchAll(arrowRe)) {
    const name = m[2] ?? '';
    const start = (m.index ?? 0) + (m[0].length - m[0].trimStart().length);
    const tail = m[3] ?? '';
    const tailStart = (m.index ?? 0) + m[0].length - tail.length;
    let bodyStart: number;
    if (tail.endsWith('=>')) {
      bodyStart = tailStart + tail.length;
    } else {
      const paramsOpen = (m.index ?? 0) + m[0].length - 1;
      const afterParams = matchBracket(bare, paramsOpen);
      if (tail.startsWith('function')) {
        bodyStart = skipReturnType(bare, afterParams, false);
        if (bare[bodyStart] !== '{') continue;
      } else {
        const arrow = skipReturnType(bare, afterParams, true);
        if (!bare.startsWith('=>', arrow)) continue; // parenthesized non-function value
        bodyStart = arrow + 2;
      }
    }
    out.push({
      symbolName: name,
      kind: null,
      startOff: start,
      endOff: bodyEnd(bare, bodyStart),
      exported: Boolean(m[1]) || exportNames.has(name),
      countReferences: false,
      isFunction: true,
    });
  }

  // Keep only top-level function definitions.
  out.sort((a, b) => a.startOff - b.startOff || b.endOff - a.endOff);
  const fns: RawNode[] = [];
  for (const n of out) if (!fns.some((f) => n.startOff > f.startOff && n.startOff < f.endOff)) fns.push(n);

  const regs: RawNode[] = [];
  // MCP / generic tool registrations: `server.tool('name', ...)`, `server.registerTool('name', ...)`.
  for (const m of code.matchAll(/\b[A-Za-z_$][\w$]*\.(?:tool|registerTool)\s*\(\s*(['"`])([^'"`\n]+)\1/g)) {
    const open = code.indexOf('(', m.index ?? 0);
    regs.push({ symbolName: m[2] ?? 'tool', kind: 'tool-handler', startOff: m.index ?? 0, endOff: matchBracket(bare, open), exported: false, countReferences: true, isFunction: false });
  }
  // Low-level MCP server: `server.setRequestHandler(CallToolRequestSchema, ...)`.
  for (const m of bare.matchAll(/\b[A-Za-z_$][\w$]*\.setRequestHandler\s*\(\s*CallToolRequestSchema\b/g)) {
    const open = bare.indexOf('(', m.index ?? 0);
    regs.push({ symbolName: 'CallToolRequestHandler', kind: 'mcp-server', startOff: m.index ?? 0, endOff: matchBracket(bare, open), exported: false, countReferences: true, isFunction: false });
  }
  // `tool({ name: 'x', ... })` (Vercel AI / OpenAI Agents style).
  for (const m of bare.matchAll(/(?:(export\s+)?\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*)?(?<![\w$.])tool\s*\(\s*\{/g)) {
    const open = (m.index ?? 0) + m[0].lastIndexOf('(');
    const end = matchBracket(bare, open);
    const named = /\bname\s*:\s*(['"`])([^'"`\n]+)\1/.exec(code.slice(open, end));
    const local = m[2];
    regs.push({ symbolName: named?.[2] ?? local ?? 'tool', kind: 'tool-handler', startOff: m.index ?? 0, endOff: end, exported: Boolean(local && (m[1] || exportNames.has(local))), countReferences: true, isFunction: false });
  }
  // Top-level agent / graph construction: `const a = new Agent(...)`, `new StateGraph(...)`.
  for (const m of bare.matchAll(/(?:(export\s+)?\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*)?\bnew\s+(Agent|StateGraph)\s*(?:<[^>(]*>)?\s*\(/g)) {
    const at = m.index ?? 0;
    if (fns.some((f) => at > f.startOff && at < f.endOff)) continue; // classified via the function
    const open = (m.index ?? 0) + m[0].length - 1;
    const local = m[2];
    regs.push({ symbolName: local ?? m[3] ?? 'Agent', kind: 'agent', startOff: at, endOff: matchBracket(bare, open), exported: Boolean(local && (m[1] || exportNames.has(local))), countReferences: true, isFunction: false });
  }

  info.rawNodes = [...fns, ...regs];
}

const PY_TOOL_DECORATOR = /^@(?:[\w.]+\.)?(?:tool|function_tool)\b|^@\w+\.(?:get|post|put|patch|delete|route|websocket)\b/;
const PY_MCP_DECORATOR = /^@\w+\.call_tool\b/;

function extractPyNodes(info: FileInfo): void {
  const { bare } = info.masked;
  const lines = bare.split('\n');
  const starts = info.starts;
  const out: RawNode[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const def = /^(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/.exec(line);
    if (def?.[1]) {
      let first = i;
      const decorators: string[] = [];
      while (first > 0 && /^@/.test(lines[first - 1] ?? '')) {
        first--;
        decorators.unshift((info.masked.code.split('\n')[first] ?? '').trim());
      }
      const paramsOpen = (starts[i] ?? 0) + def[0].length - 1;
      const sigEnd = matchBracket(bare, paramsOpen);
      let last = lineIndexOf(starts, Math.max(sigEnd - 1, 0));
      for (let j = last + 1; j < lines.length; j++) {
        const l = lines[j] ?? '';
        if (l.trim() === '') continue;
        if (!/^[ \t]/.test(l)) break;
        last = j;
      }
      let kind: WorkflowNodeKind | null = null;
      if (decorators.some((d) => PY_MCP_DECORATOR.test(d))) kind = 'mcp-server';
      else if (decorators.some((d) => PY_TOOL_DECORATOR.test(d))) kind = 'tool-handler';
      out.push({
        symbolName: def[1],
        kind,
        startOff: starts[first] ?? 0,
        endOff: (starts[last] ?? 0) + (lines[last] ?? '').length,
        exported: !def[1].startsWith('_'),
        countReferences: false,
        isFunction: true,
      });
      i = last;
      continue;
    }
    const agent = /^(\w+)[ \t]*=[ \t]*(?:\w+\.)?(Agent|Crew|StateGraph)[ \t]*\(/.exec(line);
    if (agent?.[1]) {
      const open = (starts[i] ?? 0) + agent[0].length - 1;
      const end = matchBracket(bare, open);
      out.push({ symbolName: agent[1], kind: 'agent', startOff: starts[i] ?? 0, endOff: end, exported: !agent[1].startsWith('_'), countReferences: true, isFunction: false });
      i = lineIndexOf(starts, Math.max(end - 1, 0));
    }
  }
  info.rawNodes = out;
}

// ---------------------------------------------------------------------------------------
// Sinks and guards
// ---------------------------------------------------------------------------------------

interface SinkPattern {
  kind: WorkflowSinkKind;
  re: RegExp;
  /** Predicate over the call's argument text (from the opening paren). */
  args?: RegExp;
}

/** `shell: true` / `shell=True`, or a shell name together with `-c` in the call arguments. */
const SHELL_EXEC_ARGS =
  /\bshell\s*[:=]\s*true\b|['"`](?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:ba|z|d|k)?sh['"`][\s\S]*?['"`]-c['"`]|['"`]-c['"`][\s\S]*?['"`](?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:ba|z|d|k)?sh['"`]/i;

const SINKS: readonly SinkPattern[] = [
  { kind: 'shell-rce', re: /\bexecSync\s*\(/ },
  { kind: 'shell-rce', re: /(?:(?<![\w$.])|\b(?:child_process|childProcess|cp)\.)exec\s*\(/ },
  { kind: 'shell-rce', re: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(/, args: SHELL_EXEC_ARGS },
  { kind: 'shell-rce', re: /\bexeca(?:Sync|Command|CommandSync)?(?:\.command)?\s*\(/ },
  { kind: 'shell-rce', re: /\bvm\.(?:run\w*|compileFunction|Script)\s*\(/ },
  { kind: 'shell-rce', re: /\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(/, args: SHELL_EXEC_ARGS },
  { kind: 'shell-rce', re: /\bos\.(?:system|popen|exec\w*)\s*\(/ },
  { kind: 'shell-rce', re: /\basyncio\.create_subprocess_shell\s*\(/ },
  { kind: 'shell-rce', re: /(?<![\w$.])eval\s*\(/ },
  { kind: 'shell-rce', re: /\bnew\s+Function\s*\(/ },
  { kind: 'http-ssrf', re: /(?<![\w$.])fetch\s*\(/ },
  { kind: 'http-ssrf', re: /\baxios(?:\.\w+)?\s*\(/ },
  { kind: 'http-ssrf', re: /(?<![\w$.])got\s*\(/ },
  { kind: 'http-ssrf', re: /\bundici\.request\s*\(/ },
  { kind: 'http-ssrf', re: /\bhttps?\.(?:get|request)\s*\(/ },
  { kind: 'http-ssrf', re: /\brequests\.(?:get|post|put|patch|delete|head|request)\s*\(/ },
  { kind: 'http-ssrf', re: /\bhttpx\.\w+\s*\(/ },
  { kind: 'http-ssrf', re: /\b(?:urllib\.request\.)?urlopen\s*\(/ },
  { kind: 'filesystem-io', re: /\b(?:readFileSync|writeFileSync|readFile|writeFile)\s*\(/ },
  { kind: 'filesystem-io', re: /(?<![\w$.])open\s*\(/ },
  { kind: 'db-write', re: /\.(?:insertOne|insertMany|updateOne|updateMany|deleteOne|deleteMany|upsert)\s*\(/ },
  { kind: 'db-write', re: /\bcursor\.execute(?:many)?\s*\(/ },
  { kind: 'llm-prompt', re: /\b(?:completions\.create|messages\.create|generateContent)\s*\(/ },
  { kind: 'rag-retrieve', re: /\b(?:similarity_search|similaritySearch)\w*\s*\(/ },
  { kind: 'rag-retrieve', re: /\b(?:pinecone|qdrant|chroma|weaviate)\w*\b/i },
];

// `require('child_process').exec` / `.execSync`, `require('undici').request` and
// `require('node-fetch')(...)`: these name the module in a string literal, so they must be
// matched on `masked.code` (string contents kept) rather than `masked.bare` (A10). To avoid
// firing on a string that merely *contains* such text, the `require` keyword's column must
// survive in `masked.bare` (i.e. it is real code, not string content).
const REQUIRE_SINKS: readonly { kind: WorkflowSinkKind; re: RegExp }[] = [
  { kind: 'shell-rce', re: /\brequire\s*\(\s*['"](?:node:)?child_process['"]\s*\)\s*\.\s*(?:exec|execSync)\s*\(/g },
  { kind: 'http-ssrf', re: /\brequire\s*\(\s*['"]undici['"]\s*\)\s*\.\s*request\s*\(/g },
  { kind: 'http-ssrf', re: /\brequire\s*\(\s*['"]node-fetch['"]\s*\)\s*\(/g },
];

// Guards must be a real CALL (a function name followed by `(`) or a real marker *usage*
// (`in ALLOWED_HOSTS`, `ALLOWED_HOSTS.has(...)`, `tenant_id:`), never a bare token or a string
// mention. They are matched against `masked.bare`, so string contents are already blanked (A10).
const GUARDS: readonly { kind: WorkflowGuardKind; re: RegExp; alias: string }[] = [
  {
    kind: 'ssrf-guard',
    re: /\b(?:isAllowedHost|checkDomainAndSsrf|isPrivateIp|assertSafeUrl)\s*\(|\bALLOWED_HOSTS\b\s*\.\s*(?:has|includes|some|find)\s*\(|\bin\s+ALLOWED_HOSTS\b/,
    alias: 'ssrf',
  },
  { kind: 'hitl-guard', re: /\b(?:requireApproval|confirmAction|hitlToken|verifyHitl)\s*\(/, alias: 'hitl' },
  { kind: 'audit-log', re: /\b(?:auditLog|recordAudit|appendAudit)\s*\(/, alias: 'audit' },
  { kind: 'pii-redactor', re: /\b(?:redactPii|redactPhi|anonymize|maskPii)\s*\(/, alias: 'piiRedactor' },
  { kind: 'path-confinement', re: /\b(?:confineRelPath|is_relative_to)\s*\(/, alias: 'pathConfinement' },
  { kind: 'schema-validation', re: /\b(?:safeParse|validateSchema|model_validate)\s*\(/, alias: 'schemaValidation' },
  { kind: 'tenant-filter', re: /\b(?:tenant_id|tenantId|org_id)\s*:|\bnamespace\s*:|\bfilter\s*=/, alias: 'tenantFilter' },
  {
    kind: 'prompt-injection-guard',
    re: /\b(?:sanitizeUntrustedText|sanitize_untrusted_text|wrapUntrustedData|wrap_untrusted_data|stripControlChars|strip_control_chars|escapePrompt|escape_prompt|delimitUntrusted|delimit_untrusted|stripHiddenUnicode|strip_hidden_unicode)\s*\(/,
    alias: 'promptInjection',
  },
];

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function customGuardRes(approved: ApprovedSanitizers | undefined): Map<WorkflowGuardKind, RegExp> {
  const out = new Map<WorkflowGuardKind, RegExp>();
  if (!approved) return out;
  const table = approved as Record<string, readonly string[] | undefined>;
  for (const g of GUARDS) {
    const names = [...(table[g.kind] ?? []), ...(table[g.alias] ?? [])].filter((n) => n.trim() !== '');
    if (names.length > 0) out.set(g.kind, new RegExp(`(?<![\\w$])(?:${names.map(escapeRe).join('|')})\\s*\\(`));
  }
  return out;
}

function detectGuards(bare: string, custom: Map<WorkflowGuardKind, RegExp>): WorkflowGuardKind[] {
  const out: WorkflowGuardKind[] = [];
  for (const g of GUARDS) {
    let hit = g.re.test(bare) || (custom.get(g.kind)?.test(bare) ?? false);
    if (!hit && g.kind === 'path-confinement') hit = /\.startsWith\s*\(/.test(bare) && /\bpath\.resolve\s*\(/.test(bare);
    if (hit) out.push(g.kind);
  }
  return out;
}

function detectSinks(info: FileInfo, from: number, to: number): WorkflowGraphNode['sinks'] {
  const bare = info.masked.bare;
  const body = bare.slice(from, to);
  const lines = info.text.split('\n');
  const seen = new Set<string>();
  const out: WorkflowGraphNode['sinks'] = [];
  for (const p of SINKS) {
    const re = new RegExp(p.re.source, p.re.flags.replace('g', '') + 'g');
    for (const m of body.matchAll(re)) {
      const at = from + (m.index ?? 0);
      if (p.args) {
        const open = bare.indexOf('(', at);
        if (!p.args.test(info.masked.code.slice(open, matchBracket(bare, open)))) continue;
      }
      const line = lineIndexOf(info.starts, at) + 1;
      const key = `${p.kind}:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ kind: p.kind, line, evidence: (lines[line - 1] ?? '').trim().slice(0, 200) });
    }
  }
  // Renamed `child_process` imports: `import { exec as run } ...; run(x)` is a sink too (A10).
  for (const [alias, shellKind] of info.cpAliases) {
    const re = new RegExp(`(?<![\\w$.])${escapeRe(alias)}\\s*\\(`, 'g');
    for (const m of body.matchAll(re)) {
      const at = from + (m.index ?? 0);
      if (shellKind === 'shell') {
        const open = bare.indexOf('(', at);
        if (!SHELL_EXEC_ARGS.test(info.masked.code.slice(open, matchBracket(bare, open)))) continue;
      }
      const line = lineIndexOf(info.starts, at) + 1;
      const key = `shell-rce:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ kind: 'shell-rce', line, evidence: (lines[line - 1] ?? '').trim().slice(0, 200) });
    }
  }
  // `require('child_process').exec` & co: string-literal module name, so match on `code` and only
  // accept when the `require` keyword survives `bare` (i.e. it is code, not a mention in a string).
  for (const p of REQUIRE_SINKS) {
    for (const m of info.masked.code.slice(from, to).matchAll(p.re)) {
      const at = from + (m.index ?? 0);
      if (info.masked.bare.slice(at, at + 7) !== 'require') continue;
      const line = lineIndexOf(info.starts, at) + 1;
      const key = `${p.kind}:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ kind: p.kind, line, evidence: (lines[line - 1] ?? '').trim().slice(0, 200) });
    }
  }
  return out.sort((a, b) => a.line - b.line || a.kind.localeCompare(b.kind));
}

// ---------------------------------------------------------------------------------------
// Graph assembly
// ---------------------------------------------------------------------------------------

function classify(raw: RawNode, sinks: WorkflowGraphNode['sinks'], body: string, lang: Lang): WorkflowNodeKind {
  if (raw.kind) return raw.kind;
  const agentRe = lang === 'js' ? /\bnew\s+(?:Agent|StateGraph)\b|\bStateGraph\s*\(/ : /\b(?:Agent|Crew|StateGraph)\s*\(/;
  if (agentRe.test(body)) return 'agent';
  if (sinks.some((s) => s.kind === 'llm-prompt')) return 'llm-call';
  if (sinks.some((s) => s.kind === 'rag-retrieve')) return 'rag-query';
  return 'helper-fn';
}

const IDENT_CALL_RE = /(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/g;
const IDENT_REF_RE = /(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$])/g;

// ---------------------------------------------------------------------------------------
// Def-use taint summaries (side table; the serialized IR shape is unchanged)
// ---------------------------------------------------------------------------------------

export interface CallSiteSummary {
  to: string;
  line: number;
  /** Offset (LF-normalized text) of the callee expression. */
  offset: number;
  args: AstCallArg[];
}

export interface NodeTaintSummary {
  params: string[];
  restIndex?: number;
  /** `${sinkKind}:${line}` -> which parameters reach that sink's arguments, per mode. */
  sinkFlows: Map<string, FlowMask>;
  callSites: CallSiteSummary[];
}

const SUMMARIES = new WeakMap<WorkflowGraphIR, ReadonlyMap<string, NodeTaintSummary>>();

/** Per-node def-use summaries computed by `buildWorkflowGraph` for this exact graph object. */
export function taintSummariesOf(graph: WorkflowGraphIR): ReadonlyMap<string, NodeTaintSummary> | undefined {
  return SUMMARIES.get(graph);
}

function sanitizersFor(approved: ApprovedSanitizers | undefined): Sanitizers {
  const table = (approved ?? {}) as Record<string, readonly string[] | undefined>;
  const extra = [...(table['ssrf-guard'] ?? []), ...(table['ssrf'] ?? [])].map((n) => n.trim()).filter((n) => n !== '');
  return {
    ssrf: new Set([...BUILTIN_SSRF_SANITIZERS, ...INVERSE_SSRF_GUARDS, ...extra]),
    rce: new Set(BUILTIN_RCE_SANITIZERS),
  };
}

const SHELL_ALWAYS_PY = /^(?:os\.(?:system|popen|exec\w*|spawn\w*)|subprocess\.(?:getoutput|getstatusoutput)|builtins\.(?:exec|eval)|asyncio\.create_subprocess_shell|pty\.spawn)$/;
const SHELL_CTX_PY = /^subprocess\.(?:run|call|Popen|check_output|check_call)$/;
const SSRF_PY = /^(?:requests(?:\.\w+)*\.(?:get|post|put|patch|delete|head|options|request)|httpx(?:\.\w+)*\.(?:get|post|put|patch|delete|head|options|request|stream)|urllib\.request\.(?:urlopen|Request)|aiohttp(?:\.\w+)*\.(?:get|post|put|patch|delete|head|options|request|ws_connect))$/;
const SSRF_JS = /^(?:axios(?:\.\w+)*\.(?:default|get|post|put|patch|delete|head|options|request)|got(?:\.\w+)*\.(?:default|get|post|put|patch|delete|head|stream)|node-fetch\.default|undici\.(?:request|fetch|stream)|https?\.(?:get|request))$/;

/** Sink kind implied by an AST module call (renamed / namespaced imports the text patterns miss). */
function moduleCallSink(c: AstCall, lang: Lang, goFindings?: readonly { ruleId: string; startLine: number }[]): WorkflowSinkKind | null {
  const mc = c.moduleCall;
  if (lang === 'go') {
    if (mc?.module === 'os/exec' && (mc.member === 'Command' || mc.member === 'CommandContext')) {
      const hasRce =
        (goFindings?.some((f) => f.ruleId === 'WF-RCE-SHELL' && f.startLine === c.line) ?? false) ||
        c.args.some((a) => a.flow.rce !== 0);
      return hasRce ? 'shell-rce' : null;
    }
    if ((mc?.module === 'syscall' && mc.member === 'Exec') || (mc?.module === 'os' && mc.member === 'StartProcess')) {
      const hasRce =
        (goFindings?.some((f) => f.ruleId === 'WF-RCE-SHELL' && f.startLine === c.line) ?? false) ||
        c.args.some((a) => a.flow.rce !== 0);
      return hasRce ? 'shell-rce' : null;
    }
    if (
      (mc?.module === 'net/http' && /^(?:Get|Post|PostForm|Head|NewRequest|NewRequestWithContext)$/.test(mc.member)) ||
      /\.Do$/.test(c.calleeText)
    ) {
      const hasSsrf =
        (goFindings?.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED' && f.startLine === c.line) ?? false) ||
        c.args.some((a) => a.flow.ssrf !== 0);
      return hasSsrf ? 'http-ssrf' : null;
    }
    if (
      (mc?.module === 'os' && /^(?:ReadFile|Open|WriteFile|OpenFile|Create|Remove|RemoveAll)$/.test(mc.member)) ||
      (mc?.module === 'io/ioutil' && /^(?:ReadFile|WriteFile)$/.test(mc.member))
    ) {
      return 'filesystem-io';
    }
    return null;
  }
  if (!mc) return null;
  const full = `${mc.module}.${mc.member}`;
  if (lang === 'js') {
    if (mc.module === 'child_process') {
      if (mc.member === 'exec' || mc.member === 'execSync') return 'shell-rce';
      if (/^(?:execFile|execFileSync|spawn|spawnSync)$/.test(mc.member) && SHELL_EXEC_ARGS.test(c.argsText)) return 'shell-rce';
      return null;
    }
    return SSRF_JS.test(full) ? 'http-ssrf' : null;
  }
  if (SHELL_ALWAYS_PY.test(full)) return 'shell-rce';
  if (SHELL_CTX_PY.test(full) && SHELL_EXEC_ARGS.test(c.argsText)) return 'shell-rce';
  return SSRF_PY.test(full) ? 'http-ssrf' : null;
}

/** True when the AST call is the sink that the text detector reported (same kind). */
function callIsSink(c: AstCall, kind: WorkflowSinkKind, info: FileInfo): boolean {
  if (moduleCallSink(c, info.lang, info.goFacts?.findings) === kind) return true;
  if (info.lang === 'go') return false;
  const probe = `${c.calleeText}(`;
  if (SINKS.some((p) => p.kind === kind && new RegExp(p.re.source, p.re.flags.replace('g', '')).test(probe))) return true;
  if (REQUIRE_SINKS.some((p) => p.kind === kind && new RegExp(p.re.source).test(probe))) return true;
  return kind === 'shell-rce' && info.cpAliases.has(c.calleeText);
}

/** Flow into a sink call: SSRF counts only the URL position (first arg / `url=` / Go NewRequest index), RCE every argument. */
function sinkArgFlow(c: AstCall, kind: WorkflowSinkKind): FlowMask {
  let acc = EMPTY_FLOW;
  const goUrlIdx =
    c.moduleCall?.module === 'net/http'
      ? c.moduleCall.member === 'NewRequest'
        ? 1
        : c.moduleCall.member === 'NewRequestWithContext'
          ? 2
          : 0
      : -1;
  c.args.forEach((a, j) => {
    const isUrlArg =
      goUrlIdx >= 0
        ? j === goUrlIdx
        : a.star || (a.name === undefined && j === 0) || a.name === 'url' || /\.request$/.test(c.calleeText);
    if (kind !== 'http-ssrf' || isUrlArg) {
      acc = orFlow(acc, a.flow);
    }
  });
  return acc;
}

const TRACKED_SINKS: ReadonlySet<WorkflowSinkKind> = new Set(['shell-rce', 'http-ssrf']);

export function buildWorkflowGraph(
  files: Readonly<Record<string, string>>,
  opts: BuildWorkflowGraphOptions = {},
): WorkflowGraphIR {
  const custom = customGuardRes(opts.approvedSanitizers);
  const sanitizers = sanitizersFor(opts.approvedSanitizers);
  const infos = new Map<string, FileInfo>();
  const tsconfigs: TsPathConfig[] = [];
  const goMods: { dir: string; module: string }[] = [];
  const goPkgFiles = new Map<string, string[]>();
  const extraNodes: WorkflowGraphNode[] = [];
  let extraGraphFileCount = 0;

  for (const [rawPath, rawText] of Object.entries(files)) {
    const p = normalizeGraphPath(rawPath);
    if (/(?:^|\/)(?:tsconfig|jsconfig)\.json$/.test(p)) {
      const cfg = parseTsconfigPaths(p, normalizeLf(rawText));
      if (cfg) tsconfigs.push(cfg);
      continue;
    }
    if (p === 'go.mod' || p.endsWith('/go.mod')) {
      const mod = parseGoModModule(rawText);
      if (mod) goMods.push({ dir: posixDirname(p), module: mod });
      continue;
    }
    if (p.endsWith('.tf')) {
      const text = normalizeLf(rawText);
      const res = extractIacFindings({ path: p, text, lines: text.split('\n') }, 'tf');
      extraNodes.push(...res.nodes);
      extraGraphFileCount++;
      continue;
    }
    if ((p.endsWith('.yaml') || p.endsWith('.yml')) && !/(?:^|\/)arx\.rules\.ya?ml$/i.test(p)) {
      const text = normalizeLf(rawText);
      const fileIn = { path: p, text, lines: text.split('\n') };
      const iac = extractIacFindings(fileIn, 'yaml');
      const oapi = extractOpenApiManifest(fileIn, 'yaml');
      if (iac.nodes.length + oapi.nodes.length > 0) {
        extraNodes.push(...iac.nodes, ...oapi.nodes);
        extraGraphFileCount++;
      }
      continue;
    }
    if (p.endsWith('.json') && !/(?:^|\/)(?:package|arx\.rules)\.json$/i.test(p)) {
      const text = normalizeLf(rawText);
      const oapi = extractOpenApiManifest({ path: p, text, lines: text.split('\n') }, 'json');
      if (oapi.nodes.length > 0) {
        extraNodes.push(...oapi.nodes);
        extraGraphFileCount++;
      }
      continue;
    }
    const lang = languageOf(p);
    if (!lang) continue;
    const text = normalizeLf(rawText);
    const masked = mask(text, lang);
    if (lang === 'go') {
      const goFacts = analyzeGoFile(p, text, opts.approvedSanitizers);
      const dir = posixDirname(p);
      const pkgList = goPkgFiles.get(dir) ?? [];
      pkgList.push(p);
      goPkgFiles.set(dir, pkgList);
      infos.set(p, {
        path: p,
        lang,
        text,
        masked,
        starts: lineStartOffsets(text),
        framework: goFacts.framework,
        aliases: new Map(),
        starExports: [],
        defaultExport: null,
        rawNodes: [],
        cpAliases: new Map(),
        facts: goFacts,
        goFacts,
        goDirAliases: new Map(),
      });
      continue;
    }
    infos.set(p, {
      path: p,
      lang,
      text,
      masked,
      starts: lineStartOffsets(text),
      framework: detectFramework(masked.code),
      aliases: new Map(),
      starExports: [],
      defaultExport: null,
      rawNodes: [],
      cpAliases: new Map(),
      facts: lang === 'js' ? analyzeTsFile(p, text, sanitizers) : analyzePyFile(text, sanitizers),
      goDirAliases: new Map(),
    });
  }
  for (const list of goPkgFiles.values()) list.sort();
  goMods.sort((a, b) => b.dir.length - a.dir.length || (a.dir < b.dir ? -1 : a.dir > b.dir ? 1 : 0));
  const keys = new Set(infos.keys());
  const paths = [...keys].sort();
  // Deepest tsconfig first, so the nearest one wins.
  tsconfigs.sort((a, b) => b.dir.length - a.dir.length || (a.dir < b.dir ? -1 : a.dir > b.dir ? 1 : 0));

  const resolveGoImportDir = (fromFile: string, impPath: string): string | null => {
    for (const gm of goMods) {
      if (gm.dir !== '' && !fromFile.startsWith(`${gm.dir}/`)) continue;
      if (impPath === gm.module && goPkgFiles.has(gm.dir)) return gm.dir;
      if (impPath.startsWith(`${gm.module}/`)) {
        const rel = impPath.slice(gm.module.length + 1);
        const candidate = gm.dir ? `${gm.dir}/${rel}` : rel;
        if (goPkgFiles.has(candidate)) return candidate;
      }
    }
    if (goPkgFiles.has(impPath)) return impPath;
    // Fallback: match a repo directory whose suffix equals the last segment(s) of the import path
    for (const dir of goPkgFiles.keys()) {
      if (dir !== '' && impPath.endsWith(`/${dir}`)) return dir;
    }
    return null;
  };

  const resolveSpec: SpecResolver = (fromFile, spec) => {
    const rel = resolveJsSpecifier(fromFile, spec, keys);
    if (rel) return rel;
    if (spec.startsWith('.')) return null;
    for (const cfg of tsconfigs) {
      if (cfg.dir !== '' && !fromFile.startsWith(`${cfg.dir}/`)) continue;
      for (const base of tsconfigCandidates(cfg, spec)) {
        const hit = probeJsBase(base, keys);
        if (hit) return hit;
      }
    }
    return null;
  };

  const imports: WorkflowImportEdge[] = [];
  for (const p of paths) {
    const info = infos.get(p) as FileInfo;
    if (info.lang === 'go') {
      for (const imp of info.facts.imports) {
        if (imp.local === '_') continue;
        const targetDir = resolveGoImportDir(p, imp.spec);
        if (targetDir === null) continue;
        info.goDirAliases.set(imp.local, targetDir);
        for (const toFile of goPkgFiles.get(targetDir) ?? []) {
          imports.push({ fromFile: p, toFile, importedSymbol: '*', localAlias: imp.local, line: imp.line });
        }
      }
      const haveGo = new Set<string>();
      for (const u of info.facts.units) {
        if (u.kind === 'anonymous') {
          const sym = `handler@L${u.startLine}`;
          if (!haveGo.has(sym)) {
            haveGo.add(sym);
            info.rawNodes.push({
              symbolName: sym,
              kind: 'tool-handler',
              startOff: u.startOffset,
              endOff: u.endOffset,
              exported: false,
              countReferences: false,
              isFunction: false,
            });
          }
          continue;
        }
        if (u.name === '' || haveGo.has(u.name)) continue;
        haveGo.add(u.name);
        info.rawNodes.push({
          symbolName: u.name,
          kind: null,
          startOff: u.startOffset,
          endOff: u.endOffset,
          exported: u.exported,
          countReferences: false,
          isFunction: true,
        });
      }
      continue;
    }
    parseImports(info, keys, imports, resolveSpec);
    if (info.lang === 'js') {
      collectJsCpAliases(info);
      extractJsNodes(info);
    } else extractPyNodes(info);
    // AST-only nodes: class / object-literal methods, and functions the text pass missed.
    const have = new Set(info.rawNodes.map((r) => r.symbolName));
    for (const u of info.facts.units) {
      if (u.name === '' || have.has(u.name)) continue;
      if (u.kind === 'function' && info.lang === 'py') continue; // nested-def shadows etc.
      have.add(u.name);
      info.rawNodes.push({
        symbolName: u.name,
        kind: null,
        startOff: u.startOffset,
        endOff: u.endOffset,
        exported: u.exported,
        countReferences: false,
        isFunction: true,
      });
    }
  }

  // Materialize nodes (sinks, guards, kind) with stable unique ids.
  const nodes = new Map<string, WorkflowGraphNode>();
  const rawById = new Map<string, { raw: RawNode; info: FileInfo; unit: AstUnit | null }>();
  for (const p of paths) {
    const info = infos.get(p) as FileInfo;
    const sorted = [...info.rawNodes].sort((a, b) => a.startOff - b.startOff);
    for (const raw of sorted) {
      const startLine = lineIndexOf(info.starts, raw.startOff) + 1;
      let id = `${p}::${raw.symbolName}`;
      let symbolName = raw.symbolName;
      if (nodes.has(id)) {
        symbolName = `${raw.symbolName}@L${startLine}`;
        id = `${p}::${symbolName}`;
      }
      const endLine = lineIndexOf(info.starts, Math.max(raw.endOff - 1, raw.startOff)) + 1;
      const unit = unitFor(info, raw, startLine, endLine);
      // A text-detected RCE/SSRF "sink" with no AST call on its line is a declaration such as a
      // method named `exec(cmd) {`, not a call. For Go, sinks come strictly from the Go AST.
      const sinks =
        info.lang === 'go'
          ? []
          : detectSinks(info, raw.startOff, raw.endOff).filter(
              (sk) => !unit || !raw.isFunction || !TRACKED_SINKS.has(sk.kind) || unit.calls.some((c) => c.line === sk.line),
            );
      // Renamed / namespaced module calls the text patterns miss (`proc.execSync`, `sp.run`, Go `osexec.Command`).
      for (const c of unit?.calls ?? []) {
        const kind = moduleCallSink(c, info.lang, info.goFacts?.findings);
        if (!kind || sinks.some((s) => s.kind === kind && s.line === c.line)) continue;
        sinks.push({ kind, line: c.line, evidence: (info.text.split('\n')[c.line - 1] ?? '').trim().slice(0, 200) });
      }
      sinks.sort((a, b) => a.line - b.line || a.kind.localeCompare(b.kind));
      const bareBody = info.masked.bare.slice(raw.startOff, raw.endOff);
      nodes.set(id, {
        id,
        filePath: p,
        symbolName,
        kind: classify(raw, sinks, bareBody, info.lang),
        language: info.lang,
        startLine,
        endLine,
        exported: raw.exported,
        framework: info.framework,
        sinks,
        guards: detectGuards(bareBody, custom),
        callees: [],
      });
      rawById.set(id, { raw, info, unit });
    }
  }

  const resolveSymbol = (file: string, symbol: string, depth = 0): string | null => {
    if (depth > 6) return null;
    const info = infos.get(file);
    if (!info) return null;
    const sym = symbol === 'default' ? (info.defaultExport ?? 'default') : symbol;
    if (nodes.has(`${file}::${sym}`)) return `${file}::${sym}`;
    const alias = info.aliases.get(sym);
    if (alias && alias.symbol !== '*') {
      const r = resolveSymbol(alias.toFile, alias.symbol, depth + 1);
      if (r) return r;
    }
    for (const star of info.starExports) {
      const r = resolveSymbol(star, sym, depth + 1);
      if (r) return r;
    }
    return null;
  };

  /** `${owner}.${prop}` (class static / instance method, object-literal method) behind re-exports. */
  const resolveMember = (file: string, owner: string, prop: string, depth = 0): string | null => {
    if (depth > 6) return null;
    const info = infos.get(file);
    if (!info) return null;
    const sym = owner === 'default' ? (info.defaultExport ?? 'default') : owner;
    if (nodes.has(`${file}::${sym}.${prop}`)) return `${file}::${sym}.${prop}`;
    const alias = info.aliases.get(sym);
    if (alias && alias.symbol !== '*') {
      const r = resolveMember(alias.toFile, alias.symbol, prop, depth + 1);
      if (r) return r;
    }
    for (const star of info.starExports) {
      const r = resolveMember(star, sym, prop, depth + 1);
      if (r) return r;
    }
    return null;
  };

  /** Resolve a Go symbol in a target directory (or same-package sibling files). */
  const resolveGoInDir = (dir: string, symbol: string, requirePkg?: string): { id: string; file: string } | null => {
    for (const f of goPkgFiles.get(dir) ?? []) {
      const targetInfo = infos.get(f);
      if (requirePkg !== undefined && targetInfo?.goFacts?.packageName !== requirePkg) continue;
      if (nodes.has(`${f}::${symbol}`)) return { id: `${f}::${symbol}`, file: f };
      // Match receiver method `*.Symbol`
      for (const id of nodes.keys()) {
        if (id.startsWith(`${f}::`) && id.endsWith(`.${symbol}`)) return { id, file: f };
      }
    }
    return null;
  };

  /** Resolve a (possibly dotted) local name used in `file` to `{ target node id, importedFrom }`. */
  const resolveName = (info: FileInfo, name: string): { id: string | null; importedFrom?: string } | null => {
    const segs = name.split('.');
    if (info.lang === 'go') {
      if (segs.length === 1) {
        if (nodes.has(`${info.path}::${name}`)) return { id: `${info.path}::${name}` };
        // Dot-imported package lookup
        const dotDir = info.goDirAliases.get('.');
        if (dotDir !== undefined) {
          const hit = resolveGoInDir(dotDir, name);
          if (hit) return { id: hit.id, importedFrom: hit.file };
        }
        // Same-package sibling `.go` file in the same directory
        const sib = resolveGoInDir(posixDirname(info.path), name, info.goFacts?.packageName);
        if (sib && sib.file !== info.path) return { id: sib.id, importedFrom: sib.file };
        return null;
      }
      const pkgAlias = segs[0] as string;
      const sym = segs[segs.length - 1] as string;
      const targetDir = info.goDirAliases.get(pkgAlias);
      if (targetDir !== undefined) {
        const hit = resolveGoInDir(targetDir, sym);
        if (hit) return { id: hit.id, importedFrom: hit.file };
      }
      // Receiver method call `s.Method` in same file or same-package sibling
      const samePkg = resolveGoInDir(posixDirname(info.path), sym, info.goFacts?.packageName);
      if (samePkg) return samePkg.file === info.path ? { id: samePkg.id } : { id: samePkg.id, importedFrom: samePkg.file };
      return null;
    }
    if (segs.length === 1) {
      const alias = info.aliases.get(name);
      if (alias && alias.symbol !== '*') return { id: resolveSymbol(alias.toFile, alias.symbol), importedFrom: alias.toFile };
      if (nodes.has(`${info.path}::${name}`)) return { id: `${info.path}::${name}` };
      return null;
    }
    for (let k = segs.length - 1; k >= 1; k--) {
      const alias = info.aliases.get(segs.slice(0, k).join('.'));
      if (alias?.symbol === '*' && segs.length - k === 1) {
        return { id: resolveSymbol(alias.toFile, segs[k] as string), importedFrom: alias.toFile };
      }
    }
    return null;
  };

  const resolveModule = (info: FileInfo, spec: string): string | null =>
    info.lang === 'js' ? resolveSpec(info.path, spec) : resolvePyModule(info.path, spec, keys);

  /** `Owner.prop` where Owner is a local / imported class or object, or `pkg.Owner` via a namespace. */
  const resolveOwnerMember = (info: FileInfo, owner: string, prop: string): { id: string | null; importedFrom?: string } | null => {
    const segs = owner.split('.');
    if (segs.length > 1) {
      const alias = info.aliases.get(segs.slice(0, -1).join('.'));
      if (alias?.symbol === '*') return { id: resolveMember(alias.toFile, segs[segs.length - 1] as string, prop), importedFrom: alias.toFile };
      return null;
    }
    if (nodes.has(`${info.path}::${owner}.${prop}`)) return { id: `${info.path}::${owner}.${prop}` };
    const alias = info.aliases.get(owner);
    if (alias && alias.symbol !== '*') return { id: resolveMember(alias.toFile, alias.symbol, prop), importedFrom: alias.toFile };
    return null;
  };

  const resolveCall = (info: FileInfo, c: AstCall, className: string | undefined): { id: string | null; importedFrom?: string } | null => {
    const d = c.callee;
    if (!d) return null;
    if (d.k === 'ident') return resolveName(info, d.name);
    if (d.k === 'module-member') {
      const f = resolveModule(info, d.spec);
      return f ? { id: resolveSymbol(f, d.name), importedFrom: f } : null;
    }
    const b = d.base;
    switch (b.k) {
      case 'this':
        return className !== undefined && nodes.has(`${info.path}::${className}.${d.prop}`) ? { id: `${info.path}::${className}.${d.prop}` } : null;
      case 'module': {
        const f = resolveModule(info, b.spec);
        return f ? { id: resolveSymbol(f, d.prop), importedFrom: f } : null;
      }
      case 'new':
        return resolveOwnerMember(info, b.className, d.prop);
      case 'ident': {
        if (info.lang === 'go') return resolveName(info, `${b.name}.${d.prop}`);
        const alias = info.aliases.get(b.name);
        if (alias?.symbol === '*') return { id: resolveSymbol(alias.toFile, d.prop), importedFrom: alias.toFile };
        return resolveOwnerMember(info, b.name, d.prop);
      }
      case 'expr': {
        if (b.text === '') return null;
        const owner = resolveOwnerMember(info, b.text, d.prop); // `pkg.Helper.run(x)`
        return owner?.id ? owner : resolveName(info, `${b.text}.${d.prop}`);
      }
    }
  };

  // `registerTool(handler)` / `add_tool(handler)`: the handler is an LLM-reachable tool entrypoint.
  for (const p of paths) {
    const info = infos.get(p) as FileInfo;
    for (const reg of info.facts.registrations) {
      const segs = reg.handler.split('.');
      const r =
        segs.length === 2 && nodes.has(`${p}::${reg.handler}`)
          ? { id: `${p}::${reg.handler}` }
          : segs.length === 2
            ? (resolveOwnerMember(info, segs[0] as string, segs[1] as string) ?? resolveName(info, reg.handler))
            : resolveName(info, reg.handler);
      const n = r?.id ? nodes.get(r.id) : undefined;
      if (n && n.kind !== 'mcp-server' && n.kind !== 'agent') n.kind = 'tool-handler';
    }
  }

  const calls: WorkflowCallEdge[] = [];
  const callKeys = new Set<string>();
  const summaries = new Map<string, NodeTaintSummary>();
  for (const [id, node] of nodes) {
    const { raw, info, unit } = rawById.get(id) as { raw: RawNode; info: FileInfo; unit: AstUnit | null };
    const body = info.masked.bare.slice(raw.startOff, raw.endOff);
    const calleeKeys = new Set<string>();
    const record = (name: string, line: number, r: { id: string | null; importedFrom?: string }): void => {
      const ck = `${name}:${line}`;
      if (!calleeKeys.has(ck)) {
        calleeKeys.add(ck);
        node.callees.push(r.importedFrom ? { name, line, importedFrom: r.importedFrom } : { name, line });
      }
      if (r.id) {
        const ek = `${id}>${r.id}>${line}`;
        if (!callKeys.has(ek)) {
          callKeys.add(ek);
          calls.push({ fromNodeId: id, toNodeId: r.id, line });
        }
      }
    };
    const consider = (name: string, offset: number): void => {
      const r = resolveName(info, name);
      if (!r || r.id === id) return;
      record(name, lineIndexOf(info.starts, raw.startOff + offset) + 1, r);
    };
    for (const m of body.matchAll(IDENT_CALL_RE)) {
      const before = body.slice(Math.max(0, (m.index ?? 0) - 12), m.index ?? 0);
      if (/\b(?:function\s*\*?|def)\s+$/.test(before)) continue; // a definition, not a call
      consider(m[1] ?? '', m.index ?? 0);
    }
    if (raw.countReferences) for (const m of body.matchAll(IDENT_REF_RE)) consider(m[1] ?? '', m.index ?? 0);

    if (unit) {
      const summary: NodeTaintSummary = { params: unit.params, sinkFlows: new Map(), callSites: [] };
      if (unit.restIndex !== undefined) summary.restIndex = unit.restIndex;
      for (const c of unit.calls) {
        const r = resolveCall(info, c, unit.className);
        if (!r?.id || r.id === id) continue;
        record(c.calleeText, c.line, r);
        summary.callSites.push({ to: r.id, line: c.line, offset: c.offset, args: c.args });
      }
      for (const sink of node.sinks) {
        if (!TRACKED_SINKS.has(sink.kind)) continue;
        const onLine = unit.calls.filter((c) => c.line === sink.line);
        const matched = onLine.filter((c) => callIsSink(c, sink.kind, info));
        const flow =
          matched.length > 0
            ? matched.reduce<FlowMask>((acc, c) => orFlow(acc, sinkArgFlow(c, sink.kind)), EMPTY_FLOW)
            : onLine.length > 0
              ? onLine.reduce<FlowMask>((acc, c) => orFlow(acc, sinkArgFlow(c, 'shell-rce')), EMPTY_FLOW)
              : FULL_FLOW;
        const key = `${sink.kind}:${sink.line}`;
        summary.sinkFlows.set(key, orFlow(summary.sinkFlows.get(key) ?? EMPTY_FLOW, flow));
      }
      summaries.set(id, summary);
    }
    node.callees.sort((a, b) => a.line - b.line || a.name.localeCompare(b.name));
  }

  // Enrich JS/TS/Py files with E3.2 framework extractors (Anthropic Agent SDK, Temporal, Bedrock, Vertex AI)
  // without altering sinks on existing nodes.
  for (const p of paths) {
    const info = infos.get(p) as FileInfo;
    if (info.lang !== 'js' && info.lang !== 'py') continue;
    const fileInput = { path: p, text: info.text, lines: info.text.split('\n') };
    const results = [
      extractAnthropicAgentSdk(fileInput, info.lang),
      extractTemporalWorkflows(fileInput, info.lang),
      extractCloudAgentFrameworks(fileInput, info.lang),
    ];
    for (const res of results) {
      if (res.framework) {
        for (const n of nodes.values()) {
          if (n.filePath === p && n.framework === 'generic') n.framework = res.framework;
        }
      }
      for (const fnNode of res.nodes) {
        const existing = nodes.get(fnNode.id);
        if (existing) {
          if (existing.kind === 'helper-fn') existing.kind = fnNode.kind;
          if (existing.framework === 'generic' && fnNode.framework) existing.framework = fnNode.framework;
        } else {
          nodes.set(fnNode.id, fnNode);
        }
      }
      for (const reg of res.toolRegistrations) {
        const existing = nodes.get(`${p}::${reg.handler}`);
        if (existing && existing.kind === 'helper-fn') existing.kind = reg.kind;
      }
    }
  }

  // Add E3.1 IaC (`iac-resource`) and E3.2 OpenAPI (`api-operation`) nodes.
  for (const en of extraNodes) {
    if (!nodes.has(en.id)) nodes.set(en.id, en);
  }

  const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  const graph: WorkflowGraphIR = {
    graphVersion: '1',
    fileCount: infos.size + extraGraphFileCount,
    nodes: [...nodes.values()].sort((a, b) => cmp(a.id, b.id)),
    imports: imports.sort(
      (a, b) => cmp(a.fromFile, b.fromFile) || a.line - b.line || cmp(a.localAlias, b.localAlias) || cmp(a.toFile, b.toFile),
    ),
    calls: calls.sort((a, b) => cmp(a.fromNodeId, b.fromNodeId) || a.line - b.line || cmp(a.toNodeId, b.toNodeId)),
  };
  SUMMARIES.set(graph, summaries);
  return graph;
}

/** The AST unit backing a text-detected node: same-named function / method, or a registration's handler. */
function unitFor(info: FileInfo, raw: RawNode, startLine: number, endLine: number): AstUnit | null {
  const units = info.facts.units;
  if (raw.isFunction) {
    return units.find((u) => u.name === raw.symbolName && u.startLine >= startLine && u.startLine <= endLine) ?? null;
  }
  // Registration (`server.tool(...)`, `tool({...})`, `setRequestHandler(...)`): its last inline handler.
  const inside = units.filter((u) => u.kind === 'anonymous' && u.startOffset >= raw.startOff && u.endOffset <= raw.endOff);
  return inside.length > 0 ? (inside[inside.length - 1] as AstUnit) : null;
}
