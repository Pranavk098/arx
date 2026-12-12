/**
 * Deterministic cross-file `WorkflowGraphIR` builder.
 *
 * Operates only on the in-memory `files` map (repo-relative path -> text): imports are
 * resolved against its keys, never the filesystem. Text is LF-normalized first so every
 * line number and offset agrees with the Verifier Kernel's grounding view of the file.
 */
import { normalizeLf } from '@arx-sec/verifier-kernel';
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

type Lang = 'js' | 'py';
type Framework = NonNullable<WorkflowGraphNode['framework']>;

const JS_EXTS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];

export function languageOf(filePath: string): Lang | null {
  if (filePath.endsWith('.py')) return 'py';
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
  let i = 0;
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    const lineComment = lang === 'js' ? c === '/' && d === '/' : c === '#';
    if (lineComment) {
      let j = src.indexOf('\n', i);
      if (j < 0) j = n;
      blank(code, i, j);
      blank(bare, i, j);
      i = j;
      continue;
    }
    if (lang === 'js' && c === '/' && d === '*') {
      let j = src.indexOf('*/', i + 2);
      j = j < 0 ? n : j + 2;
      blank(code, i, j);
      blank(bare, i, j);
      i = j;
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
  const base = posixJoin(posixDirname(fromFile), spec);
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

function parseImports(info: FileInfo, keys: ReadonlySet<string>, edges: WorkflowImportEdge[]): void {
  const { path: from, masked, starts } = info;
  const src = masked.code;
  const add = (toFile: string, symbol: string, local: string, offset: number): void => {
    info.aliases.set(local, { toFile, symbol });
    edges.push({ fromFile: from, toFile, importedSymbol: symbol, localAlias: local, line: lineIndexOf(starts, offset) + 1 });
  };

  if (info.lang === 'js') {
    // The clause alphabet (identifiers, `{}`, `,`, `*`, whitespace) keeps a match inside one statement.
    const importRe = /(^|[;\n])(\s*)(import|export)\s+(type\s+)?([\w$\s,{}*]*?)\s*\bfrom\s*(['"])([^'"\n]+)\6/g;
    for (const m of src.matchAll(importRe)) {
      if (m[4]) continue; // type-only
      const isExport = m[3] === 'export';
      const clause = (m[5] ?? '').trim();
      const toFile = resolveJsSpecifier(from, m[7] ?? '', keys);
      if (!toFile) continue;
      const offset = (m.index ?? 0) + (m[1]?.length ?? 0) + (m[2]?.length ?? 0);
      if (isExport && clause === '*') {
        info.starExports.push(toFile);
        edges.push({ fromFile: from, toFile, importedSymbol: '*', localAlias: '*', line: lineIndexOf(starts, offset) + 1 });
        continue;
      }
      const ns = /\*\s*as\s+([A-Za-z_$][\w$]*)/.exec(clause);
      if (ns?.[1]) add(toFile, '*', ns[1], offset);
      const def = /^([A-Za-z_$][\w$]*)\s*(?:,|$)/.exec(clause);
      if (def?.[1] && !isExport) add(toFile, 'default', def[1], offset);
      const named = /\{([^}]*)\}/.exec(clause);
      for (const part of named?.[1]?.split(',') ?? []) {
        const pm = /^\s*(?:type\s+)?([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
        if (pm?.[1] && !/^\s*type\s/.test(part)) add(toFile, pm[1], pm[2] ?? pm[1], offset);
      }
    }
    const requireRe =
      /\b(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*(['"])([^'"\n]+)\2\s*\)/g;
    for (const m of src.matchAll(requireRe)) {
      const toFile = resolveJsSpecifier(from, m[3] ?? '', keys);
      if (!toFile) continue;
      const target = m[1] ?? '';
      const offset = m.index ?? 0;
      if (!target.startsWith('{')) {
        add(toFile, '*', target, offset);
        continue;
      }
      for (const part of target.slice(1, -1).split(',')) {
        const pm = /^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$/.exec(part);
        if (pm?.[1]) add(toFile, pm[1], pm[2] ?? pm[1], offset);
      }
    }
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

export function buildWorkflowGraph(
  files: Readonly<Record<string, string>>,
  opts: BuildWorkflowGraphOptions = {},
): WorkflowGraphIR {
  const custom = customGuardRes(opts.approvedSanitizers);
  const infos = new Map<string, FileInfo>();
  for (const [rawPath, rawText] of Object.entries(files)) {
    const p = normalizeGraphPath(rawPath);
    const lang = languageOf(p);
    if (!lang) continue;
    const text = normalizeLf(rawText);
    const masked = mask(text, lang);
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
    });
  }
  const keys = new Set(infos.keys());
  const paths = [...keys].sort();

  const imports: WorkflowImportEdge[] = [];
  for (const p of paths) {
    const info = infos.get(p) as FileInfo;
    parseImports(info, keys, imports);
    if (info.lang === 'js') {
      collectJsCpAliases(info);
      extractJsNodes(info);
    } else extractPyNodes(info);
  }

  // Materialize nodes (sinks, guards, kind) with stable unique ids.
  const nodes = new Map<string, WorkflowGraphNode>();
  const rawById = new Map<string, { raw: RawNode; info: FileInfo }>();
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
      const sinks = detectSinks(info, raw.startOff, raw.endOff);
      const bareBody = info.masked.bare.slice(raw.startOff, raw.endOff);
      nodes.set(id, {
        id,
        filePath: p,
        symbolName,
        kind: classify(raw, sinks, bareBody, info.lang),
        language: info.lang,
        startLine,
        endLine: lineIndexOf(info.starts, Math.max(raw.endOff - 1, raw.startOff)) + 1,
        exported: raw.exported,
        framework: info.framework,
        sinks,
        guards: detectGuards(bareBody, custom),
        callees: [],
      });
      rawById.set(id, { raw, info });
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

  /** Resolve a (possibly dotted) local name used in `file` to `{ target node id, importedFrom }`. */
  const resolveName = (info: FileInfo, name: string): { id: string | null; importedFrom?: string } | null => {
    const segs = name.split('.');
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

  const calls: WorkflowCallEdge[] = [];
  const callKeys = new Set<string>();
  for (const [id, node] of nodes) {
    const { raw, info } = rawById.get(id) as { raw: RawNode; info: FileInfo };
    const body = info.masked.bare.slice(raw.startOff, raw.endOff);
    const calleeKeys = new Set<string>();
    const consider = (name: string, offset: number): void => {
      const r = resolveName(info, name);
      if (!r || r.id === id) return;
      const line = lineIndexOf(info.starts, raw.startOff + offset) + 1;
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
    for (const m of body.matchAll(IDENT_CALL_RE)) {
      const before = body.slice(Math.max(0, (m.index ?? 0) - 12), m.index ?? 0);
      if (/\b(?:function\s*\*?|def)\s+$/.test(before)) continue; // a definition, not a call
      consider(m[1] ?? '', m.index ?? 0);
    }
    if (raw.countReferences) for (const m of body.matchAll(IDENT_REF_RE)) consider(m[1] ?? '', m.index ?? 0);
    node.callees.sort((a, b) => a.line - b.line || a.name.localeCompare(b.name));
  }

  const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  return {
    graphVersion: '1',
    fileCount: infos.size,
    nodes: [...nodes.values()].sort((a, b) => cmp(a.id, b.id)),
    imports: imports.sort(
      (a, b) => cmp(a.fromFile, b.fromFile) || a.line - b.line || cmp(a.localAlias, b.localAlias) || cmp(a.toFile, b.toFile),
    ),
    calls: calls.sort((a, b) => cmp(a.fromNodeId, b.fromNodeId) || a.line - b.line || cmp(a.toNodeId, b.toNodeId)),
  };
}
