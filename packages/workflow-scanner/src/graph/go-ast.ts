/**
 * Zero-dependency Go lexer, lightweight AST parser, and intra-procedural def-use taint analyzer
 * for `WorkflowGraphIR` and grounded workflow security findings.
 *
 * Pure TypeScript, single-pass O(n) lexing: handles `//` and non-nested `/* ... *\/` comments,
 * rune literals (`'...'`), interpreted strings (`"..."`), and multi-line raw backtick strings
 * (`` `...` ``) without confusing delimiters inside strings or runes.
 */
import path from 'node:path';
import { normalizeLf } from '@arx-sec/verifier-kernel';
import { redactSecret, redactSecrets } from '../rules.js';
import {
  type AstCall,
  type AstCallArg,
  type AstImport,
  type AstRegistration,
  type AstUnit,
  BUILTIN_RCE_SANITIZERS,
  BUILTIN_SSRF_SANITIZERS,
  EMPTY_FLOW,
  type FileFacts,
  type FlowMask,
  INVERSE_SSRF_GUARDS,
  paramBit,
} from './ts-ast.js';
import type { ApprovedSanitizers, ExtractedFinding, WorkflowFramework } from './types.js';

// ---------------------------------------------------------------------------------------
// Public AST & Token Types
// ---------------------------------------------------------------------------------------

export type GoTokenKind =
  | 'ident'
  | 'string'
  | 'raw-string'
  | 'rune'
  | 'number'
  | 'op'
  | 'punct'
  | 'newline'
  | 'eof';

export interface GoToken {
  kind: GoTokenKind;
  /** Unquoted text for string/raw-string/rune; source text for other kinds. */
  value: string;
  /** Original source slice. */
  raw: string;
  /** UTF-16 offset into the source string. */
  offset: number;
  /** End UTF-16 offset (exclusive). */
  end: number;
  /** 1-based line number where the token starts. */
  line: number;
}

export interface GoImportSpec {
  path: string;
  /** Local package identifier (`exec`, `osexec`, `.`, `_`). */
  alias: string;
  isDot: boolean;
  isBlank: boolean;
  line: number;
  offset: number;
}

export interface GoFuncParam {
  name: string;
  typeText: string;
  isVariadic: boolean;
}

export interface GoFuncDecl {
  name: string;
  receiverType?: string;
  receiverVar?: string;
  /** `Name` for package funcs, `ReceiverType.Name` for methods. */
  fullName: string;
  params: GoFuncParam[];
  exported: boolean;
  startOffset: number;
  endOffset: number;
  startLine: number;
  endLine: number;
  /** Token index of the opening `{` of the function body (or -1 for bodyless declarations). */
  bodyStartIdx: number;
  /** Token index of the closing `}` of the function body (or -1). */
  bodyEndIdx: number;
}

export interface GoProgram {
  packageName: string;
  imports: GoImportSpec[];
  functions: GoFuncDecl[];
  tokens: GoToken[];
}

export interface GoFileFacts extends FileFacts {
  packageName: string;
  importAliases: ReadonlyMap<string, string>;
  framework: WorkflowFramework;
  findings: ExtractedFinding[];
}

// ---------------------------------------------------------------------------------------
// Single-Pass O(n) Go Lexer
// ---------------------------------------------------------------------------------------

const GO_MULTI_OPS = [
  '...',
  '<<=',
  '>>=',
  '&^=',
  ':=',
  '<-',
  '&&',
  '||',
  '==',
  '!=',
  '<=',
  '>=',
  '<<',
  '>>',
  '&^',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '&=',
  '|=',
  '^=',
  '++',
  '--',
] as const;

const GO_PUNCT = new Set(['(', ')', '{', '}', '[', ']', ',', ';', '.', ':']);
const IDENT_START = /[\p{L}_]/u;
const IDENT_PART = /[\p{L}\p{N}_]/u;

function unescapeGoString(inner: string): string {
  let out = '';
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i] as string;
    if (ch !== '\\' || i + 1 >= inner.length) {
      out += ch;
      continue;
    }
    const next = inner[++i] as string;
    switch (next) {
      case 'n':
        out += '\n';
        break;
      case 'r':
        out += '\r';
        break;
      case 't':
        out += '\t';
        break;
      case '\\':
        out += '\\';
        break;
      case '"':
        out += '"';
        break;
      case "'":
        out += "'";
        break;
      default:
        out += '\\' + next;
        break;
    }
  }
  return out;
}

export function tokenizeGo(src: string): GoToken[] {
  const tokens: GoToken[] = [];
  const n = src.length;
  let i = 0;
  let line = 1;

  while (i < n) {
    const ch = src[i] as string;

    // Whitespace (non-newline)
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\f') {
      i++;
      continue;
    }

    // Newline
    if (ch === '\n') {
      const prev = tokens[tokens.length - 1];
      if (!prev || prev.kind !== 'newline') {
        tokens.push({ kind: 'newline', value: '\n', raw: '\n', offset: i, end: i + 1, line });
      }
      line++;
      i++;
      continue;
    }

    // Line comment `// ...`
    if (ch === '/' && src[i + 1] === '/') {
      i += 2;
      while (i < n && src[i] !== '\n') i++;
      continue;
    }

    // Block comment `/* ... */` (non-nested in Go)
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n) {
        if (src[i] === '*' && src[i + 1] === '/') {
          i += 2;
          break;
        }
        if (src[i] === '\n') line++;
        i++;
      }
      continue;
    }

    // Raw backtick string literal `` `...` `` (no escape processing, spans newlines)
    if (ch === '`') {
      const start = i;
      const startLine = line;
      i++;
      while (i < n && src[i] !== '`') {
        if (src[i] === '\n') line++;
        i++;
      }
      const valueEnd = i;
      if (i < n && src[i] === '`') i++;
      const raw = src.slice(start, i);
      const value = src.slice(start + 1, valueEnd);
      tokens.push({ kind: 'raw-string', value, raw, offset: start, end: i, line: startLine });
      continue;
    }

    // Interpreted string literal `"..."`
    if (ch === '"') {
      const start = i;
      const startLine = line;
      i++;
      while (i < n && src[i] !== '"' && src[i] !== '\n') {
        if (src[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        i++;
      }
      const valueEnd = i;
      if (i < n && src[i] === '"') i++;
      const raw = src.slice(start, i);
      const value = unescapeGoString(src.slice(start + 1, valueEnd));
      tokens.push({ kind: 'string', value, raw, offset: start, end: i, line: startLine });
      continue;
    }

    // Rune literal `'...'` (prevents `'"'` or `'/'` from opening strings/comments)
    if (ch === "'") {
      const start = i;
      const startLine = line;
      i++;
      while (i < n && src[i] !== "'" && src[i] !== '\n') {
        if (src[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        i++;
      }
      const valueEnd = i;
      if (i < n && src[i] === "'") i++;
      const raw = src.slice(start, i);
      const value = src.slice(start + 1, valueEnd);
      tokens.push({ kind: 'rune', value, raw, offset: start, end: i, line: startLine });
      continue;
    }

    // Identifier / keyword
    if (IDENT_START.test(ch)) {
      const start = i;
      i++;
      while (i < n && IDENT_PART.test(src[i] as string)) i++;
      const raw = src.slice(start, i);
      tokens.push({ kind: 'ident', value: raw, raw, offset: start, end: i, line });
      continue;
    }

    // Numeric literal
    if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(src[i + 1] ?? ''))) {
      const start = i;
      if (ch === '0' && /[xXoObB]/.test(src[i + 1] ?? '')) {
        i += 2;
        while (i < n && /[0-9a-fA-F_pP+-]/.test(src[i] as string)) {
          if ((src[i] === '+' || src[i] === '-') && !/[pP]/.test(src[i - 1] ?? '')) break;
          i++;
        }
      } else {
        while (i < n && /[0-9_]/.test(src[i] as string)) i++;
        if (src[i] === '.' && /[0-9]/.test(src[i + 1] ?? '')) {
          i++;
          while (i < n && /[0-9_]/.test(src[i] as string)) i++;
        }
        if (/[eE]/.test(src[i] ?? '')) {
          i++;
          if (src[i] === '+' || src[i] === '-') i++;
          while (i < n && /[0-9_]/.test(src[i] as string)) i++;
        }
        if (src[i] === 'i') i++;
      }
      const raw = src.slice(start, i);
      tokens.push({ kind: 'number', value: raw, raw, offset: start, end: i, line });
      continue;
    }

    // Multi-char operators
    let matchedOp: string | null = null;
    for (const op of GO_MULTI_OPS) {
      if (src.startsWith(op, i)) {
        matchedOp = op;
        break;
      }
    }
    if (matchedOp) {
      tokens.push({ kind: 'op', value: matchedOp, raw: matchedOp, offset: i, end: i + matchedOp.length, line });
      i += matchedOp.length;
      continue;
    }

    // Single-char punctuators & operators
    if (GO_PUNCT.has(ch)) {
      tokens.push({ kind: 'punct', value: ch, raw: ch, offset: i, end: i + 1, line });
      i++;
      continue;
    }

    tokens.push({ kind: 'op', value: ch, raw: ch, offset: i, end: i + 1, line });
    i++;
  }

  tokens.push({ kind: 'eof', value: '', raw: '', offset: n, end: n, line });
  return tokens;
}

// ---------------------------------------------------------------------------------------
// go.mod module parser
// ---------------------------------------------------------------------------------------

export function parseGoModModule(text: string): string | null {
  const normalized = normalizeLf(text);
  for (const rawLine of normalized.split('\n')) {
    const noComment = rawLine.replace(/\/\/.*$/, '').trim();
    if (noComment === '') continue;
    const m = /^module\s+(?:"([^"]+)"|`([^`]+)`|(\S+))/.exec(noComment);
    if (m) return m[1] ?? m[2] ?? m[3] ?? null;
  }
  return null;
}

// ---------------------------------------------------------------------------------------
// Lightweight Go AST Parser
// ---------------------------------------------------------------------------------------

function defaultGoImportAlias(importPath: string): string {
  const segs = importPath.split('/').filter(Boolean);
  if (segs.length === 0) return '';
  const last = segs[segs.length - 1] as string;
  // Go v2+ module paths like `github.com/org/pkg/v2` bind package `pkg` by default.
  if (/^v\d+$/.test(last) && segs.length >= 2) {
    return (segs[segs.length - 2] as string).replace(/[^A-Za-z0-9_]/g, '_');
  }
  return last.replace(/[^A-Za-z0-9_]/g, '_');
}

function matchBracketIdx(tokens: readonly GoToken[], openIdx: number, openCh: string, closeCh: string): number {
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i++) {
    const t = tokens[i] as GoToken;
    if (t.kind === 'eof') return i;
    if (t.kind === 'punct') {
      if (t.value === openCh) depth++;
      else if (t.value === closeCh) {
        depth--;
        if (depth === 0) return i;
      }
    }
  }
  return tokens.length - 1;
}

function parseParamList(tokens: readonly GoToken[], openParen: number, closeParen: number): GoFuncParam[] {
  const inner: GoToken[] = [];
  for (let i = openParen + 1; i < closeParen; i++) {
    const t = tokens[i] as GoToken;
    if (t.kind !== 'newline') inner.push(t);
  }
  if (inner.length === 0) return [];

  // Split by top-level commas
  const groups: GoToken[][] = [];
  let cur: GoToken[] = [];
  let depth = 0;
  for (const t of inner) {
    if (t.kind === 'punct' && (t.value === '(' || t.value === '[' || t.value === '{')) depth++;
    else if (t.kind === 'punct' && (t.value === ')' || t.value === ']' || t.value === '}')) depth = Math.max(0, depth - 1);
    if (depth === 0 && t.kind === 'punct' && t.value === ',') {
      if (cur.length > 0) groups.push(cur);
      cur = [];
    } else {
      cur.push(t);
    }
  }
  if (cur.length > 0) groups.push(cur);

  // Determine whether params are named (`a, b string`) or unnamed (`string, int`).
  // A group with >= 2 tokens starting with an ident followed by a type token indicates named params.
  const pendingNames: string[] = [];
  const params: GoFuncParam[] = [];
  let idx = 0;

  for (const grp of groups) {
    const first = grp[0];
    if (!first) continue;
    if (grp.length === 1 && first.kind === 'ident') {
      // Could be either `a` in `a, b string` or an unnamed type `string`. Hold until we see a type.
      pendingNames.push(first.value);
      continue;
    }
    const isNameAndType =
      first.kind === 'ident' &&
      first.value !== 'func' &&
      first.value !== 'chan' &&
      first.value !== 'map' &&
      first.value !== 'struct' &&
      first.value !== 'interface' &&
      grp.length >= 2 &&
      grp[1]?.value !== '.';
    if (isNameAndType) {
      const typeTokens = grp.slice(1);
      const isVariadic = typeTokens[0]?.value === '...';
      const typeText = typeTokens.map((t) => t.raw).join(' ');
      for (const pn of pendingNames) {
        params.push({ name: pn, typeText, isVariadic: false });
        idx++;
      }
      pendingNames.length = 0;
      params.push({ name: first.value, typeText, isVariadic });
      idx++;
    } else {
      // Unnamed parameter type (e.g. `*http.Request`, `[]byte`, `...string`)
      for (const pn of pendingNames) {
        params.push({ name: `_p${idx++}`, typeText: pn, isVariadic: false });
      }
      pendingNames.length = 0;
      const isVariadic = grp[0]?.value === '...';
      params.push({ name: `_p${idx++}`, typeText: grp.map((t) => t.raw).join(' '), isVariadic });
    }
  }
  // Any trailing pending single idents are unnamed parameter types.
  for (const pn of pendingNames) {
    params.push({ name: `_p${idx++}`, typeText: pn, isVariadic: false });
  }
  return params;
}

function parseReceiver(tokens: readonly GoToken[], openParen: number, closeParen: number): { receiverVar?: string; receiverType?: string } {
  const inner: GoToken[] = [];
  for (let i = openParen + 1; i < closeParen; i++) {
    const t = tokens[i] as GoToken;
    if (t.kind !== 'newline') inner.push(t);
  }
  if (inner.length === 0) return {};

  // Drop generic type parameters `[T, U]` from receiver type
  const stripped: GoToken[] = [];
  for (let i = 0; i < inner.length; i++) {
    const t = inner[i] as GoToken;
    if (t.kind === 'punct' && t.value === '[') {
      let d = 1;
      i++;
      while (i < inner.length && d > 0) {
        if (inner[i]?.value === '[') d++;
        else if (inner[i]?.value === ']') d--;
        i++;
      }
      i--;
      continue;
    }
    stripped.push(t);
  }

  // Forms: `(s *Server)`, `(s Server)`, `(*Server)`, `(Server)`
  const idents = stripped.filter((t) => t.kind === 'ident').map((t) => t.value);
  if (idents.length >= 2) {
    return { receiverVar: idents[0] as string, receiverType: idents[idents.length - 1] as string };
  }
  if (idents.length === 1) {
    return { receiverType: idents[0] as string };
  }
  return {};
}

export function parseGo(src: string): GoProgram {
  const tokens = tokenizeGo(src);
  let packageName = '';
  const imports: GoImportSpec[] = [];
  const functions: GoFuncDecl[] = [];

  const n = tokens.length;
  let i = 0;

  const skipNewlines = (): void => {
    while (i < n && (tokens[i] as GoToken).kind === 'newline') i++;
  };

  const parseImportSpec = (): void => {
    const cur = tokens[i] as GoToken;
    if (cur.kind === 'string' || cur.kind === 'raw-string') {
      imports.push({
        path: cur.value,
        alias: defaultGoImportAlias(cur.value),
        isDot: false,
        isBlank: false,
        line: cur.line,
        offset: cur.offset,
      });
      i++;
      return;
    }
    const next = tokens[i + 1];
    if (
      next &&
      (next.kind === 'string' || next.kind === 'raw-string') &&
      ((cur.kind === 'ident') || (cur.kind === 'punct' && cur.value === '.'))
    ) {
      const alias = cur.value;
      imports.push({
        path: next.value,
        alias,
        isDot: alias === '.',
        isBlank: alias === '_',
        line: cur.line,
        offset: cur.offset,
      });
      i += 2;
      return;
    }
    i++;
  };

  let braceDepth = 0;
  while (i < n) {
    const t = tokens[i] as GoToken;
    if (t.kind === 'eof') break;

    if (t.kind === 'punct' && t.value === '{') {
      braceDepth++;
      i++;
      continue;
    }
    if (t.kind === 'punct' && t.value === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
      i++;
      continue;
    }

    if (braceDepth === 0 && t.kind === 'ident' && t.value === 'package') {
      i++;
      skipNewlines();
      const nameTok = tokens[i];
      if (nameTok && nameTok.kind === 'ident') {
        packageName = nameTok.value;
        i++;
      }
      continue;
    }

    if (braceDepth === 0 && t.kind === 'ident' && t.value === 'import') {
      i++;
      skipNewlines();
      if (tokens[i]?.kind === 'punct' && tokens[i]?.value === '(') {
        const closeIdx = matchBracketIdx(tokens, i, '(', ')');
        i++;
        while (i < closeIdx) {
          const cur = tokens[i] as GoToken;
          if (cur.kind === 'newline' || (cur.kind === 'punct' && cur.value === ';')) {
            i++;
            continue;
          }
          parseImportSpec();
        }
        i = closeIdx + 1;
      } else {
        parseImportSpec();
      }
      continue;
    }

    if (braceDepth === 0 && t.kind === 'ident' && t.value === 'func') {
      const startTok = t;
      i++;
      skipNewlines();

      let receiverVar: string | undefined;
      let receiverType: string | undefined;

      // Optional method receiver `func (s *Server) Handle(...)`
      if (tokens[i]?.kind === 'punct' && tokens[i]?.value === '(') {
        const recvClose = matchBracketIdx(tokens, i, '(', ')');
        const recv = parseReceiver(tokens, i, recvClose);
        receiverVar = recv.receiverVar;
        receiverType = recv.receiverType;
        i = recvClose + 1;
        skipNewlines();
      }

      const nameTok = tokens[i];
      if (!nameTok || nameTok.kind !== 'ident') {
        continue;
      }
      const name = nameTok.value;
      i++;
      skipNewlines();

      // Optional generic type parameters `func Foo[T any](...)`
      if (tokens[i]?.kind === 'punct' && tokens[i]?.value === '[') {
        i = matchBracketIdx(tokens, i, '[', ']') + 1;
        skipNewlines();
      }

      if (tokens[i]?.kind !== 'punct' || tokens[i]?.value !== '(') {
        continue;
      }
      const paramClose = matchBracketIdx(tokens, i, '(', ')');
      const params = parseParamList(tokens, i, paramClose);
      i = paramClose + 1;

      // Scan return type until opening `{` (or newline/eof for bodyless extern declaration).
      // Skip inline type literal braces in `interface{}` / `struct{ ... }` return types.
      let bodyStartIdx = -1;
      let bodyEndIdx = -1;
      let sigDepth = 0;
      while (i < n) {
        const cur = tokens[i] as GoToken;
        if (cur.kind === 'eof') break;
        if (sigDepth === 0 && cur.kind === 'newline') break;
        if (cur.kind === 'ident' && (cur.value === 'interface' || cur.value === 'struct')) {
          let nextIdx = i + 1;
          while (nextIdx < n && sigDepth > 0 && tokens[nextIdx]?.kind === 'newline') nextIdx++;
          if (tokens[nextIdx]?.kind === 'punct' && tokens[nextIdx]?.value === '{') {
            i = matchBracketIdx(tokens, nextIdx, '{', '}') + 1;
            continue;
          }
        }
        if (cur.kind === 'punct' && cur.value === '(') sigDepth++;
        else if (cur.kind === 'punct' && cur.value === ')') sigDepth = Math.max(0, sigDepth - 1);
        else if (cur.kind === 'punct' && cur.value === '[') sigDepth++;
        else if (cur.kind === 'punct' && cur.value === ']') sigDepth = Math.max(0, sigDepth - 1);
        else if (sigDepth === 0 && cur.kind === 'punct' && cur.value === '{') {
          bodyStartIdx = i;
          bodyEndIdx = matchBracketIdx(tokens, i, '{', '}');
          break;
        }
        i++;
      }

      const endTok = bodyEndIdx >= 0 ? (tokens[bodyEndIdx] as GoToken) : (tokens[Math.max(0, i - 1)] as GoToken);
      const fullName = receiverType ? `${receiverType}.${name}` : name;
      const decl: GoFuncDecl = {
        name,
        fullName,
        params,
        exported: /^[A-Z]/.test(name),
        startOffset: startTok.offset,
        endOffset: endTok.end,
        startLine: startTok.line,
        endLine: endTok.line,
        bodyStartIdx,
        bodyEndIdx,
      };
      if (receiverType !== undefined) decl.receiverType = receiverType;
      if (receiverVar !== undefined) decl.receiverVar = receiverVar;
      functions.push(decl);

      if (bodyEndIdx >= 0) {
        i = bodyEndIdx + 1;
      }
      continue;
    }

    i++;
  }

  return { packageName, imports, functions, tokens };
}

// ---------------------------------------------------------------------------------------
// Def-Use Taint & Grounded Finding Analysis
// ---------------------------------------------------------------------------------------

interface GoTaint {
  rce: number;
  ssrf: number;
  fs: number;
  /** True when the expression carries non-constant (dynamic/tainted) data for each sink class. */
  rceDynamic: boolean;
  ssrfDynamic: boolean;
  fsDynamic: boolean;
  /** Constant string value when the expression is a pure string literal. */
  literalStr?: string;
}

const CLEAN_GO_TAINT: GoTaint = Object.freeze({
  rce: 0,
  ssrf: 0,
  fs: 0,
  rceDynamic: false,
  ssrfDynamic: false,
  fsDynamic: false,
});

function mergeGoTaint(a: GoTaint, b: GoTaint): GoTaint {
  if (a === CLEAN_GO_TAINT) return b;
  if (b === CLEAN_GO_TAINT) return a;
  return {
    rce: a.rce | b.rce,
    ssrf: a.ssrf | b.ssrf,
    fs: a.fs | b.fs,
    rceDynamic: a.rceDynamic || b.rceDynamic,
    ssrfDynamic: a.ssrfDynamic || b.ssrfDynamic,
    fsDynamic: a.fsDynamic || b.fsDynamic,
  };
}

function toFlowMask(t: GoTaint): FlowMask {
  if (t.rce === 0 && t.ssrf === 0) return EMPTY_FLOW;
  return { rce: t.rce, ssrf: t.ssrf };
}

const GO_SHELL_BASENAMES = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
]);

function goBinaryBasename(bin: string): string {
  return path.posix.basename(bin.trim().replace(/\\/g, '/')).toLowerCase();
}

function isGoShellBinary(bin: string): boolean {
  return GO_SHELL_BASENAMES.has(goBinaryBasename(bin));
}

const GO_SHELL_FLAGS = new Set(['-c', '/c', '/C', '-command', '-Command', '-encodedcommand', '-EncodedCommand']);

const GO_SSRF_GUARD_NAMES = new Set([
  ...BUILTIN_SSRF_SANITIZERS,
  ...INVERSE_SSRF_GUARDS,
  'validateURL',
  'isSafeURL',
  'assertSafeURL',
  'allowedHosts',
  'checkHost',
  'isAllowedDomain',
]);

const GO_FS_CONFINEMENT_NAMES = new Set(['confineRelPath', 'safePath', 'validatePath', 'isSubPath', 'ensureInsideRoot']);

const GO_REGISTRATION_METHODS = new Set([
  'AddTool',
  'RegisterTool',
  'HandleFunc',
  'Handle',
  'GET',
  'POST',
  'PUT',
  'DELETE',
  'PATCH',
  'Get',
  'Post',
  'Put',
  'Delete',
  'Patch',
]);

const GO_SECRET_PATTERNS: readonly RegExp[] = [
  /(?<![\w-])sk-[A-Za-z0-9_-]{16,}/,
  /\bghp_[A-Za-z0-9]{20,}/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bxoxb-[0-9A-Za-z-]{10,}/,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
];

function redactGoEvidence(text: string): string {
  let out = redactSecrets(text);
  out = out.replace(/\bxoxb-[0-9A-Za-z-]{10,}/g, (raw) => redactSecret(raw));
  return out;
}

interface GoSanitizerConfig {
  ssrf: ReadonlySet<string>;
  rce: ReadonlySet<string>;
  pathConfinement: ReadonlySet<string>;
}

function buildGoSanitizers(approved?: ApprovedSanitizers): GoSanitizerConfig {
  const table = (approved ?? {}) as Record<string, readonly string[] | undefined>;
  const extraSsrf = [...(table['ssrf-guard'] ?? []), ...(table['ssrf'] ?? [])].map((s) => s.trim()).filter(Boolean);
  const extraFs = [...(table['path-confinement'] ?? []), ...(table['pathConfinement'] ?? [])].map((s) => s.trim()).filter(Boolean);
  return {
    ssrf: new Set([...GO_SSRF_GUARD_NAMES, ...extraSsrf]),
    rce: new Set(BUILTIN_RCE_SANITIZERS),
    pathConfinement: new Set([...GO_FS_CONFINEMENT_NAMES, ...extraFs]),
  };
}

interface GoAnalysisEnv {
  vars: Map<string, GoTaint>;
  /** Tracks provenance so guarding `u` or `host` after `u, _ := url.Parse(rawUrl)` clears `rawUrl` too. */
  derivedFrom: Map<string, Set<string>>;
  /** Variables cleaned via `filepath.Clean` or `filepath.Rel` (still need prefix check to be confined). */
  cleanedPaths: Set<string>;
  /** Variables explicitly built via `http.NewRequest*` that already emitted an SSRF finding. */
  flaggedRequests: Set<string>;
}

function createEnv(): GoAnalysisEnv {
  return {
    vars: new Map(),
    derivedFrom: new Map(),
    cleanedPaths: new Set(),
    flaggedRequests: new Set(),
  };
}

function linkDerived(env: GoAnalysisEnv, target: string, sources: Iterable<string>): void {
  const set = env.derivedFrom.get(target) ?? new Set<string>();
  for (const s of sources) {
    if (s !== target) set.add(s);
    const parent = env.derivedFrom.get(s);
    if (parent) for (const p of parent) if (p !== target) set.add(p);
  }
  if (set.size > 0) env.derivedFrom.set(target, set);
}

function clearTaintRecursive(env: GoAnalysisEnv, varName: string, mode: 'ssrf' | 'fs' | 'rce'): void {
  const visited = new Set<string>();
  const clearOne = (name: string): void => {
    if (visited.has(name)) return;
    visited.add(name);
    const cur = env.vars.get(name);
    if (cur) {
      env.vars.set(name, {
        ...cur,
        ...(mode === 'ssrf' ? { ssrf: 0, ssrfDynamic: false } : {}),
        ...(mode === 'fs' ? { fs: 0, fsDynamic: false } : {}),
        ...(mode === 'rce' ? { rce: 0, rceDynamic: false } : {}),
      });
    }
    const parents = env.derivedFrom.get(name);
    if (parents) for (const p of parents) clearOne(p);
    // Also clear any variable derived from `name`
    for (const [child, srcs] of env.derivedFrom) {
      if (srcs.has(name)) clearOne(child);
    }
  };
  clearOne(varName);
}

interface ParsedCall {
  calleeTokens: GoToken[];
  calleeText: string;
  openParenIdx: number;
  closeParenIdx: number;
  args: GoToken[][];
}

function splitCallArgs(tokens: readonly GoToken[], openParen: number, closeParen: number): GoToken[][] {
  const args: GoToken[][] = [];
  let cur: GoToken[] = [];
  let depth = 0;
  for (let i = openParen + 1; i < closeParen; i++) {
    const t = tokens[i] as GoToken;
    if (t.kind === 'newline' && depth === 0) continue;
    if (t.kind === 'punct' && (t.value === '(' || t.value === '[' || t.value === '{')) depth++;
    else if (t.kind === 'punct' && (t.value === ')' || t.value === ']' || t.value === '}')) depth = Math.max(0, depth - 1);
    if (depth === 0 && t.kind === 'punct' && t.value === ',') {
      if (cur.length > 0) args.push(cur);
      cur = [];
    } else {
      cur.push(t);
    }
  }
  if (cur.length > 0) args.push(cur);
  return args;
}

function resolveImportCall(
  calleeText: string,
  importAliases: ReadonlyMap<string, string>,
  dotImports: ReadonlySet<string>,
): { module: string; member: string } | undefined {
  const parts = calleeText.split('.');
  if (parts.length === 2) {
    const pkg = parts[0] as string;
    const member = parts[1] as string;
    const mod = importAliases.get(pkg);
    if (mod) return { module: mod, member };
  }
  if (parts.length === 1) {
    const member = parts[0] as string;
    if (dotImports.has('os/exec') && (member === 'Command' || member === 'CommandContext')) {
      return { module: 'os/exec', member };
    }
    if (dotImports.has('net/http') && /^(?:Get|Post|PostForm|Head|NewRequest|NewRequestWithContext)$/.test(member)) {
      return { module: 'net/http', member };
    }
    if (dotImports.has('os') && /^(?:ReadFile|Open|WriteFile|OpenFile|Create|Remove|RemoveAll|StartProcess)$/.test(member)) {
      return { module: 'os', member };
    }
    if (dotImports.has('syscall') && member === 'Exec') {
      return { module: 'syscall', member };
    }
  }
  return undefined;
}

/** Extracts callee tokens immediately preceding `openParenIdx`. */
function extractCalleeTokens(tokens: readonly GoToken[], openParenIdx: number, minIdx: number): GoToken[] {
  const out: GoToken[] = [];
  let k = openParenIdx - 1;
  while (k >= minIdx) {
    const t = tokens[k] as GoToken;
    if (t.kind === 'ident') {
      out.unshift(t);
      k--;
      if (k >= minIdx && tokens[k]?.kind === 'punct' && tokens[k]?.value === '.') {
        out.unshift(tokens[k] as GoToken);
        k--;
        continue;
      }
      break;
    }
    break;
  }
  if (out[0]?.kind === 'punct' && out[0]?.value === '.') out.shift();
  return out;
}

function collectIdentsInSlice(toks: readonly GoToken[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i] as GoToken;
    if (t.kind === 'ident') {
      // Skip selector field names (preceded by `.`)
      const prev = toks[i - 1];
      if (prev && prev.kind === 'punct' && prev.value === '.') continue;
      out.push(t.value);
    }
  }
  return out;
}

const GO_KEYWORDS = new Set([
  'break',
  'case',
  'chan',
  'const',
  'continue',
  'default',
  'defer',
  'else',
  'fallthrough',
  'for',
  'func',
  'go',
  'goto',
  'if',
  'import',
  'interface',
  'map',
  'package',
  'range',
  'return',
  'select',
  'struct',
  'switch',
  'type',
  'var',
  'true',
  'false',
  'nil',
  'iota',
]);

function evalGoExpr(
  toks: readonly GoToken[],
  env: GoAnalysisEnv,
  importAliases: ReadonlyMap<string, string>,
  sanitizers: GoSanitizerConfig,
): GoTaint {
  const clean = toks.filter((t) => t.kind !== 'newline');
  if (clean.length === 0) return CLEAN_GO_TAINT;

  // Pure string literal (single token)
  if (clean.length === 1 && (clean[0]?.kind === 'string' || clean[0]?.kind === 'raw-string')) {
    return { ...CLEAN_GO_TAINT, literalStr: clean[0].value };
  }
  // Pure numeric / rune / bool / nil literal
  if (clean.length === 1 && (clean[0]?.kind === 'number' || clean[0]?.kind === 'rune')) {
    return CLEAN_GO_TAINT;
  }
  // Pure concatenation of string literals: `"a" + "b"`
  if (clean.every((t, idx) => (idx % 2 === 0 ? t.kind === 'string' || t.kind === 'raw-string' : t.kind === 'op' && t.value === '+'))) {
    const joined = clean
      .filter((t) => t.kind === 'string' || t.kind === 'raw-string')
      .map((t) => t.value)
      .join('');
    return { ...CLEAN_GO_TAINT, literalStr: joined };
  }

  // Check if expression is a direct sanitizer call returning sanitized value (e.g. `safeUrl(x)`)
  const firstIdent = clean[0];
  if (firstIdent?.kind === 'ident') {
    let callName = firstIdent.value;
    let openPos = 1;
    if (clean[1]?.value === '.' && clean[2]?.kind === 'ident') {
      callName = `${firstIdent.value}.${clean[2].value}`;
      openPos = 3;
    }
    const lastSeg = callName.split('.').pop() ?? callName;
    if (clean[openPos]?.value === '(') {
      // `os.OpenInRoot` / `os.OpenRoot` is always path-confined
      const pkg = clean[1]?.value === '.' ? importAliases.get(firstIdent.value) : undefined;
      if (pkg === 'os' && (lastSeg === 'OpenInRoot' || lastSeg === 'OpenRoot')) {
        return CLEAN_GO_TAINT;
      }
      if (sanitizers.ssrf.has(callName) || sanitizers.ssrf.has(lastSeg)) {
        const inner = evalGoExpr(clean.slice(openPos + 1, clean.length - 1), env, importAliases, sanitizers);
        return { ...inner, ssrf: 0, ssrfDynamic: false };
      }
      if (sanitizers.pathConfinement.has(callName) || sanitizers.pathConfinement.has(lastSeg)) {
        const inner = evalGoExpr(clean.slice(openPos + 1, clean.length - 1), env, importAliases, sanitizers);
        return { ...inner, fs: 0, fsDynamic: false };
      }
      if (sanitizers.rce.has(callName) || sanitizers.rce.has(lastSeg)) {
        const inner = evalGoExpr(clean.slice(openPos + 1, clean.length - 1), env, importAliases, sanitizers);
        return { ...inner, rce: 0, rceDynamic: false };
      }
    }
  }

  let acc: GoTaint = CLEAN_GO_TAINT;
  let sawDynamicRef = false;

  for (let i = 0; i < clean.length; i++) {
    const t = clean[i] as GoToken;
    if (t.kind !== 'ident') continue;
    if (GO_KEYWORDS.has(t.value)) continue;
    // Skip selector field names
    if (i > 0 && clean[i - 1]?.kind === 'punct' && clean[i - 1]?.value === '.') continue;
    // Skip package prefix in `pkg.Func(...)`
    if (importAliases.has(t.value) && clean[i + 1]?.kind === 'punct' && clean[i + 1]?.value === '.') {
      // Certain external calls return untrusted dynamic data even without tainted args (e.g. `os.Getenv`, `os.Args`)
      const member = clean[i + 2]?.value;
      const mod = importAliases.get(t.value);
      if (mod === 'os' && (member === 'Getenv' || member === 'Args' || member === 'LookupEnv')) {
        sawDynamicRef = true;
      }
      continue;
    }

    const bound = env.vars.get(t.value);
    if (bound) {
      acc = mergeGoTaint(acc, bound);
    } else if (clean[i + 1]?.value !== '(') {
      // Unbound variable (e.g. package global or struct field) is conservatively dynamic
      sawDynamicRef = true;
    }
  }

  if (sawDynamicRef && acc === CLEAN_GO_TAINT) {
    return {
      rce: 0,
      ssrf: 0,
      fs: 0,
      rceDynamic: true,
      ssrfDynamic: true,
      fsDynamic: true,
    };
  }
  return acc;
}

interface AnalyzerCtx {
  text: string;
  lines: readonly string[];
  tokens: readonly GoToken[];
  importAliases: ReadonlyMap<string, string>;
  dotImports: ReadonlySet<string>;
  sanitizers: GoSanitizerConfig;
  registrations: AstRegistration[];
  findings: ExtractedFinding[];
  seenFindingKeys: Set<string>;
  units: AstUnit[];
}

function addFinding(
  ctx: AnalyzerCtx,
  ruleId: string,
  startLine: number,
  endLine: number,
  byteOffset: number,
  evidence: string,
  checkDetail: string,
): void {
  const key = `${ruleId}:${startLine}:${byteOffset}`;
  if (ctx.seenFindingKeys.has(key)) return;
  ctx.seenFindingKeys.add(key);
  ctx.findings.push({
    ruleId,
    startLine,
    endLine,
    byteOffset,
    evidence: redactGoEvidence(evidence).slice(0, 240),
    checkDetail,
  });
}

function hasTopLevelLogicalOp(toks: readonly GoToken[], op: '&&' | '||'): boolean {
  let depth = 0;
  for (const t of toks) {
    if (t.kind === 'punct' && (t.value === '(' || t.value === '[' || t.value === '{')) depth++;
    else if (t.kind === 'punct' && (t.value === ')' || t.value === ']' || t.value === '}')) depth = Math.max(0, depth - 1);
    else if (depth === 0 && t.kind === 'op' && t.value === op) return true;
  }
  return false;
}

/**
 * Extracts ONLY the specific variable identifiers directly guarded by real token-level
 * guard calls, allowlist map lookups, host equality checks, or `HasPrefix` calls.
 * Never matches string literals and never clears unrelated identifiers in `&&`/`||` clauses.
 */
function extractGuardedVars(
  toks: readonly GoToken[],
  env: GoAnalysisEnv,
  sanitizers: GoSanitizerConfig,
): { ssrf: Set<string>; fs: Set<string> } {
  const ssrf = new Set<string>();
  const fs = new Set<string>();

  for (let i = 0; i < toks.length; i++) {
    const t = toks[i] as GoToken;
    if (t.kind !== 'ident') continue;

    // 1. Guard function call: `guardFn(args...)` or `pkg.guardFn(args...)`
    if (toks[i + 1]?.kind === 'punct' && toks[i + 1]?.value === '(') {
      const closeParen = matchBracketIdx(toks, i + 1, '(', ')');
      const argSlice = toks.slice(i + 2, closeParen);

      if (sanitizers.ssrf.has(t.value)) {
        for (const id of collectIdentsInSlice(argSlice)) {
          if (env.vars.has(id) || env.derivedFrom.has(id)) ssrf.add(id);
        }
      }

      if (sanitizers.pathConfinement.has(t.value)) {
        for (const id of collectIdentsInSlice(argSlice)) {
          if (env.vars.has(id) || env.derivedFrom.has(id)) fs.add(id);
        }
      }

      // `strings.HasPrefix(cleaned, base)` — only clears a cleaned path passed as arg 0
      if (t.value === 'HasPrefix') {
        const callArgs = splitCallArgs(toks, i + 1, closeParen);
        const firstArg = callArgs[0] ?? [];
        for (const id of collectIdentsInSlice(firstArg)) {
          if (env.cleanedPaths.has(id) && (env.vars.has(id) || env.derivedFrom.has(id))) {
            fs.add(id);
          }
        }
      }
      continue;
    }

    // 2. Allowlist map index lookup: `allowedHosts[host]` / `allowedHosts[u.Hostname()]`
    if (/^(?:allowedHosts|hostAllowlist|ALLOWED_HOSTS)$/i.test(t.value) && toks[i + 1]?.kind === 'punct' && toks[i + 1]?.value === '[') {
      const closeBr = matchBracketIdx(toks, i + 1, '[', ']');
      const keySlice = toks.slice(i + 2, closeBr);
      for (const id of collectIdentsInSlice(keySlice)) {
        if (env.vars.has(id) || env.derivedFrom.has(id)) ssrf.add(id);
      }
      continue;
    }

    // 3. Host equality check: `u.Host != "..."` or `u.Hostname() != "..."`
    if (toks[i + 1]?.kind === 'punct' && toks[i + 1]?.value === '.' && toks[i + 2]?.kind === 'ident') {
      const prop = (toks[i + 2] as GoToken).value;
      let cmpIdx = -1;
      if (prop === 'Host') {
        cmpIdx = i + 3;
      } else if (prop === 'Hostname' && toks[i + 3]?.kind === 'punct' && toks[i + 3]?.value === '(' && toks[i + 4]?.kind === 'punct' && toks[i + 4]?.value === ')') {
        cmpIdx = i + 5;
      }
      if (cmpIdx >= 0 && toks[cmpIdx]?.kind === 'op' && (toks[cmpIdx]?.value === '!=' || toks[cmpIdx]?.value === '==')) {
        if (env.vars.has(t.value) || env.derivedFrom.has(t.value)) ssrf.add(t.value);
      }
    }
  }

  return { ssrf, fs };
}

function analyzeBodyRange(
  ctx: AnalyzerCtx,
  startIdx: number,
  endIdx: number,
  env: GoAnalysisEnv,
  callsOut: AstCall[],
): void {
  const { tokens, importAliases, dotImports, sanitizers, lines } = ctx;

  // Split body range into logical statements at top-level newlines/semicolons
  let i = startIdx;
  while (i < endIdx) {
    const t = tokens[i] as GoToken;
    if (t.kind === 'newline' || (t.kind === 'punct' && t.value === ';')) {
      i++;
      continue;
    }

    // Handle `if <cond> { ... }` guard patterns (SSRF allowlists, filepath.Clean + strings.HasPrefix)
    if (t.kind === 'ident' && t.value === 'if') {
      const condStart = i + 1;
      let condEnd = condStart;
      let pDepth = 0;
      while (condEnd < endIdx) {
        const ct = tokens[condEnd] as GoToken;
        if (ct.kind === 'punct' && (ct.value === '(' || ct.value === '[')) pDepth++;
        else if (ct.kind === 'punct' && (ct.value === ')' || ct.value === ']')) pDepth = Math.max(0, pDepth - 1);
        else if (pDepth === 0 && ct.kind === 'punct' && ct.value === '{') break;
        condEnd++;
      }
      const condTokens = tokens.slice(condStart, condEnd);
      const blockClose = condEnd < endIdx && tokens[condEnd]?.value === '{' ? matchBracketIdx(tokens, condEnd, '{', '}') : condEnd;
      const blockTokens = tokens.slice(condEnd + 1, blockClose);

      // Process any short init statement inside `if init; cond` (e.g. `if err := validateUrl(u); err != nil`)
      const semiIdx = condTokens.findIndex((ct) => ct.kind === 'punct' && ct.value === ';');
      const initTokens = semiIdx >= 0 ? condTokens.slice(0, semiIdx) : [];
      const testTokens = semiIdx >= 0 ? condTokens.slice(semiIdx + 1) : condTokens;

      if (initTokens.length > 0) {
        processStatementTokens(ctx, initTokens, env, callsOut);
      }
      // Also record any calls inside the condition
      scanCallsInTokens(ctx, testTokens, env, callsOut);

      // Check if the `if` body exits early (`return` / `panic`)
      const blockExits = blockTokens.some((bt) => bt.kind === 'ident' && (bt.value === 'return' || bt.value === 'panic'));

      // Extract ONLY the variables directly passed into token-verified guard expressions.
      // For `if err := validateUrl(u); err != nil { return }`, check `initTokens` when `testTokens` checks error;
      // otherwise check `testTokens` while respecting top-level logical combinators (`&&` / `||`).
      const testHasAnd = hasTopLevelLogicalOp(testTokens, '&&');
      const testHasOr = hasTopLevelLogicalOp(testTokens, '||');
      const initGuarded = initTokens.length > 0 && !testHasAnd ? extractGuardedVars(initTokens, env, sanitizers) : { ssrf: new Set<string>(), fs: new Set<string>() };
      const testGuarded = extractGuardedVars(testTokens, env, sanitizers);

      if (blockExits) {
        // An early-exit guard holds on the fallthrough path unless weakened by top-level `&&`
        for (const id of initGuarded.ssrf) clearTaintRecursive(env, id, 'ssrf');
        for (const id of initGuarded.fs) clearTaintRecursive(env, id, 'fs');
        if (!testHasAnd) {
          for (const id of testGuarded.ssrf) clearTaintRecursive(env, id, 'ssrf');
          for (const id of testGuarded.fs) clearTaintRecursive(env, id, 'fs');
        }
      }

      // Analyze the `if` body (positive branch without early return, e.g. `if isAllowedHost(u) { http.Get(u) }`)
      const thenEnv: GoAnalysisEnv = {
        vars: new Map(env.vars),
        derivedFrom: new Map(env.derivedFrom),
        cleanedPaths: new Set(env.cleanedPaths),
        flaggedRequests: new Set(env.flaggedRequests),
      };
      const isNegated = testTokens[0]?.kind === 'op' && testTokens[0]?.value === '!';
      if (!blockExits && !isNegated && !testHasOr) {
        for (const id of testGuarded.ssrf) clearTaintRecursive(thenEnv, id, 'ssrf');
        for (const id of testGuarded.fs) clearTaintRecursive(thenEnv, id, 'fs');
      }
      if (condEnd < blockClose) {
        analyzeBodyRange(ctx, condEnd + 1, blockClose, thenEnv, callsOut);
      }
      i = blockClose + 1;
      continue;
    }

    // Handle `for ... { ... }`
    if (t.kind === 'ident' && t.value === 'for') {
      const hdrStart = i + 1;
      let hdrEnd = hdrStart;
      while (hdrEnd < endIdx && !(tokens[hdrEnd]?.kind === 'punct' && tokens[hdrEnd]?.value === '{')) hdrEnd++;
      const hdrTokens = tokens.slice(hdrStart, hdrEnd);
      // `for _, v := range items`
      const rangeIdx = hdrTokens.findIndex((ht) => ht.kind === 'ident' && ht.value === 'range');
      if (rangeIdx >= 0) {
        const rhsTaint = evalGoExpr(hdrTokens.slice(rangeIdx + 1), env, importAliases, sanitizers);
        const assignIdx = hdrTokens.findIndex((ht) => ht.kind === 'op' && (ht.value === ':=' || ht.value === '='));
        if (assignIdx > 0) {
          for (const lhs of hdrTokens.slice(0, assignIdx)) {
            if (lhs.kind === 'ident' && lhs.value !== '_') env.vars.set(lhs.value, rhsTaint);
          }
        }
      }
      const blockClose = hdrEnd < endIdx && tokens[hdrEnd]?.value === '{' ? matchBracketIdx(tokens, hdrEnd, '{', '}') : hdrEnd;
      if (hdrEnd < blockClose) {
        analyzeBodyRange(ctx, hdrEnd + 1, blockClose, env, callsOut);
      }
      i = blockClose + 1;
      continue;
    }

    // Collect single statement until top-level newline, `;`, or `}`
    const stmtStart = i;
    let depth = 0;
    while (i < endIdx) {
      const st = tokens[i] as GoToken;
      if (st.kind === 'punct' && (st.value === '(' || st.value === '[' || st.value === '{')) depth++;
      else if (st.kind === 'punct' && (st.value === ')' || st.value === ']' || st.value === '}')) {
        if (depth === 0) break;
        depth--;
      } else if (depth === 0 && (st.kind === 'newline' || (st.kind === 'punct' && st.value === ';'))) {
        break;
      }
      i++;
    }
    const stmtTokens = tokens.slice(stmtStart, i);
    processStatementTokens(ctx, stmtTokens, env, callsOut);
  }

  // Silence unused warning if lines/dotImports not directly referenced in this helper
  void lines;
  void dotImports;
}

function processStatementTokens(
  ctx: AnalyzerCtx,
  stmtTokens: readonly GoToken[],
  env: GoAnalysisEnv,
  callsOut: AstCall[],
): void {
  if (stmtTokens.length === 0) return;
  const { importAliases, sanitizers } = ctx;

  // Check for top-level assignment `lhs := rhs` / `lhs = rhs` / `var lhs [type] = rhs`
  let assignIdx = -1;
  let assignOp = '';
  let depth = 0;
  for (let k = 0; k < stmtTokens.length; k++) {
    const t = stmtTokens[k] as GoToken;
    if (t.kind === 'punct' && (t.value === '(' || t.value === '[' || t.value === '{')) depth++;
    else if (t.kind === 'punct' && (t.value === ')' || t.value === ']' || t.value === '}')) depth = Math.max(0, depth - 1);
    else if (depth === 0 && t.kind === 'op' && (t.value === ':=' || t.value === '=' || t.value === '+=')) {
      assignIdx = k;
      assignOp = t.value;
      break;
    }
  }

  // Always scan calls in the statement (recording sinks, registrations, AstCalls)
  const callResults = scanCallsInTokens(ctx, stmtTokens, env, callsOut);

  if (assignIdx > 0) {
    const lhsRaw = stmtTokens.slice(0, assignIdx);
    const rhsRaw = stmtTokens.slice(assignIdx + 1);
    const lhsNames: string[] = [];

    // Strip leading `var` or `const`
    let startLhs = 0;
    if (lhsRaw[0]?.kind === 'ident' && (lhsRaw[0].value === 'var' || lhsRaw[0].value === 'const')) {
      startLhs = 1;
    }
    for (let k = startLhs; k < lhsRaw.length; k++) {
      const t = lhsRaw[k] as GoToken;
      if (t.kind === 'ident' && t.value !== '_') {
        // Stop before type annotation in `var x string = ...`
        if (startLhs === 1 && lhsNames.length > 0 && lhsRaw[k - 1]?.value !== ',') break;
        lhsNames.push(t.value);
      }
    }

    const rhsTaint = evalGoExpr(rhsRaw, env, importAliases, sanitizers);
    const rhsSources = collectIdentsInSlice(rhsRaw).filter((id) => !importAliases.has(id) && !GO_KEYWORDS.has(id));

    // Detect `filepath.Clean(...)` or `filepath.Rel(...)` on RHS
    const rhsText = rhsRaw.map((t) => t.raw).join('');
    const isFilepathClean = /\b(?:filepath|path)\.(?:Clean|Rel)\s*\(/.test(rhsText);

    // Check if RHS was a `http.NewRequest*` that already emitted an SSRF finding
    const rhsFlaggedReq = callResults.flaggedNewRequest;

    for (const name of lhsNames) {
      if (assignOp === '+=') {
        env.vars.set(name, mergeGoTaint(env.vars.get(name) ?? CLEAN_GO_TAINT, rhsTaint));
      } else {
        env.vars.set(name, rhsTaint);
      }
      linkDerived(env, name, rhsSources);
      if (isFilepathClean) {
        env.cleanedPaths.add(name);
      }
      if (rhsFlaggedReq && name !== 'err') {
        env.flaggedRequests.add(name);
      }
    }
  } else {
    // Standalone expression statement: check assert-style custom sanitizers (e.g. `assertSafeUrl(u)`)
    const first = stmtTokens[0];
    if (first?.kind === 'ident' && stmtTokens[1]?.value === '(') {
      const fnName = first.value;
      const argIdents = collectIdentsInSlice(stmtTokens.slice(2));
      if (sanitizers.ssrf.has(fnName) && /^(?:assert|ensure|validate|check|verify)/i.test(fnName)) {
        for (const id of argIdents) clearTaintRecursive(env, id, 'ssrf');
      }
      if (sanitizers.pathConfinement.has(fnName)) {
        for (const id of argIdents) clearTaintRecursive(env, id, 'fs');
      }
    }
  }
}

interface ScanCallsResult {
  flaggedNewRequest: boolean;
}

function scanCallsInTokens(
  ctx: AnalyzerCtx,
  toks: readonly GoToken[],
  env: GoAnalysisEnv,
  callsOut: AstCall[],
): ScanCallsResult {
  const { importAliases, dotImports, sanitizers, lines } = ctx;
  let flaggedNewRequest = false;

  for (let i = 0; i < toks.length; i++) {
    const t = toks[i] as GoToken;

    // Inline anonymous function `func(...) { ... }` inside an expression (e.g. route/tool handler)
    if (t.kind === 'ident' && t.value === 'func' && toks[i + 1]?.kind === 'punct' && toks[i + 1]?.value === '(') {
      const paramClose = matchBracketIdx(toks, i + 1, '(', ')');
      const params = parseParamList(toks, i + 1, paramClose);
      let bodyOpen = paramClose + 1;
      let sigD = 0;
      while (bodyOpen < toks.length) {
        const bt = toks[bodyOpen] as GoToken;
        if (bt.kind === 'ident' && (bt.value === 'interface' || bt.value === 'struct')) {
          let nextIdx = bodyOpen + 1;
          while (nextIdx < toks.length && sigD > 0 && toks[nextIdx]?.kind === 'newline') nextIdx++;
          if (toks[nextIdx]?.kind === 'punct' && toks[nextIdx]?.value === '{') {
            bodyOpen = matchBracketIdx(toks, nextIdx, '{', '}') + 1;
            continue;
          }
        }
        if (bt.kind === 'punct' && (bt.value === '(' || bt.value === '[')) sigD++;
        else if (bt.kind === 'punct' && (bt.value === ')' || bt.value === ']')) sigD = Math.max(0, sigD - 1);
        else if (sigD === 0 && bt.kind === 'punct' && bt.value === '{') break;
        bodyOpen++;
      }
      if (bodyOpen < toks.length && toks[bodyOpen]?.value === '{') {
        const bodyClose = matchBracketIdx(toks, bodyOpen, '{', '}');
        const anonEnv = createEnv();
        params.forEach((p, idx) => {
          const bit = paramBit(idx);
          anonEnv.vars.set(p.name, {
            rce: bit,
            ssrf: bit,
            fs: bit,
            rceDynamic: true,
            ssrfDynamic: true,
            fsDynamic: true,
          });
        });
        const anonCalls: AstCall[] = [];
        // Analyze inside the global token stream by matching offsets
        const globalOpenIdx = ctx.tokens.findIndex((gt) => gt.offset === (toks[bodyOpen] as GoToken).offset);
        const globalCloseIdx = ctx.tokens.findIndex((gt) => gt.offset === (toks[bodyClose] as GoToken).offset);
        if (globalOpenIdx >= 0 && globalCloseIdx > globalOpenIdx) {
          analyzeBodyRange(ctx, globalOpenIdx + 1, globalCloseIdx, anonEnv, anonCalls);
        }
        const startTok = t;
        const endTok = toks[bodyClose] as GoToken;
        const variadicIdx = params.findIndex((p) => p.isVariadic);
        const unit: AstUnit = {
          name: '',
          kind: 'anonymous',
          startOffset: startTok.offset,
          endOffset: endTok.end,
          startLine: startTok.line,
          endLine: endTok.line,
          params: params.map((p) => p.name),
          exported: false,
          calls: anonCalls,
        };
        if (variadicIdx >= 0) unit.restIndex = variadicIdx;
        ctx.units.push(unit);
        i = bodyClose;
        continue;
      }
    }

    if (t.kind !== 'punct' || t.value !== '(') continue;
    const calleeTokens = extractCalleeTokens(toks, i, 0);
    if (calleeTokens.length === 0) continue;
    const firstCallee = calleeTokens[0] as GoToken;
    if (GO_KEYWORDS.has(firstCallee.value)) continue;

    const closeIdx = matchBracketIdx(toks, i, '(', ')');
    const calleeText = calleeTokens.map((ct) => ct.raw).join('');
    const args = splitCallArgs(toks, i, closeIdx);
    const parsedCall: ParsedCall = {
      calleeTokens,
      calleeText,
      openParenIdx: i,
      closeParenIdx: closeIdx,
      args,
    };

    const argTaints = args.map((a) => evalGoExpr(a, env, importAliases, sanitizers));
    const astArgs: AstCallArg[] = argTaints.map((at) => ({ flow: toFlowMask(at) }));
    const moduleCall = resolveImportCall(calleeText, importAliases, dotImports);
    const argsText = ctx.text.slice(t.offset, (toks[closeIdx] as GoToken).end);
    const parts = calleeText.split('.');
    const astCall: AstCall = {
      line: firstCallee.line,
      offset: firstCallee.offset,
      calleeText,
      callee:
        parts.length === 1
          ? { k: 'ident', name: parts[0] as string }
          : { k: 'member', base: { k: 'ident', name: parts.slice(0, -1).join('.') }, prop: parts[parts.length - 1] as string },
      args: astArgs,
      argsText,
      isNew: false,
    };
    if (moduleCall) astCall.moduleCall = moduleCall;
    callsOut.push(astCall);

    // Check MCP / HTTP / gin / chi / echo handler registrations
    const methodLast = parts[parts.length - 1] ?? '';
    if (GO_REGISTRATION_METHODS.has(methodLast) && args.length >= 1) {
      const candidateArg = args[args.length - 1] as GoToken[];
      const handlerTokens = candidateArg.filter((ht) => ht.kind !== 'newline');
      if (
        handlerTokens.length >= 1 &&
        handlerTokens.every((ht) => ht.kind === 'ident' || (ht.kind === 'punct' && ht.value === '.'))
      ) {
        const handlerText = handlerTokens.map((ht) => ht.raw).join('');
        if (handlerText !== '' && !GO_KEYWORDS.has(handlerText)) {
          ctx.registrations.push({ handler: handlerText, line: firstCallee.line });
        }
      }
    }

    // Evaluate Go security sinks for grounded findings
    const evidenceLine = (lines[firstCallee.line - 1] ?? '').trim();

    // 1. WF-RCE-SHELL
    if (moduleCall?.module === 'os/exec' && (moduleCall.member === 'Command' || moduleCall.member === 'CommandContext')) {
      const cmdIdx = moduleCall.member === 'CommandContext' ? 1 : 0;
      let cmdTaint = argTaints[cmdIdx];
      let cmdLiteral = cmdTaint?.literalStr;
      let restTaints = argTaints.slice(cmdIdx + 1);

      // Unwrap `env` launcher (`exec.Command("/usr/bin/env", "-i", "FOO=1", "sh", "-c", input)`)
      if (cmdLiteral !== undefined && goBinaryBasename(cmdLiteral) === 'env') {
        let nextIdx = 0;
        while (nextIdx < restTaints.length) {
          const lit = restTaints[nextIdx]?.literalStr;
          if (lit !== undefined && (lit.startsWith('-') || lit.includes('='))) {
            nextIdx++;
            continue;
          }
          break;
        }
        if (nextIdx < restTaints.length) {
          cmdTaint = restTaints[nextIdx];
          cmdLiteral = cmdTaint?.literalStr;
          restTaints = restTaints.slice(nextIdx + 1);
        }
      }

      const isShellBinary = cmdLiteral !== undefined && isGoShellBinary(cmdLiteral);
      const hasShellFlag = restTaints.some((rt) => rt.literalStr !== undefined && GO_SHELL_FLAGS.has(rt.literalStr));
      const hasDynamicRest = restTaints.some((rt) => rt.rce !== 0 || rt.rceDynamic);

      if (isShellBinary && (hasShellFlag || hasDynamicRest)) {
        addFinding(
          ctx,
          'WF-RCE-SHELL',
          firstCallee.line,
          (toks[closeIdx] as GoToken).line,
          firstCallee.offset,
          evidenceLine,
          `Go ${moduleCall.module}.${moduleCall.member} invokes shell "${cmdLiteral}"`,
        );
      } else if (cmdTaint && cmdLiteral === undefined && (cmdTaint.rce !== 0 || cmdTaint.rceDynamic)) {
        addFinding(
          ctx,
          'WF-RCE-SHELL',
          firstCallee.line,
          (toks[closeIdx] as GoToken).line,
          firstCallee.offset,
          evidenceLine,
          `Go ${moduleCall.module}.${moduleCall.member} executes dynamic/tainted command binary`,
        );
      }
    } else if (
      (moduleCall?.module === 'syscall' && moduleCall.member === 'Exec') ||
      (moduleCall?.module === 'os' && moduleCall.member === 'StartProcess')
    ) {
      const hasTaintedArg = argTaints.slice(0, 2).some((at) => at.literalStr === undefined && (at.rce !== 0 || at.rceDynamic));
      const invokesShell = argTaints[0]?.literalStr !== undefined && isGoShellBinary(argTaints[0].literalStr);
      if (hasTaintedArg || invokesShell) {
        addFinding(
          ctx,
          'WF-RCE-SHELL',
          firstCallee.line,
          (toks[closeIdx] as GoToken).line,
          firstCallee.offset,
          evidenceLine,
          `Go ${moduleCall.module}.${moduleCall.member} invoked with dynamic/tainted process arguments`,
        );
      }
    }

    // 2. WF-SSRF-UNVALIDATED
    if (moduleCall?.module === 'net/http') {
      let urlIdx = -1;
      if (moduleCall.member === 'Get' || moduleCall.member === 'Post' || moduleCall.member === 'PostForm' || moduleCall.member === 'Head') {
        urlIdx = 0;
      } else if (moduleCall.member === 'NewRequest') {
        urlIdx = 1;
      } else if (moduleCall.member === 'NewRequestWithContext') {
        urlIdx = 2;
      }
      if (urlIdx >= 0) {
        const urlTaint = argTaints[urlIdx];
        if (urlTaint && urlTaint.literalStr === undefined && (urlTaint.ssrf !== 0 || urlTaint.ssrfDynamic)) {
          addFinding(
            ctx,
            'WF-SSRF-UNVALIDATED',
            firstCallee.line,
            (toks[closeIdx] as GoToken).line,
            firstCallee.offset,
            evidenceLine,
            `Go net/http.${moduleCall.member} called with unvalidated dynamic URL`,
          );
          if (moduleCall.member === 'NewRequest' || moduleCall.member === 'NewRequestWithContext') {
            flaggedNewRequest = true;
          }
        }
      }
    } else if (methodLast === 'Do' && args.length === 1 && parts.length >= 2) {
      const reqArg = args[0] as GoToken[];
      const reqTaint = argTaints[0];
      const reqName = reqArg.length === 1 && reqArg[0]?.kind === 'ident' ? reqArg[0].value : null;
      const alreadyFlagged = reqName !== null && env.flaggedRequests.has(reqName);
      if (!alreadyFlagged && reqTaint && reqTaint.literalStr === undefined && (reqTaint.ssrf !== 0 || reqTaint.ssrfDynamic)) {
        addFinding(
          ctx,
          'WF-SSRF-UNVALIDATED',
          firstCallee.line,
          (toks[closeIdx] as GoToken).line,
          firstCallee.offset,
          evidenceLine,
          `Go HTTP client.Do executed with unvalidated dynamic request`,
        );
      }
    }

    // 3. WF-UNRESTRICTED-FILESYSTEM-TOOL
    if (
      (moduleCall?.module === 'os' &&
        /^(?:ReadFile|Open|WriteFile|OpenFile|Create|Remove|RemoveAll)$/.test(moduleCall.member)) ||
      (moduleCall?.module === 'io/ioutil' && /^(?:ReadFile|WriteFile)$/.test(moduleCall.member))
    ) {
      const pathTaint = argTaints[0];
      if (pathTaint && pathTaint.literalStr === undefined && (pathTaint.fs !== 0 || pathTaint.fsDynamic)) {
        addFinding(
          ctx,
          'WF-UNRESTRICTED-FILESYSTEM-TOOL',
          firstCallee.line,
          (toks[closeIdx] as GoToken).line,
          firstCallee.offset,
          evidenceLine,
          `Go ${moduleCall.module}.${moduleCall.member} accesses dynamic path without root confinement`,
        );
      }
    }

    void parsedCall;
  }

  return { flaggedNewRequest };
}

function detectGoFramework(imports: readonly GoImportSpec[], tokens: readonly GoToken[]): WorkflowFramework {
  for (const imp of imports) {
    if (/modelcontextprotocol|mcp-go|mcp-golang/i.test(imp.path)) return 'go-mcp';
  }
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i] as GoToken;
    if (t.kind === 'ident' && (t.value === 'AddTool' || t.value === 'NewMCPServer')) return 'go-mcp';
  }
  return 'generic';
}

function scanGoHardcodedSecrets(ctx: AnalyzerCtx): void {
  for (const tok of ctx.tokens) {
    if (tok.kind !== 'string' && tok.kind !== 'raw-string') continue;
    for (const pat of GO_SECRET_PATTERNS) {
      const m = pat.exec(tok.value);
      if (!m) continue;
      const lineText = (ctx.lines[tok.line - 1] ?? '').trim();
      addFinding(
        ctx,
        'WF-HARDCODED-SECRET',
        tok.line,
        tok.line,
        tok.offset,
        lineText,
        'Hardcoded secret literal in Go source string',
      );
      break;
    }
  }
}

export function analyzeGoFile(
  _filePath: string,
  text: string,
  approvedSanitizers?: ApprovedSanitizers,
): GoFileFacts {
  const normalized = normalizeLf(text);
  const lines = normalized.split('\n');
  const program = parseGo(normalized);

  const importAliases = new Map<string, string>();
  const dotImports = new Set<string>();
  const astImports: AstImport[] = [];

  for (const imp of program.imports) {
    if (imp.isBlank) continue;
    if (imp.isDot) {
      dotImports.add(imp.path);
    } else if (imp.alias !== '') {
      importAliases.set(imp.alias, imp.path);
    }
    astImports.push({
      spec: imp.path,
      imported: '*',
      local: imp.alias,
      line: imp.line,
      kind: 'static',
    });
  }

  const sanitizers = buildGoSanitizers(approvedSanitizers);
  const framework = detectGoFramework(program.imports, program.tokens);
  const ctx: AnalyzerCtx = {
    text: normalized,
    lines,
    tokens: program.tokens,
    importAliases,
    dotImports,
    sanitizers,
    registrations: [],
    findings: [],
    seenFindingKeys: new Set(),
    units: [],
  };

  // Analyze each top-level function and receiver method
  for (const fn of program.functions) {
    const env = createEnv();
    fn.params.forEach((p, idx) => {
      const bit = paramBit(idx);
      env.vars.set(p.name, {
        rce: bit,
        ssrf: bit,
        fs: bit,
        rceDynamic: true,
        ssrfDynamic: true,
        fsDynamic: true,
      });
    });

    const calls: AstCall[] = [];
    if (fn.bodyStartIdx >= 0 && fn.bodyEndIdx > fn.bodyStartIdx) {
      analyzeBodyRange(ctx, fn.bodyStartIdx + 1, fn.bodyEndIdx, env, calls);
    }

    const variadicIdx = fn.params.findIndex((p) => p.isVariadic);
    const unit: AstUnit = {
      name: fn.fullName,
      kind: fn.receiverType ? 'method' : 'function',
      startOffset: fn.startOffset,
      endOffset: fn.endOffset,
      startLine: fn.startLine,
      endLine: fn.endLine,
      params: fn.params.map((p) => p.name),
      exported: fn.exported,
      calls,
    };
    if (fn.receiverType !== undefined) unit.className = fn.receiverType;
    if (variadicIdx >= 0) unit.restIndex = variadicIdx;
    ctx.units.push(unit);
  }

  // Scan non-comment string literals for hardcoded secrets
  scanGoHardcodedSecrets(ctx);

  // Deterministic ordering
  ctx.findings.sort((a, b) => a.startLine - b.startLine || a.byteOffset - b.byteOffset || a.ruleId.localeCompare(b.ruleId));

  return {
    packageName: program.packageName,
    importAliases,
    framework,
    imports: astImports,
    units: ctx.units,
    registrations: ctx.registrations,
    findings: ctx.findings,
  };
}
