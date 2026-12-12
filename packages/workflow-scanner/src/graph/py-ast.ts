/**
 * Zero-dependency Python fact extractor for `WorkflowGraphIR` v2.
 *
 * An indentation-aware lexer (INDENT/DEDENT, bracket-aware NEWLINEs, line continuations,
 * prefixed / triple-quoted / f-strings) feeds a recursive-descent parser for the statement and
 * expression grammar the graph needs; malformed statements are skipped, never fatal. On the
 * resulting AST it extracts `importlib.import_module` imports, units (top-level `def` /
 * `async def`, class methods), `add_tool(fn)` registrations, receiver types and the same
 * per-call-site def-use summaries as the TypeScript extractor (`ts-ast.ts`).
 */
import {
  type AstCall,
  type AstCallArg,
  type AstImport,
  type AstRegistration,
  type AstUnit,
  type BaseDesc,
  type CalleeDesc,
  defaultSanitizers,
  EMPTY_FLOW,
  type FileFacts,
  FlowEnv,
  type FlowMask,
  isAssertStyle,
  isInverseGuard,
  orFlow,
  paramBit,
  type Sanitizers,
  sanitizerModes,
} from './ts-ast.js';

// ---------------------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------------------

type TokType = 'name' | 'num' | 'str' | 'op' | 'newline' | 'indent' | 'dedent' | 'eof';

interface Tok {
  t: TokType;
  v: string;
  off: number;
  end: number;
  /** f-string: offsets of the string body (between the quotes) in the source. */
  fbody?: { from: number; to: number };
}

const OPS = [
  '**=', '//=', '>>=', '<<=', '...', '->', ':=', '**', '//', '==', '!=', '<=', '>=', '<<', '>>',
  '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '@=',
];

const NAME_START = /[\p{L}_]/u;
const NAME_PART = /[\p{L}\p{N}_]/u;

export function tokenizePython(src: string): Tok[] {
  const out: Tok[] = [];
  const indents = [0];
  let depth = 0;
  let i = 0;
  let atLineStart = true;
  const n = src.length;
  while (i < n) {
    if (atLineStart && depth === 0) {
      // Measure indentation; skip blank / comment-only lines entirely.
      let col = 0;
      let j = i;
      while (j < n && (src[j] === ' ' || src[j] === '\t' || src[j] === '\f')) {
        col = src[j] === '\t' ? (Math.floor(col / 8) + 1) * 8 : col + 1;
        j++;
      }
      if (j >= n) {
        i = j;
        break;
      }
      if (src[j] === '\n' || src[j] === '#' || (src[j] === '\\' && src[j + 1] === '\n')) {
        if (src[j] === '#') while (j < n && src[j] !== '\n') j++;
        i = j + 1;
        continue;
      }
      const top = indents[indents.length - 1] as number;
      if (col > top) {
        indents.push(col);
        out.push({ t: 'indent', v: '', off: j, end: j });
      } else {
        while (col < (indents[indents.length - 1] as number)) {
          indents.pop();
          out.push({ t: 'dedent', v: '', off: j, end: j });
        }
      }
      i = j;
      atLineStart = false;
      continue;
    }
    const c = src[i] as string;
    if (c === '\n') {
      if (depth === 0) {
        const last = out[out.length - 1];
        if (last && last.t !== 'newline') out.push({ t: 'newline', v: '', off: i, end: i + 1 });
        atLineStart = true;
      }
      i++;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\f' || c === '\r') {
      i++;
      continue;
    }
    if (c === '#') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (c === '\\' && src[i + 1] === '\n') {
      i += 2;
      continue;
    }
    // Strings (with optional prefix).
    const pm = /^([rRbBuUfF]{0,2})(['"])/.exec(src.slice(i, i + 3));
    if (pm && (pm[1] === '' || /^(?:[rRbBuUfF]|[rR][bBfF]|[bBfF][rR])$/.test(pm[1] ?? ''))) {
      const prefix = (pm[1] ?? '').toLowerCase();
      const q = pm[2] as string;
      let j = i + prefix.length;
      const triple = src.startsWith(q.repeat(3), j);
      const close = triple ? q.repeat(3) : q;
      j += close.length;
      const bodyFrom = j;
      while (j < n && !src.startsWith(close, j)) {
        if (src[j] === '\\') j++;
        else if (src[j] === '\n' && !triple) break;
        j++;
      }
      const bodyTo = Math.min(j, n);
      j = Math.min(j + close.length, n);
      const tok: Tok = { t: 'str', v: src.slice(i, j), off: i, end: j };
      if (prefix.includes('f')) tok.fbody = { from: bodyFrom, to: bodyTo };
      out.push(tok);
      i = j;
      continue;
    }
    if (NAME_START.test(c)) {
      let j = i + 1;
      while (j < n && NAME_PART.test(src[j] as string)) j++;
      out.push({ t: 'name', v: src.slice(i, j), off: i, end: j });
      i = j;
      continue;
    }
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] ?? ''))) {
      const m = /^(?:0[xXoObB][\w]+|[\d_]*\.?[\d_]*(?:[eE][+-]?\d+)?[jJ]?)/.exec(src.slice(i));
      const len = Math.max(m?.[0].length ?? 1, 1);
      out.push({ t: 'num', v: src.slice(i, i + len), off: i, end: i + len });
      i += len;
      continue;
    }
    const op = OPS.find((o) => src.startsWith(o, i)) ?? c;
    if (op === '(' || op === '[' || op === '{') depth++;
    else if ((op === ')' || op === ']' || op === '}') && depth > 0) depth--;
    out.push({ t: 'op', v: op, off: i, end: i + op.length });
    i += op.length;
  }
  const last = out[out.length - 1];
  if (last && last.t !== 'newline' && last.t !== 'dedent') out.push({ t: 'newline', v: '', off: n, end: n });
  while (indents.length > 1) {
    indents.pop();
    out.push({ t: 'dedent', v: '', off: n, end: n });
  }
  out.push({ t: 'eof', v: '', off: n, end: n });
  return out;
}

// ---------------------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------------------

export type PyExpr =
  | { t: 'name'; id: string; off: number }
  | { t: 'const' }
  | { t: 'str'; parts: PyExpr[] }
  | { t: 'attr'; value: PyExpr; attr: string }
  | { t: 'sub'; value: PyExpr; index: PyExpr[] }
  | { t: 'call'; func: PyExpr; args: PyArg[]; off: number; end: number; argsFrom: number }
  | { t: 'lambda'; params: string[]; body: PyExpr }
  | { t: 'compare'; left: PyExpr; ops: string[]; rights: PyExpr[] }
  | { t: 'not'; e: PyExpr }
  | { t: 'bool'; op: 'and' | 'or'; values: PyExpr[] }
  | { t: 'many'; items: PyExpr[] }
  | { t: 'comp'; elts: PyExpr[]; gens: { target: PyExpr; iter: PyExpr; conds: PyExpr[] }[] }
  | { t: 'walrus'; target: string; value: PyExpr };

export interface PyArg {
  value: PyExpr;
  name?: string;
  star?: 1 | 2;
}

export interface PyParam {
  name: string;
  star?: 1 | 2;
}

export type PyStmt =
  | { t: 'def'; name: string; params: PyParam[]; decorators: PyExpr[]; body: PyStmt[]; start: number; end: number }
  | { t: 'class'; name: string; decorators: PyExpr[]; body: PyStmt[]; start: number; end: number }
  | { t: 'if'; test: PyExpr; body: PyStmt[]; orelse: PyStmt[] }
  | { t: 'for'; target: PyExpr; iter: PyExpr; body: PyStmt[]; orelse: PyStmt[] }
  | { t: 'while'; test: PyExpr; body: PyStmt[]; orelse: PyStmt[] }
  | { t: 'with'; items: { ctx: PyExpr; target?: PyExpr }[]; body: PyStmt[] }
  | { t: 'try'; body: PyStmt[]; handlers: { name?: string; body: PyStmt[] }[]; orelse: PyStmt[]; finalbody: PyStmt[] }
  | { t: 'return'; value?: PyExpr }
  | { t: 'raise'; value?: PyExpr }
  | { t: 'assert'; test: PyExpr }
  | { t: 'assign'; targets: PyExpr[]; value: PyExpr; aug: boolean }
  | { t: 'expr'; value: PyExpr; off: number }
  | { t: 'import'; names: { mod: string; as?: string }[] }
  | { t: 'from'; mod: string; names: { name: string; as?: string }[] }
  | { t: 'other' };

class ParseError extends Error {}

const COMP_OPS = new Set(['<', '>', '==', '>=', '<=', '!=']);
const BIN_OPS = new Set(['|', '^', '&', '<<', '>>', '+', '-', '*', '/', '//', '%', '@']);
const AUG_OPS = new Set(['+=', '-=', '*=', '/=', '//=', '%=', '**=', '>>=', '<<=', '&=', '|=', '^=', '@=']);

class Parser {
  private p = 0;
  constructor(
    private readonly toks: Tok[],
    private readonly src: string,
  ) {}

  private get cur(): Tok {
    return this.toks[this.p] as Tok;
  }
  /** Current token type (a method call, so TS does not narrow across `this.p++`). */
  private tt(): TokType {
    return this.cur.t;
  }
  private peek(k = 1): Tok {
    return this.toks[Math.min(this.p + k, this.toks.length - 1)] as Tok;
  }
  private is(v: string): boolean {
    const c = this.cur;
    return (c.t === 'op' || c.t === 'name') && c.v === v;
  }
  private eat(v: string): boolean {
    if (this.is(v)) {
      this.p++;
      return true;
    }
    return false;
  }
  private expect(v: string): Tok {
    if (!this.is(v)) throw new ParseError(`expected ${v} at ${this.cur.off}`);
    return this.toks[this.p++] as Tok;
  }
  private name(): string {
    if (this.cur.t !== 'name') throw new ParseError(`expected name at ${this.cur.off}`);
    return (this.toks[this.p++] as Tok).v;
  }
  private lastEnd(): number {
    for (let k = this.p - 1; k >= 0; k--) {
      const t = this.toks[k] as Tok;
      if (t.t !== 'newline' && t.t !== 'indent' && t.t !== 'dedent') return t.end;
    }
    return 0;
  }

  parseModule(): PyStmt[] {
    const out: PyStmt[] = [];
    while (this.cur.t !== 'eof') {
      if (this.cur.t === 'newline' || this.cur.t === 'dedent' || this.cur.t === 'indent') {
        this.p++;
        continue;
      }
      out.push(...this.statement());
    }
    return out;
  }

  /** Skip the rest of a broken statement, including an indented block that follows it. */
  private recover(): void {
    let depth = 0;
    while (this.cur.t !== 'eof') {
      const t = this.cur;
      if (t.t === 'newline' && depth === 0) {
        this.p++;
        if (this.cur.t === 'indent') {
          let lvl = 0;
          do {
            if (this.tt() === 'indent') lvl++;
            else if (this.tt() === 'dedent') lvl--;
            this.p++;
          } while (lvl > 0 && this.tt() !== 'eof');
        }
        return;
      }
      if (t.t === 'indent') depth++;
      else if (t.t === 'dedent') {
        if (depth === 0) return;
        depth--;
      }
      this.p++;
    }
  }

  private statement(): PyStmt[] {
    const save = this.p;
    try {
      return this.statementInner();
    } catch (e) {
      if (!(e instanceof ParseError)) throw e;
      this.p = save;
      this.recover();
      return [{ t: 'other' }];
    }
  }

  private statementInner(): PyStmt[] {
    const c = this.cur;
    if (c.t === 'op' && c.v === '@') return [this.decorated()];
    if (c.t === 'name') {
      switch (c.v) {
        case 'def':
          return [this.funcdef([], c.off)];
        case 'async':
          if (this.peek().v === 'def') {
            this.p++;
            return [this.funcdef([], c.off)];
          }
          if (this.peek().v === 'for' || this.peek().v === 'with') {
            this.p++;
            return this.statementInner();
          }
          break;
        case 'class':
          return [this.classdef([], c.off)];
        case 'if':
          return [this.ifStmt()];
        case 'for': {
          this.p++;
          const target = this.exprList();
          this.expect('in');
          const iter = this.testList();
          this.expect(':');
          const body = this.suite();
          const orelse = this.eat('else') ? (this.expect(':'), this.suite()) : [];
          return [{ t: 'for', target, iter, body, orelse }];
        }
        case 'while': {
          this.p++;
          const test = this.namedExpr();
          this.expect(':');
          const body = this.suite();
          const orelse = this.eat('else') ? (this.expect(':'), this.suite()) : [];
          return [{ t: 'while', test, body, orelse }];
        }
        case 'with':
          return [this.withStmt()];
        case 'try':
          return [this.tryStmt()];
        case 'match':
          if (this.peek().t !== 'op' || this.peek().v === '(' || this.peek().v === '[' || this.peek().v === '{') {
            // `match x:` soft keyword (not `match = ...` / `match(...)` call): skip the block.
            if (this.lineEndsWithColon()) throw new ParseError('match statement');
          }
          break;
      }
    }
    const out = this.simpleStmts();
    return out;
  }

  private lineEndsWithColon(): boolean {
    let k = this.p;
    let last: Tok | null = null;
    while (k < this.toks.length && (this.toks[k] as Tok).t !== 'newline' && (this.toks[k] as Tok).t !== 'eof') last = this.toks[k++] as Tok;
    return last?.v === ':';
  }

  private decorated(): PyStmt {
    const start = this.cur.off;
    const decorators: PyExpr[] = [];
    while (this.eat('@')) {
      decorators.push(this.namedExpr());
      if (this.cur.t === 'newline') this.p++;
    }
    if (this.eat('async')) return this.funcdef(decorators, start);
    if (this.is('def')) return this.funcdef(decorators, start);
    if (this.is('class')) return this.classdef(decorators, start);
    throw new ParseError('decorator without def/class');
  }

  private funcdef(decorators: PyExpr[], start: number): PyStmt {
    this.expect('def');
    const name = this.name();
    this.expect('(');
    const params = this.params(')');
    this.expect(')');
    if (this.eat('->')) this.test();
    this.expect(':');
    const body = this.suite();
    return { t: 'def', name, params, decorators, body, start, end: this.lastEnd() };
  }

  private params(close: string): PyParam[] {
    const out: PyParam[] = [];
    while (!this.is(close)) {
      if (this.eat('/')) {
        // positional-only marker
      } else if (this.eat('**')) {
        out.push({ name: this.name(), star: 2 });
        if (close === ')' && this.eat(':')) this.test();
      } else if (this.eat('*')) {
        if (this.cur.t === 'name') {
          out.push({ name: this.name(), star: 1 });
          if (close === ')' && this.eat(':')) this.test();
        }
      } else {
        out.push({ name: this.name() });
        if (close === ')' && this.eat(':')) this.test();
        if (this.eat('=')) this.test();
      }
      if (!this.eat(',')) break;
    }
    return out;
  }

  private classdef(decorators: PyExpr[], start: number): PyStmt {
    this.expect('class');
    const name = this.name();
    if (this.is('[')) this.atom(); // PEP 695 type params
    if (this.eat('(')) {
      this.args(')');
      this.expect(')');
    }
    this.expect(':');
    const body = this.suite();
    return { t: 'class', name, decorators, body, start, end: this.lastEnd() };
  }

  private ifStmt(): PyStmt {
    this.p++; // if / elif
    const test = this.namedExpr();
    this.expect(':');
    const body = this.suite();
    let orelse: PyStmt[] = [];
    if (this.is('elif')) orelse = [this.ifStmt()];
    else if (this.eat('else')) {
      this.expect(':');
      orelse = this.suite();
    }
    return { t: 'if', test, body, orelse };
  }

  private withStmt(): PyStmt {
    this.expect('with');
    const items: { ctx: PyExpr; target?: PyExpr }[] = [];
    const paren = this.is('(') && this.parenthesizedWithItems();
    if (paren) this.p++;
    do {
      if (paren && this.is(')')) break;
      const ctx = this.test();
      const item: { ctx: PyExpr; target?: PyExpr } = { ctx };
      if (this.eat('as')) item.target = this.primaryTarget();
      items.push(item);
    } while (this.eat(','));
    if (paren) this.expect(')');
    this.expect(':');
    return { t: 'with', items, body: this.suite() };
  }

  /** `with (a() as x, b() as y):` — a parenthesized item list containing a top-level `as`. */
  private parenthesizedWithItems(): boolean {
    let depth = 0;
    for (let k = this.p; k < this.toks.length; k++) {
      const t = this.toks[k] as Tok;
      if (t.t === 'op' && (t.v === '(' || t.v === '[' || t.v === '{')) depth++;
      else if (t.t === 'op' && (t.v === ')' || t.v === ']' || t.v === '}')) {
        depth--;
        if (depth === 0) return (this.toks[k + 1] as Tok | undefined)?.v === ':' && this.hasAsAtDepth1(k);
      } else if (t.t === 'newline' || t.t === 'eof') return false;
    }
    return false;
  }

  private hasAsAtDepth1(endK: number): boolean {
    let depth = 0;
    for (let k = this.p; k < endK; k++) {
      const t = this.toks[k] as Tok;
      if (t.t === 'op' && '([{'.includes(t.v)) depth++;
      else if (t.t === 'op' && ')]}'.includes(t.v)) depth--;
      else if (depth === 1 && t.t === 'name' && t.v === 'as') return true;
    }
    return false;
  }

  private primaryTarget(): PyExpr {
    return this.expr();
  }

  private tryStmt(): PyStmt {
    this.expect('try');
    this.expect(':');
    const body = this.suite();
    const handlers: { name?: string; body: PyStmt[] }[] = [];
    let orelse: PyStmt[] = [];
    let finalbody: PyStmt[] = [];
    while (this.is('except')) {
      this.p++;
      this.eat('*');
      let name: string | undefined;
      if (!this.is(':')) {
        this.test();
        if (this.eat(',')) this.test();
        if (this.eat('as')) name = this.name();
      }
      this.expect(':');
      const h: { name?: string; body: PyStmt[] } = { body: this.suite() };
      if (name !== undefined) h.name = name;
      handlers.push(h);
    }
    if (this.eat('else')) {
      this.expect(':');
      orelse = this.suite();
    }
    if (this.eat('finally')) {
      this.expect(':');
      finalbody = this.suite();
    }
    return { t: 'try', body, handlers, orelse, finalbody };
  }

  private suite(): PyStmt[] {
    if (this.cur.t !== 'newline') return this.simpleStmts();
    this.p++;
    if (this.tt() !== 'indent') throw new ParseError('expected indent');
    this.p++;
    const out: PyStmt[] = [];
    while (this.tt() !== 'dedent' && this.tt() !== 'eof') {
      if (this.cur.t === 'newline') {
        this.p++;
        continue;
      }
      out.push(...this.statement());
    }
    if (this.tt() === 'dedent') this.p++;
    return out;
  }

  private simpleStmts(): PyStmt[] {
    const out: PyStmt[] = [this.smallStmt()];
    while (this.eat(';')) {
      if (this.cur.t === 'newline' || this.cur.t === 'eof') break;
      out.push(this.smallStmt());
    }
    if (this.cur.t === 'newline') this.p++;
    else if (this.cur.t !== 'eof' && this.cur.t !== 'dedent') throw new ParseError(`unexpected ${this.cur.v} at ${this.cur.off}`);
    return out;
  }

  private smallStmt(): PyStmt {
    const c = this.cur;
    if (c.t === 'name') {
      switch (c.v) {
        case 'pass':
        case 'break':
        case 'continue':
          this.p++;
          return { t: 'other' };
        case 'global':
        case 'nonlocal':
          this.p++;
          do this.name();
          while (this.eat(','));
          return { t: 'other' };
        case 'del':
          this.p++;
          this.exprList();
          return { t: 'other' };
        case 'return': {
          this.p++;
          if (this.atStmtEnd()) return { t: 'return' };
          return { t: 'return', value: this.testListStar() };
        }
        case 'raise': {
          this.p++;
          if (this.atStmtEnd()) return { t: 'raise' };
          const value = this.test();
          if (this.eat('from')) this.test();
          return { t: 'raise', value };
        }
        case 'assert': {
          this.p++;
          const test = this.test();
          if (this.eat(',')) this.test();
          return { t: 'assert', test };
        }
        case 'import': {
          this.p++;
          const names: { mod: string; as?: string }[] = [];
          do {
            const entry: { mod: string; as?: string } = { mod: this.dottedName() };
            if (this.eat('as')) entry.as = this.name();
            names.push(entry);
          } while (this.eat(','));
          return { t: 'import', names };
        }
        case 'from': {
          this.p++;
          let mod = '';
          while (this.is('.') || this.is('...')) mod += (this.toks[this.p++] as Tok).v;
          if (this.cur.t === 'name' && this.cur.v !== 'import') mod += this.dottedName();
          this.expect('import');
          const names: { name: string; as?: string }[] = [];
          if (this.eat('*')) return { t: 'from', mod, names: [{ name: '*' }] };
          const paren = this.eat('(');
          while (this.cur.t === 'name') {
            const entry: { name: string; as?: string } = { name: this.name() };
            if (this.eat('as')) entry.as = this.name();
            names.push(entry);
            if (!this.eat(',')) break;
          }
          if (paren) this.expect(')');
          return { t: 'from', mod, names };
        }
      }
    }
    const off = this.cur.off;
    const first = this.testListStar();
    if (this.eat(':')) {
      // annotated assignment
      this.test();
      if (this.eat('=')) return { t: 'assign', targets: [first], value: this.yieldOrTestList(), aug: false };
      return { t: 'other' };
    }
    if (this.cur.t === 'op' && AUG_OPS.has(this.cur.v)) {
      this.p++;
      return { t: 'assign', targets: [first], value: this.yieldOrTestList(), aug: true };
    }
    if (this.is('=')) {
      const targets = [first];
      let value: PyExpr = first;
      while (this.eat('=')) {
        value = this.yieldOrTestList();
        targets.push(value);
      }
      targets.pop();
      return { t: 'assign', targets, value, aug: false };
    }
    return { t: 'expr', value: first, off };
  }

  private dottedName(): string {
    let out = this.name();
    while (this.is('.') && this.peek().t === 'name') {
      this.p++;
      out += `.${this.name()}`;
    }
    return out;
  }

  private atStmtEnd(): boolean {
    const c = this.cur;
    return c.t === 'newline' || c.t === 'eof' || c.t === 'dedent' || (c.t === 'op' && c.v === ';');
  }

  private yieldOrTestList(): PyExpr {
    if (this.is('yield')) return this.yieldExpr();
    return this.testListStar();
  }

  private yieldExpr(): PyExpr {
    this.expect('yield');
    this.eat('from');
    if (this.atStmtEnd() || this.is(')')) return { t: 'const' };
    return this.testListStar();
  }

  // ---------------- expressions ----------------

  private testListStar(): PyExpr {
    const first = this.starOrNamed();
    if (!this.is(',')) return first;
    const items = [first];
    while (this.eat(',')) {
      if (this.atExprListEnd()) break;
      items.push(this.starOrNamed());
    }
    return { t: 'many', items };
  }

  private testList(): PyExpr {
    return this.testListStar();
  }

  private atExprListEnd(): boolean {
    const c = this.cur;
    if (c.t === 'newline' || c.t === 'eof' || c.t === 'dedent') return true;
    return c.t === 'op' && [')', ']', '}', '=', ':', ';'].includes(c.v) || (c.t === 'name' && c.v === 'in') || (c.t === 'op' && AUG_OPS.has(c.v));
  }

  private exprList(): PyExpr {
    const items: PyExpr[] = [];
    do {
      if (this.atExprListEnd()) break;
      this.eat('*');
      items.push(this.expr());
    } while (this.eat(','));
    return items.length === 1 ? (items[0] as PyExpr) : { t: 'many', items };
  }

  private starOrNamed(): PyExpr {
    if (this.eat('*')) return this.expr();
    return this.namedExpr();
  }

  private namedExpr(): PyExpr {
    if (this.cur.t === 'name' && this.peek().t === 'op' && this.peek().v === ':=') {
      const target = this.name();
      this.p++;
      return { t: 'walrus', target, value: this.test() };
    }
    return this.test();
  }

  private test(): PyExpr {
    if (this.is('lambda')) {
      this.p++;
      const params = this.params(':').map((p) => p.name);
      this.expect(':');
      return { t: 'lambda', params, body: this.test() };
    }
    const body = this.orTest();
    if (this.is('if') && !this.inCompContext()) {
      this.p++;
      const cond = this.orTest();
      this.expect('else');
      const orelse = this.test();
      return { t: 'many', items: [body, cond, orelse] };
    }
    return body;
  }

  /** In `[x for x in y if c]` the `if` belongs to the comprehension, which never has `else`. */
  private inCompContext(): boolean {
    let depth = 0;
    for (let k = this.p + 1; k < this.toks.length; k++) {
      const t = this.toks[k] as Tok;
      if (t.t === 'newline' || t.t === 'eof') return true;
      if (t.t === 'op' && '([{'.includes(t.v)) depth++;
      else if (t.t === 'op' && ')]}'.includes(t.v)) {
        if (depth === 0) return true;
        depth--;
      } else if (depth === 0 && t.t === 'name' && t.v === 'else') return false;
      else if (depth === 0 && t.t === 'name' && (t.v === 'for' || t.v === 'if')) return true;
      else if (depth === 0 && t.t === 'op' && (t.v === ',' || t.v === ':')) return true;
    }
    return true;
  }

  private orTest(): PyExpr {
    const first = this.andTest();
    if (!this.is('or')) return first;
    const values = [first];
    while (this.eat('or')) values.push(this.andTest());
    return { t: 'bool', op: 'or', values };
  }

  private andTest(): PyExpr {
    const first = this.notTest();
    if (!this.is('and')) return first;
    const values = [first];
    while (this.eat('and')) values.push(this.notTest());
    return { t: 'bool', op: 'and', values };
  }

  private notTest(): PyExpr {
    if (this.eat('not')) return { t: 'not', e: this.notTest() };
    return this.comparison();
  }

  private comparison(): PyExpr {
    const left = this.expr();
    const ops: string[] = [];
    const rights: PyExpr[] = [];
    for (;;) {
      const c = this.cur;
      if (c.t === 'op' && COMP_OPS.has(c.v)) {
        this.p++;
        ops.push(c.v);
      } else if (c.t === 'name' && c.v === 'in') {
        this.p++;
        ops.push('in');
      } else if (c.t === 'name' && c.v === 'not' && this.peek().v === 'in') {
        this.p += 2;
        ops.push('not in');
      } else if (c.t === 'name' && c.v === 'is') {
        this.p++;
        ops.push(this.eat('not') ? 'is not' : 'is');
      } else break;
      rights.push(this.expr());
    }
    return ops.length === 0 ? left : { t: 'compare', left, ops, rights };
  }

  private expr(): PyExpr {
    const first = this.unary();
    if (!(this.cur.t === 'op' && BIN_OPS.has(this.cur.v))) return first;
    const items = [first];
    while (this.cur.t === 'op' && BIN_OPS.has(this.cur.v)) {
      this.p++;
      items.push(this.unary());
    }
    return { t: 'many', items };
  }

  private unary(): PyExpr {
    if (this.cur.t === 'op' && (this.cur.v === '-' || this.cur.v === '+' || this.cur.v === '~')) {
      this.p++;
      return this.unary();
    }
    return this.power();
  }

  private power(): PyExpr {
    this.eat('await');
    let e = this.atom();
    for (;;) {
      if (this.is('(')) {
        const open = this.cur.off;
        this.p++;
        const args = this.args(')');
        this.expect(')');
        e = { t: 'call', func: e, args, off: exprOffset(e, open), end: this.lastEnd(), argsFrom: open };
      } else if (this.is('[')) {
        this.p++;
        const index = this.subscripts();
        this.expect(']');
        e = { t: 'sub', value: e, index };
      } else if (this.is('.') && this.peek().t === 'name') {
        this.p++;
        e = { t: 'attr', value: e, attr: this.name() };
      } else break;
    }
    if (this.eat('**')) return { t: 'many', items: [e, this.unary()] };
    return e;
  }

  private subscripts(): PyExpr[] {
    const out: PyExpr[] = [];
    while (!this.is(']')) {
      if (!this.is(':')) out.push(this.starOrNamed());
      while (this.eat(':')) if (!this.is(']') && !this.is(',') && !this.is(':')) out.push(this.test());
      if (!this.eat(',')) break;
    }
    return out;
  }

  private args(close: string): PyArg[] {
    const out: PyArg[] = [];
    while (!this.is(close)) {
      if (this.eat('**')) out.push({ value: this.test(), star: 2 });
      else if (this.eat('*')) out.push({ value: this.test(), star: 1 });
      else if (this.cur.t === 'name' && this.peek().t === 'op' && this.peek().v === '=') {
        const name = this.name();
        this.p++;
        out.push({ name, value: this.test() });
      } else {
        const v = this.namedExpr();
        if (this.is('for') || (this.is('async') && this.peek().v === 'for')) out.push({ value: this.compTail([v]) });
        else out.push({ value: v });
      }
      if (!this.eat(',')) break;
    }
    return out;
  }

  private compTail(elts: PyExpr[]): PyExpr {
    const gens: { target: PyExpr; iter: PyExpr; conds: PyExpr[] }[] = [];
    while (this.is('for') || (this.is('async') && this.peek().v === 'for')) {
      this.eat('async');
      this.expect('for');
      const target = this.exprList();
      this.expect('in');
      const iter = this.orTest();
      const conds: PyExpr[] = [];
      while (this.eat('if')) conds.push(this.orTest());
      gens.push({ target, iter, conds });
    }
    return { t: 'comp', elts, gens };
  }

  private atom(): PyExpr {
    const c = this.cur;
    if (c.t === 'name') {
      if (['None', 'True', 'False'].includes(c.v)) {
        this.p++;
        return { t: 'const' };
      }
      if (c.v === 'yield') return this.yieldExpr();
      if (c.v === 'lambda') return this.test();
      if (['if', 'else', 'for', 'in', 'def', 'class', 'return', 'import', 'from', 'and', 'or', 'not', 'is', 'as'].includes(c.v)) {
        throw new ParseError(`unexpected keyword ${c.v}`);
      }
      this.p++;
      return { t: 'name', id: c.v, off: c.off };
    }
    if (c.t === 'num') {
      this.p++;
      return { t: 'const' };
    }
    if (c.t === 'str') {
      const parts: PyExpr[] = [];
      while (this.cur.t === 'str') {
        const s = this.cur;
        this.p++;
        if (s.fbody) parts.push(...this.fstringParts(s.fbody.from, s.fbody.to));
      }
      return { t: 'str', parts };
    }
    if (c.t === 'op') {
      if (c.v === '...') {
        this.p++;
        return { t: 'const' };
      }
      if (c.v === '(' || c.v === '[') {
        const close = c.v === '(' ? ')' : ']';
        this.p++;
        if (this.eat(close)) return { t: 'many', items: [] };
        if (close === ')' && this.is('yield')) {
          const y = this.yieldExpr();
          this.expect(')');
          return y;
        }
        const first = this.starOrNamed();
        if (this.is('for') || (this.is('async') && this.peek().v === 'for')) {
          const comp = this.compTail([first]);
          this.expect(close);
          return comp;
        }
        const items = [first];
        while (this.eat(',')) {
          if (this.is(close)) break;
          items.push(this.starOrNamed());
        }
        this.expect(close);
        return items.length === 1 && close === ')' ? first : { t: 'many', items };
      }
      if (c.v === '{') {
        this.p++;
        const items: PyExpr[] = [];
        while (!this.is('}')) {
          if (this.eat('**')) items.push(this.expr());
          else {
            const k = this.starOrNamed();
            items.push(k);
            if (this.eat(':')) items.push(this.test());
            if (this.is('for') || (this.is('async') && this.peek().v === 'for')) {
              const comp = this.compTail(items.splice(0));
              this.expect('}');
              return comp;
            }
          }
          if (!this.eat(',')) break;
        }
        this.expect('}');
        return { t: 'many', items };
      }
    }
    throw new ParseError(`unexpected token ${c.v || c.t} at ${c.off}`);
  }

  /** Parses `{expr}` replacement fields of an f-string body into expressions. */
  private fstringParts(from: number, to: number): PyExpr[] {
    const out: PyExpr[] = [];
    const body = this.src.slice(from, to);
    let i = 0;
    while (i < body.length) {
      const ch = body[i];
      if (ch === '{' && body[i + 1] === '{') {
        i += 2;
        continue;
      }
      if (ch !== '{') {
        i++;
        continue;
      }
      let depth = 1;
      let j = i + 1;
      while (j < body.length && depth > 0) {
        if (body[j] === '{') depth++;
        else if (body[j] === '}') depth--;
        if (depth > 0) j++;
      }
      let inner = body.slice(i + 1, j);
      // Strip `!r` conversions and `:fmt` specs at bracket depth 0.
      let d = 0;
      for (let k = 0; k < inner.length; k++) {
        const ch2 = inner[k] as string;
        if ('([{'.includes(ch2)) d++;
        else if (')]}'.includes(ch2)) d--;
        else if (d === 0 && (ch2 === '!' || ch2 === ':') && inner[k + 1] !== '=') {
          inner = inner.slice(0, k);
          break;
        }
      }
      inner = inner.replace(/=\s*$/, '');
      try {
        const toks = tokenizePython(`(${inner})\n`);
        const p = new Parser(toks, `(${inner})\n`);
        out.push(p.test());
      } catch {
        // unparsable replacement field: ignore
      }
      i = j + 1;
    }
    return out;
  }
}

function exprOffset(e: PyExpr, fallback: number): number {
  switch (e.t) {
    case 'name':
      return e.off;
    case 'attr':
      return exprOffset(e.value, fallback);
    case 'call':
      return e.off;
    case 'sub':
      return exprOffset(e.value, fallback);
    default:
      return fallback;
  }
}

export function parsePython(src: string): PyStmt[] {
  return new Parser(tokenizePython(src), src).parseModule();
}

// ---------------------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------------------

/** Dotted text of a name / attribute chain (`a.b.c`), with `C()` receivers rendered as `C()`. */
function dotted(e: PyExpr): string | null {
  if (e.t === 'name') return e.id;
  if (e.t === 'attr') {
    const v = dotted(e.value);
    return v === null ? null : `${v}.${e.attr}`;
  }
  if (e.t === 'call') {
    const f = dotted(e.func);
    return f === null ? null : `${f}()`;
  }
  return null;
}

const REGISTRATION_FNS = new Set(['add_tool', 'register_tool', 'registerTool', 'addTool']);

interface PyFileCtx {
  src: string;
  lineStarts: number[];
  sanitizers: Sanitizers;
  moduleTypes: Map<string, BaseDesc>;
  moduleAliases: Map<string, { module: string; member?: string }>;
  imports: AstImport[];
}

function lineAt(ctx: PyFileCtx, off: number): number {
  let lo = 0;
  let hi = ctx.lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((ctx.lineStarts[mid] as number) <= off) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

/** Records `import x as y` / `from a import b as c` (at any depth) for module-call (sink) resolution. */
function collectPyModuleAliases(stmts: PyStmt[], ctx: PyFileCtx): void {
  for (const s of stmts) {
    if (s.t === 'import') {
      for (const n of s.names) {
        if (n.as) ctx.moduleAliases.set(n.as, { module: n.mod });
        else {
          const head = n.mod.split('.')[0] as string;
          ctx.moduleAliases.set(head, { module: head });
        }
      }
    } else if (s.t === 'from') {
      if (s.mod.startsWith('.')) continue;
      for (const n of s.names) if (n.name !== '*') ctx.moduleAliases.set(n.as ?? n.name, { module: s.mod, member: n.name });
    } else if (s.t === 'def' || s.t === 'class' || s.t === 'with') collectPyModuleAliases(s.body, ctx);
    else if (s.t === 'if' || s.t === 'for' || s.t === 'while') {
      collectPyModuleAliases(s.body, ctx);
      collectPyModuleAliases(s.orelse, ctx);
    } else if (s.t === 'try') {
      collectPyModuleAliases(s.body, ctx);
      for (const h of s.handlers) collectPyModuleAliases(h.body, ctx);
      collectPyModuleAliases(s.orelse, ctx);
      collectPyModuleAliases(s.finalbody, ctx);
    }
  }
}

function pyModuleCall(text: string, ctx: PyFileCtx, env: FlowEnv | null, depth = 0): { module: string; member: string } | undefined {
  const segs = text.split('.');
  const head = segs[0] as string;
  const t = env?.types.get(head) ?? ctx.moduleTypes.get(head);
  // `s = requests.Session(); s.get(u)` -> `requests.Session.get`
  if (t?.k === 'new' && segs.length >= 2 && depth < 2) return pyModuleCall([t.className, ...segs.slice(1)].join('.'), ctx, env, depth + 1);
  const alias = ctx.moduleAliases.get(head);
  if (!alias) return undefined;
  if (segs.length === 1) return alias.member ? { module: alias.module, member: alias.member } : undefined;
  const base = alias.member ? [alias.module, alias.member] : [alias.module];
  return { module: [...base, ...segs.slice(1, -1)].join('.'), member: segs[segs.length - 1] as string };
}

/** `importlib.import_module('x')` / `__import__('x')` with a literal -> module spec. */
function importModuleSpec(e: PyExpr, ctx: PyFileCtx): string | null {
  if (e.t !== 'call') return null;
  const f = dotted(e.func);
  const a0 = e.args[0];
  if (!a0 || a0.value.t !== 'str' || a0.name) return null;
  const isImportlib = f === 'importlib.import_module' || f === '__import__' || (f !== null && pyModuleCall(f, ctx, null)?.module === 'importlib' && f.endsWith('import_module'));
  if (!isImportlib) return null;
  const raw = ctx.src.slice(e.argsFrom + 1, e.end - 1).trim();
  const m = /^(?:[rRuU])?(['"])([\w.]+)\1/.exec(raw);
  return m?.[2] ?? null;
}

function receiverType(e: PyExpr, ctx: PyFileCtx, env: FlowEnv | null): BaseDesc | null {
  if (e.t === 'call') {
    const spec = importModuleSpec(e, ctx);
    if (spec) return { k: 'module', spec };
    const f = dotted(e.func);
    if (f === null || f.includes('()')) return null;
    return { k: 'new', className: f };
  }
  if (e.t === 'name') return env?.types.get(e.id) ?? ctx.moduleTypes.get(e.id) ?? null;
  return null;
}

interface PyUnitCtx {
  file: PyFileCtx;
  calls: AstCall[];
}

function assign(t: PyExpr, flow: FlowMask, env: FlowEnv, strong: boolean): void {
  if (t.t === 'name') env.vars.set(t.id, strong ? flow : orFlow(env.get(t.id), flow));
  else if (t.t === 'many') for (const i of t.items) assign(i, flow, env, strong);
  else if (t.t === 'attr' || t.t === 'sub') {
    // `obj.x = v` / `d[k] = v` taints the root object (weak update).
    let root: PyExpr = t;
    while (root.t === 'attr' || root.t === 'sub') root = root.value;
    if (root.t === 'name') env.vars.set(root.id, orFlow(env.get(root.id), flow));
  }
}

function rootVars(exprs: PyExpr[], env: FlowEnv): string[] {
  const out = new Set<string>();
  const visit = (e: PyExpr): void => {
    switch (e.t) {
      case 'name':
        if (env.vars.has(e.id)) out.add(e.id);
        return;
      case 'attr':
        return visit(e.value);
      case 'sub':
        visit(e.value);
        e.index.forEach(visit);
        return;
      case 'call':
        e.args.forEach((a) => visit(a.value));
        if (e.func.t === 'attr') visit(e.func.value);
        return;
      case 'many':
        e.items.forEach(visit);
        return;
      case 'str':
        e.parts.forEach(visit);
        return;
      default:
        return;
    }
  };
  exprs.forEach(visit);
  return [...out];
}

interface GuardHit {
  name: string;
  modes: { rce: boolean; ssrf: boolean };
}

function guardFacts(e: PyExpr, env: FlowEnv, u: PyUnitCtx): { ifTrue: GuardHit[]; ifFalse: GuardHit[] } {
  const none = { ifTrue: [], ifFalse: [] };
  if (e.t === 'not') {
    const r = guardFacts(e.e, env, u);
    return { ifTrue: r.ifFalse, ifFalse: r.ifTrue };
  }
  if (e.t === 'bool') {
    const parts = e.values.map((v) => guardFacts(v, env, u));
    return e.op === 'or' ? { ifTrue: [], ifFalse: parts.flatMap((p) => p.ifFalse) } : { ifTrue: parts.flatMap((p) => p.ifTrue), ifFalse: [] };
  }
  if (e.t === 'compare' && e.ops.length === 1) {
    const right = e.rights[0] as PyExpr;
    const op = e.ops[0];
    if ((op === 'in' || op === 'not in') && right.t === 'name' && right.id === 'ALLOWED_HOSTS') {
      const hits = rootVars([e.left], env).map((name) => ({ name, modes: { rce: false, ssrf: true } }));
      return op === 'in' ? { ifTrue: hits, ifFalse: [] } : { ifTrue: [], ifFalse: hits };
    }
    return none;
  }
  if (e.t !== 'call') return none;
  const callee = dotted(e.func);
  if (callee === null) return none;
  const modes = sanitizerModes(callee, u.file.sanitizers);
  if (!modes.rce && !modes.ssrf) return none;
  const hits = rootVars(e.args.map((a) => a.value), env).map((name) => ({ name, modes }));
  return isInverseGuard(callee) ? { ifTrue: [], ifFalse: hits } : { ifTrue: hits, ifFalse: [] };
}

function describeCallee(func: PyExpr, env: FlowEnv, u: PyUnitCtx): CalleeDesc | null {
  if (func.t === 'name') return { k: 'ident', name: func.id };
  if (func.t !== 'attr') return null;
  const v = func.value;
  let base: BaseDesc;
  if (v.t === 'name') {
    if (v.id === 'self' || v.id === 'cls') base = { k: 'this' };
    else {
      const t = env.types.get(v.id) ?? u.file.moduleTypes.get(v.id);
      base = t ?? { k: 'ident', name: v.id };
    }
  } else if (v.t === 'call') {
    const spec = importModuleSpec(v, u.file);
    const f = dotted(v.func);
    if (spec) base = { k: 'module', spec };
    else if (f !== null && !f.includes('()')) base = { k: 'new', className: f };
    else base = { k: 'expr', text: dotted(v) ?? '' };
  } else {
    const d = dotted(v);
    base = { k: 'expr', text: d ?? '' };
  }
  return { k: 'member', base, prop: func.attr };
}

function evalCall(e: Extract<PyExpr, { t: 'call' }>, env: FlowEnv, u: PyUnitCtx): FlowMask {
  let recv = EMPTY_FLOW;
  if (e.func.t === 'attr') recv = evalExpr(e.func.value, env, u);
  else if (e.func.t !== 'name') recv = evalExpr(e.func, env, u);
  const flows = e.args.map((a) => (a.value.t === 'lambda' ? null : evalExpr(a.value, env, u)));
  const others = flows.reduce<FlowMask>((acc, f) => (f ? orFlow(acc, f) : acc), recv);
  e.args.forEach((a, i) => {
    if (a.value.t === 'lambda') {
      const inner = env.clone();
      for (const p of a.value.params) inner.vars.set(p, others);
      evalExpr(a.value.body, inner, u);
      flows[i] = EMPTY_FLOW;
    }
  });
  const calleeText = dotted(e.func) ?? '';
  const args: AstCallArg[] = e.args.map((a, i) => {
    const arg: AstCallArg = { flow: flows[i] ?? EMPTY_FLOW };
    if (a.star) arg.star = a.star;
    if (a.name !== undefined) arg.name = a.name;
    return arg;
  });
  const call: AstCall = {
    line: lineAt(u.file, e.off),
    offset: e.off,
    calleeText,
    callee: describeCallee(e.func, env, u),
    args,
    argsText: u.file.src.slice(e.argsFrom, e.end),
    isNew: false,
  };
  const mod = calleeText && !calleeText.includes('()') ? pyModuleCall(calleeText, u.file, env) : undefined;
  if (mod) call.moduleCall = mod;
  else if (e.func.t === 'attr' && e.func.value.t === 'call') {
    // `aiohttp.ClientSession().get(u)` / `requests.Session().get(u)`
    const inner = dotted(e.func.value.func);
    const im = inner !== null && !inner.includes('()') ? pyModuleCall(inner, u.file, env) : undefined;
    if (im) call.moduleCall = { module: `${im.module}.${im.member}`, member: e.func.attr };
  }
  u.calls.push(call);
  const all = flows.reduce<FlowMask>((acc, f) => (f ? orFlow(acc, f) : acc), recv);
  const modes = sanitizerModes(calleeText, u.file.sanitizers);
  if (modes.rce || modes.ssrf) return { rce: modes.rce ? 0 : all.rce, ssrf: modes.ssrf ? 0 : all.ssrf };
  return all;
}

function evalExpr(e: PyExpr, env: FlowEnv, u: PyUnitCtx): FlowMask {
  switch (e.t) {
    case 'name':
      return env.get(e.id);
    case 'const':
      return EMPTY_FLOW;
    case 'str':
      return e.parts.reduce<FlowMask>((acc, p) => orFlow(acc, evalExpr(p, env, u)), EMPTY_FLOW);
    case 'attr':
      return evalExpr(e.value, env, u);
    case 'sub':
      return e.index.reduce<FlowMask>((acc, p) => orFlow(acc, evalExpr(p, env, u)), evalExpr(e.value, env, u));
    case 'call':
      return evalCall(e, env, u);
    case 'lambda': {
      const inner = env.clone();
      for (const p of e.params) inner.vars.set(p, EMPTY_FLOW);
      evalExpr(e.body, inner, u);
      return EMPTY_FLOW;
    }
    case 'compare':
      return e.rights.reduce<FlowMask>((acc, p) => orFlow(acc, evalExpr(p, env, u)), evalExpr(e.left, env, u));
    case 'not':
      return evalExpr(e.e, env, u);
    case 'bool':
      return e.values.reduce<FlowMask>((acc, p) => orFlow(acc, evalExpr(p, env, u)), EMPTY_FLOW);
    case 'many':
      return e.items.reduce<FlowMask>((acc, p) => orFlow(acc, evalExpr(p, env, u)), EMPTY_FLOW);
    case 'comp': {
      const inner = env.clone();
      for (const g of e.gens) {
        assign(g.target, evalExpr(g.iter, inner, u), inner, true);
        for (const c of g.conds) evalExpr(c, inner, u);
      }
      return e.elts.reduce<FlowMask>((acc, p) => orFlow(acc, evalExpr(p, inner, u)), EMPTY_FLOW);
    }
    case 'walrus': {
      const f = evalExpr(e.value, env, u);
      env.vars.set(e.target, f);
      return f;
    }
  }
}

function walk(stmts: PyStmt[], env: FlowEnv, u: PyUnitCtx): boolean {
  for (const s of stmts) if (walkStmt(s, env, u)) return true;
  return false;
}

function walkStmt(s: PyStmt, env: FlowEnv, u: PyUnitCtx): boolean {
  switch (s.t) {
    case 'expr': {
      evalExpr(s.value, env, u);
      if (s.value.t === 'call') {
        const callee = dotted(s.value.func) ?? '';
        const modes = sanitizerModes(callee, u.file.sanitizers);
        if ((modes.rce || modes.ssrf) && isAssertStyle(callee)) {
          for (const v of rootVars(s.value.args.map((a) => a.value), env)) env.sanitize(v, modes);
        }
      }
      return false;
    }
    case 'assign': {
      const flow = evalExpr(s.value, env, u);
      for (const t of s.targets) {
        assign(t, flow, env, !s.aug);
        if (t.t === 'name' && !s.aug) {
          const rt = receiverType(s.value, u.file, env);
          if (rt) env.types.set(t.id, rt);
          else env.types.delete(t.id);
          const spec = s.value.t === 'call' ? importModuleSpec(s.value, u.file) : null;
          if (spec) u.file.imports.push({ spec, imported: '*', local: t.id, line: lineAt(u.file, s.value.t === 'call' ? s.value.off : 0), kind: 'dynamic' });
        }
      }
      return false;
    }
    case 'return':
    case 'raise':
      if (s.value) evalExpr(s.value, env, u);
      return true;
    case 'assert': {
      evalExpr(s.test, env, u);
      for (const h of guardFacts(s.test, env, u).ifTrue) env.sanitize(h.name, h.modes);
      return false;
    }
    case 'if': {
      evalExpr(s.test, env, u);
      const g = guardFacts(s.test, env, u);
      const thenEnv = env.clone();
      for (const h of g.ifTrue) thenEnv.sanitize(h.name, h.modes);
      const elseEnv = env.clone();
      for (const h of g.ifFalse) elseEnv.sanitize(h.name, h.modes);
      const thenExits = walk(s.body, thenEnv, u);
      const elseExits = s.orelse.length > 0 && walk(s.orelse, elseEnv, u);
      if (thenExits && elseExits) return true;
      if (thenExits) env.assign(elseEnv);
      else if (elseExits) env.assign(thenEnv);
      else {
        thenEnv.join(elseEnv);
        env.assign(thenEnv);
      }
      return false;
    }
    case 'for': {
      assign(s.target, evalExpr(s.iter, env, u), env, true);
      loop(s.body, env, u);
      walk(s.orelse, env, u);
      return false;
    }
    case 'while': {
      evalExpr(s.test, env, u);
      loop(s.body, env, u);
      walk(s.orelse, env, u);
      return false;
    }
    case 'with': {
      for (const it of s.items) {
        const f = evalExpr(it.ctx, env, u);
        if (it.target) {
          assign(it.target, f, env, true);
          if (it.target.t === 'name') {
            const rt = receiverType(it.ctx, u.file, env);
            if (rt) env.types.set(it.target.id, rt);
          }
        }
      }
      return walk(s.body, env, u);
    }
    case 'try': {
      const tEnv = env.clone();
      walk(s.body, tEnv, u);
      walk(s.orelse, tEnv, u);
      env.join(tEnv);
      for (const h of s.handlers) {
        const hEnv = env.clone();
        if (h.name) hEnv.vars.set(h.name, EMPTY_FLOW);
        walk(h.body, hEnv, u);
        env.join(hEnv);
      }
      walk(s.finalbody, env, u);
      return false;
    }
    case 'def': {
      // Nested function: analyze inline (closures share the enclosing env).
      const inner = env.clone();
      for (const p of s.params) inner.vars.set(p.name, EMPTY_FLOW);
      walk(s.body, inner, u);
      env.vars.set(s.name, EMPTY_FLOW);
      return false;
    }
    case 'class':
      for (const b of s.body) walkStmt(b, env.clone(), u);
      return false;
    case 'import':
    case 'from':
    case 'other':
      return false;
  }
}

function loop(body: PyStmt[], env: FlowEnv, u: PyUnitCtx): void {
  const first = env.clone();
  walk(body, first, u);
  env.join(first);
  const mark = u.calls.length;
  const second = env.clone();
  walk(body, second, u);
  env.join(second);
  const n = u.calls.length - mark;
  u.calls.splice(mark - n, n);
}

function isStaticMethod(decorators: PyExpr[]): boolean {
  return decorators.some((d) => d.t === 'name' && d.id === 'staticmethod');
}

/** Analyze one Python file. `src` must already be LF-normalized. */
export function analyzePyFile(src: string, sanitizers: Sanitizers = defaultSanitizers()): FileFacts {
  const lineStarts = [0];
  for (let i = 0; i < src.length; i++) if (src[i] === '\n') lineStarts.push(i + 1);
  const ctx: PyFileCtx = { src, lineStarts, sanitizers, moduleTypes: new Map(), moduleAliases: new Map(), imports: [] };
  const module = parsePython(src);
  collectPyModuleAliases(module, ctx);
  const units: AstUnit[] = [];
  const registrations: AstRegistration[] = [];

  // Module-scope receiver types and importlib imports.
  const modEnv = new FlowEnv();
  for (const s of module) {
    if (s.t !== 'assign' || s.aug) continue;
    for (const t of s.targets) {
      if (t.t !== 'name') continue;
      const rt = receiverType(s.value, ctx, modEnv);
      if (rt) ctx.moduleTypes.set(t.id, rt);
      const spec = s.value.t === 'call' ? importModuleSpec(s.value, ctx) : null;
      if (spec) ctx.imports.push({ spec, imported: '*', local: t.id, line: lineAt(ctx, s.value.t === 'call' ? s.value.off : 0), kind: 'dynamic' });
    }
  }

  const analyze = (d: Extract<PyStmt, { t: 'def' }>, name: string, exported: boolean, className?: string): void => {
    const env = new FlowEnv();
    const params = className !== undefined && !isStaticMethod(d.decorators) ? d.params.slice(1) : d.params;
    let restIndex: number | undefined;
    params.forEach((p, i) => {
      const bit = paramBit(i);
      env.vars.set(p.name, { rce: bit, ssrf: bit });
      if (p.star === 1 && restIndex === undefined) restIndex = i;
    });
    const u: PyUnitCtx = { file: ctx, calls: [] };
    walk(d.body, env, u);
    const unit: AstUnit = {
      name,
      kind: className !== undefined ? 'method' : 'function',
      startOffset: d.start,
      endOffset: d.end,
      startLine: lineAt(ctx, d.start),
      endLine: lineAt(ctx, Math.max(d.end - 1, d.start)),
      params: params.map((p) => p.name),
      exported,
      calls: u.calls,
    };
    if (restIndex !== undefined) unit.restIndex = restIndex;
    if (className !== undefined) unit.className = className;
    units.push(unit);
  };

  for (const s of module) {
    if (s.t === 'def') analyze(s, s.name, !s.name.startsWith('_'));
    else if (s.t === 'class') {
      for (const m of s.body) {
        if (m.t === 'def') analyze(m, `${s.name}.${m.name}`, !s.name.startsWith('_') && !m.name.startsWith('_'), s.name);
      }
    } else if (s.t === 'expr' && s.value.t === 'call') {
      const callee = dotted(s.value.func) ?? '';
      const last = callee.split('.').pop() ?? '';
      const a0 = s.value.args[0];
      if (REGISTRATION_FNS.has(last) && a0 && !a0.star) {
        const h = dotted(a0.value);
        if (h !== null && !h.includes('()')) registrations.push({ handler: h, line: lineAt(ctx, s.value.off) });
      }
    }
  }
  return { imports: ctx.imports, units, registrations };
}
