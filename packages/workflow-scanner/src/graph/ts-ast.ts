/**
 * TypeScript / JavaScript fact extractor for `WorkflowGraphIR` v2, built on the official
 * TypeScript Compiler API (`ts.createSourceFile`): no regex or bracket matching.
 *
 * Per file it extracts imports (static, CJS `require`, re-exports, dynamic `import()`), analysis
 * units (functions, arrow functions, class / object-literal methods, anonymous registration
 * handlers) and, per unit, every call site with an intra-procedural def-use summary: which
 * parameters flow (through assignments, destructuring, templates, concatenation, property
 * access and helper returns) into each argument. Sanitizers clear taint only when they actually
 * guard the value that reaches the use: a sanitizer's return value, an assert-style statement
 * on the variable, or a dominating `if (!guard(v)) throw/return` on the same variable.
 *
 * The shared fact types below are also produced by the Python extractor (`py-ast.ts`).
 */
import ts from 'typescript';

// ---------------------------------------------------------------------------------------
// Shared fact model (TS + Python)
// ---------------------------------------------------------------------------------------

/** Per-mode bitmask over a unit's parameter indices (bit i = parameter i, clamped to 30). */
export interface FlowMask {
  /** Flow relevant to shell-RCE sinks (only RCE sanitizers clear it). */
  rce: number;
  /** Flow relevant to SSRF sinks (SSRF sanitizers / host guards clear it). */
  ssrf: number;
}

export const ALL_PARAMS = 0x7fffffff;
export const EMPTY_FLOW: FlowMask = Object.freeze({ rce: 0, ssrf: 0 }) as FlowMask;
export const FULL_FLOW: FlowMask = Object.freeze({ rce: ALL_PARAMS, ssrf: ALL_PARAMS }) as FlowMask;

export function orFlow(a: FlowMask, b: FlowMask): FlowMask {
  if (a === EMPTY_FLOW) return b;
  if (b === EMPTY_FLOW) return a;
  return { rce: a.rce | b.rce, ssrf: a.ssrf | b.ssrf };
}

export function paramBit(i: number): number {
  return 1 << Math.min(i, 30);
}

/** What the receiver of a member call is, as far as the file alone can tell. */
export type BaseDesc =
  | { k: 'ident'; name: string }
  /** An instance of (or a call result of) `className`: `new C()`, `s` after `const s = new C()`, Python `C()`. */
  | { k: 'new'; className: string }
  | { k: 'this' }
  /** The module object of `import('x')` / `require('x')` / `importlib.import_module('x')`. */
  | { k: 'module'; spec: string }
  | { k: 'expr'; text: string };

export type CalleeDesc =
  | { k: 'ident'; name: string }
  /** A name destructured from a dynamic import / require: `const { run } = await import('./x')`. */
  | { k: 'module-member'; spec: string; name: string }
  | { k: 'member'; base: BaseDesc; prop: string };

export interface AstCallArg {
  flow: FlowMask;
  /** `...xs` (JS) / `*xs` (Py) = 1, `**kw` (Py) = 2. */
  star?: 1 | 2;
  /** Python keyword argument name. */
  name?: string;
}

export interface AstCall {
  /** 1-based line of the callee expression. */
  line: number;
  /** Offset (LF-normalized text) of the callee expression. */
  offset: number;
  /** Callee source text, whitespace removed (`cp.execSync`, `new Shell().run`). */
  calleeText: string;
  callee: CalleeDesc | null;
  args: AstCallArg[];
  /** Raw source text of the argument list including parentheses. */
  argsText: string;
  /** External-module call, e.g. `{ module: 'child_process', member: 'exec' }`. */
  moduleCall?: { module: string; member: string };
  isNew: boolean;
}

export interface AstUnit {
  /** `fn`, `Class.method`, `obj.method`, or `''` for an anonymous (registration) handler. */
  name: string;
  kind: 'function' | 'method' | 'object-method' | 'anonymous';
  className?: string;
  startOffset: number;
  endOffset: number;
  startLine: number;
  endLine: number;
  params: string[];
  /** Index of a rest parameter (`...rest` / `*args`), if any. */
  restIndex?: number;
  exported: boolean;
  calls: AstCall[];
}

export interface AstImport {
  spec: string;
  /** `'*'` namespace/module, `'default'`, or the imported name. */
  imported: string;
  /** Local binding; `'*'` for an unbound dynamic import / `export *`. */
  local: string;
  line: number;
  kind: 'static' | 'require' | 'dynamic' | 'reexport' | 'reexport-star';
}

export interface AstRegistration {
  /** Handler expression text: `handler`, `tools.handler`. */
  handler: string;
  line: number;
}

export interface FileFacts {
  imports: AstImport[];
  units: AstUnit[];
  registrations: AstRegistration[];
}

export interface Sanitizers {
  ssrf: ReadonlySet<string>;
  rce: ReadonlySet<string>;
}

/** Built-in sanitizers whose *return value* is safe or which assert / test the value. */
export const BUILTIN_SSRF_SANITIZERS: readonly string[] = [
  'isAllowedHost',
  'checkDomainAndSsrf',
  'assertSafeUrl',
  'assertAllowedHost',
  'validateUrl',
  'isSafeUrl',
  'safeUrl',
  'is_allowed_host',
  'check_domain_and_ssrf',
  'assert_safe_url',
  'validate_url',
  'is_safe_url',
];
/** Guards whose `true` result means *unsafe* (`if (isPrivateIp(u)) throw`). */
export const INVERSE_SSRF_GUARDS: readonly string[] = ['isPrivateIp', 'is_private_ip'];
export const BUILTIN_RCE_SANITIZERS: readonly string[] = ['shlex.quote', 'shellEscape', 'shellQuote', 'escapeShellArg'];
/** Membership marker: `ALLOWED_HOSTS.has(h)`, `h in ALLOWED_HOSTS`. */
export const ALLOWLIST_MARKER = /^ALLOWED_HOSTS$/;

export function defaultSanitizers(): Sanitizers {
  return { ssrf: new Set([...BUILTIN_SSRF_SANITIZERS, ...INVERSE_SSRF_GUARDS]), rce: new Set(BUILTIN_RCE_SANITIZERS) };
}

/** Which modes a call to `calleeText` sanitizes (matched on the full dotted text or its last segment). */
export function sanitizerModes(calleeText: string, s: Sanitizers): { rce: boolean; ssrf: boolean } {
  const last = calleeText.split('.').pop() ?? calleeText;
  const has = (set: ReadonlySet<string>) => set.has(calleeText) || set.has(last);
  return { rce: has(s.rce), ssrf: has(s.ssrf) };
}

export function isAssertStyle(calleeText: string): boolean {
  const last = calleeText.split('.').pop() ?? calleeText;
  return /^(?:assert|ensure|validate|check|verify|confine|require)/i.test(last);
}

export function isInverseGuard(calleeText: string): boolean {
  const last = calleeText.split('.').pop() ?? calleeText;
  return INVERSE_SSRF_GUARDS.includes(last);
}

/** Def-use environment for one analysis unit (flat: block scoping is ignored). */
export class FlowEnv {
  vars = new Map<string, FlowMask>();
  types = new Map<string, BaseDesc>();
  moduleMembers = new Map<string, { spec: string; name: string }>();

  clone(): FlowEnv {
    const e = new FlowEnv();
    e.vars = new Map(this.vars);
    e.types = new Map(this.types);
    e.moduleMembers = new Map(this.moduleMembers);
    return e;
  }

  get(name: string): FlowMask {
    return this.vars.get(name) ?? EMPTY_FLOW;
  }

  /** Union-merge `other` into this env (control-flow join). */
  join(other: FlowEnv): void {
    for (const [k, v] of other.vars) this.vars.set(k, orFlow(this.get(k), v));
    for (const [k, v] of other.types) if (!this.types.has(k)) this.types.set(k, v);
    for (const [k, v] of other.moduleMembers) if (!this.moduleMembers.has(k)) this.moduleMembers.set(k, v);
  }

  /** Replace the contents with `other`'s. */
  assign(other: FlowEnv): void {
    this.vars = other.vars;
    this.types = other.types;
    this.moduleMembers = other.moduleMembers;
  }

  /** Clear the given modes for `name` (a dominating guard / assertion on that variable). */
  sanitize(name: string, modes: { rce: boolean; ssrf: boolean }): void {
    const cur = this.vars.get(name);
    if (!cur) return;
    this.vars.set(name, { rce: modes.rce ? 0 : cur.rce, ssrf: modes.ssrf ? 0 : cur.ssrf });
  }
}

// ---------------------------------------------------------------------------------------
// tsconfig.json path aliases
// ---------------------------------------------------------------------------------------

export interface TsPathConfig {
  /** Directory (repo-relative POSIX, `''` = root) holding the tsconfig. */
  dir: string;
  /** `baseUrl` resolved against `dir`, or null. */
  baseUrl: string | null;
  paths: { pattern: string; targets: string[] }[];
}

/** Parses a tsconfig/jsconfig text (comments + trailing commas allowed) into its path-alias config. */
export function parseTsconfigPaths(configPath: string, text: string): TsPathConfig | null {
  const parsed = ts.parseConfigFileTextToJson(configPath, text);
  const co = (parsed.config as { compilerOptions?: { baseUrl?: unknown; paths?: unknown } } | undefined)?.compilerOptions;
  if (!co) return null;
  const slash = configPath.lastIndexOf('/');
  const dir = slash < 0 ? '' : configPath.slice(0, slash);
  const baseUrl = typeof co.baseUrl === 'string' ? joinPosix(dir, co.baseUrl) : null;
  const paths: TsPathConfig['paths'] = [];
  if (co.paths && typeof co.paths === 'object') {
    for (const [pattern, targets] of Object.entries(co.paths as Record<string, unknown>)) {
      if (Array.isArray(targets)) paths.push({ pattern, targets: targets.filter((t): t is string => typeof t === 'string') });
    }
  }
  if (baseUrl === null && paths.length === 0) return null;
  return { dir, baseUrl, paths };
}

function joinPosix(...parts: string[]): string {
  const out: string[] = [];
  for (const seg of parts.join('/').split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return out.join('/');
}

/** Candidate repo-relative base paths (no extension probing) for an aliased specifier. */
export function tsconfigCandidates(cfg: TsPathConfig, spec: string): string[] {
  const root = cfg.baseUrl ?? cfg.dir;
  const out: string[] = [];
  for (const { pattern, targets } of cfg.paths) {
    const star = pattern.indexOf('*');
    let captured: string | null = null;
    if (star < 0) {
      if (spec === pattern) captured = '';
    } else {
      const pre = pattern.slice(0, star);
      const post = pattern.slice(star + 1);
      if (spec.startsWith(pre) && spec.endsWith(post) && spec.length >= pre.length + post.length) {
        captured = spec.slice(pre.length, spec.length - post.length);
      }
    }
    if (captured === null) continue;
    for (const t of targets) out.push(joinPosix(root, t.replace('*', captured)));
  }
  if (cfg.baseUrl !== null) out.push(joinPosix(cfg.baseUrl, spec));
  return out;
}

// ---------------------------------------------------------------------------------------
// TypeScript / JavaScript analysis
// ---------------------------------------------------------------------------------------

function scriptKindOf(path: string): ts.ScriptKind {
  if (path.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (path.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (/\.(?:js|mjs|cjs)$/.test(path)) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

type FnLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration | ts.ConstructorDeclaration | ts.AccessorDeclaration;

function isFnLike(n: ts.Node): n is FnLike {
  return (
    ts.isFunctionDeclaration(n) ||
    ts.isFunctionExpression(n) ||
    ts.isArrowFunction(n) ||
    ts.isMethodDeclaration(n) ||
    ts.isConstructorDeclaration(n) ||
    ts.isGetAccessorDeclaration(n) ||
    ts.isSetAccessorDeclaration(n)
  );
}

function unwrap(e: ts.Expression): ts.Expression {
  let cur = e;
  for (;;) {
    if (ts.isParenthesizedExpression(cur) || ts.isAwaitExpression(cur) || ts.isNonNullExpression(cur)) cur = cur.expression;
    else if (ts.isAsExpression(cur) || ts.isTypeAssertionExpression(cur) || ts.isSatisfiesExpression(cur)) cur = cur.expression;
    else return cur;
  }
}

function hasModifier(n: ts.Node, kind: ts.SyntaxKind): boolean {
  return ts.canHaveModifiers(n) ? (ts.getModifiers(n)?.some((m) => m.kind === kind) ?? false) : false;
}

function propName(n: ts.PropertyName | ts.BindingName | undefined): string | null {
  if (!n) return null;
  if (ts.isIdentifier(n) || ts.isPrivateIdentifier(n) || ts.isStringLiteral(n) || ts.isNumericLiteral(n)) return n.text;
  return null;
}

/** `require('x')` / `import('x')` with a string-literal specifier -> `{ spec, dynamic }`. */
function moduleLoad(e: ts.Expression): { spec: string; kind: 'require' | 'dynamic' } | null {
  const u = unwrap(e);
  if (!ts.isCallExpression(u) || u.arguments.length < 1) return null;
  const a0 = u.arguments[0] as ts.Expression;
  if (!ts.isStringLiteralLike(a0)) return null;
  if (u.expression.kind === ts.SyntaxKind.ImportKeyword) return { spec: a0.text, kind: 'dynamic' };
  if (ts.isIdentifier(u.expression) && u.expression.text === 'require') return { spec: a0.text, kind: 'require' };
  return null;
}

const REGISTRATION_FNS = new Set(['registerTool', 'addTool', 'add_tool', 'register_tool']);

interface FileCtx {
  sf: ts.SourceFile;
  text: string;
  sanitizers: Sanitizers;
  /** Module-scope receiver types: `const shell = new Shell()`, `const net = await import('./net')`. */
  moduleTypes: Map<string, BaseDesc>;
  /** Locals bound to external modules: `cp` -> child_process, `run` -> child_process.exec. */
  moduleAliases: Map<string, { module: string; member?: string }>;
  imports: AstImport[];
  seenDynamic: Set<number>;
}

const isRelativeOrAliased = (spec: string): boolean => spec.startsWith('.') || spec.startsWith('/');

function lineOf(ctx: FileCtx, pos: number): number {
  return ctx.sf.getLineAndCharacterOfPosition(pos).line + 1;
}

function stripWs(s: string): string {
  return s.replace(/\s+/g, '');
}

/** Callee text for reporting: line breaks dropped, other whitespace runs collapsed (`new Shell().run`). */
function normText(s: string): string {
  return s.replace(/\s*\n\s*/g, '').replace(/\s+/g, ' ');
}

/** Analyze one TS/JS file. `text` must already be LF-normalized. */
export function analyzeTsFile(path: string, text: string, sanitizers: Sanitizers = defaultSanitizers()): FileFacts {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, scriptKindOf(path));
  const ctx: FileCtx = { sf, text, sanitizers, moduleTypes: new Map(), moduleAliases: new Map(), imports: [], seenDynamic: new Set() };
  const exportList = new Set<string>();
  const registrations: AstRegistration[] = [];

  collectImports(ctx, exportList);

  // Module-scope receiver types (needed before analyzing units that use them).
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue;
    for (const d of st.declarationList.declarations) {
      if (!ts.isIdentifier(d.name) || !d.initializer) continue;
      const t = receiverTypeOf(d.initializer, ctx, null);
      if (t) ctx.moduleTypes.set(d.name.text, t);
    }
  }

  const units: AstUnit[] = [];
  const isExported = (n: ts.Node, name: string | null): boolean =>
    hasModifier(n, ts.SyntaxKind.ExportKeyword) || (name !== null && exportList.has(name));

  const addUnit = (
    fn: FnLike,
    name: string,
    kind: AstUnit['kind'],
    startNode: ts.Node,
    exported: boolean,
    className?: string,
  ): void => {
    if (!fn.body) return;
    units.push(analyzeUnit(ctx, fn, name, kind, startNode, exported, className));
  };

  const collectAnonymous = (root: ts.Node): void => {
    const visit = (n: ts.Node): void => {
      if (isFnLike(n)) {
        addUnit(n, '', 'anonymous', n, false);
        return;
      }
      if (ts.isClassLike(n)) return;
      ts.forEachChild(n, visit);
    };
    ts.forEachChild(root, visit);
  };

  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name) {
      addUnit(st, st.name.text, 'function', st, isExported(st, st.name.text));
      continue;
    }
    if (ts.isClassDeclaration(st) && st.name) {
      const cls = st.name.text;
      const exported = isExported(st, cls);
      for (const m of st.members) {
        const mName = propName(m.name);
        if (!mName) continue;
        if (ts.isMethodDeclaration(m)) addUnit(m, `${cls}.${mName}`, 'method', m, exported, cls);
        else if (ts.isPropertyDeclaration(m) && m.initializer) {
          const init = unwrap(m.initializer);
          if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) addUnit(init, `${cls}.${mName}`, 'method', m, exported, cls);
        }
      }
      continue;
    }
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        const name = ts.isIdentifier(d.name) ? d.name.text : null;
        const init = d.initializer ? unwrap(d.initializer) : undefined;
        if (name && init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
          addUnit(init, name, 'function', st, isExported(st, name));
        } else if (name && init && ts.isObjectLiteralExpression(init)) {
          const exported = isExported(st, name);
          for (const p of init.properties) {
            const pn = propName(p.name);
            if (!pn) continue;
            if (ts.isMethodDeclaration(p)) addUnit(p, `${name}.${pn}`, 'object-method', p, exported);
            else if (ts.isPropertyAssignment(p)) {
              const v = unwrap(p.initializer);
              if (ts.isArrowFunction(v) || ts.isFunctionExpression(v)) addUnit(v, `${name}.${pn}`, 'object-method', p, exported);
            }
          }
        } else if (init) collectAnonymous(d);
      }
      continue;
    }
    if (ts.isExpressionStatement(st)) {
      const e = unwrap(st.expression);
      if (ts.isCallExpression(e)) {
        const callee = stripWs(e.expression.getText(sf));
        const last = callee.split('.').pop() ?? '';
        const a0 = e.arguments[0];
        if (REGISTRATION_FNS.has(last) && a0 && (ts.isIdentifier(a0) || ts.isPropertyAccessExpression(a0))) {
          registrations.push({ handler: stripWs(a0.getText(sf)), line: lineOf(ctx, e.getStart(sf)) });
        }
      }
    }
    if (ts.isExportAssignment(st) || ts.isExpressionStatement(st) || ts.isIfStatement(st) || ts.isBlock(st)) collectAnonymous(st);
  }

  return { imports: ctx.imports, units, registrations };
}

function collectImports(ctx: FileCtx, exportList: Set<string>): void {
  const { sf } = ctx;
  const push = (spec: string, imported: string, local: string, pos: number, kind: AstImport['kind']): void => {
    ctx.imports.push({ spec, imported, local, line: lineOf(ctx, pos), kind });
    if (!isRelativeOrAliased(spec) && kind !== 'reexport' && kind !== 'reexport-star' && local !== '*') {
      const module = spec.replace(/^node:/, '');
      ctx.moduleAliases.set(local, imported === '*' || imported === 'default' ? { module } : { module, member: imported });
    }
  };

  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier)) {
      const clause = st.importClause;
      if (!clause || clause.isTypeOnly) continue;
      const spec = st.moduleSpecifier.text;
      const pos = st.getStart(sf);
      if (clause.name) push(spec, 'default', clause.name.text, pos, 'static');
      const nb = clause.namedBindings;
      if (nb && ts.isNamespaceImport(nb)) push(spec, '*', nb.name.text, pos, 'static');
      else if (nb && ts.isNamedImports(nb)) {
        for (const el of nb.elements) {
          if (el.isTypeOnly) continue;
          push(spec, (el.propertyName ?? el.name).text, el.name.text, pos, 'static');
        }
      }
    } else if (ts.isExportDeclaration(st)) {
      if (st.isTypeOnly) continue;
      if (!st.moduleSpecifier) {
        if (st.exportClause && ts.isNamedExports(st.exportClause)) {
          for (const el of st.exportClause.elements) exportList.add((el.propertyName ?? el.name).text);
        }
        continue;
      }
      if (!ts.isStringLiteral(st.moduleSpecifier)) continue;
      const spec = st.moduleSpecifier.text;
      const pos = st.getStart(sf);
      if (!st.exportClause) push(spec, '*', '*', pos, 'reexport-star');
      else if (ts.isNamespaceExport(st.exportClause)) push(spec, '*', st.exportClause.name.text, pos, 'reexport');
      else {
        for (const el of st.exportClause.elements) {
          if (el.isTypeOnly) continue;
          push(spec, (el.propertyName ?? el.name).text, el.name.text, pos, 'reexport');
        }
      }
    }
  }

  // `require(...)` and dynamic `import(...)` anywhere in the file.
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = unwrap(n.initializer);
      // `const x = require('./a').helper`
      if (ts.isPropertyAccessExpression(init) && ts.isIdentifier(n.name)) {
        const ml = moduleLoad(init.expression);
        if (ml) {
          ctx.seenDynamic.add(unwrap(init.expression).getStart(sf));
          push(ml.spec, init.name.text, n.name.text, n.parent.getStart(sf), ml.kind);
        }
      }
      const ml = moduleLoad(init);
      if (ml) {
        ctx.seenDynamic.add(init.getStart(sf));
        const pos = ml.kind === 'require' ? n.parent.getStart(sf) : init.getStart(sf);
        if (ts.isIdentifier(n.name)) push(ml.spec, '*', n.name.text, pos, ml.kind);
        else if (ts.isObjectBindingPattern(n.name)) {
          for (const el of n.name.elements) {
            if (!ts.isIdentifier(el.name)) continue;
            push(ml.spec, propName(el.propertyName) ?? el.name.text, el.name.text, pos, ml.kind);
          }
        }
      }
    } else if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword && !ctx.seenDynamic.has(n.getStart(sf))) {
      const a0 = n.arguments[0];
      if (a0 && ts.isStringLiteralLike(a0)) push(a0.text, '*', '*', n.getStart(sf), 'dynamic');
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
}

/** Receiver type implied by an initializer: `new C()`, `import('x')`, `require('x')`, aliasing. */
function receiverTypeOf(
  e: ts.Expression,
  ctx: FileCtx,
  env: FlowEnv | null,
): BaseDesc | null {
  const u = unwrap(e);
  const ml = moduleLoad(u);
  if (ml) return { k: 'module', spec: ml.spec };
  // `new C()` and `factory()` results: method calls on them resolve as `C.m` / `factory.m`
  // (in-repo nodes) or as external module calls (`axios.create().get`, `new Client().get`).
  if ((ts.isNewExpression(u) || ts.isCallExpression(u)) && (ts.isIdentifier(u.expression) || ts.isPropertyAccessExpression(u.expression))) {
    return { k: 'new', className: stripWs(u.expression.getText(ctx.sf)) };
  }
  if (ts.isIdentifier(u)) return env?.types.get(u.text) ?? ctx.moduleTypes.get(u.text) ?? null;
  return null;
}

/** Maps a dotted callee onto an external module member via import/require aliases. */
function moduleCallOf(calleeText: string, ctx: FileCtx, env?: FlowEnv | null, depth = 0): { module: string; member: string } | undefined {
  const reqMatch = /^require\((['"])(?:node:)?([^'"]+)\1\)\.(.+)$/.exec(calleeText);
  if (reqMatch?.[2] && reqMatch[3] && !isRelativeOrAliased(reqMatch[2])) {
    const segs = reqMatch[3].split('.');
    return { module: [reqMatch[2], ...segs.slice(0, -1)].join('.'), member: segs[segs.length - 1] as string };
  }
  const segs = calleeText.split('.');
  const head = segs[0] as string;
  const t = env?.types.get(head) ?? ctx.moduleTypes.get(head);
  if (t?.k === 'new' && segs.length >= 2 && depth < 2) return moduleCallOf([t.className, ...segs.slice(1)].join('.'), ctx, env, depth + 1);
  if (t?.k === 'module' && segs.length >= 2 && !isRelativeOrAliased(t.spec)) {
    return { module: [t.spec.replace(/^node:/, ''), ...segs.slice(1, -1)].join('.'), member: segs[segs.length - 1] as string };
  }
  const alias = ctx.moduleAliases.get(head);
  if (!alias) return undefined;
  if (segs.length === 1) return { module: alias.module, member: alias.member ?? 'default' };
  const mid = segs.slice(1, -1);
  const base = alias.member ? [alias.module, alias.member, ...mid] : [alias.module, ...mid];
  return { module: base.join('.'), member: segs[segs.length - 1] as string };
}

// ---------------------------------------------------------------------------------------
// Intra-procedural def-use
// ---------------------------------------------------------------------------------------

function bindPattern(name: ts.BindingName, flow: FlowMask, env: FlowEnv): void {
  if (ts.isIdentifier(name)) {
    env.vars.set(name.text, flow);
    return;
  }
  for (const el of name.elements) {
    if (ts.isOmittedExpression(el)) continue;
    bindPattern(el.name, flow, env);
  }
}

function paramNames(fn: FnLike): { names: string[]; restIndex?: number } {
  const names: string[] = [];
  let restIndex: number | undefined;
  for (const p of fn.parameters) {
    if (ts.isIdentifier(p.name) && p.name.text === 'this') continue;
    if (p.dotDotDotToken) restIndex = names.length;
    names.push(ts.isIdentifier(p.name) ? p.name.text : p.name.getText());
  }
  return restIndex === undefined ? { names } : { names, restIndex };
}

interface UnitCtx {
  file: FileCtx;
  calls: AstCall[];
  className?: string;
}

function analyzeUnit(
  file: FileCtx,
  fn: FnLike,
  name: string,
  kind: AstUnit['kind'],
  startNode: ts.Node,
  exported: boolean,
  className?: string,
): AstUnit {
  const env = new FlowEnv();
  const { names, restIndex } = paramNames(fn);
  let idx = 0;
  for (const p of fn.parameters) {
    if (ts.isIdentifier(p.name) && p.name.text === 'this') continue;
    const bit = paramBit(idx++);
    bindPattern(p.name, { rce: bit, ssrf: bit }, env);
  }
  const uctx: UnitCtx = className === undefined ? { file, calls: [] } : { file, calls: [], className };
  if (fn.body) {
    if (ts.isBlock(fn.body)) walkStmts(fn.body.statements, env, uctx);
    else evalExpr(fn.body, env, uctx);
  }
  const startOffset = startNode.getStart(file.sf);
  const unit: AstUnit = {
    name,
    kind,
    startOffset,
    endOffset: fn.end,
    startLine: lineOf(file, startOffset),
    endLine: lineOf(file, Math.max(fn.end - 1, startOffset)),
    params: names,
    exported,
    calls: uctx.calls,
  };
  if (restIndex !== undefined) unit.restIndex = restIndex;
  if (className !== undefined) unit.className = className;
  return unit;
}

/** Walks statements sequentially; returns true when the sequence always exits (return/throw). */
function walkStmts(stmts: readonly ts.Statement[], env: FlowEnv, u: UnitCtx): boolean {
  for (const s of stmts) if (walkStmt(s, env, u)) return true;
  return false;
}

function walkStmt(s: ts.Statement, env: FlowEnv, u: UnitCtx): boolean {
  if (ts.isBlock(s)) return walkStmts(s.statements, env, u);
  if (ts.isVariableStatement(s)) {
    walkDeclList(s.declarationList, env, u);
    return false;
  }
  if (ts.isExpressionStatement(s)) {
    evalExpr(s.expression, env, u);
    const e = unwrap(s.expression);
    // Assert-style guard statement: `assertSafeUrl(url);` or an explicit enterprise-approved
    // sanitizer invoked as a throwing guard (`acmeSafeFetch(url);`), excluding boolean predicates (`is*`/`has*`).
    if (ts.isCallExpression(e)) {
      const callee = stripWs(e.expression.getText(u.file.sf));
      const modes = sanitizerModes(callee, u.file.sanitizers);
      const last = callee.split('.').pop() ?? callee;
      const isCustomEnterprise =
        !BUILTIN_SSRF_SANITIZERS.includes(last) &&
        !INVERSE_SSRF_GUARDS.includes(last) &&
        !BUILTIN_RCE_SANITIZERS.includes(last) &&
        !BUILTIN_RCE_SANITIZERS.includes(callee) &&
        !/^(?:is|has)[A-Z_]/.test(last);
      if ((modes.rce || modes.ssrf) && (isAssertStyle(callee) || isCustomEnterprise)) {
        for (const v of rootVars(e.arguments, env)) env.sanitize(v, modes);
      }
    }
    return false;
  }
  if (ts.isReturnStatement(s) || ts.isThrowStatement(s)) {
    if (s.expression) evalExpr(s.expression, env, u);
    return true;
  }
  if (ts.isIfStatement(s)) {
    evalExpr(s.expression, env, u);
    const g = guardFacts(s.expression, env, u);
    const thenEnv = env.clone();
    for (const v of g.ifTrue) thenEnv.sanitize(v.name, v.modes);
    const elseEnv = env.clone();
    for (const v of g.ifFalse) elseEnv.sanitize(v.name, v.modes);
    const thenExits = walkStmt(s.thenStatement, thenEnv, u);
    const elseExits = s.elseStatement ? walkStmt(s.elseStatement, elseEnv, u) : false;
    if (thenExits && elseExits) return true;
    if (thenExits) env.assign(elseEnv);
    else if (elseExits) env.assign(thenEnv);
    else {
      thenEnv.join(elseEnv);
      env.assign(thenEnv);
    }
    return false;
  }
  if (ts.isForOfStatement(s) || ts.isForInStatement(s)) {
    const flow = evalExpr(s.expression, env, u);
    if (ts.isVariableDeclarationList(s.initializer)) for (const d of s.initializer.declarations) bindPattern(d.name, flow, env);
    else if (ts.isIdentifier(s.initializer)) env.vars.set(s.initializer.text, orFlow(env.get(s.initializer.text), flow));
    loopBody(s.statement, env, u);
    return false;
  }
  if (ts.isForStatement(s)) {
    if (s.initializer) {
      if (ts.isVariableDeclarationList(s.initializer)) walkDeclList(s.initializer, env, u);
      else evalExpr(s.initializer, env, u);
    }
    if (s.condition) evalExpr(s.condition, env, u);
    if (s.incrementor) evalExpr(s.incrementor, env, u);
    loopBody(s.statement, env, u);
    return false;
  }
  if (ts.isWhileStatement(s) || ts.isDoStatement(s)) {
    evalExpr(s.expression, env, u);
    loopBody(s.statement, env, u);
    return false;
  }
  if (ts.isTryStatement(s)) {
    const tryEnv = env.clone();
    walkStmt(s.tryBlock, tryEnv, u);
    env.join(tryEnv);
    if (s.catchClause) {
      const cEnv = env.clone();
      if (s.catchClause.variableDeclaration) bindPattern(s.catchClause.variableDeclaration.name, EMPTY_FLOW, cEnv);
      walkStmt(s.catchClause.block, cEnv, u);
      env.join(cEnv);
    }
    if (s.finallyBlock) walkStmt(s.finallyBlock, env, u);
    return false;
  }
  if (ts.isSwitchStatement(s)) {
    evalExpr(s.expression, env, u);
    const merged = env.clone();
    for (const c of s.caseBlock.clauses) {
      const cEnv = env.clone();
      if (ts.isCaseClause(c)) evalExpr(c.expression, cEnv, u);
      walkStmts(c.statements, cEnv, u);
      merged.join(cEnv);
    }
    env.assign(merged);
    return false;
  }
  if (ts.isLabeledStatement(s)) return walkStmt(s.statement, env, u);
  if (ts.isFunctionDeclaration(s)) {
    if (s.name) env.vars.set(s.name.text, EMPTY_FLOW);
    nestedFn(s, env, u, EMPTY_FLOW);
    return false;
  }
  // Anything else (class declarations, etc.): visit children generically.
  ts.forEachChild(s, (c) => {
    visitAny(c, env, u);
  });
  return false;
}

function loopBody(body: ts.Statement, env: FlowEnv, u: UnitCtx): void {
  // Two passes reach a fixpoint for straight-line loop-carried flows of depth 1.
  const first = env.clone();
  walkStmt(body, first, u);
  env.join(first);
  const calls = u.calls.length;
  const second = env.clone();
  walkStmt(body, second, u);
  env.join(second);
  // Keep the second pass's call records (they carry the loop-carried flow); drop the first pass's.
  const n = u.calls.length - calls;
  u.calls.splice(calls - n, n);
}

function walkDeclList(list: ts.VariableDeclarationList, env: FlowEnv, u: UnitCtx): void {
  for (const d of list.declarations) {
    if (!d.initializer) {
      bindPattern(d.name, EMPTY_FLOW, env);
      continue;
    }
    const flow = evalExpr(d.initializer, env, u);
    bindPattern(d.name, flow, env);
    const init = unwrap(d.initializer);
    if (ts.isIdentifier(d.name)) {
      const t = receiverTypeOf(init, u.file, env);
      if (t) env.types.set(d.name.text, t);
      else env.types.delete(d.name.text);
    } else if (ts.isObjectBindingPattern(d.name)) {
      const ml = moduleLoad(init);
      if (ml) {
        for (const el of d.name.elements) {
          if (ts.isIdentifier(el.name)) env.moduleMembers.set(el.name.text, { spec: ml.spec, name: propName(el.propertyName) ?? el.name.text });
        }
      }
    }
  }
}

function visitAny(n: ts.Node, env: FlowEnv, u: UnitCtx): FlowMask {
  if (ts.isTypeNode(n)) return EMPTY_FLOW;
  if (ts.isStatement(n) && !ts.isExpressionStatement(n)) {
    walkStmt(n, env, u);
    return EMPTY_FLOW;
  }
  if (ts.isExpression(n)) return evalExpr(n, env, u);
  let acc = EMPTY_FLOW;
  ts.forEachChild(n, (c) => {
    acc = orFlow(acc, visitAny(c, env, u));
  });
  return acc;
}

/** Analyze a nested function literal inline (closures share the unit's env and call list). */
function nestedFn(fn: FnLike, env: FlowEnv, u: UnitCtx, paramFlow: FlowMask): void {
  const inner = env.clone();
  for (const p of fn.parameters) bindPattern(p.name, paramFlow, inner);
  if (!fn.body) return;
  if (ts.isBlock(fn.body)) walkStmts(fn.body.statements, inner, u);
  else evalExpr(fn.body, inner, u);
}

/** Identifiers (env-tracked variables) that a value expression is rooted in. */
function rootVars(exprs: readonly ts.Expression[], env: FlowEnv): string[] {
  const out = new Set<string>();
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) {
      if (env.vars.has(n.text)) out.add(n.text);
      return;
    }
    if (ts.isPropertyAccessExpression(n)) {
      visit(n.expression);
      return;
    }
    if (isFnLike(n)) return;
    ts.forEachChild(n, visit);
  };
  for (const e of exprs) visit(e);
  return [...out];
}

interface GuardHit {
  name: string;
  modes: { rce: boolean; ssrf: boolean };
}

/**
 * Variables a condition proves safe when it is true (`ifTrue`) or false (`ifFalse`).
 * `!isAllowedHost(u)` -> u safe if false; `ALLOWED_HOSTS.has(new URL(u).hostname)` -> u safe if true.
 */
function guardFacts(cond: ts.Expression, env: FlowEnv, u: UnitCtx): { ifTrue: GuardHit[]; ifFalse: GuardHit[] } {
  const e = unwrap(cond);
  const none = { ifTrue: [], ifFalse: [] };
  const swap = (r: { ifTrue: GuardHit[]; ifFalse: GuardHit[] }) => ({ ifTrue: r.ifFalse, ifFalse: r.ifTrue });
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) return swap(guardFacts(e.operand, env, u));
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken) {
      // `!a(x) || !b(y)`: false => both operands false => both facts hold.
      return { ifTrue: [], ifFalse: [...guardFacts(e.left, env, u).ifFalse, ...guardFacts(e.right, env, u).ifFalse] };
    }
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
      return { ifTrue: [...guardFacts(e.left, env, u).ifTrue, ...guardFacts(e.right, env, u).ifTrue], ifFalse: [] };
    }
    const eq = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
    const ne = op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken;
    if ((eq && e.right.kind === ts.SyntaxKind.FalseKeyword) || (ne && e.right.kind === ts.SyntaxKind.TrueKeyword)) {
      return swap(guardFacts(e.left, env, u));
    }
    if ((eq && e.right.kind === ts.SyntaxKind.TrueKeyword) || (ne && e.right.kind === ts.SyntaxKind.FalseKeyword)) {
      return guardFacts(e.left, env, u);
    }
    return none;
  }
  if (!ts.isCallExpression(e)) return none;
  const callee = stripWs(e.expression.getText(u.file.sf));
  // `ALLOWED_HOSTS.has(x)` / `.includes(x)` / `.some(...)`
  if (ts.isPropertyAccessExpression(e.expression) && ALLOWLIST_MARKER.test(stripWs(e.expression.expression.getText(u.file.sf)))) {
    return { ifTrue: rootVars(e.arguments, env).map((name) => ({ name, modes: { rce: false, ssrf: true } })), ifFalse: [] };
  }
  const modes = sanitizerModes(callee, u.file.sanitizers);
  if (!modes.rce && !modes.ssrf) return none;
  const hits = rootVars(e.arguments, env).map((name) => ({ name, modes }));
  return isInverseGuard(callee) ? { ifTrue: [], ifFalse: hits } : { ifTrue: hits, ifFalse: [] };
}

function assignTarget(target: ts.Expression, flow: FlowMask, env: FlowEnv, u: UnitCtx, strong: boolean): void {
  const t = unwrap(target);
  if (ts.isIdentifier(t)) {
    env.vars.set(t.text, strong ? flow : orFlow(env.get(t.text), flow));
    return;
  }
  if (ts.isPropertyAccessExpression(t) || ts.isElementAccessExpression(t)) {
    // `obj.x = v` taints the object (weak update).
    const root = rootVars([t.expression], env)[0];
    if (root) env.vars.set(root, orFlow(env.get(root), flow));
    else if (ts.isIdentifier(t.expression)) env.vars.set(t.expression.text, flow);
    return;
  }
  if (ts.isObjectLiteralExpression(t) || ts.isArrayLiteralExpression(t)) {
    const parts = ts.isObjectLiteralExpression(t)
      ? t.properties.map((p) => (ts.isPropertyAssignment(p) ? p.initializer : ts.isShorthandPropertyAssignment(p) ? p.name : null))
      : t.elements;
    for (const p of parts) if (p) assignTarget(ts.isSpreadElement(p) ? p.expression : p, flow, env, u, strong);
  }
}

function describeBase(e: ts.Expression, env: FlowEnv, u: UnitCtx): BaseDesc {
  const x = unwrap(e);
  if (x.kind === ts.SyntaxKind.ThisKeyword) return { k: 'this' };
  if (ts.isIdentifier(x)) {
    const t = env.types.get(x.text) ?? u.file.moduleTypes.get(x.text);
    return t ?? { k: 'ident', name: x.text };
  }
  const ml = moduleLoad(x);
  if (ml) return { k: 'module', spec: ml.spec };
  if (ts.isNewExpression(x) && (ts.isIdentifier(x.expression) || ts.isPropertyAccessExpression(x.expression))) {
    return { k: 'new', className: stripWs(x.expression.getText(u.file.sf)) };
  }
  return { k: 'expr', text: stripWs(x.getText(u.file.sf)) };
}

function describeCallee(e: ts.Expression, env: FlowEnv, u: UnitCtx): CalleeDesc | null {
  const x = unwrap(e);
  if (ts.isIdentifier(x)) {
    const mm = env.moduleMembers.get(x.text);
    if (mm) return { k: 'module-member', spec: mm.spec, name: mm.name };
    return { k: 'ident', name: x.text };
  }
  if (ts.isPropertyAccessExpression(x)) return { k: 'member', base: describeBase(x.expression, env, u), prop: x.name.text };
  return null;
}

function evalCall(e: ts.CallExpression | ts.NewExpression, env: FlowEnv, u: UnitCtx): FlowMask {
  const sf = u.file.sf;
  const calleeExpr = e.expression;
  const isNew = ts.isNewExpression(e);
  let recv = EMPTY_FLOW;
  if (calleeExpr.kind !== ts.SyntaxKind.ImportKeyword) {
    if (ts.isPropertyAccessExpression(calleeExpr) || ts.isElementAccessExpression(calleeExpr)) {
      recv = evalExpr(calleeExpr.expression, env, u);
      if (ts.isElementAccessExpression(calleeExpr)) recv = orFlow(recv, evalExpr(calleeExpr.argumentExpression, env, u));
    } else if (!ts.isIdentifier(calleeExpr)) recv = evalExpr(calleeExpr, env, u);
  }
  const argNodes = e.arguments ?? ts.factory.createNodeArray<ts.Expression>();
  // Non-function arguments first, so a callback's parameters can inherit their flow.
  const flows: (FlowMask | null)[] = argNodes.map((a) => (isFnLike(unwrap(a)) ? null : evalExpr(a, env, u)));
  const others = flows.reduce<FlowMask>((acc, f) => (f ? orFlow(acc, f) : acc), recv);
  argNodes.forEach((a, i) => {
    const fn = unwrap(a);
    if (isFnLike(fn)) {
      nestedFn(fn, env, u, others);
      flows[i] = EMPTY_FLOW;
    }
  });
  const calleeText = stripWs(calleeExpr.getText(sf));
  if (calleeExpr.kind !== ts.SyntaxKind.ImportKeyword) {
    const args: AstCallArg[] = argNodes.map((a, i) => {
      const flow = flows[i] ?? EMPTY_FLOW;
      return ts.isSpreadElement(a) ? { flow, star: 1 } : { flow };
    });
    const offset = calleeExpr.getStart(sf);
    const open = argNodes.pos - 1;
    const call: AstCall = {
      line: lineOf(u.file, offset),
      offset,
      calleeText: isNew ? `new ${normText(calleeExpr.getText(sf))}` : normText(calleeExpr.getText(sf)),
      callee: isNew ? null : describeCallee(calleeExpr, env, u),
      args,
      argsText: e.arguments ? u.file.text.slice(Math.max(open, offset), e.end) : '',
      isNew,
    };
    const mod = isNew ? undefined : moduleCallOf(calleeText, u.file, env);
    if (mod) call.moduleCall = mod;
    u.calls.push(call);
  }
  const all = flows.reduce<FlowMask>((acc, f) => (f ? orFlow(acc, f) : acc), recv);
  const modes = sanitizerModes(calleeText, u.file.sanitizers);
  if (modes.rce || modes.ssrf) return { rce: modes.rce ? 0 : all.rce, ssrf: modes.ssrf ? 0 : all.ssrf };
  return all;
}

function evalExpr(e: ts.Expression, env: FlowEnv, u: UnitCtx): FlowMask {
  if (ts.isIdentifier(e)) return env.get(e.text);
  if (ts.isPropertyAccessExpression(e)) return evalExpr(e.expression, env, u);
  if (ts.isCallExpression(e) || ts.isNewExpression(e)) return evalCall(e, env, u);
  if (isFnLike(e)) {
    nestedFn(e, env, u, EMPTY_FLOW);
    return EMPTY_FLOW;
  }
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind;
    if (op === ts.SyntaxKind.EqualsToken) {
      const f = evalExpr(e.right, env, u);
      assignTarget(e.left, f, env, u, true);
      const l = unwrap(e.left);
      if (ts.isIdentifier(l)) {
        const t = receiverTypeOf(e.right, u.file, env);
        if (t) env.types.set(l.text, t);
      }
      return f;
    }
    if (op >= ts.SyntaxKind.FirstCompoundAssignment && op <= ts.SyntaxKind.LastCompoundAssignment) {
      const f = orFlow(evalExpr(e.left, env, u), evalExpr(e.right, env, u));
      assignTarget(e.left, f, env, u, true);
      return f;
    }
    return orFlow(evalExpr(e.left, env, u), evalExpr(e.right, env, u));
  }
  if (ts.isTaggedTemplateExpression(e)) {
    // zx-style `$\`cmd ${x}\``: record as a call whose single argument is the template.
    const flow = evalExpr(e.template as ts.Expression, env, u);
    const offset = e.tag.getStart(u.file.sf);
    u.calls.push({
      line: lineOf(u.file, offset),
      offset,
      calleeText: stripWs(e.tag.getText(u.file.sf)),
      callee: describeCallee(e.tag, env, u),
      args: [{ flow }],
      argsText: e.template.getText(u.file.sf),
      isNew: false,
    });
    return flow;
  }
  if (ts.isObjectLiteralExpression(e)) {
    let acc = EMPTY_FLOW;
    for (const p of e.properties) {
      if (ts.isPropertyAssignment(p)) acc = orFlow(acc, evalExpr(p.initializer, env, u));
      else if (ts.isShorthandPropertyAssignment(p)) acc = orFlow(acc, env.get(p.name.text));
      else if (ts.isSpreadAssignment(p)) acc = orFlow(acc, evalExpr(p.expression, env, u));
      else if (isFnLike(p)) nestedFn(p, env, u, EMPTY_FLOW);
    }
    return acc;
  }
  let acc = EMPTY_FLOW;
  ts.forEachChild(e, (c) => {
    acc = orFlow(acc, visitAny(c, env, u));
  });
  return acc;
}
