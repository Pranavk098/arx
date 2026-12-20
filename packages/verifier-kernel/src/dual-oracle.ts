/**
 * Gate-2 dual-oracle exploit-test synthesis (Track 3 / v1.7.0).
 *
 * For each remediated finding a deterministic exploit oracle is synthesized and run twice:
 *   - BEFORE oracle: the vulnerable sink is really present and reachable from non-constant
 *     (user/tool-controlled) input;
 *   - AFTER oracle: the sink is structurally eliminated, not merely hidden from a regex.
 *
 * The probes are static and structural: JS/TS uses the bundled `typescript` AST with
 * transitive alias tracking (`const run = execSync; run(cmd)` is still `execSync`), constant
 * folding (`'sk-' + 'live_…'` is still a secret) and guard/dominance checks (a validator must
 * gate the exact value reaching the sink, before it). Python and YAML/JSON/TOML configs use a
 * comment/string-aware line scanner. Nothing from the inspected files is ever executed: zero
 * host shell, zero network, 100% LLM-free.
 */
import ts from 'typescript';
import { findPythonDangerousCallsAst } from './ast-diff-guard.js';
import { normalizeLf } from './grounding.js';
import { normalizeRelPath } from './scope.js';

export const DUAL_ORACLE_RULE_IDS = [
  'WF-RCE-SHELL',
  'WF-SSRF-UNVALIDATED',
  'WF-HARDCODED-SECRET',
  'WF-UNSAFE-MCP-TRANSPORT',
  'WF-UNSAFE-FS-ACCESS',
] as const;
export type DualOracleRuleId = (typeof DUAL_ORACLE_RULE_IDS)[number];

export interface DualOracleFinding {
  ruleId: string;
  path: string;
  line?: number;
}

export interface ExploitOracle {
  oracleId: string;
  ruleId: DualOracleRuleId;
  path: string;
  line?: number;
  /** Human-readable description of what the BEFORE/AFTER probes assert. */
  probe: string;
}

export interface DualOracleResult {
  ruleId: string;
  path: string;
  oracleId: string;
  beforeVulnerable: boolean;
  afterEliminated: boolean;
  passed: boolean;
  reason: string;
}

export interface DualOracleReport {
  /** True iff at least one oracle ran, there are no errors, and every oracle passed. */
  ok: boolean;
  oracles: DualOracleResult[];
  errors: string[];
}

const PROBES: Record<DualOracleRuleId, string> = {
  'WF-RCE-SHELL':
    'BEFORE: an alias-resolved shell/code-execution sink receives non-constant input. AFTER: no such sink remains; parameterized execFile/spawn (shell:false, no `sh -c`) must have validated arguments.',
  'WF-SSRF-UNVALIDATED':
    'BEFORE: an HTTP client receives a non-constant URL with no host/scheme guard. AFTER: every non-constant URL is gated, before the request, by a host allowlist or a throwing SSRF validator.',
  'WF-HARDCODED-SECRET':
    'BEFORE: a prefixed/high-entropy secret literal is present. AFTER: zero secret literals in any after file (after constant folding, base64 decoding and split-string joining) and the value is read from the environment.',
  'WF-UNSAFE-MCP-TRANSPORT':
    'BEFORE: a network listener binds a non-loopback interface or lacks an auth guard. AFTER: stdio only, or loopback-only binds plus an auth guard.',
  'WF-UNSAFE-FS-ACCESS':
    'BEFORE: an fs sink receives a non-constant, unconfined path. AFTER: the exact variable passed to every fs sink is const, resolved, and gated by `!p.startsWith(root + sep)` or produced by confineRelPath.',
};

const JS_EXT_RE = /\.(?:js|mjs|cjs|ts|mts|cts|tsx|jsx)$/i;
const PY_EXT_RE = /\.pyw?$/i;
const CFG_EXT_RE = /\.(?:ya?ml|json|toml)$/i;

interface Site {
  line: number;
  desc: string;
}

// ================================================================= public API

export function synthesizeExploitOracles(findings: readonly DualOracleFinding[]): ExploitOracle[] {
  const out: ExploitOracle[] = [];
  const seen = new Set<string>();
  for (const f of findings) {
    if (!(DUAL_ORACLE_RULE_IDS as readonly string[]).includes(f.ruleId)) continue;
    const ruleId = f.ruleId as DualOracleRuleId;
    const path = normalizeRelPath(f.path);
    const oracleId = `dual-oracle:${ruleId}:${path}${f.line !== undefined ? `:${f.line}` : ''}`;
    if (seen.has(oracleId)) continue;
    seen.add(oracleId);
    const oracle: ExploitOracle = { oracleId, ruleId, path, probe: PROBES[ruleId] };
    if (f.line !== undefined) oracle.line = f.line;
    out.push(oracle);
  }
  return out;
}

export function runDualOracleVerification(
  beforeFiles: Record<string, string>,
  afterFiles: Record<string, string>,
  findings: readonly DualOracleFinding[],
): DualOracleReport {
  const before = normalizeFiles(beforeFiles);
  const after = normalizeFiles(afterFiles);
  const errors: string[] = [];
  for (const f of findings) {
    if (!(DUAL_ORACLE_RULE_IDS as readonly string[]).includes(f.ruleId)) {
      errors.push(`no deterministic exploit oracle for ruleId "${f.ruleId}" (${f.path}); fail-closed`);
    }
  }
  const oracles = synthesizeExploitOracles(findings).map((o) => runOracle(o, before, after));
  if (findings.length === 0) errors.push('no findings: nothing to verify; fail-closed');
  const ok = oracles.length > 0 && errors.length === 0 && oracles.every((o) => o.passed);
  return { ok, oracles, errors };
}

function normalizeFiles(files: Record<string, string>): Map<string, string> {
  return new Map(Object.entries(files).map(([k, v]) => [normalizeRelPath(k), normalizeLf(v)]));
}

function fmtSites(sites: readonly Site[]): string {
  return sites.map((s) => `${s.desc} @L${s.line}`).join(', ');
}

function runOracle(o: ExploitOracle, before: Map<string, string>, after: Map<string, string>): DualOracleResult {
  const base = { ruleId: o.ruleId, path: o.path, oracleId: o.oracleId };
  const fail = (beforeVulnerable: boolean, afterEliminated: boolean, reason: string): DualOracleResult => ({
    ...base,
    beforeVulnerable,
    afterEliminated,
    passed: beforeVulnerable && afterEliminated,
    reason,
  });
  const beforeText = before.get(o.path);
  if (beforeText === undefined) return fail(false, false, `BEFORE: ${o.path} is not in beforeFiles; cannot reproduce`);
  if (o.ruleId === 'WF-HARDCODED-SECRET') return runSecretOracle(o, beforeText, after, fail);

  const analyze = ANALYZERS[o.ruleId];
  const b = analyze(o.path, beforeText);
  if (b.unsupported) return fail(false, false, `BEFORE: ${b.unsupported}`);
  const beforeVulnerable = b.vulnerable.length > 0;
  const beforeReason = beforeVulnerable
    ? `BEFORE vulnerable: ${fmtSites(b.vulnerable)}`
    : `BEFORE not reproduced: no exploitable ${o.ruleId} sink in ${o.path}`;

  const afterText = after.get(o.path);
  const problems: string[] = [];
  if (afterText !== undefined) {
    const a = analyze(o.path, afterText);
    if (a.unsupported) problems.push(a.unsupported);
    else if (a.vulnerable.length > 0) problems.push(`still exploitable in ${o.path}: ${fmtSites(a.vulnerable)}`);
  }
  // Relocation: the sink must not simply move into another file of the patch.
  for (const [p, text] of after) {
    if (p === o.path || !isAnalyzable(o.ruleId, p)) continue;
    const now = analyze(p, text).vulnerable;
    const was = before.has(p) ? analyze(p, before.get(p)!).vulnerable.length : 0;
    if (now.length > was) problems.push(`sink relocated into ${p}: ${fmtSites(now)}`);
  }
  const afterEliminated = problems.length === 0;
  const afterReason = afterEliminated
    ? `AFTER eliminated${afterText === undefined ? ` (${o.path} removed)` : ''}`
    : `AFTER not eliminated: ${problems.join('; ')}`;
  return fail(beforeVulnerable, afterEliminated, `${beforeReason}; ${afterReason}`);
}

function isAnalyzable(ruleId: DualOracleRuleId, p: string): boolean {
  if (JS_EXT_RE.test(p) || PY_EXT_RE.test(p)) return true;
  return ruleId === 'WF-UNSAFE-MCP-TRANSPORT' && CFG_EXT_RE.test(p);
}

interface Analysis {
  vulnerable: Site[];
  unsupported?: string;
}

const ANALYZERS: Record<Exclude<DualOracleRuleId, 'WF-HARDCODED-SECRET'>, (p: string, text: string) => Analysis> = {
  'WF-RCE-SHELL': (p, t) => (JS_EXT_RE.test(p) ? jsRce(p, t) : PY_EXT_RE.test(p) ? pyRce(t) : unsupported(p)),
  'WF-SSRF-UNVALIDATED': (p, t) => (JS_EXT_RE.test(p) ? jsSsrf(p, t) : PY_EXT_RE.test(p) ? pySsrf(t) : unsupported(p)),
  'WF-UNSAFE-FS-ACCESS': (p, t) => (JS_EXT_RE.test(p) ? jsFs(p, t) : PY_EXT_RE.test(p) ? pyFs(t) : unsupported(p)),
  'WF-UNSAFE-MCP-TRANSPORT': (p, t) => (JS_EXT_RE.test(p) ? jsMcp(p, t) : PY_EXT_RE.test(p) || CFG_EXT_RE.test(p) ? textMcp(t) : unsupported(p)),
};

function unsupported(p: string): Analysis {
  return { vulnerable: [], unsupported: `unsupported file type for a structural oracle: ${p}; fail-closed` };
}

// ================================================================= JS/TS AST context

type Sym = string; // 'mod:<m>' | 'fn:<m>.<name>' | 'eval' | 'Function' | 'global' | 'dynamic-global'

function moduleKind(spec: string): string | null {
  const m = spec.replace(/^node:/, '');
  if (m === 'child_process') return 'child_process';
  if (m === 'vm') return 'vm';
  if (m === 'fs' || m === 'fs/promises' || m === 'fs-extra' || m === 'graceful-fs') return 'fs';
  if (m === 'http' || m === 'https' || m === 'http2') return 'http';
  if (['axios', 'got', 'node-fetch', 'undici', 'ky', 'superagent', 'cross-fetch', 'isomorphic-fetch'].includes(m)) return 'httpclient';
  return null;
}

const BUILTIN_SYMS: Record<string, Sym> = {
  eval: 'eval',
  Function: 'Function',
  globalThis: 'global',
  global: 'global',
  window: 'global',
  self: 'global',
  fetch: 'fn:httpclient.fetch',
  fs: 'mod:fs',
  fsp: 'mod:fs',
  axios: 'mod:httpclient',
  http: 'mod:http',
  https: 'mod:http',
  child_process: 'mod:child_process',
  vm: 'mod:vm',
};

interface Guard {
  pos: number;
  cond?: ts.Expression;
  fnName?: string;
  idents: Set<string>;
}

class UnionFind {
  private readonly parent = new Map<string, string>();
  find(x: string): string {
    let r = x;
    while (this.parent.has(r) && this.parent.get(r) !== r) r = this.parent.get(r)!;
    this.parent.set(x, r);
    return r;
  }
  union(a: string, b: string): void {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra !== rb) this.parent.set(ra, rb);
  }
  same(a: string, b: string): boolean {
    return this.find(a) === this.find(b);
  }
}

interface JsCtx {
  sf: ts.SourceFile;
  aliases: Map<string, Sym>;
  consts: Map<string, ts.Expression>;
  reassigned: Set<string>;
  funcs: Map<string, ts.Node>;
  uf: UnionFind;
  guards: Guard[];
  line: (n: ts.Node) => number;
}

function unwrap(e: ts.Expression): ts.Expression {
  let cur = e;
  for (;;) {
    if (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur) || ts.isTypeAssertionExpression(cur) || ts.isSatisfiesExpression(cur) || ts.isAwaitExpression(cur)) {
      cur = cur.expression;
    } else return cur;
  }
}

function isFunctionLike(n: ts.Node): boolean {
  return ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n);
}

/** True when the statement unconditionally leaves the guarded path (throw/return/exit), not counting nested functions. */
function exits(n: ts.Node): boolean {
  let found = false;
  const walk = (c: ts.Node): void => {
    if (found || isFunctionLike(c)) return;
    if (ts.isThrowStatement(c) || ts.isReturnStatement(c)) found = true;
    else if (ts.isCallExpression(c) && c.expression.getText().replace(/\s+/g, '') === 'process.exit') found = true;
    else ts.forEachChild(c, walk);
  };
  walk(n);
  return found;
}

function bodyThrows(n: ts.Node): boolean {
  let found = false;
  const walk = (c: ts.Node): void => {
    if (found) return;
    if (ts.isThrowStatement(c)) found = true;
    else ts.forEachChild(c, walk);
  };
  ts.forEachChild(n, walk);
  return found;
}

/** Every identifier text (incl. property names) inside a node. Comments and string contents are never identifiers. */
function namesIn(n: ts.Node): Set<string> {
  const out = new Set<string>();
  const walk = (c: ts.Node): void => {
    if (ts.isIdentifier(c) || ts.isPrivateIdentifier(c)) out.add(c.text);
    ts.forEachChild(c, walk);
  };
  walk(n);
  return out;
}

const TRANSPARENT_METHODS = new Set(['trim', 'toString', 'toLowerCase', 'toUpperCase', 'normalize', 'replace', 'replaceAll', 'slice', 'substring', 'valueOf', 'concat', 'split', 'join']);

/** Data roots an expression is derived from (for taint/equivalence classes). */
function rootsOf(e: ts.Expression | undefined, out: string[] = [], depth = 0): string[] {
  if (!e || depth > 12) return out;
  const x = unwrap(e);
  if (ts.isIdentifier(x)) out.push(x.text);
  else if (ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)) rootsOf(x.expression, out, depth + 1);
  else if (ts.isCallExpression(x) || ts.isNewExpression(x)) {
    for (const a of x.arguments ?? []) rootsOf(a, out, depth + 1);
    if (ts.isPropertyAccessExpression(x.expression) && TRANSPARENT_METHODS.has(x.expression.name.text)) rootsOf(x.expression.expression, out, depth + 1);
  } else if (ts.isTemplateExpression(x)) for (const s of x.templateSpans) rootsOf(s.expression, out, depth + 1);
  else if (ts.isBinaryExpression(x)) {
    rootsOf(x.left, out, depth + 1);
    rootsOf(x.right, out, depth + 1);
  } else if (ts.isConditionalExpression(x)) {
    rootsOf(x.whenTrue, out, depth + 1);
    rootsOf(x.whenFalse, out, depth + 1);
  } else if (ts.isArrayLiteralExpression(x)) for (const el of x.elements) rootsOf(el, out, depth + 1);
  else if (ts.isObjectLiteralExpression(x)) {
    for (const p of x.properties) {
      if (ts.isPropertyAssignment(p)) rootsOf(p.initializer, out, depth + 1);
      else if (ts.isShorthandPropertyAssignment(p)) out.push(p.name.text);
    }
  } else if (ts.isSpreadElement(x)) rootsOf(x.expression, out, depth + 1);
  return out;
}

function buildJsCtx(filePath: string, text: string): JsCtx {
  const sf = ts.createSourceFile(filePath, text, ts.ScriptTarget.Latest, true, scriptKind(filePath));
  const ctx: JsCtx = {
    sf,
    aliases: new Map(),
    consts: new Map(),
    reassigned: new Set(),
    funcs: new Map(),
    uf: new UnionFind(),
    guards: [],
    line: (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
  };
  const decls: ts.VariableDeclaration[] = [];
  const assigns: ts.BinaryExpression[] = [];
  const imports: ts.ImportDeclaration[] = [];
  const walk = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n)) imports.push(n);
    else if (ts.isVariableDeclaration(n)) {
      decls.push(n);
      if (ts.isIdentifier(n.name) && n.initializer && (ts.getCombinedNodeFlags(n) & ts.NodeFlags.Const) !== 0) ctx.consts.set(n.name.text, n.initializer);
    } else if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      assigns.push(n);
      if (ts.isIdentifier(n.left)) ctx.reassigned.add(n.left.text);
    } else if (ts.isFunctionDeclaration(n) && n.name && n.body) ctx.funcs.set(n.name.text, n.body);
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))) {
      ctx.funcs.set(n.name.text, n.initializer.body);
    }
    ts.forEachChild(n, walk);
  };
  walk(sf);

  for (const imp of imports) {
    if (!ts.isStringLiteral(imp.moduleSpecifier)) continue;
    const mod = moduleKind(imp.moduleSpecifier.text);
    const clause = imp.importClause;
    if (!mod || !clause) continue;
    if (clause.name) ctx.aliases.set(clause.name.text, `mod:${mod}`);
    const nb = clause.namedBindings;
    if (nb && ts.isNamespaceImport(nb)) ctx.aliases.set(nb.name.text, `mod:${mod}`);
    else if (nb && ts.isNamedImports(nb)) {
      for (const el of nb.elements) ctx.aliases.set(el.name.text, `fn:${mod}.${(el.propertyName ?? el.name).text}`);
    }
  }
  // Transitive alias closure (fixed point; bounded).
  for (let i = 0; i < 6; i++) {
    let changed = false;
    const bind = (name: string, sym: Sym | null): void => {
      if (sym && ctx.aliases.get(name) !== sym) {
        ctx.aliases.set(name, sym);
        changed = true;
      }
    };
    for (const d of decls) {
      if (!d.initializer) continue;
      if (ts.isIdentifier(d.name)) bind(d.name.text, resolveSym(ctx, d.initializer));
      else if (ts.isObjectBindingPattern(d.name)) {
        const base = resolveSym(ctx, d.initializer);
        if (base?.startsWith('mod:')) {
          for (const el of d.name.elements) {
            if (!ts.isIdentifier(el.name)) continue;
            const prop = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
            bind(el.name.text, prop === 'promises' ? base : `fn:${base.slice(4)}.${prop}`);
          }
        }
      }
    }
    for (const a of assigns) if (ts.isIdentifier(a.left) && a.operatorToken.kind === ts.SyntaxKind.EqualsToken) bind(a.left.text, resolveSym(ctx, a.right));
    if (!changed) break;
  }

  // Data-flow equivalence classes.
  for (const d of decls) {
    if (!d.initializer) continue;
    const roots = rootsOf(d.initializer);
    if (ts.isIdentifier(d.name)) for (const r of roots) ctx.uf.union(d.name.text, r);
    else if (ts.isObjectBindingPattern(d.name) || ts.isArrayBindingPattern(d.name)) {
      for (const el of d.name.elements) if (ts.isBindingElement(el) && ts.isIdentifier(el.name)) for (const r of roots) ctx.uf.union(el.name.text, r);
    }
  }
  for (const a of assigns) if (ts.isIdentifier(a.left)) for (const r of rootsOf(a.right)) ctx.uf.union(a.left.text, r);

  // Guards: `if (cond) <exit>`, `assert(cond)`, and calls to in-file throwing validators.
  const isValidator = (name: string): boolean => {
    const body = ctx.funcs.get(name);
    return body !== undefined && bodyThrows(body);
  };
  const gwalk = (n: ts.Node): void => {
    if (ts.isIfStatement(n) && exits(n.thenStatement)) {
      ctx.guards.push({ pos: n.getStart(sf), cond: n.expression, idents: namesIn(n.expression) });
    } else if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
      const name = n.expression.text;
      if ((name === 'assert' || name === 'invariant') && n.arguments[0]) {
        ctx.guards.push({ pos: n.getStart(sf), cond: n.arguments[0], idents: namesIn(n.arguments[0]) });
      } else if (isValidator(name)) {
        const idents = new Set(n.arguments.flatMap((a) => rootsOf(a)));
        const parent = n.parent && ts.isAwaitExpression(n.parent) ? n.parent.parent : n.parent;
        if (parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) idents.add(parent.name.text);
        ctx.guards.push({ pos: n.getStart(sf), fnName: name, idents });
      }
    }
    ts.forEachChild(n, gwalk);
  };
  gwalk(sf);
  return ctx;
}

function scriptKind(p: string): ts.ScriptKind {
  if (/\.tsx$/i.test(p)) return ts.ScriptKind.TSX;
  if (/\.jsx$/i.test(p)) return ts.ScriptKind.JSX;
  if (/\.(?:js|mjs|cjs)$/i.test(p)) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function resolveSym(ctx: JsCtx, e: ts.Expression): Sym | null {
  const x = unwrap(e);
  if (ts.isIdentifier(x)) return ctx.aliases.get(x.text) ?? BUILTIN_SYMS[x.text] ?? null;
  if (ts.isPropertyAccessExpression(x)) {
    const base = resolveSym(ctx, x.expression);
    if (!base) return null;
    const name = x.name.text;
    if (base === 'global') return BUILTIN_SYMS[name] === 'global' ? 'global' : (BUILTIN_SYMS[name] ?? null);
    if (base.startsWith('mod:')) return name === 'promises' || name === 'default' ? base : `fn:${base.slice(4)}.${name}`;
    return null;
  }
  if (ts.isElementAccessExpression(x)) {
    const base = resolveSym(ctx, x.expression);
    if (!base) return null;
    const key = foldConst(ctx, x.argumentExpression);
    if (base === 'global') return key === undefined ? 'dynamic-global' : (BUILTIN_SYMS[key] ?? null);
    if (base.startsWith('mod:')) return `fn:${base.slice(4)}.${key ?? '*'}`;
    return null;
  }
  if (ts.isCallExpression(x)) {
    const callee = unwrap(x.expression);
    const arg0 = x.arguments[0];
    if (ts.isIdentifier(callee) && callee.text === 'require' && arg0) {
      const spec = foldConst(ctx, arg0);
      const mod = spec !== undefined ? moduleKind(spec) : null;
      return mod ? `mod:${mod}` : null;
    }
    if (callee.kind === ts.SyntaxKind.ImportKeyword && arg0) {
      const spec = foldConst(ctx, arg0);
      const mod = spec !== undefined ? moduleKind(spec) : null;
      return mod ? `mod:${mod}` : null;
    }
    // `execSync.bind(null)` keeps the bound function's identity.
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'bind') return resolveSym(ctx, callee.expression);
  }
  return null;
}

/** Constant-folds an expression to a string (literals, `+`, templates, join/concat, fromCharCode, base64 Buffer). */
function foldConst(ctx: JsCtx, e: ts.Expression | undefined, depth = 0): string | undefined {
  if (!e || depth > 16) return undefined;
  const x = unwrap(e);
  if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) return x.text;
  if (ts.isNumericLiteral(x)) return x.text;
  if (ts.isIdentifier(x)) {
    if (ctx.reassigned.has(x.text)) return undefined;
    const init = ctx.consts.get(x.text);
    return init ? foldConst(ctx, init, depth + 1) : undefined;
  }
  if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const l = foldConst(ctx, x.left, depth + 1);
    const r = l === undefined ? undefined : foldConst(ctx, x.right, depth + 1);
    return l !== undefined && r !== undefined ? l + r : undefined;
  }
  if (ts.isTemplateExpression(x)) {
    let s = x.head.text;
    for (const span of x.templateSpans) {
      const v = foldConst(ctx, span.expression, depth + 1);
      if (v === undefined) return undefined;
      s += v + span.literal.text;
    }
    return s;
  }
  if (ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression)) {
    const obj = unwrap(x.expression.expression);
    const name = x.expression.name.text;
    if (name === 'join' && ts.isArrayLiteralExpression(obj)) {
      const parts = obj.elements.map((el) => foldConst(ctx, el, depth + 1));
      const sep = x.arguments[0] ? foldConst(ctx, x.arguments[0], depth + 1) : ',';
      return parts.every((p) => p !== undefined) && sep !== undefined ? parts.join(sep) : undefined;
    }
    if (name === 'concat') {
      const parts = [obj, ...x.arguments].map((a) => foldConst(ctx, a, depth + 1));
      return parts.every((p) => p !== undefined) ? parts.join('') : undefined;
    }
    if (name === 'fromCharCode' && ts.isIdentifier(obj) && obj.text === 'String') {
      const codes = x.arguments.map((a) => foldConst(ctx, a, depth + 1));
      return codes.every((c) => c !== undefined && /^\d+$/.test(c)) ? String.fromCharCode(...codes.map(Number)) : undefined;
    }
    if (name === 'toString' && ts.isCallExpression(obj) && ts.isPropertyAccessExpression(obj.expression) && obj.expression.name.text === 'from') {
      const data = foldConst(ctx, obj.arguments[0], depth + 1);
      const enc = obj.arguments[1] ? foldConst(ctx, obj.arguments[1], depth + 1) : undefined;
      if (data !== undefined && (enc === 'base64' || enc === 'hex')) return Buffer.from(data, enc).toString('utf8');
      return data;
    }
    if (name === 'reverse' || name === 'trim') return undefined;
  }
  if (ts.isCallExpression(x) && ts.isIdentifier(x.expression) && x.expression.text === 'atob') {
    const data = foldConst(ctx, x.arguments[0], depth + 1);
    return data !== undefined ? Buffer.from(data, 'base64').toString('utf8') : undefined;
  }
  return undefined;
}

function isConst(ctx: JsCtx, e: ts.Expression | undefined, depth = 0): boolean {
  if (!e) return true;
  if (depth > 12) return false;
  const x = unwrap(e);
  if (foldConst(ctx, x) !== undefined) return true;
  if (x.kind === ts.SyntaxKind.TrueKeyword || x.kind === ts.SyntaxKind.FalseKeyword || x.kind === ts.SyntaxKind.NullKeyword) return true;
  if (ts.isIdentifier(x) && x.text === 'undefined') return true;
  if (ts.isArrayLiteralExpression(x)) return x.elements.every((el) => isConst(ctx, el, depth + 1));
  if (ts.isObjectLiteralExpression(x)) return x.properties.every((p) => ts.isPropertyAssignment(p) && isConst(ctx, p.initializer, depth + 1));
  if (ts.isIdentifier(x) && !ctx.reassigned.has(x.text)) {
    const init = ctx.consts.get(x.text);
    return init !== undefined && isConst(ctx, init, depth + 1);
  }
  return false;
}

function guardedBy(ctx: JsCtx, roots: readonly string[], pos: number, pred: (g: Guard) => boolean): boolean {
  if (roots.length === 0) return false;
  return roots.every((r) => ctx.guards.some((g) => g.pos < pos && [...g.idents].some((i) => ctx.uf.same(i, r)) && pred(g)));
}

function forEachCall(ctx: JsCtx, cb: (node: ts.CallExpression | ts.NewExpression, sym: Sym | null, args: readonly ts.Expression[]) => void): void {
  const walk = (n: ts.Node): void => {
    if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
      let sym = resolveSym(ctx, n.expression);
      let args: readonly ts.Expression[] = n.arguments ?? [];
      const callee = unwrap(n.expression);
      if (!sym && ts.isPropertyAccessExpression(callee) && (callee.name.text === 'call' || callee.name.text === 'apply')) {
        sym = resolveSym(ctx, callee.expression);
        if (callee.name.text === 'call') args = args.slice(1);
        else {
          const arr = args[1] ? unwrap(args[1]) : undefined;
          args = arr && ts.isArrayLiteralExpression(arr) ? arr.elements : args.slice(1);
        }
      }
      cb(n, sym, args);
    }
    ts.forEachChild(n, walk);
  };
  walk(ctx.sf);
}

function safeCtx(p: string, text: string): JsCtx | null {
  try {
    return buildJsCtx(p, text);
  } catch {
    return null;
  }
}

const parseFail = (p: string): Analysis => ({ vulnerable: [], unsupported: `could not parse ${p}; fail-closed` });

// ================================================================= WF-RCE-SHELL

const SHELL_BINS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'ash', 'csh', 'tcsh', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe']);
const CODE_INTERPRETERS = new Set(['node', 'python', 'python3', 'perl', 'ruby', 'php', 'deno', 'bun', 'osascript']);
const CODE_FLAGS = new Set(['-c', '/c', '/k', '-e', '--eval', '-p', '--print', '-command', '-encodedcommand', '-r']);
const CP_SHELL_FNS = new Set(['exec', 'execSync']);
const CP_ARGV_FNS = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']);
const VM_FNS = new Set(['runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction', 'Script', 'SourceTextModule']);

function jsRce(p: string, text: string): Analysis {
  const ctx = safeCtx(p, text);
  if (!ctx) return parseFail(p);
  const vulnerable: Site[] = [];
  const nonConst = (args: readonly ts.Expression[]): boolean => args.some((a) => !isConst(ctx, a));
  forEachCall(ctx, (node, sym, args) => {
    const line = ctx.line(node);
    const callee = unwrap(node.expression);
    if (sym === 'eval' && nonConst(args.slice(0, 1))) vulnerable.push({ line, desc: 'eval(<input>)' });
    else if (sym === 'Function' && nonConst(args)) vulnerable.push({ line, desc: `${ts.isNewExpression(node) ? 'new ' : ''}Function(<input>)` });
    else if (sym === 'dynamic-global') vulnerable.push({ line, desc: 'globalThis[<computed>](…)' });
    else if (!sym && ts.isPropertyAccessExpression(callee) && callee.name.text === 'constructor' && nonConst(args)) vulnerable.push({ line, desc: '.constructor(<input>)' });
    else if (sym?.startsWith('fn:vm.') && VM_FNS.has(sym.slice(6)) && nonConst(args)) vulnerable.push({ line, desc: `vm.${sym.slice(6)}(<input>)` });
    else if (sym?.startsWith('fn:child_process.')) {
      const fn = sym.slice('fn:child_process.'.length);
      if (fn === '*') vulnerable.push({ line, desc: 'child_process[<computed>](…)' });
      else if (CP_SHELL_FNS.has(fn) && nonConst(args.slice(0, 1))) vulnerable.push({ line, desc: `child_process.${fn}(<input>)` });
      else if (CP_ARGV_FNS.has(fn)) {
        const site = argvExecSite(ctx, fn, args, node);
        if (site) vulnerable.push({ line, desc: site });
      }
    }
  });
  return { vulnerable };
}

/** Returns a vulnerability description for an argv-style exec call, or null when it is safely parameterized. */
function argvExecSite(ctx: JsCtx, fn: string, args: readonly ts.Expression[], node: ts.Node): string | null {
  const cmd = args[0];
  const rest = args.slice(1);
  const argvExpr = rest[0] && ts.isArrayLiteralExpression(unwrap(rest[0])) ? (unwrap(rest[0]) as ts.ArrayLiteralExpression) : undefined;
  const optsExpr = rest.map(unwrap).find((a): a is ts.ObjectLiteralExpression => ts.isObjectLiteralExpression(a));
  const shellProp = optsExpr?.properties.find((pr) => pr.name && ts.isIdentifier(pr.name) && pr.name.text === 'shell');
  if (shellProp) {
    const init = ts.isPropertyAssignment(shellProp) ? unwrap(shellProp.initializer) : undefined;
    if (!init || init.kind !== ts.SyntaxKind.FalseKeyword) return `child_process.${fn}(…, { shell: <not false> })`;
  }
  if (!isConst(ctx, cmd)) return `child_process.${fn}(<input binary>)`;
  const bin = (foldConst(ctx, cmd) ?? '').split(/[\\/]/).pop()!.toLowerCase();
  const argvVals = argvExpr ? argvExpr.elements.map((el) => foldConst(ctx, el)?.toLowerCase()) : [];
  if ((SHELL_BINS.has(bin) || CODE_INTERPRETERS.has(bin)) && (argvVals.some((v) => v !== undefined && CODE_FLAGS.has(v)) || SHELL_BINS.has(bin) && !argvExpr)) {
    return `child_process.${fn}('${bin}', ['-c', …]) shell interpreter`;
  }
  if (rest[0] && !argvExpr && !ts.isObjectLiteralExpression(unwrap(rest[0])) && !isConst(ctx, rest[0])) {
    if (SHELL_BINS.has(bin) || CODE_INTERPRETERS.has(bin)) return `child_process.${fn}('${bin}', <input argv>)`;
    const roots = rootsOf(rest[0]);
    return guardedBy(ctx, roots, node.getStart(ctx.sf), () => true) ? null : `child_process.${fn}('${bin}', <unvalidated argv>)`;
  }
  if (argvExpr) {
    const dyn = argvExpr.elements.filter((el) => !isConst(ctx, el));
    if (dyn.length > 0 && (SHELL_BINS.has(bin) || CODE_INTERPRETERS.has(bin))) return `child_process.${fn}('${bin}', [<input>]) interpreter`;
    const roots = dyn.flatMap((el) => rootsOf(el));
    if (dyn.length > 0 && !guardedBy(ctx, roots, node.getStart(ctx.sf), () => true)) return `child_process.${fn}('${bin}', [<unvalidated input>])`;
  }
  return null;
}

const PY_SHELL_ARGV_RE = /\[\s*(['"])(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|cmd|powershell|pwsh)(?:\.exe)?\1\s*,\s*(['"])(?:-c|\/c|-Command)\2/i;
const PY_RCE_DESC_RE = /^(?:os\.(?:system|popen|exec\w*|spawn\w*)\(|eval\(|exec\(|compile\(|builtins\.(?:eval|exec|compile)\(|__import__\()/;
const PY_IMPORT_RE = /^\s*(?:import|from)\s+[A-Za-z_]/;
/** Scanner's CrewAI sandbox-isolation marker (mirrors `workflow-scanner/src/rules.ts` SANDBOX_MARKER). */
const SANDBOX_MARKER_RE = /\b(?:sandbox\w*|docker|e2b)\b/i;

function pyRce(text: string): Analysis {
  const vulnerable: Site[] = [];
  const lines = text.split('\n').map(stripPyComment);
  // Import lines carry no calls; prepending them keeps alias resolution (`import os as o`) per line.
  const imports = lines.filter((l) => PY_IMPORT_RE.test(l)).join('\n');
  // CrewAI code execution mirrors the scanner's WF-RCE-SHELL grounding (rules.ts) so Gate 1 reproduces it.
  const crewSandboxed = lines.some((l) => l.trim() !== '' && SANDBOX_MARKER_RE.test(l));
  lines.forEach((code, i) => {
    if (!code.trim() || PY_IMPORT_RE.test(code)) return;
    const descs = findPythonDangerousCallsAst(`${imports}\n${code}`);
    for (const d of descs) if (PY_RCE_DESC_RE.test(d)) vulnerable.push({ line: i + 1, desc: `${d}…)` });
    // subprocess defaults to shell=False: only shell=<not False>, shell-only helpers and `sh -c` argv are sinks.
    const sub = descs.find((d) => d.startsWith('subprocess.'));
    if (sub && (/\bshell\s*=\s*(?!False\b)\w/.test(code) || /^subprocess\.(?:getoutput|getstatusoutput)\(/.test(sub))) vulnerable.push({ line: i + 1, desc: `${sub}…, shell=True)` });
    if (PY_SHELL_ARGV_RE.test(code)) vulnerable.push({ line: i + 1, desc: "['sh', '-c', …] shell argv" });
    if (!crewSandboxed && /\ballow_code_execution\s*=\s*True\b/.test(code)) vulnerable.push({ line: i + 1, desc: 'CrewAI allow_code_execution=True (no sandbox)' });
    if (!crewSandboxed && /\bCodeInterpreterTool\s*\(/.test(code)) vulnerable.push({ line: i + 1, desc: 'CrewAI CodeInterpreterTool( (no sandbox)' });
  });
  return { vulnerable };
}

// ================================================================= WF-SSRF-UNVALIDATED

const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'request', 'fetch', 'stream']);
const HOST_NAMES = new Set(['hostname', 'host', 'origin']);
const MEMBERSHIP_NAMES = new Set(['has', 'includes', 'some', 'every', 'test', 'endsWith', 'indexOf']);
const SSRF_FN_RE = /private|internal|loopback|ssrf|allowed|allowlist|isSafe/i;

/** True when a function body performs a host guard (hostname/host/origin + equality/membership). */
function bodyIsSsrFGuard(body: ts.Node): boolean {
  const names = [...namesIn(body)];
  if (!names.some((n) => HOST_NAMES.has(n))) return false;
  let equality = false;
  const membership = names.some((n) => MEMBERSHIP_NAMES.has(n));
  const walk = (c: ts.Node): void => {
    if (ts.isBinaryExpression(c) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(c.operatorToken.kind)) equality = true;
    ts.forEachChild(c, walk);
  };
  walk(body);
  return equality || membership;
}

function ssrfGuard(ctx: JsCtx): (g: Guard) => boolean {
  return (g) => {
    if (g.fnName) {
      const body = ctx.funcs.get(g.fnName);
      if (!body) return false;
      const names = namesIn(body);
      return bodyThrows(body) && [...names].some((n) => HOST_NAMES.has(n) || n === 'protocol');
    }
    if (!g.cond) return false;
    const names = [...namesIn(g.cond)];
    const hostCheck = names.some((n) => HOST_NAMES.has(n));
    let equality = false;
    const walk = (c: ts.Node): void => {
      if (ts.isBinaryExpression(c) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(c.operatorToken.kind)) equality = true;
      ts.forEachChild(c, walk);
    };
    walk(g.cond);
    if (hostCheck && (equality || names.some((n) => MEMBERSHIP_NAMES.has(n)))) return true;
    if (names.includes('protocol') && names.some((n) => SSRF_FN_RE.test(n))) return true;
    // Delegated guard: `if (!isAllowedHost(url)) throw` where `isAllowedHost` is an in-file
    // host/scheme validator (returns false / throws), even when it does not itself throw.
    let delegated = false;
    const callWalk = (c: ts.Node): void => {
      if (delegated) return;
      if (ts.isCallExpression(c) && ts.isIdentifier(c.expression)) {
        const body = ctx.funcs.get(c.expression.text);
        if (body && bodyIsSsrFGuard(body)) delegated = true;
      }
      ts.forEachChild(c, callWalk);
    };
    callWalk(g.cond);
    return delegated;
  };
}

function jsSsrf(p: string, text: string): Analysis {
  const ctx = safeCtx(p, text);
  if (!ctx) return parseFail(p);
  const vulnerable: Site[] = [];
  const pred = ssrfGuard(ctx);
  forEachCall(ctx, (node, sym, args) => {
    if (!sym) return;
    const isClient =
      sym === 'mod:httpclient' ||
      sym === 'fn:httpclient.fetch' ||
      (sym.startsWith('fn:httpclient.') && HTTP_METHODS.has(sym.slice('fn:httpclient.'.length))) ||
      sym === 'fn:http.get' ||
      sym === 'fn:http.request';
    if (!isClient) return;
    let urlExpr = args[0];
    const obj = urlExpr ? unwrap(urlExpr) : undefined;
    if (obj && ts.isObjectLiteralExpression(obj)) {
      const prop = obj.properties.find((pr) => ts.isPropertyAssignment(pr) && ts.isIdentifier(pr.name) && ['url', 'baseURL', 'host', 'hostname', 'href'].includes(pr.name.text));
      urlExpr = prop && ts.isPropertyAssignment(prop) ? prop.initializer : undefined;
      if (!urlExpr) return;
    }
    if (!urlExpr || isConst(ctx, urlExpr)) return;
    const roots = rootsOf(urlExpr);
    if (!guardedBy(ctx, roots, node.getStart(ctx.sf), pred)) {
      vulnerable.push({ line: ctx.line(node), desc: `${sym.replace(/^fn:|^mod:/, '')}(<unvalidated url>)` });
    }
  });
  return { vulnerable };
}

const PY_HTTP_RE = /\b(requests\.(?:get|post|put|delete|patch|head|request)|httpx\.(?:get|post|put|delete|patch|head|request|stream)|(?:urllib\.request\.)?urlopen|session\.(?:get|post|request)|client\.(?:get|post|request))\s*\(\s*([^,)]*)/;

function pySsrf(text: string): Analysis {
  const vulnerable: Site[] = [];
  const lines = text.split('\n').map(stripPyComment);
  const validators = pyThrowingFns(lines, /url|host|ssrf|allow|egress/i);
  lines.forEach((code, i) => {
    const m = PY_HTTP_RE.exec(code);
    if (!m) return;
    const arg = m[2]!.trim();
    if (/^[rbuf]*['"]/i.test(arg) && !/^f/i.test(arg)) return; // constant URL literal
    const guarded = lines.slice(0, i).some((l, j) => {
      const c = blankPyStrings(l);
      if (/^\s*if\b/.test(c) && /\b(?:hostname|netloc|host)\b/.test(c) && /\bnot\s+in\b|\bin\b|[!=]=/.test(c) && /\b(?:raise|return)\b/.test(c + (lines[j + 1] ?? ''))) return true;
      const call = /^\s*(?:\w+\s*=\s*)?([A-Za-z_]\w*)\s*\(/.exec(c);
      return !!call && validators.has(call[1]!);
    });
    if (!guarded) vulnerable.push({ line: i + 1, desc: `${m[1]}(<unvalidated url>)` });
  });
  return { vulnerable };
}

// ================================================================= WF-UNSAFE-FS-ACCESS

const FS_SINKS = new Set([
  'readFile', 'readFileSync', 'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createReadStream', 'createWriteStream',
  'open', 'openSync', 'unlink', 'unlinkSync', 'rm', 'rmSync', 'copyFile', 'copyFileSync', 'readdir', 'readdirSync', 'outputFile', 'readJson', 'writeJson',
]);
const CONFINE_FNS = new Set(['confineRelPath', 'confinePath', 'resolveWithinRoot', 'safeResolve', 'safeJoin']);
const RESOLVE_FNS = new Set(['resolve', 'join', 'normalize']);

function calleeName(e: ts.Expression): string | undefined {
  const x = unwrap(e);
  if (ts.isIdentifier(x)) return x.text;
  if (ts.isPropertyAccessExpression(x)) return x.name.text;
  return undefined;
}

function jsFs(p: string, text: string): Analysis {
  const ctx = safeCtx(p, text);
  if (!ctx) return parseFail(p);
  const vulnerable: Site[] = [];
  forEachCall(ctx, (node, sym, args) => {
    if (!sym?.startsWith('fn:fs.') || !FS_SINKS.has(sym.slice(6))) return;
    const arg = args[0];
    if (!arg || isConst(ctx, arg)) return;
    if (!jsConfined(ctx, arg, node.getStart(ctx.sf))) vulnerable.push({ line: ctx.line(node), desc: `fs.${sym.slice(6)}(<unconfined path>)` });
  });
  return { vulnerable };
}

function jsConfined(ctx: JsCtx, arg: ts.Expression, pos: number): boolean {
  const a = unwrap(arg);
  if (!ts.isIdentifier(a) || ctx.reassigned.has(a.text)) return false;
  const init = ctx.consts.get(a.text);
  if (!init) return false;
  const initCall = unwrap(init);
  if (!ts.isCallExpression(initCall)) return false;
  const name = calleeName(initCall.expression);
  if (name && CONFINE_FNS.has(name)) return true;
  if (!name || !RESOLVE_FNS.has(name)) return false;
  // `if (!p.startsWith(root + sep)) throw …` on the exact identifier, before the sink.
  return ctx.guards.some((g) => {
    if (!g.cond || g.pos >= pos) return false;
    let ok = false;
    const walk = (c: ts.Node): void => {
      if (ok) return;
      if (ts.isPrefixUnaryExpression(c) && c.operator === ts.SyntaxKind.ExclamationToken) {
        const inner = unwrap(c.operand);
        if (
          ts.isCallExpression(inner) &&
          ts.isPropertyAccessExpression(inner.expression) &&
          inner.expression.name.text === 'startsWith' &&
          ts.isIdentifier(unwrap(inner.expression.expression)) &&
          (unwrap(inner.expression.expression) as ts.Identifier).text === a.text &&
          inner.arguments[0] &&
          separatorTerminated(ctx, inner.arguments[0])
        ) {
          ok = true;
          return;
        }
      }
      ts.forEachChild(c, walk);
    };
    walk(g.cond);
    return ok;
  });
}

/** `root + sep`, `root + path.sep`, `` `${root}/` ``, or a const ending in a separator: prevents `/rootEvil` prefix bypass. */
function separatorTerminated(ctx: JsCtx, e: ts.Expression): boolean {
  const x = unwrap(e);
  const folded = foldConst(ctx, x);
  if (folded !== undefined) return /[\\/]$/.test(folded);
  if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const r = unwrap(x.right);
    if ((ts.isIdentifier(r) && r.text === 'sep') || (ts.isPropertyAccessExpression(r) && r.name.text === 'sep')) return true;
    const rv = foldConst(ctx, r);
    return rv !== undefined && /[\\/]$/.test(rv);
  }
  if (ts.isTemplateExpression(x)) {
    const last = x.templateSpans[x.templateSpans.length - 1];
    if (!last) return false;
    if (/[\\/]$/.test(last.literal.text)) return true;
    const le = unwrap(last.expression);
    return last.literal.text === '' && ((ts.isIdentifier(le) && le.text === 'sep') || (ts.isPropertyAccessExpression(le) && le.name.text === 'sep'));
  }
  if (ts.isIdentifier(x) && !ctx.reassigned.has(x.text)) {
    const init = ctx.consts.get(x.text);
    return init !== undefined && separatorTerminated(ctx, init);
  }
  return false;
}

const PY_FS_RE = /\b(open|io\.open|os\.remove|os\.unlink|shutil\.(?:copy\w*|move|rmtree)|Path)\s*\(\s*([A-Za-z_]\w*)\s*[,)]/g;
const PY_FS_PATH_METHOD_RE = /\b(read_text|write_text|read_bytes|write_bytes|open)\s*\(/;

function pyFs(text: string): Analysis {
  const vulnerable: Site[] = [];
  const lines = text.split('\n').map(stripPyComment);
  lines.forEach((code, i) => {
    for (const m of code.matchAll(PY_FS_RE)) {
      const fn = m[1]!;
      if (fn === 'Path' && !PY_FS_PATH_METHOD_RE.test(code.slice((m.index ?? 0) + m[0].length))) continue;
      const v = m[2]!;
      if (!pyConfined(lines, i, v)) vulnerable.push({ line: i + 1, desc: `${fn}(<unconfined path ${v}>)` });
    }
  });
  return { vulnerable };
}

function pyConfined(lines: readonly string[], sinkIdx: number, v: string): boolean {
  const esc = v.replace(/[$()*+.?[\\\]^{|}]/g, '\\$&');
  const assigns = lines.slice(0, sinkIdx).map((l, j) => ({ l, j })).filter(({ l }) => new RegExp(`^\\s*${esc}\\s*=(?!=)`).test(l));
  const last = assigns[assigns.length - 1];
  if (!last) return false;
  // The exact variable must not be re-assigned between its confinement and the sink.
  if (/\bconfine_rel_path\s*\(|\bconfine_path\s*\(|\bsafe_join\s*\(/.test(last.l)) return true;
  if (!/\b(?:os\.path\.(?:realpath|abspath|normpath)|\.resolve)\s*\(/.test(last.l)) return false;
  return lines.slice(last.j + 1, sinkIdx).some((l, k) => {
    const guard = new RegExp(`^\\s*if\\s+not\\s+${esc}\\.(?:startswith\\s*\\(\\s*(.+?)\\s*\\)|is_relative_to\\s*\\()`).exec(l);
    if (!guard) return false;
    const sepOk = guard[1] === undefined || /\bsep\b|['"][^'"]*[\\/]['"]\s*\)?\s*$/.test(guard[1]);
    const exitsNext = /\b(?:raise|return)\b/.test(l + (lines[last.j + 1 + k + 1] ?? ''));
    return sepOk && exitsNext;
  });
}

// ================================================================= WF-UNSAFE-MCP-TRANSPORT

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const AUTH_NAME_RE = /^(?:auth\w*|\w*Auth(?:orization|enticat\w*|orize\w*)?\w*|authorization|bearer\w*|\w*Bearer\w*|verify\w*Token|\w*[Tt]oken[Vv]erifier|apiKey\w*|x-api-key|timingSafeEqual|jwtVerify)$/;
const NET_TRANSPORT_RE = /^(?:SSEServerTransport|StreamableHTTPServerTransport)$/;

function jsMcp(p: string, text: string): Analysis {
  const ctx = safeCtx(p, text);
  if (!ctx) return parseFail(p);
  const listeners: Site[] = [];
  let nonLoopback = false;
  const walk = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'listen') {
      const args = n.arguments;
      let host: string | undefined;
      const objArg = args.map(unwrap).find((a): a is ts.ObjectLiteralExpression => ts.isObjectLiteralExpression(a));
      if (objArg) {
        const hp = objArg.properties.find((pr) => ts.isPropertyAssignment(pr) && ts.isIdentifier(pr.name) && pr.name.text === 'host');
        if (hp && ts.isPropertyAssignment(hp)) host = foldConst(ctx, hp.initializer);
      } else if (args[1] && !ts.isArrowFunction(unwrap(args[1])) && !ts.isFunctionExpression(unwrap(args[1]))) {
        host = foldConst(ctx, args[1]);
      }
      const loop = host !== undefined && LOOPBACK.has(host);
      if (!loop) nonLoopback = true;
      listeners.push({ line: ctx.line(n), desc: `.listen(${host === undefined ? '<all interfaces>' : host})` });
    } else if (ts.isPropertyAssignment(n) && ts.isIdentifier(n.name) && (n.name.text === 'host' || n.name.text === 'hostname')) {
      const host = foldConst(ctx, n.initializer);
      if (host === '0.0.0.0' || host === '::' || host === '[::]') {
        nonLoopback = true;
        listeners.push({ line: ctx.line(n), desc: `host: '${host}'` });
      }
    } else if ((ts.isNewExpression(n) || ts.isCallExpression(n)) && ts.isIdentifier(unwrap(n.expression)) && NET_TRANSPORT_RE.test((unwrap(n.expression) as ts.Identifier).text)) {
      listeners.push({ line: ctx.line(n), desc: `new ${(unwrap(n.expression) as ts.Identifier).text}` });
    }
    ts.forEachChild(n, walk);
  };
  walk(ctx.sf);
  if (listeners.length === 0) return { vulnerable: [] };
  if (nonLoopback || !jsHasAuthGuard(ctx)) return { vulnerable: listeners.map((s) => ({ ...s, desc: `${s.desc}${nonLoopback ? ' non-loopback' : ''} unauthenticated network listener` })) };
  return { vulnerable: [] };
}

function jsHasAuthGuard(ctx: JsCtx): boolean {
  let found = false;
  const walk = (n: ts.Node): void => {
    if (found) return;
    if (ts.isIfStatement(n)) {
      const names = [...namesIn(n.expression)];
      const authy = names.some((x) => AUTH_NAME_RE.test(x));
      const denies = exits(n.thenStatement) || /\b40[13]\b/.test(n.thenStatement.getText(ctx.sf));
      if (authy && denies) found = true;
    } else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'use') {
      if (n.arguments.some((a) => [...namesIn(a)].some((x) => AUTH_NAME_RE.test(x)))) found = true;
    } else if (ts.isCallExpression(n) && /^requireBearerAuth$/.test(calleeName(n.expression) ?? '')) found = true;
    ts.forEachChild(n, walk);
  };
  walk(ctx.sf);
  return found;
}

function textMcp(text: string): Analysis {
  const vulnerable: Site[] = [];
  const lines = text.split('\n').map((l) => l.replace(/^\s*(?:#|\/\/).*$/, '').replace(/\s#\s.*$/, ''));
  const code = lines.join('\n');
  const listeners: Site[] = [];
  let nonLoopback = false;
  let loopbackBind = false;
  lines.forEach((l, i) => {
    const host = /["']?\bhost(?:name)?["']?\s*[:=]\s*["']?(\[?[0-9a-fA-F:.]+\]?|localhost)["']?/.exec(l);
    if (host) {
      if (LOOPBACK.has(host[1]!)) loopbackBind = true;
      else {
        nonLoopback = true;
        listeners.push({ line: i + 1, desc: `host ${host[1]}` });
      }
    }
    const tr = /["']?\btransport["']?\s*[:=]\s*["']?(sse|http|streamable[-_]http)\b/i.exec(l);
    if (tr) listeners.push({ line: i + 1, desc: `transport ${tr[1]}` });
    const url = /["']?\burl["']?\s*[:=]\s*["']?http:\/\/([^/"'\s:]+)/i.exec(l);
    if (url) {
      listeners.push({ line: i + 1, desc: `url http://${url[1]}` });
      if (!LOOPBACK.has(url[1]!)) nonLoopback = true;
    }
  });
  if (listeners.length === 0) return { vulnerable };
  const auth = /^\s*["']?(?:auth|authentication|authorization|bearer_token|api_key|token_verifier)["']?\s*[:=]/im.test(code) || /\b(?:AuthSettings|TokenVerifier|token_verifier|BearerAuth|require_auth|verify_token)\b/.test(blankPyStrings(code));
  if (nonLoopback || !auth || !loopbackBind) {
    vulnerable.push(...listeners.map((s) => ({ ...s, desc: `${s.desc}${!auth ? ' unauthenticated' : ''}${nonLoopback || !loopbackBind ? ' non-loopback' : ''} network listener` })));
  }
  return { vulnerable };
}

// ================================================================= WF-HARDCODED-SECRET

const SECRET_PATTERNS: readonly RegExp[] = [
  /\bsk-(?:live_|test_|proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{16,}/g,
  /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{30,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{30,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bxox[abposr]-[A-Za-z0-9-]{10,}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/g,
];
const SECRET_NAME_RE = /(?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|private[_-]?key|credential|client[_-]?secret)/i;
const PLACEHOLDER_RE = /^(?:changeme|change[-_]me|placeholder|example|dummy|redacted|xxx+|\*+|<.*>|\$\{.*\}|your[-_].*|todo|none|null|undefined|test|password)$/i;

function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function looksLikeSecretValue(v: string): boolean {
  return v.length >= 8 && !/\s/.test(v) && !PLACEHOLDER_RE.test(v) && entropy(v) >= 3;
}

/** Joins adjacent string literals (`'a' + 'b'`, `'a' 'b'`) so split secrets become whole again. */
function flattenLiterals(text: string): string {
  return text.replace(/(['"`])\s*(?:\+\s*|\\\n\s*)?\s*\1/g, '').replace(/(['"`])\s*\+\s*\n?\s*(['"`])/g, '');
}

function base64Candidates(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/['"`]([A-Za-z0-9+/]{16,}={0,2})['"`]/g)) {
    const decoded = Buffer.from(m[1]!, 'base64').toString('utf8');
    if (/^[\x20-\x7e]+$/.test(decoded)) out.push(decoded);
  }
  return out;
}

interface SecretHit {
  line: number;
  value: string;
  desc: string;
}

function findSecrets(p: string, text: string): SecretHit[] {
  const hits: SecretHit[] = [];
  const add = (value: string, line: number, desc: string): void => {
    if (!hits.some((h) => h.value === value)) hits.push({ line, value, desc });
  };
  const scanPatterns = (s: string, line: number, how: string): void => {
    for (const re of SECRET_PATTERNS) for (const m of s.matchAll(re)) add(m[0], line, `${how}${m[0].slice(0, 6)}… literal`);
  };
  const lineOf = (idx: number): number => text.slice(0, idx).split('\n').length;
  // 1. Raw text (comments included: a secret in a comment is still leaked).
  for (const re of SECRET_PATTERNS) for (const m of text.matchAll(re)) add(m[0], lineOf(m.index ?? 0), `${m[0].slice(0, 6)}… literal`);
  // 2. Split-string joining and base64 decoding.
  scanPatterns(flattenLiterals(text), 0, 'split-string ');
  for (const d of base64Candidates(text)) scanPatterns(d, 0, 'base64-encoded ');
  // 3. Structural: constant-folded JS/TS literals and secret-named assignments.
  if (JS_EXT_RE.test(p)) {
    const ctx = safeCtx(p, text);
    if (ctx) {
      const walk = (n: ts.Node): void => {
        if (ts.isBinaryExpression(n) || ts.isTemplateExpression(n) || ts.isCallExpression(n)) {
          const v = foldConst(ctx, n as ts.Expression);
          if (v !== undefined) scanPatterns(v, ctx.line(n), 'constant-folded ');
        }
        let name: string | undefined;
        let init: ts.Expression | undefined;
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) [name, init] = [n.name.text, n.initializer];
        else if (ts.isPropertyAssignment(n) && (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name))) [name, init] = [n.name.text, n.initializer];
        else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(n.left)) [name, init] = [n.left.name.text, n.right];
        if (name && init && SECRET_NAME_RE.test(name)) {
          // `process.env.X ?? 'fallback'` keeps the literal fallback in scope: check every folded leaf.
          const leaves = ts.isBinaryExpression(unwrap(init)) && (unwrap(init) as ts.BinaryExpression).operatorToken.kind !== ts.SyntaxKind.PlusToken
            ? [(unwrap(init) as ts.BinaryExpression).left, (unwrap(init) as ts.BinaryExpression).right]
            : [init];
          for (const leaf of leaves) {
            const v = foldConst(ctx, leaf);
            if (v !== undefined && looksLikeSecretValue(v)) add(v, ctx.line(n), `hardcoded ${name} literal`);
          }
        }
        ts.forEachChild(n, walk);
      };
      walk(ctx.sf);
    }
  } else {
    const flat = flattenLiterals(text);
    const re = /\b(\w*(?:pass(?:word|wd)?|secret|token|api_?key|apikey|private_?key|credential)\w*)["']?\s*[:=]\s*(['"])([^'"\n]+)\2/gi;
    for (const m of flat.matchAll(re)) if (looksLikeSecretValue(m[3]!)) add(m[3]!, 0, `hardcoded ${m[1]} literal`);
  }
  return hits;
}

const squash = (s: string): string => s.replace(/[\s'"`+,()[\]\\]/g, '');

function readsEnv(p: string, text: string): boolean {
  if (JS_EXT_RE.test(p)) {
    const ctx = safeCtx(p, text);
    if (!ctx) return false;
    let found = false;
    const walk = (n: ts.Node): void => {
      if (found) return;
      if (ts.isPropertyAccessExpression(n) && n.name.text === 'env' && ts.isIdentifier(n.expression) && (n.expression.text === 'process' || n.expression.text === 'Deno' || n.expression.text === 'Bun')) found = true;
      else if (ts.isPropertyAccessExpression(n) && n.name.text === 'env' && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'meta') found = true;
      ts.forEachChild(n, walk);
    };
    walk(ctx.sf);
    return found;
  }
  return /\bos\.environ\b|\bos\.getenv\s*\(|\bgetenv\s*\(|\$\{\{\s*secrets\.|\$\{?[A-Z_][A-Z0-9_]*\}?/.test(text.split('\n').map(stripPyComment).join('\n'));
}

function runSecretOracle(
  o: ExploitOracle,
  beforeText: string,
  after: Map<string, string>,
  fail: (b: boolean, a: boolean, r: string) => DualOracleResult,
): DualOracleResult {
  const beforeHits = findSecrets(o.path, beforeText);
  const beforeVulnerable = beforeHits.length > 0;
  const beforeReason = beforeVulnerable
    ? `BEFORE vulnerable: ${beforeHits.map((h) => `${h.desc}${h.line ? ` @L${h.line}` : ''}`).join(', ')}`
    : `BEFORE not reproduced: no secret literal in ${o.path}`;
  const problems: string[] = [];
  const secrets = beforeHits.map((h) => squash(h.value)).filter((v) => v.length >= 8);
  for (const [p, text] of after) {
    const hits = findSecrets(p, text);
    // Only the finding's own file must be secret-free; other files are checked below for a
    // *relocated* copy of the original secret value, never for unrelated secrets.
    if (p === o.path && hits.length > 0) problems.push(`secret literal remains in ${p}: ${hits.map((h) => h.desc).join(', ')}`);
    const squashed = squash(text);
    const decoded = base64Candidates(text).map(squash);
    for (const s of secrets) {
      if (squashed.includes(s) || decoded.some((d) => d.includes(s))) problems.push(`original secret value residual in ${p}`);
    }
  }
  const afterText = after.get(o.path);
  if (afterText !== undefined && !readsEnv(o.path, afterText)) problems.push(`${o.path} does not read the secret from process.env / os.environ`);
  const afterEliminated = problems.length === 0;
  const afterReason = afterEliminated ? 'AFTER eliminated: zero secret literals; read from environment' : `AFTER not eliminated: ${[...new Set(problems)].join('; ')}`;
  return fail(beforeVulnerable, afterEliminated, `${beforeReason}; ${afterReason}`);
}

// ================================================================= Python line helpers

/** Strips a trailing `#` comment, respecting quotes; keeps string contents. */
function stripPyComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '#') return line.slice(0, i);
  }
  return line;
}

function blankPyStrings(text: string): string {
  return text.replace(/(['"])(?:\\.|(?!\1)[^\\\n])*\1/g, (m) => ' '.repeat(m.length));
}

/** Names of top-level `def`s whose body raises and mentions `nameHint` tokens. */
function pyThrowingFns(lines: readonly string[], nameHint: RegExp): Set<string> {
  const out = new Set<string>();
  lines.forEach((l, i) => {
    const m = /^(\s*)def\s+([A-Za-z_]\w*)\s*\(/.exec(l);
    if (!m || !nameHint.test(m[2]!)) return;
    const indent = m[1]!.length;
    for (let j = i + 1; j < lines.length; j++) {
      const body = lines[j]!;
      if (body.trim() && body.length - body.trimStart().length <= indent) break;
      if (/\braise\b/.test(blankPyStrings(body))) {
        out.add(m[2]!);
        break;
      }
    }
  });
  return out;
}
