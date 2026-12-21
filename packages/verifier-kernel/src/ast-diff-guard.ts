/**
 * Gate-2 AST diff guard (v2, closes #13 / B6).
 *
 * Replaces the pure-regex symbol/obfuscation scan with real, comment/string/multiline-immune
 * analysis:
 *   - JS/TS: `ts.createSourceFile` AST for exported-symbol extraction and alias-tracking
 *     dangerous-call detection.
 *   - Python: a small indentation-aware scanner for `__all__`, top-level defs/classes,
 *     public class methods and aliased dangerous calls.
 *   - Non-code: package.json scripts + lifecycle hooks, GitHub Actions workflows,
 *     Dockerfiles, shell scripts and Makefiles.
 *
 * LLM-free and deterministic. JS/TS parsing uses the already-bundled `typescript` dependency;
 * Python uses no external parser.
 */
import ts from 'typescript';
import { normalizeLf } from './grounding.js';
import { normalizeRelPath } from './scope.js';

// ---------------------------------------------------------------- shared helpers

/** Zero-width, bidi-override, invisible-operator, BOM, ALM and Unicode Tags characters. */
const INVISIBLE_RE = /[​-‏‪-‮⁠-⁯﻿؜\u{E0000}-\u{E007F}]/gu;

/** NFKC + invisible-character stripping so fullwidth/zero-width spellings cannot split a pattern. */
const normalizeCodeText = (text: string): string => text.replace(INVISIBLE_RE, '').normalize('NFKC');

const JS_EXT_RE = /\.(?:js|mjs|cjs|ts|mts|cts|tsx|jsx)$/i;
const PY_EXT_RE = /\.pyw?$/i;

/** Lines of `after` whose multiset count exceeds their count in `before` (NFKC + invisible-stripped). */
function addedLines(before: string | undefined, after: string): string[] {
  const counts = new Map<string, number>();
  if (before !== undefined) for (const l of normalizeCodeText(normalizeLf(before)).split('\n')) counts.set(l, (counts.get(l) ?? 0) + 1);
  const out: string[] = [];
  for (const l of normalizeCodeText(normalizeLf(after)).split('\n')) {
    const n = counts.get(l) ?? 0;
    if (n > 0) counts.set(l, n - 1);
    else out.push(l);
  }
  return out;
}

function scriptKindFor(filePath: string): ts.ScriptKind {
  if (/\.tsx$/i.test(filePath)) return ts.ScriptKind.TSX;
  if (/\.(?:ts|mts|cts)$/i.test(filePath)) return ts.ScriptKind.TS;
  if (/\.jsx$/i.test(filePath)) return ts.ScriptKind.JSX;
  return ts.ScriptKind.JS;
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  const mods = ts.getModifiers(node);
  return !!mods && mods.some((m) => m.kind === kind);
}

// ---------------------------------------------------------------- JS/TS exports (real AST)

export function extractJsTsExportsAst(filePath: string, source: string): string[] {
  const src = normalizeCodeText(normalizeLf(source));
  const sf = ts.createSourceFile(filePath, src, ts.ScriptTarget.Latest, true, scriptKindFor(filePath));
  const names = new Set<string>();

  const firstDeclaratorName = (list: ts.VariableDeclarationList): string | null => {
    const d = list.declarations[0];
    return d && ts.isIdentifier(d.name) ? d.name.text : null;
  };

  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node) || ts.isEnumDeclaration(node)) {
      if (hasModifier(node, ts.SyntaxKind.ExportKeyword)) {
        if (node.name) names.add(node.name.text);
        else if (hasModifier(node, ts.SyntaxKind.DefaultKeyword)) names.add('default');
      }
    } else if (ts.isModuleDeclaration(node)) {
      if (hasModifier(node, ts.SyntaxKind.ExportKeyword) && ts.isIdentifier(node.name)) names.add(node.name.text);
    } else if (ts.isVariableStatement(node)) {
      if (hasModifier(node, ts.SyntaxKind.ExportKeyword)) {
        const n = firstDeclaratorName(node.declarationList);
        // shortcut: only the first declarator of `export const A = 1, b = 2` is pinned,
        // matching the legacy regex contract (upgrade to all declarators if API parity needs it).
        if (n) names.add(n);
      }
    } else if (ts.isExportDeclaration(node)) {
      if (node.exportClause) {
        if (ts.isNamedExports(node.exportClause)) {
          for (const el of node.exportClause.elements) names.add(el.name.text);
        } else if (ts.isNamespaceExport(node.exportClause)) {
          names.add(node.exportClause.name.text);
        }
      }
      // plain `export * from './x'` re-exports an unbounded set: nothing local to pin.
    } else if (ts.isExportAssignment(node)) {
      // `export default <expr>`: the binding is `default`.
      const expr = node.expression;
      if ((ts.isFunctionExpression(expr) || ts.isClassExpression(expr)) && expr.name) names.add(expr.name.text);
      else names.add('default');
    } else if (ts.isExpressionStatement(node) && ts.isBinaryExpression(node.expression) && node.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const left = node.expression.left;
      const right = node.expression.right;
      if (ts.isPropertyAccessExpression(left)) {
        // `module.exports = { ... }` → object keys.
        if (left.name.text === 'exports' && ts.isIdentifier(left.expression) && left.expression.text === 'module' && ts.isObjectLiteralExpression(right)) {
          for (const prop of right.properties) if (prop.name && ts.isIdentifier(prop.name)) names.add(prop.name.text);
        } else if (isCjsTarget(left.expression)) {
          // `module.exports.foo = ...` / `exports.foo = ...`
          names.add(left.name.text);
        }
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return [...names].sort();
}

/** True for the `module.exports` / `exports` object a property is assigned onto. */
function isCjsTarget(expr: ts.Expression): boolean {
  if (ts.isIdentifier(expr) && expr.text === 'exports') return true;
  if (ts.isPropertyAccessExpression(expr) && expr.name.text === 'exports' && ts.isIdentifier(expr.expression) && expr.expression.text === 'module') return true;
  return false;
}

/** True for the `module.exports` object itself (`module.exports = …`, `module.exports.run = …`). */
function isModuleExports(expr: ts.PropertyAccessExpression): boolean {
  return expr.name.text === 'exports' && ts.isIdentifier(expr.expression) && expr.expression.text === 'module';
}

// ---------------------------------------------------------------- JS/TS dangerous calls (real AST)

type JsAlias =
  | { kind: 'eval' }
  | { kind: 'Function' }
  | { kind: 'globalThis' }
  | { kind: 'module'; module: 'child_process' | 'vm' }
  | { kind: 'fn'; module: 'child_process'; fn: string };

function moduleName(spec: string): 'child_process' | 'vm' | null {
  const m = spec.replace(/^node:/, '');
  if (m === 'child_process') return 'child_process';
  if (m === 'vm') return 'vm';
  return null;
}

/**
 * Folds ONLY `String.fromCharCode(...)` / `String.fromCodePoint(...)` into the assembled string.
 * Returns null for every other expression (so plain string concatenation keeps its old spelling).
 */
function foldJsCharCode(expr: ts.Expression): string | null {
  if (!ts.isCallExpression(expr)) return null;
  const callee = expr.expression;
  if (
    !ts.isPropertyAccessExpression(callee) ||
    !ts.isIdentifier(callee.expression) ||
    callee.expression.text !== 'String' ||
    (callee.name.text !== 'fromCharCode' && callee.name.text !== 'fromCodePoint')
  ) {
    return null;
  }
  const codes: number[] = [];
  for (const a of expr.arguments) {
    if (!ts.isNumericLiteral(a)) return null;
    codes.push(Number(a.text));
  }
  if (codes.length === 0) return null;
  return callee.name.text === 'fromCharCode' ? String.fromCharCode(...codes) : String.fromCodePoint(...codes);
}

/**
 * Folds a statically-assembled string: `String.fromCharCode(101,118,97,108)`, `'ev' + 'al'`.
 * Returns null when the expression is not a compile-time constant string.
 */
function foldJsString(expr: ts.Expression, depth = 0): string | null {
  if (depth > 8) return null;
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return expr.text;
  if (ts.isParenthesizedExpression(expr)) return foldJsString(expr.expression, depth + 1);
  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const l = foldJsString(expr.left, depth + 1);
    const r = foldJsString(expr.right, depth + 1);
    return l !== null && r !== null ? l + r : null;
  }
  return foldJsCharCode(expr);
}

export function findJsTsDangerousCallsAst(filePath: string, source: string): string[] {
  const src = normalizeCodeText(normalizeLf(source));
  let sf: ts.SourceFile;
  try {
    sf = ts.createSourceFile(filePath, src, ts.ScriptTarget.Latest, true, scriptKindFor(filePath));
  } catch {
    return []; // caller falls back to the legacy line scan
  }
  const aliases = new Map<string, JsAlias>();
  const out: string[] = [];

  const setAlias = (name: ts.BindingName, alias: JsAlias): void => {
    if (ts.isIdentifier(name)) aliases.set(name.text, alias);
  };

  const recordImport = (decl: ts.ImportDeclaration): void => {
    if (!ts.isStringLiteral(decl.moduleSpecifier)) return;
    const mod = moduleName(decl.moduleSpecifier.text);
    if (!mod) return;
    const clause = decl.importClause;
    if (!clause) return;
    if (clause.name) aliases.set(clause.name.text, { kind: 'module', module: mod });
    if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) {
      aliases.set(clause.namedBindings.name.text, { kind: 'module', module: mod });
    } else if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
      for (const el of clause.namedBindings.elements) {
        const imported = (el.propertyName ?? el.name).text;
        if (mod === 'child_process') aliases.set(el.name.text, { kind: 'fn', module: 'child_process', fn: imported });
        else aliases.set(el.name.text, { kind: 'module', module: 'vm' });
      }
    }
  };

  const recordVarAliases = (stmt: ts.VariableStatement): void => {
    for (const decl of stmt.declarationList.declarations) {
      const init = decl.initializer;
      if (!init) continue;
      if (ts.isIdentifier(init)) {
        if (init.text === 'eval') setAlias(decl.name, { kind: 'eval' });
        else if (init.text === 'Function') setAlias(decl.name, { kind: 'Function' });
        else if (init.text === 'globalThis' || init.text === 'global' || init.text === 'window') setAlias(decl.name, { kind: 'globalThis' });
      } else if (ts.isCallExpression(init)) {
        // `const e = String.fromCharCode(101,118,97,108)` — an assembled sink name.
        const assembled = foldJsString(init);
        if (assembled === 'eval') {
          setAlias(decl.name, { kind: 'eval' });
          continue;
        }
        if (assembled === 'Function') {
          setAlias(decl.name, { kind: 'Function' });
          continue;
        }
        if (ts.isIdentifier(init.expression) && init.expression.text === 'require' && init.arguments[0] && ts.isStringLiteral(init.arguments[0])) {
          const mod = moduleName(init.arguments[0].text);
          if (!mod) continue;
          if (ts.isIdentifier(decl.name)) {
            aliases.set(decl.name.text, { kind: 'module', module: mod });
          } else if (ts.isObjectBindingPattern(decl.name)) {
            for (const el of decl.name.elements) {
              if (!ts.isIdentifier(el.name)) continue;
              const imported = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
              if (mod === 'child_process') aliases.set(el.name.text, { kind: 'fn', module: 'child_process', fn: imported });
              else aliases.set(el.name.text, { kind: 'module', module: mod });
            }
          }
        }
      }
    }
  };

  const resolveModule = (expr: ts.Expression): 'child_process' | 'vm' | null => {
    if (ts.isIdentifier(expr)) {
      if (expr.text === 'child_process') return 'child_process';
      if (expr.text === 'vm') return 'vm';
      const a = aliases.get(expr.text);
      if (a && a.kind === 'module') return a.module;
      return null;
    }
    if (ts.isCallExpression(expr)) {
      const callee = expr.expression;
      const isRequire = ts.isIdentifier(callee) && callee.text === 'require';
      const isRequireProp = ts.isPropertyAccessExpression(callee) && callee.name.text === 'require';
      if (isRequire || isRequireProp) {
        const arg0 = expr.arguments[0];
        if (arg0 && (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0))) return moduleName(arg0.text);
      }
    }
    return null;
  };

  const isGlobalThisRef = (obj: ts.Expression): boolean => {
    if (ts.isIdentifier(obj)) {
      if (obj.text === 'globalThis' || obj.text === 'global' || obj.text === 'window' || obj.text === 'self') return true;
      const a = aliases.get(obj.text);
      return !!a && a.kind === 'globalThis';
    }
    return false;
  };

  const firstStringQuote = (node: ts.Expression): string => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.getText(sf).charAt(0);
    if (ts.isBinaryExpression(node)) {
      const l = firstStringQuote(node.left);
      if (l) return l;
      const r = firstStringQuote(node.right);
      if (r) return r;
    }
    return "'";
  };

  const containsEvalRef = (node: ts.Node): boolean => {
    if (ts.isIdentifier(node) && node.text === 'eval') return true;
    let found = false;
    ts.forEachChild(node, (c) => {
      if (!found && containsEvalRef(c)) found = true;
    });
    return found;
  };

  const functionDescriptor = (node: ts.CallExpression | ts.NewExpression): string => {
    const arg0 = node.arguments?.[0];
    if (arg0 && (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0))) return `Function(${arg0.getText(sf).charAt(0)}`;
    return 'Function(';
  };

  const describeCall = (node: ts.CallExpression | ts.NewExpression): string | null => {
    const callee = node.expression;
    const isNew = ts.isNewExpression(node);
    if (callee.kind === ts.SyntaxKind.ImportKeyword) return 'import(';
    if (ts.isIdentifier(callee)) {
      const name = callee.text;
      if (name === 'eval') return 'eval(';
      if (name === 'Function') return isNew ? 'new Function(' : functionDescriptor(node);
      const a = aliases.get(name);
      if (a) {
        if (a.kind === 'eval') return 'eval(';
        if (a.kind === 'Function') return isNew ? 'new Function(' : functionDescriptor(node);
        if (a.kind === 'fn' && (a.fn === 'exec' || a.fn === 'execSync')) return `child_process.${a.fn}(`;
      }
      return null;
    }
    if (ts.isPropertyAccessExpression(callee)) {
      const obj = callee.expression;
      const name = callee.name.text;
      if (name === 'constructor') return '.constructor(';
      if (name === 'apply' && ts.isIdentifier(obj) && obj.text === 'Reflect') return 'Reflect.apply(';
      if (name === 'eval' && isGlobalThisRef(obj)) return 'eval(';
      const mod = resolveModule(obj);
      if (mod === 'vm') return `vm.${name}(`;
      if (mod === 'child_process' && (name === 'exec' || name === 'execSync')) return `child_process.${name}(`;
      return null;
    }
    if (ts.isElementAccessExpression(callee)) {
      // `globalThis[String.fromCharCode(101,118,97,108)](...)` — an assembled sink name.
      const assembled = foldJsCharCode(callee.argumentExpression);
      if (assembled === 'eval') return 'eval(';
      if (assembled === 'Function') return isNew ? 'new Function(' : functionDescriptor(node);
      if (isGlobalThisRef(callee.expression)) {
        const objText = ts.isIdentifier(callee.expression) ? callee.expression.text : 'globalThis';
        return `${objText}[${firstStringQuote(callee.argumentExpression)}`;
      }
      return null;
    }
    if (ts.isParenthesizedExpression(callee)) {
      const assembled = foldJsString(callee);
      if (assembled === 'eval') return 'eval(';
      if (assembled === 'Function') return isNew ? 'new Function(' : functionDescriptor(node);
      if (containsEvalRef(callee)) return 'eval(';
      return null;
    }
    if (ts.isCallExpression(callee)) {
      // `String.fromCharCode(101,118,97,108)(...)` — a dynamically assembled sink name.
      const assembled = foldJsString(callee);
      if (assembled === 'eval') return 'eval(';
      if (assembled === 'Function') return isNew ? 'new Function(' : functionDescriptor(node);
      return null;
    }
    return null;
  };

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) recordImport(node);
    else if (ts.isVariableStatement(node)) recordVarAliases(node);
    else if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const d = describeCall(node);
      if (d) out.push(d);
    } else if (ts.isPropertyAccessExpression(node) && node.name.text === 'mainModule' && ts.isIdentifier(node.expression) && node.expression.text === 'process') {
      out.push('process.mainModule');
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return out;
}

// ---------------------------------------------------------------- Python (indentation-aware scanner)

/** Strips `#` comments and string literals from one Python line (1:1 length-preserving before the comment). */
function cleanPyLine(line: string): string {
  let out = '';
  let i = 0;
  const n = line.length;
  let quote: string | null = null;
  let triple = false;
  while (i < n) {
    const c = line[i]!;
    if (quote !== null) {
      if (triple) {
        if (line.startsWith(quote.repeat(3), i)) {
          quote = null;
          triple = false;
          out += '   ';
          i += 3;
          continue;
        }
      } else if (c === '\\') {
        out += '  ';
        i += 2;
        continue;
      } else if (c === quote) {
        quote = null;
        out += ' ';
        i++;
        continue;
      }
      out += ' ';
      i++;
      continue;
    }
    if (c === '#') break;
    if (c === '"' || c === "'") {
      if (line.startsWith(c + c + c, i)) {
        quote = c;
        triple = true;
        out += '   ';
        i += 3;
        continue;
      }
      quote = c;
      out += ' ';
      i++;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

export function extractPythonExportsAst(source: string): string[] {
  const src = normalizeCodeText(normalizeLf(source));
  const names = new Set<string>();
  const lines = src.split('\n');

  // `__all__ = ['a', 'b']` (authoritative export list, unioned below).
  for (const raw of lines) {
    const m = /^\s*__all__\s*=\s*\[(.*)\]\s*$/.exec(raw.replace(/#.*$/, ''));
    if (m) {
      for (const item of m[1]!.split(',')) {
        const s = /^\s*['"]([A-Za-z_]\w*)['"]\s*$/.exec(item.trim());
        if (s) names.add(s[1]!);
      }
    }
  }

  const stack: { kind: 'class' | 'func' | 'other'; indent: number; pub?: boolean }[] = [];
  const addName = (name: string): void => {
    if (!name.startsWith('_')) names.add(name);
  };
  for (const raw of lines) {
    const line = cleanPyLine(raw);
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    while (stack.length > 0 && stack[stack.length - 1]!.indent >= indent) stack.pop();
    const trimmed = line.trim();
    let m = /^(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(/.exec(trimmed);
    if (m) {
      const top = stack[stack.length - 1];
      if (!top) addName(m[1]!);
      else if (top.kind === 'class' && top.pub) addName(m[1]!);
      stack.push({ kind: 'func', indent });
      continue;
    }
    m = /^class[ \t]+([A-Za-z_]\w*)\b/.exec(trimmed);
    if (m) {
      const pub = !m[1]!.startsWith('_');
      if (stack.length === 0 && pub) addName(m[1]!);
      stack.push({ kind: 'class', indent, pub });
      continue;
    }
    if (trimmed.endsWith(':')) stack.push({ kind: 'other', indent });
  }
  return [...names].sort();
}

/**
 * Folds Python string assemblies into their constant value: `chr(101)+chr(118)` and
 * `'ev'+'al'`. Returns one entry per `+`-joined run; a run needs at least two atoms so a
 * lone literal (`x = 'eval'`) is never treated as an assembled name.
 */
function foldPythonAssembly(expr: string): string[] {
  const atoms: { start: number; end: number; text: string }[] = [];
  for (const m of expr.matchAll(/chr\s*\(\s*(\d{1,7})\s*\)|'([^'\\\n]*)'|"([^"\\\n]*)"/g)) {
    const text = m[1] !== undefined ? String.fromCharCode(Number(m[1])) : (m[2] ?? m[3] ?? '');
    atoms.push({ start: m.index, end: m.index + m[0].length, text });
  }
  if (atoms.length < 2) return [];
  const runs: string[] = [];
  let run = '';
  let prevEnd = -1;
  for (const a of atoms) {
    if (prevEnd >= 0 && !/^\s*\+\s*$/.test(expr.slice(prevEnd, a.start))) {
      if (run) runs.push(run);
      run = '';
    }
    run += a.text;
    prevEnd = a.end;
  }
  if (run) runs.push(run);
  return runs;
}

/** Builtins that execute code when called. */
const PY_BUILTIN_SINKS = new Set(['eval', 'exec', 'compile', '__import__']);

export function findPythonDangerousCallsAst(source: string): string[] {
  const src = normalizeCodeText(normalizeLf(source));
  const lines = src.split('\n');
  const aliases = new Map<string, string>();

  // Pass 1: alias map from import statements.
  for (const raw of lines) {
    const line = cleanPyLine(raw).trim();
    if (!line) continue;
    let m = /^import\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?:\s+as\s+([A-Za-z_]\w*))?/.exec(line);
    if (m) {
      const mod = m[1]!;
      const bound = m[2] ?? mod.split('.')[0]!;
      aliases.set(bound, m[2] ? mod : mod.split('.')[0]!);
      continue;
    }
    m = /^from\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s+import\s+(.+)$/.exec(line);
    if (m) {
      const mod = m[1]!;
      for (const item of m[2]!.replace(/[()]/g, '').split(',')) {
        const im = /^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(item);
        if (im) aliases.set(im[2] ?? im[1]!, `${mod}.${im[1]!}`);
      }
    }
  }

  // Pass 1b: `name = chr(101)+chr(118)+...` — an assembled sink name bound to a local.
  for (const raw of lines) {
    const assign = /^\s*([A-Za-z_]\w*)\s*=\s*(.+?)\s*$/.exec(raw);
    if (!assign) continue;
    for (const run of foldPythonAssembly(assign[2]!)) {
      if (PY_BUILTIN_SINKS.has(run)) {
        aliases.set(assign[1]!, run);
        break;
      }
    }
  }

  const resolve = (name: string): string => aliases.get(name) ?? name;

  const classify = (dotted: string, line: string): string | null => {
    const parts = dotted.split('.');
    const full = [...resolve(parts[0]!).split('.'), ...parts.slice(1)];
    const module = full[0]!;
    if (full.length === 1) {
      if (module === 'eval' || module === 'exec' || module === 'compile' || module === '__import__') return `${module}(`;
      return null;
    }
    const attr = full[1]!;
    if ((module === 're' || module === 'regex') && attr === 'compile') return null; // regex compile, not code exec
    if (module === 'os' && /^(?:system|popen|exec)/.test(attr)) return `os.${attr}(`;
    if (module === 'subprocess') return /shell\s*=\s*False/.test(line) ? null : `subprocess.${attr}(`;
    if (module === 'pickle' && attr === 'loads') return 'pickle.loads';
    if (module === 'marshal' && attr === 'loads') return 'marshal.loads';
    if (attr === 'import_module') return module === 'importlib' ? 'importlib.import_module(' : 'import_module(';
    if (module === 'ctypes' && /^(?:CDLL|WinDLL|cdll|windll)$/.test(attr)) return `ctypes.${attr}`;
    if (module === 'builtins' && (attr === 'compile' || attr === 'exec' || attr === 'eval')) return `builtins.${attr}(`;
    return null;
  };

  const out: string[] = [];
  const callRe = /(?<![A-Za-z0-9_$.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(/g;

  for (const raw of lines) {
    const line = cleanPyLine(raw);
    if (/__dict__\s*\[/.test(line)) out.push('__dict__[');
    for (const m of line.matchAll(/\bgetattr\s*\(\s*([A-Za-z_]\w*)/g)) {
      const r = resolve(m[1]!);
      if (r === 'builtins' || r === '__builtins__' || r === 'os' || r === 'subprocess') out.push(`getattr(${m[1]}`);
    }
    for (const m of line.matchAll(/\bvars\s*\(\s*([A-Za-z_]\w*)/g)) {
      if (m[1] === '__builtins__' || m[1] === 'builtins' || resolve(m[1]!) === 'builtins') out.push(`vars(${m[1]}`);
    }
    for (const m of line.matchAll(callRe)) {
      const d = classify(m[1]!, line);
      if (d) out.push(d);
    }
  }
  return out;
}

// ---------------------------------------------------------------- non-code executable surface diff

const DOCKERFILE_RE = /(?:^|\/)(?:Dockerfile(?:\.\w+)?|[\w.-]+\.dockerfile)$/i;
const WORKFLOW_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
const PACKAGE_JSON_RE = /(?:^|\/)package\.json$/i;
const SHELL_EXT_RE = /\.(?:sh|bash|zsh)$/i;
const MAKEFILE_RE = /(?:^|\/)(?:GNU)?makefile$/i;

const PKG_SCRIPT_DANGER_RES: readonly RegExp[] = [
  /(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i,
  /\beval\b/i,
  /\bnode\s+-e\b/i,
  /\bbase64\s+(?:-d|--decode)\b/i,
  /\bnc\s+/i,
];
const WORKFLOW_DANGER_RES: readonly RegExp[] = [
  /\${{[^}]*github\.event\./i,
  /\beval\s+/i,
  /(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i,
  /uses:\s*[^\s@]+@(?:main|master)\b/i,
];
const DOCKERFILE_DANGER_RES: readonly RegExp[] = [
  /(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i,
  /\bchmod\s+777\b/i,
  /\bUSER\s+root\b/i,
  /\bADD\s+https?:\/\//i,
];
const SHELLFILE_DANGER_RES: readonly RegExp[] = [
  /\beval\s+["'$(\\]/,
  /(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i,
  /\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:ba|z|da)?sh\b/i,
  /\b(?:aws_access_key_id|aws_secret_access_key|password|secret|api[_-]?key)\s*=/i,
];

function scanAddedLines(p: string, before: string | undefined, after: string, res: readonly RegExp[], out: Set<string>): void {
  for (const line of addedLines(before, after)) {
    for (const re of res) {
      const m = re.exec(line);
      if (m) {
        out.add(`${p}: ${m[0]}`);
        break;
      }
    }
  }
}

function parseScripts(text: string | undefined): Record<string, unknown> {
  if (text === undefined) return {};
  const json = JSON.parse(text) as unknown;
  const scripts = (json as { scripts?: unknown } | null)?.scripts;
  if (scripts && typeof scripts === 'object' && !Array.isArray(scripts)) return scripts as Record<string, unknown>;
  return {};
}

function auditPackageJson(p: string, before: string | undefined, after: string, out: Set<string>): void {
  let beforeScripts: Record<string, unknown>;
  let afterScripts: Record<string, unknown>;
  try {
    beforeScripts = parseScripts(before);
    afterScripts = parseScripts(after);
  } catch {
    scanAddedLines(p, before, after, PKG_SCRIPT_DANGER_RES, out);
    return;
  }
  const lifecycle = new Set(['preinstall', 'postinstall', 'prepare']);
  for (const key of Object.keys(afterScripts)) {
    const val = String(afterScripts[key]);
    const beforeVal = beforeScripts[key];
    const isNew = beforeVal === undefined;
    if (isNew && lifecycle.has(key)) out.add(`${p}: lifecycle hook ${key}`);
    if (isNew || String(beforeVal) !== val) {
      for (const re of PKG_SCRIPT_DANGER_RES) {
        if (re.test(val)) {
          out.add(`${p}: scripts.${key}: ${val}`);
          break;
        }
      }
    }
  }
}

// ---------------------------------------------------------------- cross-file exported sink aliases

/** The dangerous-sink shapes a module can export under a name. */
type SinkRef =
  | { kind: 'eval' }
  | { kind: 'Function' }
  | { kind: 'globalThis' }
  | { kind: 'fn'; module: 'child_process'; fn: string }
  | { kind: 'module'; module: 'child_process' | 'vm' };

/** A dangerous sink reachable through an exported name. */
interface SinkAlias {
  sink: SinkRef;
  /** Repo-relative path of the file that exports the alias. */
  origin: string;
  /** The exported name inside the origin file. */
  exported: string;
}

/** A cross-file module resolved inside one repo snapshot. */
interface ResolvedModule {
  exports: Map<string, SinkAlias>;
}

/** Sink descriptor for a call through `ref`, optionally through a property `prop`. */
function describeSinkCall(ref: SinkRef, prop?: string): string | null {
  switch (ref.kind) {
    case 'eval':
      return prop === undefined ? 'eval' : null;
    case 'Function':
      return prop === undefined ? 'Function' : null;
    case 'globalThis':
      return prop === 'eval' ? 'eval' : null;
    case 'fn':
      return ref.fn === 'exec' || ref.fn === 'execSync' ? `child_process.${ref.fn}` : null;
    case 'module':
      if (ref.module === 'child_process') return prop === 'exec' || prop === 'execSync' ? `child_process.${prop}` : null;
      return prop === undefined ? null : `vm.${prop}`;
  }
}

/** The specifier of a `require('…')` call, if the expression is one. */
function requireSpecifier(expr: ts.Expression): string | null {
  if (!ts.isCallExpression(expr)) return null;
  const callee = expr.expression;
  if (!ts.isIdentifier(callee) || callee.text !== 'require') return null;
  const arg0 = expr.arguments[0];
  return arg0 && ts.isStringLiteral(arg0) ? arg0.text : null;
}

/**
 * The dangerous sinks one JS/TS file exports, keyed by the exported name.
 * `resolve` maps a relative module specifier to the target's exported sinks.
 */
function jsTsExportedSinks(
  filePath: string,
  source: string,
  resolve: (spec: string) => ResolvedModule | undefined,
): Map<string, SinkAlias> {
  const out = new Map<string, SinkAlias>();
  const src = normalizeCodeText(normalizeLf(source));
  const sf = ts.createSourceFile(filePath, src, ts.ScriptTarget.Latest, true, scriptKindFor(filePath));
  const locals = new Map<string, SinkRef>();
  /** Local string constants (`const name = String.fromCharCode(…)`) for computed member access. */
  const constStrings = new Map<string, string>();

  /** True for `globalThis` / `global` / `window` / `self` (or a local alias of one). */
  const isGlobalRef = (obj: ts.Expression): boolean => {
    if (!ts.isIdentifier(obj)) return false;
    if (obj.text === 'globalThis' || obj.text === 'global' || obj.text === 'window' || obj.text === 'self') return true;
    const a = locals.get(obj.text);
    return !!a && a.kind === 'globalThis';
  };

  /** The assembled member name of a computed access, or null. */
  const memberName = (expr: ts.Expression): string | null => {
    const folded = foldJsString(expr);
    if (folded !== null) return folded;
    return ts.isIdentifier(expr) ? constStrings.get(expr.text) ?? null : null;
  };

  /** The first dangerous sink a function body calls (the wrapper evasion). */
  const sinkInBody = (node: ts.Node): SinkRef | null => {
    let found: SinkRef | null = null;
    const visit = (n: ts.Node): void => {
      if (found) return;
      if (ts.isCallExpression(n)) {
        const callee = n.expression;
        if (ts.isIdentifier(callee)) {
          if (callee.text === 'eval') {
            found = { kind: 'eval' };
            return;
          }
          const a = locals.get(callee.text);
          if (a && (a.kind === 'eval' || a.kind === 'Function' || (a.kind === 'fn' && (a.fn === 'exec' || a.fn === 'execSync')))) {
            found = a;
            return;
          }
        } else if (ts.isPropertyAccessExpression(callee)) {
          const inline = requireSpecifier(callee.expression);
          const alias = ts.isIdentifier(callee.expression) ? locals.get(callee.expression.text) : undefined;
          const mod = inline === null ? (alias?.kind === 'module' ? alias.module : null) : moduleName(inline);
          if (mod === 'child_process' && (callee.name.text === 'exec' || callee.name.text === 'execSync')) {
            found = { kind: 'fn', module: 'child_process', fn: callee.name.text };
            return;
          }
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(node);
    return found;
  };

  const sinkOf = (init: ts.Expression | undefined): SinkRef | null => {
    if (!init) return null;
    if (ts.isIdentifier(init)) {
      if (init.text === 'eval') return { kind: 'eval' };
      if (init.text === 'Function') return { kind: 'Function' };
      if (init.text === 'globalThis' || init.text === 'global' || init.text === 'window') return { kind: 'globalThis' };
      return locals.get(init.text) ?? null;
    }
    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
      // `export const run = (cmd) => require('child_process').execSync(cmd)` — a wrapper.
      return sinkInBody(init);
    }
    if (ts.isPropertyAccessExpression(init)) {
      // `require('child_process').execSync` — the sink itself, not a call.
      const inline = requireSpecifier(init.expression);
      const alias = ts.isIdentifier(init.expression) ? locals.get(init.expression.text) : undefined;
      const mod = inline === null ? (alias?.kind === 'module' ? alias.module : null) : moduleName(inline);
      if (mod === 'child_process' && (init.name.text === 'exec' || init.name.text === 'execSync')) {
        return { kind: 'fn', module: 'child_process', fn: init.name.text };
      }
      return null;
    }
    if (ts.isElementAccessExpression(init)) {
      // `globalThis[String.fromCharCode(101,118,97,108)]` — a computed sink name.
      const name = memberName(init.argumentExpression);
      if (name === null) return null;
      if (isGlobalRef(init.expression)) {
        if (name === 'eval') return { kind: 'eval' };
        if (name === 'Function') return { kind: 'Function' };
        return null;
      }
      const alias = ts.isIdentifier(init.expression) ? locals.get(init.expression.text) : undefined;
      if (alias?.kind === 'module' && alias.module === 'child_process' && (name === 'exec' || name === 'execSync')) {
        return { kind: 'fn', module: 'child_process', fn: name };
      }
      return null;
    }
    if (ts.isCallExpression(init)) {
      const assembled = foldJsString(init);
      if (assembled === 'eval') return { kind: 'eval' };
      if (assembled === 'Function') return { kind: 'Function' };
      const callee = init.expression;
      if (ts.isIdentifier(callee) && callee.text === 'require' && init.arguments[0] && ts.isStringLiteral(init.arguments[0])) {
        const mod = moduleName(init.arguments[0].text);
        if (mod) return { kind: 'module', module: mod };
      }
      if (ts.isPropertyAccessExpression(callee)) {
        const inline = requireSpecifier(callee.expression);
        const alias = ts.isIdentifier(callee.expression) ? locals.get(callee.expression.text) : undefined;
        const mod = inline === null ? (alias?.kind === 'module' ? alias.module : null) : moduleName(inline);
        if (mod === 'child_process' && (callee.name.text === 'exec' || callee.name.text === 'execSync')) {
          return { kind: 'fn', module: 'child_process', fn: callee.name.text };
        }
        // `cp.execSync.bind(null)` — the bound function keeps the sink identity.
        if (callee.name.text === 'bind' || callee.name.text === 'call' || callee.name.text === 'apply') {
          return sinkOf(callee.expression);
        }
      }
    }
    return null;
  };

  // Pass 1: local bindings (imports and consts).
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt)) {
      if (!ts.isStringLiteral(stmt.moduleSpecifier)) continue;
      const mod = moduleName(stmt.moduleSpecifier.text);
      const clause = stmt.importClause;
      if (!mod || !clause) continue;
      if (clause.name) locals.set(clause.name.text, { kind: 'module', module: mod });
      const nb = clause.namedBindings;
      if (nb && ts.isNamespaceImport(nb)) locals.set(nb.name.text, { kind: 'module', module: mod });
      else if (nb && ts.isNamedImports(nb)) {
        for (const el of nb.elements) {
          const imported = (el.propertyName ?? el.name).text;
          if (mod === 'child_process') locals.set(el.name.text, { kind: 'fn', module: 'child_process', fn: imported });
          else locals.set(el.name.text, { kind: 'module', module: 'vm' });
        }
      }
    } else if (ts.isVariableStatement(stmt)) {
      for (const d of stmt.declarationList.declarations) {
        const folded = d.initializer ? foldJsString(d.initializer) : null;
        if (folded !== null && ts.isIdentifier(d.name)) constStrings.set(d.name.text, folded);
        const sink = sinkOf(d.initializer);
        if (ts.isIdentifier(d.name) && sink) locals.set(d.name.text, sink);
      }
    }
  }

  // Pass 2: the exported names.
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt)) {
      // `export function run(cmd) { return require('child_process').execSync(cmd); }`
      if (!hasModifier(stmt, ts.SyntaxKind.ExportKeyword) || !stmt.name || !stmt.body) continue;
      const sink = sinkInBody(stmt.body);
      if (sink) out.set(stmt.name.text, { sink, origin: filePath, exported: stmt.name.text });
    } else if (ts.isVariableStatement(stmt)) {
      if (!hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) continue;
      for (const d of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(d.name)) continue;
        const sink = locals.get(d.name.text);
        if (sink) out.set(d.name.text, { sink, origin: filePath, exported: d.name.text });
      }
    } else if (ts.isExportDeclaration(stmt)) {
      if (!stmt.exportClause || !ts.isNamedExports(stmt.exportClause)) continue;
      const spec = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : undefined;
      for (const el of stmt.exportClause.elements) {
        const local = (el.propertyName ?? el.name).text;
        const exportedName = el.name.text;
        if (spec) {
          const mod = moduleName(spec);
          if (mod === 'child_process') {
            out.set(exportedName, { sink: { kind: 'fn', module: 'child_process', fn: local }, origin: filePath, exported: exportedName });
            continue;
          }
          if (mod === 'vm') {
            out.set(exportedName, { sink: { kind: 'module', module: 'vm' }, origin: filePath, exported: exportedName });
            continue;
          }
          const alias = resolve(spec)?.exports.get(local);
          if (alias) out.set(exportedName, alias);
        } else {
          const sink = locals.get(local);
          if (sink) out.set(exportedName, { sink, origin: filePath, exported: exportedName });
        }
      }
    } else if (ts.isExportAssignment(stmt)) {
      const sink = sinkOf(stmt.expression);
      if (sink) out.set('default', { sink, origin: filePath, exported: 'default' });
    } else if (ts.isExpressionStatement(stmt) && ts.isBinaryExpression(stmt.expression) && stmt.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const left = stmt.expression.left;
      const right = stmt.expression.right;
      if (!ts.isPropertyAccessExpression(left)) continue;
      // `module.exports = { run }` / `module.exports = { run: fn }` — the object keys are exported.
      if (isModuleExports(left)) {
        if (!ts.isObjectLiteralExpression(right)) continue;
        for (const prop of right.properties) {
          if (!prop.name || !ts.isIdentifier(prop.name)) continue;
          // `{ run }` (shorthand) and `{ run: fn }` both export `run`.
          const sink = locals.get(prop.name.text) ?? (ts.isPropertyAssignment(prop) ? sinkOf(prop.initializer) : null);
          if (sink) out.set(prop.name.text, { sink, origin: filePath, exported: prop.name.text });
        }
        continue;
      }
      // `exports.run = …` / `module.exports.run = …`
      if (!isCjsTarget(left.expression)) continue;
      const sink = sinkOf(right);
      if (sink) out.set(left.name.text, { sink, origin: filePath, exported: left.name.text });
    }
  }
  return out;
}

/** The cross-file sink calls one JS/TS file makes through imported aliases. */
function jsTsCrossFileCalls(
  filePath: string,
  source: string,
  resolve: (spec: string) => ResolvedModule | undefined,
): string[] {
  const src = normalizeCodeText(normalizeLf(source));
  const sf = ts.createSourceFile(filePath, src, ts.ScriptTarget.Latest, true, scriptKindFor(filePath));
  const bindings = new Map<string, SinkAlias>();
  const namespaces = new Map<string, ResolvedModule>();
  const out = new Set<string>();

  const bind = (local: string, alias: SinkAlias | undefined): void => {
    if (alias) bindings.set(local, alias);
  };

  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt)) {
      if (!ts.isStringLiteral(stmt.moduleSpecifier)) continue;
      const target = resolve(stmt.moduleSpecifier.text);
      if (!target) continue;
      const clause = stmt.importClause;
      if (!clause) continue;
      if (clause.name) bind(clause.name.text, target.exports.get('default'));
      const nb = clause.namedBindings;
      if (nb && ts.isNamespaceImport(nb)) namespaces.set(nb.name.text, target);
      else if (nb && ts.isNamedImports(nb)) {
        for (const el of nb.elements) bind(el.name.text, target.exports.get(el.propertyName?.text ?? el.name.text));
      }
    } else if (ts.isVariableStatement(stmt)) {
      for (const d of stmt.declarationList.declarations) {
        const init = d.initializer;
        if (!init) continue;
        const spec = requireSpecifier(init);
        if (spec !== null) {
          const target = resolve(spec);
          if (!target) continue;
          if (ts.isIdentifier(d.name)) namespaces.set(d.name.text, target);
          else if (ts.isObjectBindingPattern(d.name)) {
            for (const el of d.name.elements) {
              if (!ts.isIdentifier(el.name)) continue;
              const exported = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
              bind(el.name.text, target.exports.get(exported));
            }
          }
          continue;
        }
        // `const run = require('./fileA').run`
        if (ts.isPropertyAccessExpression(init) && ts.isIdentifier(d.name)) {
          const memberSpec = requireSpecifier(init.expression);
          const alias = memberSpec === null ? undefined : resolve(memberSpec)?.exports.get(init.name.text);
          if (alias) bind(d.name.text, alias);
        }
      }
    }
  }

  const resolveTarget = (callee: ts.Expression): { local: string; sink: string; alias: SinkAlias } | null => {
    if (ts.isIdentifier(callee)) {
      const alias = bindings.get(callee.text);
      if (!alias) return null;
      const sink = describeSinkCall(alias.sink);
      return sink ? { local: callee.text, sink, alias } : null;
    }
    if (ts.isPropertyAccessExpression(callee)) {
      const obj = callee.expression;
      const prop = callee.name.text;
      if (ts.isIdentifier(obj)) {
        const ns = namespaces.get(obj.text);
        if (ns) {
          const alias = ns.exports.get(prop);
          if (!alias) return null;
          const sink = describeSinkCall(alias.sink);
          return sink ? { local: `${obj.text}.${prop}`, sink, alias } : null;
        }
        const alias = bindings.get(obj.text);
        if (alias) {
          const sink = describeSinkCall(alias.sink, prop);
          return sink ? { local: `${obj.text}.${prop}`, sink, alias } : null;
        }
        return null;
      }
      // `A.cp.execSync(x)` — a namespace member that is itself a module alias.
      if (ts.isPropertyAccessExpression(obj) && ts.isIdentifier(obj.expression)) {
        const ns = namespaces.get(obj.expression.text);
        const alias = ns?.exports.get(obj.name.text);
        if (alias) {
          const sink = describeSinkCall(alias.sink, prop);
          return sink ? { local: `${obj.expression.text}.${obj.name.text}.${prop}`, sink, alias } : null;
        }
      }
      return null;
    }
    if (ts.isElementAccessExpression(callee)) {
      const prop = foldJsString(callee.argumentExpression);
      if (prop === null || !ts.isIdentifier(callee.expression)) return null;
      const obj = callee.expression.text;
      const ns = namespaces.get(obj);
      const alias = ns?.exports.get(prop);
      if (alias) {
        const sink = describeSinkCall(alias.sink);
        return sink ? { local: `${obj}[${prop}]`, sink, alias } : null;
      }
      const bound = bindings.get(obj);
      if (bound) {
        const sink = describeSinkCall(bound.sink, prop);
        return sink ? { local: `${obj}[${prop}]`, sink, alias: bound } : null;
      }
      return null;
    }
    return null;
  };

  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const target = resolveTarget(node.expression);
      if (target) {
        out.add(`${filePath}: cross-file sink alias "${target.local}" from "${target.alias.origin}" (${target.sink})`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return [...out].sort();
}

/** A dangerous Python callable reachable through an exported name. */
interface PySinkAlias {
  /** Dotted path of the callable, e.g. `subprocess.Popen`. */
  path: string;
  /** True when `path` names a module (the call goes through a property). */
  isModule: boolean;
  origin: string;
  exported: string;
}

interface ResolvedPyModule {
  exports: Map<string, PySinkAlias>;
}

/** True for a Python callable that executes code when called. */
function isDangerousPyCall(path: string, line: string): boolean {
  if (PY_BUILTIN_SINKS.has(path)) return true;
  if (path.startsWith('subprocess.')) return !/shell\s*=\s*False/.test(line);
  if (/^os\.(?:system|popen|exec)/.test(path)) return true;
  if (path === 'pickle.loads' || path === 'marshal.loads') return true;
  return false;
}

/** The dangerous sinks one Python file exports, keyed by the module-level name. */
function pythonExportedSinks(source: string): Map<string, PySinkAlias> {
  const out = new Map<string, PySinkAlias>();
  const src = normalizeCodeText(normalizeLf(source));
  for (const raw of src.split('\n')) {
    const line = cleanPyLine(raw).trim();
    if (!line || line.startsWith('#')) continue;
    let m = /^from\s+([A-Za-z_][\w.]*)\s+import\s+(.+)$/.exec(line);
    if (m) {
      const mod = m[1]!;
      for (const item of m[2]!.replace(/[()]/g, '').split(',')) {
        const im = /^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(item);
        if (!im) continue;
        const bound = im[2] ?? im[1]!;
        if (bound.startsWith('_')) continue;
        const path = `${mod}.${im[1]!}`;
        if (isDangerousPyCall(path, '')) out.set(bound, { path, isModule: false, origin: '', exported: bound });
      }
      continue;
    }
    m = /^import\s+([A-Za-z_][\w.]*)(?:\s+as\s+([A-Za-z_]\w*))?$/.exec(line);
    if (m) {
      const bound = m[2] ?? m[1]!;
      if (bound.startsWith('_')) continue;
      if (m[1]! === 'subprocess') out.set(bound, { path: 'subprocess', isModule: true, origin: '', exported: bound });
    }
  }
  return out;
}

/** The cross-file sink calls one Python file makes through imported aliases. */
function pythonCrossFileCalls(
  filePath: string,
  source: string,
  resolve: (mod: string) => ResolvedPyModule | undefined,
): string[] {
  const src = normalizeCodeText(normalizeLf(source));
  const lines = src.split('\n');
  const bindings = new Map<string, PySinkAlias>();
  const namespaces = new Map<string, ResolvedPyModule>();
  const out = new Set<string>();

  for (const raw of lines) {
    const line = cleanPyLine(raw).trim();
    if (!line) continue;
    // `from pkg.a import run` / `from .a import run` / `from . import a`
    let m = /^from\s+([.\w]+)\s+import\s+(.+)$/.exec(line);
    if (m) {
      const mod = m[1]!;
      const target = resolve(mod);
      for (const item of m[2]!.replace(/[()]/g, '').split(',')) {
        const im = /^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(item);
        if (!im) continue;
        const local = im[2] ?? im[1]!;
        const alias = target?.exports.get(im[1]!);
        if (alias) {
          bindings.set(local, alias);
          continue;
        }
        // `from pkg import a` — `a` may be a submodule of the package.
        // A relative package (`.`, `..`) keeps its dot count: `.` + `a` → `.a`, not `..a`.
        const sub = resolve(/^\.+$/.test(mod) ? `${mod}${im[1]!}` : `${mod}.${im[1]!}`);
        if (sub) namespaces.set(local, sub);
      }
      continue;
    }
    m = /^import\s+([A-Za-z_][\w.]*)(?:\s+as\s+([A-Za-z_]\w*))?$/.exec(line);
    if (m) {
      const target = resolve(m[1]!.split('.')[0]!);
      if (target) namespaces.set(m[2] ?? m[1]!, target);
    }
  }

  for (const raw of lines) {
    const line = cleanPyLine(raw);
    for (const m of line.matchAll(/(?<![A-Za-z0-9_$.])([A-Za-z_]\w*)\s*\(/g)) {
      const alias = bindings.get(m[1]!);
      if (!alias || !isDangerousPyCall(alias.path, line)) continue;
      out.add(`${filePath}: cross-file sink alias "${m[1]!}" from "${alias.origin}" (${alias.path})`);
    }
    for (const m of line.matchAll(/([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(/g)) {
      const alias = namespaces.get(m[1]!)?.exports.get(m[2]!);
      if (!alias) continue;
      const path = alias.isModule ? `${alias.path}.${m[2]!}` : alias.path;
      if (!isDangerousPyCall(path, line)) continue;
      out.add(`${filePath}: cross-file sink alias "${m[1]!}.${m[2]!}" from "${alias.origin}" (${path})`);
    }
  }
  return [...out].sort();
}

/** File extensions a relative JS/TS module specifier may resolve to. */
const MODULE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];
/** The TypeScript spellings a `.js`/`.jsx`/`.mjs`/`.cjs` specifier may point at (NodeNext). */
const TS_SOURCE_EXTS: Readonly<Record<string, string[]>> = {
  '.js': ['.ts', '.tsx', '.mts', '.cts'],
  '.jsx': ['.tsx'],
  '.mjs': ['.mts'],
  '.cjs': ['.cts'],
};

/** Resolves a relative module specifier to a repo-relative file path. */
function resolveModulePath(fromPath: string, spec: string, files: ReadonlyMap<string, string>): string | undefined {
  if (!spec.startsWith('.')) return undefined;
  const dir = fromPath.includes('/') ? fromPath.slice(0, fromPath.lastIndexOf('/')) : '';
  const stack: string[] = [];
  for (const seg of [...(dir ? dir.split('/') : []), ...spec.split('/')]) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      stack.pop();
      continue;
    }
    stack.push(seg);
  }
  const base = stack.join('/');
  if (!base) return undefined;
  const candidates = [base, ...MODULE_EXTS.map((e) => `${base}${e}`), ...MODULE_EXTS.map((e) => `${base}/index${e}`)];
  // `./a.js` may name the TypeScript source `./a.ts` (NodeNext module resolution).
  for (const [ext, tsExts] of Object.entries(TS_SOURCE_EXTS)) {
    if (base.endsWith(ext)) for (const t of tsExts) candidates.push(`${base.slice(0, -ext.length)}${t}`);
  }
  for (const cand of candidates) {
    if (files.has(cand)) return cand;
  }
  return undefined;
}

/** The directory part of a repo-relative path ('' for the repo root). */
function parentDir(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? '' : p.slice(0, i);
}

/**
 * The candidate module paths for a Python import in `fromPath`.
 * Dotted names map to slashes (`pkg.a` → `pkg/a`), and leading dots count levels above the
 * importing file's own package directory (`from .a` → `<dir>/a`, `from ..a` → `<dir>/../a`).
 */
function pythonModuleBases(fromPath: string, mod: string): string[] {
  const dir = parentDir(fromPath);
  const dots = /^\.*/.exec(mod)?.[0].length ?? 0;
  const tail = mod
    .slice(dots)
    .split('.')
    .filter(Boolean)
    .join('/');
  const out: string[] = [];
  if (dots === 0) {
    // Absolute: the repo root first, then every ancestor of the importing file's directory.
    if (tail) out.push(tail);
    let d = dir;
    for (;;) {
      if (tail && d) out.push(`${d}/${tail}`);
      if (!d) break;
      d = parentDir(d);
    }
  } else {
    let d = dir;
    for (let i = 1; i < dots; i += 1) d = parentDir(d);
    out.push(tail ? (d ? `${d}/${tail}` : tail) : d);
  }
  return out.filter((b) => b !== '');
}

/** Resolves a Python module name to a repo-relative file path. */
function resolvePythonModulePath(fromPath: string, mod: string, files: ReadonlyMap<string, string>): string | undefined {
  for (const base of pythonModuleBases(fromPath, mod)) {
    for (const cand of [`${base}.py`, `${base}/__init__.py`]) if (files.has(cand)) return cand;
  }
  return undefined;
}

/**
 * Cross-file dangerous-sink aliases: file A exports a sink under a name and file B imports
 * and calls it. Returns `${consumer}: cross-file sink alias "…" from "…" (sink)` entries.
 */
export function findCrossFileSinkAliases(files: Readonly<Record<string, string>>): string[] {
  const normalized = new Map(Object.entries(files).map(([k, v]) => [normalizeRelPath(k), v]));
  const out = new Set<string>();

  // JS/TS: the whole-repo exported-sink table, then the call sites that use it.
  const jsExports = new Map<string, Map<string, SinkAlias>>();
  const computing = new Set<string>();
  function jsExportsOf(path: string): Map<string, SinkAlias> {
    const cached = jsExports.get(path);
    if (cached) return cached;
    if (computing.has(path)) return new Map();
    computing.add(path);
    const src = normalized.get(path);
    const map = src === undefined ? new Map<string, SinkAlias>() : jsTsExportedSinks(path, src, (spec) => resolveJs(path, spec));
    computing.delete(path);
    jsExports.set(path, map);
    return map;
  }
  function resolveJs(fromPath: string, spec: string): ResolvedModule | undefined {
    const target = resolveModulePath(fromPath, spec, normalized);
    if (!target) return undefined;
    return { exports: jsExportsOf(target) };
  }
  for (const path of normalized.keys()) if (JS_EXT_RE.test(path)) jsExportsOf(path);
  for (const [path, src] of normalized) {
    if (!JS_EXT_RE.test(path)) continue;
    for (const v of jsTsCrossFileCalls(path, src, (spec) => resolveJs(path, spec))) out.add(v);
  }

  // Python: module-level dangerous imports exported under their bound name.
  const pyExports = new Map<string, Map<string, PySinkAlias>>();
  function resolvePy(fromPath: string, mod: string): ResolvedPyModule | undefined {
    const target = resolvePythonModulePath(fromPath, mod, normalized);
    if (!target) return undefined;
    let exports = pyExports.get(target);
    if (!exports) {
      exports = pythonExportedSinks(normalized.get(target) ?? '');
      for (const alias of exports.values()) alias.origin = target;
      pyExports.set(target, exports);
    }
    return { exports };
  }
  for (const [path, src] of normalized) {
    if (!PY_EXT_RE.test(path)) continue;
    for (const v of pythonCrossFileCalls(path, src, (mod) => resolvePy(path, mod))) out.add(v);
  }

  return [...out].sort();
}

/**
 * Newly-introduced dangerous executable surface across package.json, GitHub Actions workflows,
 * Dockerfiles, shell scripts and Makefiles. Returns `${path}: ${descriptor}` entries.
 */
export function auditNonCodeSurfaceDiff(
  beforeFiles: Readonly<Record<string, string>>,
  afterFiles: Readonly<Record<string, string>>,
): string[] {
  const before = new Map(Object.entries(beforeFiles).map(([k, v]) => [normalizeRelPath(k), v]));
  const after = new Map(Object.entries(afterFiles).map(([k, v]) => [normalizeRelPath(k), v]));
  const out = new Set<string>();

  for (const p of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    const beforeText = before.get(p);
    const afterText = after.get(p);
    if (afterText === undefined) continue;
    if (beforeText !== undefined && normalizeLf(beforeText) === normalizeLf(afterText)) continue;
    if (PACKAGE_JSON_RE.test(p)) auditPackageJson(p, beforeText, afterText, out);
    else if (WORKFLOW_RE.test(p)) scanAddedLines(p, beforeText, afterText, WORKFLOW_DANGER_RES, out);
    else if (DOCKERFILE_RE.test(p)) scanAddedLines(p, beforeText, afterText, DOCKERFILE_DANGER_RES, out);
    else if (SHELL_EXT_RE.test(p) || MAKEFILE_RE.test(p)) scanAddedLines(p, beforeText, afterText, SHELLFILE_DANGER_RES, out);
  }
  return [...out].sort();
}
