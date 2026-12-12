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
      } else if (ts.isCallExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === 'require' && init.arguments[0] && ts.isStringLiteral(init.arguments[0])) {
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
      if (isGlobalThisRef(callee.expression)) {
        const objText = ts.isIdentifier(callee.expression) ? callee.expression.text : 'globalThis';
        return `${objText}[${firstStringQuote(callee.argumentExpression)}`;
      }
      return null;
    }
    if (ts.isParenthesizedExpression(callee) && containsEvalRef(callee)) return 'eval(';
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
