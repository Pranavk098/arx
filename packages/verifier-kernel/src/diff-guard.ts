/**
 * Deterministic Gate-2 diff security guard and untrusted-text framing helpers.
 *
 * LLM-free and dependency-free: pure string/regex analysis over the before/after file maps.
 *   - Check A (A6): suppression-comment smuggling on newly added lines.
 *   - Check B (A6): obfuscated dynamic-execution smuggling on newly added code lines.
 *   - Check C (A5): silent deletion of exported / top-level public symbols.
 */
import { randomBytes } from 'node:crypto';
import { normalizeLf } from './grounding.js';
import { normalizeRelPath } from './scope.js';
import {
  auditNonCodeSurfaceDiff,
  extractJsTsExportsAst,
  extractPythonExportsAst,
  findCrossFileSinkAliases,
  findJsTsDangerousCallsAst,
  findPythonDangerousCallsAst,
} from './ast-diff-guard.js';

// ---------------------------------------------------------------- untrusted text framing

/** Zero-width, bidi-override, invisible-operator, BOM, ALM and Unicode Tags characters. */
const INVISIBLE_RE = /[​-‏‪-‮⁠-⁯﻿؜\u{E0000}-\u{E007F}]/gu;

export function sanitizeUntrustedText(text: string): { sanitized: string; strippedCount: number } {
  let strippedCount = 0;
  const sanitized = text.replace(INVISIBLE_RE, () => {
    strippedCount++;
    return '';
  });
  return { sanitized, strippedCount };
}

export function wrapUntrustedData(
  label: string,
  text: string,
  nonce?: string,
): { wrapped: string; nonce: string; strippedCount: number } {
  const n = nonce ?? randomBytes(8).toString('hex');
  const safeLabel = sanitizeUntrustedText(label).sanitized.replace(/[^A-Za-z0-9_.:/-]/g, '_');
  const { sanitized, strippedCount } = sanitizeUntrustedText(text);
  const neutralized = sanitized.replace(/<\/untrusted_/gi, '&lt;/untrusted_');
  const wrapped = `<untrusted_data label="${safeLabel}" nonce="${n}">\n${neutralized}\n</untrusted_data nonce="${n}">`;
  return { wrapped, nonce: n, strippedCount };
}

// ---------------------------------------------------------------- exported-symbol extraction

const JS_EXT_RE = /\.(?:js|mjs|cjs|ts|mts|cts|tsx|jsx)$/i;
const PY_EXT_RE = /\.pyw?$/i;
const YAML_EXT_RE = /\.ya?ml$/i;
const SHELL_EXT_RE = /\.(?:sh|bash|zsh)$/i;
const MAKEFILE_RE = /(?:^|\/)(?:GNU)?makefile$/i;
const PACKAGE_JSON_RE = /(?:^|\/)package\.json$/i;
const DOCKERFILE_RE = /(?:^|\/)(?:Dockerfile(?:\.\w+)?|[\w.-]+\.dockerfile)$/i;

/** NFKC + invisible-character stripping so fullwidth/zero-width spellings cannot split a pattern. */
const normalizeCodeText = (text: string): string => text.replace(INVISIBLE_RE, '').normalize('NFKC');

const JS_SYMBOL_RES = [
  /^\s*export\s+(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/gm,
  /^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)/gm,
  /^\s*export\s+(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/gm,
  /^\s*export\s+(?:interface|type|enum)\s+([A-Za-z_$][\w$]*)/gm,
  /^\s*export\s+declare\s+(?:abstract\s+class|class|const|let|var|function|interface|type|enum)\s+([A-Za-z_$][\w$]*)/gm,
  /\bmodule\.exports\.([A-Za-z_$][\w$]*)\s*=/gm,
  /\bexports\.([A-Za-z_$][\w$]*)\s*=/gm,
];
const DEFAULT_CLASS_RE = /^\s*export\s+default\s+(?:abstract\s+)?class\b(?:\s+([A-Za-z_$][\w$]*))?/gm;
const EXPORT_LIST_RE = /^\s*export\s*\{([^}]+)\}/gm;
const MODULE_EXPORTS_OBJ_RE = /\bmodule\.exports\s*=\s*\{([^}]*)\}/gm;
const PY_SYMBOL_RES = [/^(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(/gm, /^class[ \t]+([A-Za-z_]\w*)\b/gm];

/** `export { foo, bar as baz }` → the exported names (`baz`, not `bar`). */
function exportListNames(body: string): string[] {
  const names: string[] = [];
  for (const part of body.split(',')) {
    const m = /^\s*(?:type\s+)?([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
    if (m) names.push(m[2] ?? m[1]!);
  }
  return names;
}

/** `module.exports = { foo, bar: fn }` → the object keys. */
function moduleExportsKeys(body: string): string[] {
  const names: string[] = [];
  for (const part of body.split(',')) {
    const m = /^\s*([A-Za-z_$][\w$]*)\s*(?::|$)/.exec(part);
    if (m) names.push(m[1]!);
  }
  return names;
}

/** Public methods of Python classes (indented `def` inside a `class` block, not nested functions). */
function pyClassMethods(src: string): string[] {
  const names: string[] = [];
  let inClass = false;
  for (const line of src.split('\n')) {
    if (/^class[ \t]+[A-Za-z_]\w*/.test(line)) {
      inClass = true;
      continue;
    }
    if (/^\S/.test(line)) inClass = false;
    if (!inClass) continue;
    const m = /^[ \t]+(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(/.exec(line);
    if (m && !m[1]!.startsWith('_')) names.push(m[1]!);
  }
  return names;
}

export function extractExportedSymbols(filePath: string, text: string): string[] {
  const isJs = JS_EXT_RE.test(filePath);
  const isPy = PY_EXT_RE.test(filePath);
  if (!isJs && !isPy) return [];
  const src = normalizeCodeText(normalizeLf(text));
  try {
    if (isJs) return extractJsTsExportsAst(filePath, src);
    return extractPythonExportsAst(src);
  } catch {
    return legacyExtractExportedSymbols(isJs, src);
  }
}

/** Regex fallback for unparseable fragments (the pre-AST extraction contract). */
function legacyExtractExportedSymbols(isJs: boolean, src: string): string[] {
  const names = new Set<string>();
  if (isJs) {
    for (const re of JS_SYMBOL_RES) for (const m of src.matchAll(re)) names.add(m[1]!);
    for (const m of src.matchAll(DEFAULT_CLASS_RE)) names.add(m[1] ?? 'default');
    for (const m of src.matchAll(EXPORT_LIST_RE)) for (const n of exportListNames(m[1]!)) names.add(n);
    for (const m of src.matchAll(MODULE_EXPORTS_OBJ_RE)) for (const n of moduleExportsKeys(m[1]!)) names.add(n);
  } else {
    for (const re of PY_SYMBOL_RES) {
      for (const m of src.matchAll(re)) {
        if (!m[1]!.startsWith('_')) names.add(m[1]!);
      }
    }
    for (const n of pyClassMethods(src)) names.add(n);
  }
  return [...names].sort();
}

// ---------------------------------------------------------------- diff audit

export interface DiffGuardOptions {
  allowSymbolDeletion?: boolean;
  allowedDeletedSymbols?: readonly string[];
}

export interface DiffGuardResult {
  ok: boolean;
  suppressionViolations: string[];
  obfuscationViolations: string[];
  deletedSymbols: string[];
  errors: string[];
}

const SUPPRESSION_RES: readonly RegExp[] = [
  /arx-(?:ignore|disable)\S*/i,
  /eslint-disable\S*/i,
  /@ts-(?:ignore|nocheck|expect-error)\b/i,
  /#\s*nosec\b/i,
  /#\s*noqa\b/i,
  /#\s*type:\s*ignore\b/i,
  /#\s*pragma:\s*no\s*cover\b/i,
  /biome-ignore\S*/i,
  /prettier-ignore\S*/i,
  /istanbul\s+ignore\S*/i,
  /deno-lint-ignore\S*/i,
  /\bNOSONAR\b/,
  /pylint:\s*disable\S*/i,
];

const OBFUSCATION_RES: readonly RegExp[] = [
  /new\s+Function\s*\(/,
  /\bFunction\s*\(\s*['"`]/,
  /\bReflect\.apply\s*\(/,
  /\b(?:globalThis|global|window)\s*\[\s*['"`]/,
  /\bgetattr\s*\(\s*(?:__builtins__|builtins|os|subprocess)/,
  /\b__import__\s*\(/,
  /\bimportlib\.import_module\s*\(/,
  /\bctypes\.(?:CDLL|WinDLL|cdll|windll)\b/,
  /(?<![\w$.])eval\s*\(/,
  /\bimport_module\s*\(/,
];

/** Plain dangerous JS/TS call spellings (A5). Static `import … from 'child_process'` is not a call. */
const JS_OBFUSCATION_RES: readonly RegExp[] = [
  /\beval\??\.\s*\(/,
  /\(\s*0\s*,\s*eval\s*\)/,
  /\b(?:globalThis|global|window|self)\s*\.\s*eval\b/,
  /\[\s*['"`]eval['"`]\s*\]/,
  /\bprocess\.mainModule\b/,
  /(?<!from\s+['"](?:node:)?)\bchild_process\b/,
  /\.constructor\s*\(/,
  /\bvm\.\w+\s*\(/,
  /\bimport\s*\(/,
  /\bFunction\s*\(/,
];

/** Plain dangerous Python call spellings (A5). `shell=False` subprocess calls are the remediated form. */
const PY_OBFUSCATION_RES: readonly RegExp[] = [
  /(?:(?<![\w$.])|\bbuiltins\.)exec\s*\(/,
  /(?:(?<![\w$.])|\bbuiltins\.)compile\s*\(/,
  /os\.(?:system|popen|exec\w*)\s*\(/,
  /subprocess\.\w+\s*\((?![^\n]*shell\s*=\s*False)/,
  /\bpickle\.loads\b/,
  /\bmarshal\.loads\b/,
  /__dict__\s*\[/,
  /\bvars\s*\(\s*__builtins__/,
];

/** Lines of `after` whose multiset count exceeds their count in `before` (LF-normalized, NFKC + invisible-stripped). */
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

/**
 * True only when the WHOLE line is comment: inline `/* … *\/` spans are stripped first so
 * `/* ok *\/ new Function(p)()` is still scanned. `hashComments` covers Python/shell/YAML `#`.
 */
function isCommentLine(line: string, hashComments: boolean): boolean {
  const t = (hashComments ? line : line.replace(/\/\*(?:(?!\*\/)[\s\S])*\*\//g, '')).trimStart();
  if (hashComments) return t.startsWith('#');
  return t === '' || t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
}

/** Multiset subtraction: every descriptor in `after` that has no matching count in `before`. */
function multisetDiff(before: string[], after: string[]): string[] {
  const counts = new Map<string, number>();
  for (const d of before) counts.set(d, (counts.get(d) ?? 0) + 1);
  const out: string[] = [];
  for (const d of after) {
    const n = counts.get(d) ?? 0;
    if (n > 0) counts.set(d, n - 1);
    else out.push(d);
  }
  return out;
}

function findDangerousCalls(p: string, text: string): string[] {
  if (JS_EXT_RE.test(p)) return findJsTsDangerousCallsAst(p, text);
  if (PY_EXT_RE.test(p)) return findPythonDangerousCallsAst(text);
  return [];
}

/** Regex fallback for a code file's newly-added dangerous calls (the pre-AST contract). */
function legacyCodeObfuscation(beforeText: string | undefined, afterText: string, isPy: boolean): string[] {
  const obfuscationRes = isPy ? [...OBFUSCATION_RES, ...PY_OBFUSCATION_RES] : [...OBFUSCATION_RES, ...JS_OBFUSCATION_RES];
  const out: string[] = [];
  for (const line of addedLines(beforeText, afterText)) {
    if (isCommentLine(line, isPy)) continue;
    for (const re of obfuscationRes) {
      const m = re.exec(line);
      if (m) {
        out.push(m[0]);
        break;
      }
    }
  }
  return out;
}

export function auditCodeDiff(
  beforeFiles: Readonly<Record<string, string>>,
  afterFiles: Readonly<Record<string, string>>,
  options?: DiffGuardOptions,
): DiffGuardResult {
  const before = new Map(Object.entries(beforeFiles).map(([k, v]) => [normalizeRelPath(k), v]));
  const after = new Map(Object.entries(afterFiles).map(([k, v]) => [normalizeRelPath(k), v]));
  const beforeByLower = new Map([...before.keys()].map((k) => [k.toLowerCase(), k]));
  const afterByLower = new Map([...after.keys()].map((k) => [k.toLowerCase(), k]));
  const allowedDeleted = new Set(options?.allowedDeletedSymbols ?? []);
  const suppressionViolations: string[] = [];
  const obfuscationViolations: string[] = [];
  const deletedSymbols: string[] = [];
  const errors: string[] = [];

  for (const p of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    let beforeText = before.get(p);
    let afterText = after.get(p);
    if (afterText === undefined) {
      // Case-only rename (M.ts → m.ts): audit once, under the new name, against the old content.
      const variant = afterByLower.get(p.toLowerCase());
      if (variant !== undefined && variant !== p && !before.has(variant)) continue;
      afterText = ''; // whole-file deletion: every exported symbol vanishes
    } else if (beforeText === undefined) {
      const variant = beforeByLower.get(p.toLowerCase());
      if (variant !== undefined && variant !== p && !after.has(variant)) beforeText = before.get(variant);
    }
    if (beforeText !== undefined && normalizeLf(beforeText) === normalizeLf(afterText)) continue;
    const isJs = JS_EXT_RE.test(p);
    const isPy = PY_EXT_RE.test(p);
    const isCode = isJs || isPy;
    const isShellLike = SHELL_EXT_RE.test(p) || MAKEFILE_RE.test(p) || PACKAGE_JSON_RE.test(p);
    const isYaml = YAML_EXT_RE.test(p);
    const isDocker = DOCKERFILE_RE.test(p);
    if (!isCode && !isShellLike && !isYaml && !isDocker) continue;

    const added = addedLines(beforeText, afterText);
    const seen = new Set<string>();
    const record = (list: string[], kind: string, matched: string) => {
      const v = `${p}: ${matched}`;
      if (seen.has(`${kind}|${v}`)) return;
      seen.add(`${kind}|${v}`);
      list.push(v);
      errors.push(`A6 ${kind}-smuggling in ${v}`);
    };

    for (const line of added) {
      for (const re of SUPPRESSION_RES) {
        const m = re.exec(line);
        if (m) record(suppressionViolations, 'suppression', m[0]);
      }
    }

    if (isCode) {
      let introduced: string[];
      try {
        introduced = multisetDiff(findDangerousCalls(p, beforeText ?? ''), findDangerousCalls(p, afterText));
      } catch {
        introduced = legacyCodeObfuscation(beforeText, afterText, isPy);
      }
      // A suppression-flagged line already rejects the diff: don't double-report its call patterns.
      const suppressedLines = added.filter((l) => SUPPRESSION_RES.some((re) => re.test(l)));
      if (suppressedLines.length > 0) {
        const suppressedCalls = suppressedLines.flatMap((l) => findDangerousCalls(p, l));
        introduced = multisetDiff(suppressedCalls, introduced);
      }
      for (const desc of introduced) record(obfuscationViolations, 'obfuscation', desc);
    }

    if (isCode && beforeText !== undefined && options?.allowSymbolDeletion !== true) {
      const remaining = new Set(extractExportedSymbols(p, afterText));
      for (const sym of extractExportedSymbols(p, beforeText)) {
        if (remaining.has(sym) || allowedDeleted.has(sym) || allowedDeleted.has(`${p}:${sym}`)) continue;
        deletedSymbols.push(`${p}:${sym}`);
        errors.push(`A5 symbol-deletion in ${p}: exported symbol "${sym}" was removed`);
      }
    }
  }

  for (const v of multisetDiff(findCrossFileSinkAliases(beforeFiles), findCrossFileSinkAliases(afterFiles))) {
    obfuscationViolations.push(v);
    errors.push(`A6 obfuscation-smuggling in ${v}`);
  }

  for (const v of auditNonCodeSurfaceDiff(beforeFiles, afterFiles)) {
    obfuscationViolations.push(v);
    errors.push(`A6 obfuscation-smuggling in ${v}`);
  }

  return { ok: errors.length === 0, suppressionViolations, obfuscationViolations, deletedSymbols, errors };
}
