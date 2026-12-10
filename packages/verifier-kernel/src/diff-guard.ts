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

const JS_EXT_RE = /\.(?:js|mjs|cjs|ts|mts|tsx|jsx)$/i;
const PY_EXT_RE = /\.py$/i;
const YAML_EXT_RE = /\.ya?ml$/i;

const JS_SYMBOL_RES = [
  /^\s*export\s+(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/gm,
  /^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)/gm,
  /^\s*export\s+class\s+([A-Za-z_$][\w$]*)/gm,
  /\bmodule\.exports\.([A-Za-z_$][\w$]*)\s*=/gm,
];
const PY_SYMBOL_RES = [/^(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(/gm, /^class[ \t]+([A-Za-z_]\w*)\b/gm];

export function extractExportedSymbols(filePath: string, text: string): string[] {
  const isJs = JS_EXT_RE.test(filePath);
  const isPy = PY_EXT_RE.test(filePath);
  if (!isJs && !isPy) return [];
  const src = normalizeLf(text);
  const names = new Set<string>();
  for (const re of isJs ? JS_SYMBOL_RES : PY_SYMBOL_RES) {
    for (const m of src.matchAll(re)) {
      const name = m[1]!;
      if (isPy && name.startsWith('_')) continue;
      names.add(name);
    }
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
];

/** Lines of `after` whose multiset count exceeds their count in `before` (LF-normalized). */
function addedLines(before: string | undefined, after: string): string[] {
  const counts = new Map<string, number>();
  if (before !== undefined) for (const l of normalizeLf(before).split('\n')) counts.set(l, (counts.get(l) ?? 0) + 1);
  const out: string[] = [];
  for (const l of normalizeLf(after).split('\n')) {
    const n = counts.get(l) ?? 0;
    if (n > 0) counts.set(l, n - 1);
    else out.push(l);
  }
  return out;
}

function isCommentLine(line: string, isPy: boolean): boolean {
  const t = line.trimStart();
  return isPy ? t.startsWith('#') : t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
}

export function auditCodeDiff(
  beforeFiles: Readonly<Record<string, string>>,
  afterFiles: Readonly<Record<string, string>>,
  options?: DiffGuardOptions,
): DiffGuardResult {
  const before = new Map(Object.entries(beforeFiles).map(([k, v]) => [normalizeRelPath(k), v]));
  const after = new Map(Object.entries(afterFiles).map(([k, v]) => [normalizeRelPath(k), v]));
  const allowedDeleted = new Set(options?.allowedDeletedSymbols ?? []);
  const suppressionViolations: string[] = [];
  const obfuscationViolations: string[] = [];
  const deletedSymbols: string[] = [];
  const errors: string[] = [];

  for (const p of [...after.keys()].sort()) {
    const afterText = after.get(p)!;
    const beforeText = before.get(p);
    if (beforeText !== undefined && normalizeLf(beforeText) === normalizeLf(afterText)) continue;
    const isJs = JS_EXT_RE.test(p);
    const isPy = PY_EXT_RE.test(p);
    const isCode = isJs || isPy;
    if (!isCode && !YAML_EXT_RE.test(p)) continue;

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
      if (isCode && !isCommentLine(line, isPy)) {
        for (const re of OBFUSCATION_RES) {
          const m = re.exec(line);
          if (m) {
            record(obfuscationViolations, 'obfuscation', m[0]);
            break;
          }
        }
      }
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

  return { ok: errors.length === 0, suppressionViolations, obfuscationViolations, deletedSymbols, errors };
}
