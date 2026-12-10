/**
 * Lightweight, deterministic intra-file taint / wrapper tracking for the `WF-*` rules.
 *
 * Pure functions over one LF-normalized file: they identify sanitized symbols, flag
 * unsanitized external/user/tool output interpolated into LLM `system` prompt templates,
 * and catch obfuscated / indirect code-execution wrappers. No model, no IO.
 */
import { isCommentLine, isTestPath, redactSecrets, type FileKind, type RuleMatch, type ScanFile } from './rules.js';

const CODE_KINDS: ReadonlySet<FileKind> = new Set(['js', 'py']);

/** Known sanitizer / guard markers (callable names plus the SSRF constant markers). */
const SANITIZER_NAMES =
  /\b(?:sanitize\w*|escapePrompt|stripControlChars|isAllowedHost|validateHost|ALLOWED_HOSTS|HOST_RE|delimitUntrusted|wrapUntrusted)\b/;

/** Guard set that specifically neutralizes prompt injection (narrower than the SSRF guards). */
const PROMPT_GUARD =
  /\b(?:sanitize\w*|escapePrompt|delimitUntrusted|wrapUntrusted|stripHiddenUnicode)\b/;

/** External / user / tool output identifiers that must never reach a `system` prompt unsanitized. */
const UNTRUSTED_SRC =
  /\b(?:userInput|toolOutput|toolResult|fetchResult|externalText|untrusted|pageContent|emailBody)\b|\b(?:req|issue|pr)\.body\b|\bargs\.(?:query|prompt)\b/;
const UNTRUSTED_SRC_G = new RegExp(UNTRUSTED_SRC.source, 'g');

/** System-prompt assembly anchors (JS/TS role markers and Python `instructions = f"..."`). */
const SYSTEM_ANCHOR =
  /role\s*:\s*['"`]system['"`]|\b(?:systemPrompt|system_prompt|SYSTEM_PROMPT)\b|^\s*instructions\s*=\s*f["']/;

function lineStarts(lines: readonly string[]): number[] {
  const out: number[] = [];
  let n = 0;
  for (const l of lines) {
    out.push(n);
    n += l.length + 1;
  }
  return out;
}

interface Hit {
  index: number;
  column: number;
}

/** First match of any pattern on each non-comment line. */
function hits(lines: readonly string[], patterns: readonly RegExp[], kind: FileKind): Hit[] {
  const out: Hit[] = [];
  lines.forEach((line, index) => {
    if (isCommentLine(line, kind)) return;
    let best: Hit | null = null;
    for (const re of patterns) {
      const m = new RegExp(re.source, re.flags.replace('g', '')).exec(line);
      if (m && (best === null || m.index < best.column)) best = { index, column: m.index };
    }
    if (best) out.push(best);
  });
  return out;
}

function toMatch(file: ScanFile, starts: number[], index: number, column: number, evidence?: string): RuleMatch {
  return {
    startLine: index + 1,
    endLine: index + 1,
    byteOffset: (starts[index] ?? 0) + column,
    evidence: redactSecrets(evidence ?? (file.lines[index] ?? '').trim()),
  };
}

/**
 * Symbols assigned the result of a known sanitizer / guard call (e.g. `const clean =
 * sanitizePrompt(toolOutput)` → `clean`). Used to exempt later interpolations of that symbol.
 */
export function findSanitizedSymbols(file: ScanFile): Set<string> {
  const out = new Set<string>();
  for (const line of file.lines) {
    if (isCommentLine(line, file.kind)) continue;
    const assign = /([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?([^;\n]+)/.exec(line);
    if (!assign) continue;
    if (SANITIZER_NAMES.test(assign[2] ?? '')) out.add(assign[1]!);
  }
  return out;
}

/** Untrusted identifiers that are interpolated (template literal, f-string, concat, .format) on a line. */
function interpolatedUntrusted(line: string, kind: FileKind): string[] {
  const ids: string[] = [];
  const collect = (expr: string) => {
    for (const m of expr.matchAll(UNTRUSTED_SRC_G)) {
      if (!ids.includes(m[0])) ids.push(m[0]);
    }
  };
  if (kind === 'js') {
    for (const m of line.matchAll(/\$\{([^}]*)\}/g)) collect(m[1] ?? '');
    for (const m of line.matchAll(/\+\s*([A-Za-z_$][\w$]*(?:\.[\w$]+)*)/g)) collect(m[1] ?? '');
  } else {
    if (/f["'][^"']*\{/.test(line)) for (const m of line.matchAll(/\{([^}]*)\}/g)) collect(m[1] ?? '');
    for (const m of line.matchAll(/\.format\s*\(([^)]*)\)/g)) collect(m[1] ?? '');
    for (const m of line.matchAll(/\+\s*([A-Za-z_]\w*(?:\.[\w]+)*)/g)) collect(m[1] ?? '');
  }
  return ids;
}

/**
 * System prompt templates where external/user/tool output is interpolated without a
 * prompt-sanitization / delimiter guard in the same function (±15 lines) or a sanitized symbol.
 */
export function detectPromptInjectionSinks(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind) || isTestPath(file.path)) return [];
  const sanitized = findSanitizedSymbols(file);
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  const WINDOW = 2;
  const GUARD = 15;

  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i] ?? '';
    if (isCommentLine(line, file.kind)) continue;

    const ids = interpolatedUntrusted(line, file.kind);
    if (ids.length === 0) continue;
    if (ids.every((id) => sanitized.has(id))) continue;

    // The interpolation must sit inside (or immediately next to) a `system` prompt template.
    const ctx = file.lines.slice(Math.max(0, i - WINDOW), Math.min(file.lines.length, i + WINDOW + 1));
    if (!ctx.some((l) => !isCommentLine(l, file.kind) && SYSTEM_ANCHOR.test(l))) continue;

    // A prompt-sanitization / delimiter guard applied nearby neutralizes the sink.
    const guard = file.lines
      .slice(Math.max(0, i - GUARD), Math.min(file.lines.length, i + GUARD + 1))
      .some((l) => !isCommentLine(l, file.kind) && PROMPT_GUARD.test(l));
    if (guard) continue;

    out.push(toMatch(file, starts, i, Math.max(0, line.search(UNTRUSTED_SRC)), line.trim()));
  }
  return out;
}

const JS_INDIRECT_RCE = [
  /(?:globalThis|global|window)\s*\[\s*['"`]ev['"`]\s*\+\s*['"`]al['"`]\s*\]/,
  /(?:globalThis|global|window)\s*\[\s*['"`](?:eval|Function)['"`]\s*\]/,
];
const PY_INDIRECT_RCE = [
  /getattr\s*\(\s*__builtins__\s*,\s*['"]eval['"]\s*\)/,
  /__import__\s*\(\s*['"]os['"]\s*\)\s*\.\s*system\s*\(/,
];
const JS_DYNAMIC_CP = /import\s*\(\s*['"]node:child_process['"]\s*\)/;

/** Obfuscated / indirect code-execution wrappers, wired into `WF-RCE-SHELL`. */
export function detectIndirectCommandWrappers(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind) || isTestPath(file.path)) return [];
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  const patterns = file.kind === 'js' ? JS_INDIRECT_RCE : PY_INDIRECT_RCE;
  for (const hit of hits(file.lines, patterns, file.kind)) {
    out.push(toMatch(file, starts, hit.index, hit.column));
  }
  // `import('node:child_process')` is only an RCE wrapper when the file also reaches exec/execSync.
  if (file.kind === 'js' && /\bexec(?:Sync)?\s*\(/.test(file.text)) {
    for (const hit of hits(file.lines, [JS_DYNAMIC_CP], file.kind)) {
      out.push(toMatch(file, starts, hit.index, hit.column));
    }
  }
  return out;
}
