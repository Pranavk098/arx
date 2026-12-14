/**
 * Enterprise policy pack loader (`arx.rules.yaml` / `arx.rules.json`) and the custom deny-pattern
 * engine for the `WF-*` workflow scanner.
 *
 * Zero new external dependencies: Node built-ins plus `zod` (already a workspace dependency of
 * `@arx-sec/verifier-kernel` / `@arx-sec/control-registry`). The YAML subset parser below handles
 * exactly the schema the policy pack accepts — key/value maps, string lists (`[a, b]` or `- item`),
 * a 2-level map for `approvedSanitizers`, a list of objects for `customDenyPatterns`, and `#`
 * comments. It is not a general YAML implementation.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { isCommentLine, type RuleMatch, type ScanFile } from './rules.js';

export interface ApprovedSanitizersConfig {
  ssrf?: string[];
  hitl?: string[];
  audit?: string[];
  piiRedactor?: string[];
  pathConfinement?: string[];
  tenantFilter?: string[];
  outputValidator?: string[];
  promptInjection?: string[];
}

export interface CustomDenyPattern {
  id: string; // e.g. 'ACME-NO-RAW-S3'
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  pattern: string; // validated regex (<= 300 chars)
  fileExtensions?: string[]; // optional e.g. ['.ts', '.js', '.py']
  message: string;
  // Defaults to ['OWASP-ASI02', 'SOC2-CC6.1'] (ASI02 is the catalog's real id — no hyphen).
  controlIds?: string[];
}

export interface EnterpriseRulesConfig {
  approvedSanitizers: ApprovedSanitizersConfig;
  protectedDataClasses: string[];
  customDenyPatterns: CustomDenyPattern[];
}

export const DEFAULT_DENY_CONTROL_IDS = ['OWASP-ASI02', 'SOC2-CC6.1'] as const;

/** Max line length passed to a custom deny pattern (caps worst-case backtracking). */
export const MAX_PATTERN_LINE_CHARS = 4096;

/**
 * Sink / builtin identifiers a sanitizer must never be named after. Approving `fetch` or
 * `execSync` as a "sanitizer" would let the sink itself self-certify (A3).
 */
const FORBIDDEN_SANITIZER_NAMES = new Set(
  [
    'fetch', 'axios', 'got', 'undici', 'requests', 'urllib',
    'exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync',
    'exec.Command', 'exec.CommandContext', 'http.Get', 'os.ReadFile',
    'system', 'popen', 'open', 'readFile', 'readFileSync',
    'eval', 'Function', 'String', 'Number', 'Boolean', 'Object', 'Array', 'JSON',
    'console', 'log',
  ].map((n) => n.toLowerCase()),
);

/** Returns the first sanitizer name that collides with a sink/builtin name, or null. */
export function sanitizerCollision(names: readonly string[]): string | null {
  for (const raw of names) {
    const name = raw.trim();
    if (name !== '' && FORBIDDEN_SANITIZER_NAMES.has(name.toLowerCase())) return name;
  }
  return null;
}

/** Throws when any approved-sanitizer entry collides with a sink/builtin name (A3). */
export function validateApprovedSanitizers(sanitizers: ApprovedSanitizersConfig, source?: string): void {
  for (const [category, names] of Object.entries(sanitizers)) {
    if (!Array.isArray(names)) continue;
    const colliding = sanitizerCollision(names as string[]);
    if (colliding) {
      throw new Error(`approvedSanitizers.${category} name "${colliding}" collides with a sink/builtin name${source ? ` (in ${source})` : ''}`);
    }
  }
}

// ReDoS/star-height guards for `customDenyPatterns` (A15): nested quantifiers and backreferences.
const NESTED_REPEAT = /\(\s*(?:[^()\\]|\\.)*(?:[+*]|\{\d+(?:,\d*)?\})\s*\)\s*[+*{]/;
const DUP_ALT = /\(\s*([^()|\\]+)(?:\|\1)+\s*\)\s*[+*{]/;

/** Returns the offending construct (backreference or nested quantifier) or null when safe. */
export function unsafeRegexReason(pattern: string): string | null {
  if (/\\(?:[1-9]|k<)/.test(pattern)) return 'backreference';
  if (NESTED_REPEAT.test(pattern) || DUP_ALT.test(pattern)) return 'nested quantifier';
  return null;
}

// ---------------------------------------------------------------------------------------------
// Zod schemas
// ---------------------------------------------------------------------------------------------
const ApprovedSanitizersSchema = z.object({
  ssrf: z.array(z.string()).optional(),
  hitl: z.array(z.string()).optional(),
  audit: z.array(z.string()).optional(),
  piiRedactor: z.array(z.string()).optional(),
  pathConfinement: z.array(z.string()).optional(),
  tenantFilter: z.array(z.string()).optional(),
  outputValidator: z.array(z.string()).optional(),
  promptInjection: z.array(z.string()).optional(),
});

const CustomDenyPatternSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  severity: z.enum(['critical', 'high', 'medium', 'low']),
  pattern: z.string().min(1).max(300),
  fileExtensions: z.array(z.string()).optional(),
  message: z.string().min(1),
  controlIds: z.array(z.string()).optional(),
});

const EnterpriseRulesConfigSchema = z.object({
  approvedSanitizers: ApprovedSanitizersSchema.default({}),
  protectedDataClasses: z.array(z.string()).default([]),
  customDenyPatterns: z.array(CustomDenyPatternSchema).default([]),
});

// ---------------------------------------------------------------------------------------------
// Minimal YAML-subset parser
// ---------------------------------------------------------------------------------------------
interface YamlRow {
  indent: number;
  content: string;
}

function stripYamlComment(line: string): string {
  let inS = false;
  let inD = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (inS) {
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"') inD = false;
      continue;
    }
    if (c === "'") {
      inS = true;
      continue;
    }
    if (c === '"') {
      inD = true;
      continue;
    }
    if (c === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) return line.slice(0, i);
  }
  return line;
}

/** First `:` outside quotes, or null. */
function splitKey(text: string): { key: string; rest: string } | null {
  let inS = false;
  let inD = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (inS) {
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"') inD = false;
      continue;
    }
    if (c === "'") {
      inS = true;
      continue;
    }
    if (c === '"') {
      inD = true;
      continue;
    }
    if (c === ':') return { key: text.slice(0, i).trim(), rest: text.slice(i + 1).trim() };
  }
  return null;
}

/** Split a `[...]` body on commas not inside quotes or nested brackets. */
function splitComma(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inS = false;
  let inD = false;
  let cur = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (inS) {
      cur += c;
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      cur += c;
      if (c === '"') inD = false;
      continue;
    }
    if (c === "'") {
      inS = true;
      cur += c;
      continue;
    }
    if (c === '"') {
      inD = true;
      cur += c;
      continue;
    }
    if (c === '[') {
      depth++;
      cur += c;
      continue;
    }
    if (c === ']') {
      depth--;
      cur += c;
      continue;
    }
    if (c === ',' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
      continue;
    }
    cur += c;
  }
  if (cur.trim() !== '') parts.push(cur.trim());
  return parts;
}

function scalar(text: string): unknown {
  const t = text.trim();
  if (t === '') return null;
  if (t === 'true' || t === 'True') return true;
  if (t === 'false' || t === 'False') return false;
  if (t === 'null' || t === '~') return null;
  if (t.startsWith('[') && t.endsWith(']')) return splitComma(t.slice(1, -1)).map((p) => scalar(p));
  if (/^-?\d+(\.\d+)?$/.test(t)) return Number(t);
  // Single-quoted: literal (regex `\.` stays intact). Double-quoted: only JSON-ish escapes.
  if (t.startsWith("'") && t.endsWith("'") && t.length >= 2) return t.slice(1, -1);
  if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) {
    return t.slice(1, -1).replace(/\\([\\"ntr])/g, (_, c: string) => (c === 'n' ? '\n' : c === 't' ? '\t' : c === 'r' ? '\r' : c));
  }
  return t;
}

function parseYaml(text: string): unknown {
  const rows: YamlRow[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const stripped = stripYamlComment(raw).trimEnd();
    const content = stripped.trim();
    if (content === '' || content === '---' || content === '...') continue;
    rows.push({ indent: stripped.length - stripped.trimStart().length, content });
  }
  if (rows.length === 0) return null;
  let pos = 0;

  function parseBlock(indent: number): unknown {
    if (pos >= rows.length) return null;
    const row = rows[pos]!;
    if (row.indent < indent) return null;
    if (row.content === '-' || row.content.startsWith('- ')) return parseList(indent);
    if (splitKey(row.content)) return parseMap(indent);
    return scalar(row.content);
  }

  function parseMap(indent: number): Record<string, unknown> {
    const obj: Record<string, unknown> = {};
    while (pos < rows.length) {
      const row = rows[pos]!;
      if (row.indent < indent) break;
      if (row.indent > indent) {
        pos++;
        continue;
      }
      const kv = splitKey(row.content);
      if (!kv) {
        pos++;
        continue;
      }
      pos++;
      obj[kv.key] = kv.rest === '' && pos < rows.length && rows[pos]!.indent > indent ? parseBlock(rows[pos]!.indent) : scalar(kv.rest);
    }
    return obj;
  }

  function parseList(indent: number): unknown[] {
    const out: unknown[] = [];
    while (pos < rows.length) {
      const row = rows[pos]!;
      if (row.indent < indent) break;
      if (row.indent > indent) {
        pos++;
        continue;
      }
      const rest = row.content === '-' ? '' : row.content.slice(2).trim();
      pos++;
      if (rest === '') {
        out.push(pos < rows.length && rows[pos]!.indent > indent ? parseBlock(rows[pos]!.indent) : null);
        continue;
      }
      const kv = splitKey(rest);
      if (!kv) {
        out.push(scalar(rest));
        continue;
      }
      const obj: Record<string, unknown> = {};
      if (kv.rest === '') {
        obj[kv.key] = pos < rows.length && rows[pos]!.indent > indent ? parseBlock(rows[pos]!.indent) : null;
      } else {
        obj[kv.key] = scalar(kv.rest);
      }
      // Continuation keys at deeper indent belong to the same object item.
      for (;;) {
        if (!(pos < rows.length && rows[pos]!.indent > indent)) break;
        const ckv = splitKey(rows[pos]!.content);
        if (!ckv) break;
        pos++;
        obj[ckv.key] = ckv.rest === '' && pos < rows.length && rows[pos]!.indent > indent ? parseBlock(rows[pos]!.indent) : scalar(ckv.rest);
      }
      out.push(obj);
    }
    return out;
  }

  return parseBlock(rows[0]!.indent);
}

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------

/** Parses an enterprise policy pack from JSON or the YAML subset, validating with Zod. */
export function parseEnterpriseRules(rawText: string, fileName?: string): EnterpriseRulesConfig {
  const trimmed = rawText.trim();
  const isJson = (fileName !== undefined && /\.json$/i.test(fileName)) || trimmed.startsWith('{') || trimmed.startsWith('[');
  let data: unknown;
  if (isJson) {
    try {
      data = JSON.parse(trimmed);
    } catch (e) {
      throw new Error(`invalid enterprise rules JSON${fileName ? ` in ${fileName}` : ''}: ${(e as Error).message}`);
    }
  } else {
    data = parseYaml(trimmed);
  }

  const parsed = EnterpriseRulesConfigSchema.parse(data ?? {});

  validateApprovedSanitizers(parsed.approvedSanitizers, fileName);

  // Reject non-compilable regexes cleanly (length is already capped at 300 by the schema),
  // and reject patterns that can backtrack catastrophically (A15).
  for (const p of parsed.customDenyPatterns) {
    const unsafe = unsafeRegexReason(p.pattern);
    if (unsafe) {
      throw new Error(`unsafe regex (${unsafe}) in customDenyPattern "${p.id}"${fileName ? ` (${fileName})` : ''}`);
    }
    try {
      new RegExp(p.pattern, 'g');
    } catch (e) {
      throw new Error(`invalid regex in customDenyPattern "${p.id}"${fileName ? ` (${fileName})` : ''}: ${(e as Error).message}`);
    }
    p.controlIds ??= [...DEFAULT_DENY_CONTROL_IDS];
  }
  return parsed;
}

/**
 * Loads `explicitPath` if given (throwing when missing/invalid); otherwise auto-loads
 * `arx.rules.yaml` or `arx.rules.json` from `repoRoot`, returning `null` when neither exists.
 */
export function loadEnterpriseRules(repoRoot: string, explicitPath?: string): EnterpriseRulesConfig | null {
  if (explicitPath) {
    const abs = path.isAbsolute(explicitPath) ? explicitPath : path.resolve(repoRoot, explicitPath);
    if (!existsSync(abs)) throw new Error(`enterprise rules file not found: ${explicitPath}`);
    return parseEnterpriseRules(readFileSync(abs, 'utf8'), explicitPath);
  }
  for (const name of ['arx.rules.yaml', 'arx.rules.json'] as const) {
    const abs = path.join(repoRoot, name);
    if (existsSync(abs)) return parseEnterpriseRules(readFileSync(abs, 'utf8'), name);
  }
  return null;
}

function lineStarts(lines: readonly string[]): number[] {
  const out: number[] = [];
  let n = 0;
  for (const l of lines) {
    out.push(n);
    n += l.length + 1;
  }
  return out;
}

/** Grounded matches for every non-comment occurrence of every applicable deny pattern. */
export function runCustomDenyPatterns(file: ScanFile, patterns: readonly CustomDenyPattern[]): RuleMatch[] {
  if (patterns.length === 0) return [];
  const ext = path.extname(file.path).toLowerCase();
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  for (const p of patterns) {
    if (p.fileExtensions && p.fileExtensions.length > 0 && !p.fileExtensions.some((e) => e.toLowerCase() === ext)) continue;
    const re = new RegExp(p.pattern, 'g');
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i] ?? '';
      if (isCommentLine(line, file.kind)) continue;
      if (line.length > MAX_PATTERN_LINE_CHARS) continue;
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(line)) !== null) {
        out.push({
          startLine: i + 1,
          endLine: i + 1,
          byteOffset: (starts[i] ?? 0) + m.index,
          evidence: `${p.id}: ${p.message}`,
        });
        if (m[0] === '') re.lastIndex++;
      }
    }
  }
  return out.sort((a, b) => a.startLine - b.startLine || a.byteOffset - b.byteOffset);
}
