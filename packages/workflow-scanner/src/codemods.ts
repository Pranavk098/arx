/**
 * Deterministic Tier-0 workflow codemods: mechanical, zero-LLM repairs for the subset of `WF-*`
 * findings that have an unambiguous safe rewrite. Every edit is line-local, fails safe (skips the
 * finding rather than risking syntax corruption), and is shaped to clear the exact detector
 * patterns in `rules.ts` on re-scan. No new URLs, suppression comments, or shell/eval primitives
 * are ever introduced; protected paths are never touched.
 */
import { normalizeLf, type FindingProof } from '@arx-sec/verifier-kernel';
import { WF_RULE_IDS, type FileKind, type WfRuleId } from './rules.js';
import { fileKindOf } from './scanner.js';

export interface Tier0CodemodFix {
  ruleId: WfRuleId;
  filePath: string;
  /** 1-based line in the BEFORE file. */
  startLine: number;
  description: string;
}

export interface Tier0CodemodOptions {
  /** Verified SHA pins for WF-MUTABLE-SUPPLY-CHAIN, keyed by exact `uses:` ref (e.g. "actions/checkout@main"). Values are a bare 40-hex SHA or a full `owner/repo@<40-hex>` ref. Never invents SHAs. */
  actionPinMap?: Readonly<Record<string, string>>;
  /** Paths that must never be edited (e.g. A4-protected paths). */
  isProtectedPath?: (relPath: string) => boolean;
}

export interface Tier0CodemodResult {
  /** Full after-map keyed by the same POSIX-normalized paths as beforeFiles, LF-normalized. */
  afterFiles: Record<string, string>;
  changedFiles: string[];
  appliedFixes: Tier0CodemodFix[];
  /** Rule IDs that still require LLM/human remediation (no deterministic fix applied). */
  unhandledRuleIds: WfRuleId[];
}

/** Minimal finding shape accepted alongside WorkflowFinding and FindingProof. */
export interface Tier0FindingRef {
  ruleId: string;
  path: string;
  startLine: number;
}

const WF_IDS: ReadonlySet<string> = new Set(Object.values(WF_RULE_IDS));

// Mirrors SECRET_PATTERNS / PLACEHOLDER in rules.ts (not exported there); keep in sync.
const SECRET_PATTERNS: readonly RegExp[] = [
  /(?<![\w-])sk-[A-Za-z0-9_-]{16,}/,
  /\bghp_[A-Za-z0-9]{20,}/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
  /\bapi[_-]?key['"]?\s*[:=]\s*['"][^'"\s]{12,}['"]/i,
];
const PLACEHOLDER = /^(?:your|<|xxx|changeme|example|placeholder|dummy|redacted)|\$\{/i;

const LOOP_BODY_SPAN = 10; // matches rules.ts
const MAX_CALL_SPAN = 30; // max lines searched for a call's closing paren

function toRef(f: FindingProof | Tier0FindingRef): Tier0FindingRef | null {
  if ('artifact' in f) return { ruleId: f.ruleId, path: f.artifact.path, startLine: f.artifact.startLine };
  if (typeof f.path === 'string' && typeof f.startLine === 'number') return f;
  return null;
}

// ---------------------------------------------------------------------------------------------
// String-literal scanning (shared by the secret codemod and the call walker)
// ---------------------------------------------------------------------------------------------
interface StringLit {
  start: number;
  end: number;
}

/** Single-line string literals on `line`; null if any literal is unclosed/multi-line (unsafe). */
function stringLiterals(line: string, kind: FileKind): StringLit[] | null {
  const out: StringLit[] = [];
  let i = 0;
  while (i < line.length) {
    const c = line[i]!;
    if (kind === 'js' && c === '/' && line[i + 1] === '/') break; // line comment: leave untouched
    if (kind === 'js' && c === '/' && line[i + 1] === '*') return null; // block comment may span lines
    if ((kind === 'py' || kind === 'yaml') && c === '#') break;
    if (c === "'" || c === '"' || (kind === 'js' && c === '`')) {
      const triple = kind === 'py' && line.startsWith(c.repeat(3), i);
      const q = triple ? c.repeat(3) : c;
      let start = i;
      if (kind === 'py' && !triple) {
        // String prefixes (f/r/b/u/rb/fr/...) are part of the literal and must be replaced too.
        let p = i;
        while (p > 0 && /[rRbBuUfF]/.test(line[p - 1]!)) p--;
        if (p === 0 || !/\w/.test(line[p - 1]!)) start = p;
      }
      let j = i + q.length;
      let closed = false;
      while (j < line.length) {
        if (line[j] === '\\') { j += 2; continue; }
        if (line.startsWith(q, j)) { j += q.length; closed = true; break; }
        j++;
      }
      if (!closed) return null; // multi-line literal cannot be rewritten line-locally
      out.push({ start, end: j });
      i = j;
      continue;
    }
    i++;
  }
  return out;
}

/** True if a rules.ts secret pattern matches a run overlapping this literal (placeholders exempt). */
function isSecretLiteral(line: string, lit: StringLit): boolean {
  for (let p = 0; p < SECRET_PATTERNS.length; p++) {
    const re = SECRET_PATTERNS[p]!;
    for (const m of line.matchAll(new RegExp(re.source, `${re.flags}g`))) {
      const start = m.index ?? 0;
      if (start + m[0].length <= lit.start || start >= lit.end) continue;
      if (p === SECRET_PATTERNS.length - 1) {
        const quoted = /['"]([^'"]+)['"]$/.exec(m[0]);
        if (quoted && PLACEHOLDER.test(quoted[1]!)) continue;
      }
      return true;
    }
  }
  return false;
}

/** Deterministic UPPER_SNAKE env name from the LHS variable/property preceding the literal. */
function deriveEnvName(prefix: string, lineNumber: number): string {
  const decl =
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)[^=]*=\s*$/.exec(prefix) ??
    /^\s*([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*$/.exec(prefix);
  const subscript = /([A-Za-z_$][\w$]*)\s*\[\s*['"]([^'"]+)['"]\s*\]\s*=\s*$/.exec(prefix);
  const key = decl?.[1] ?? (subscript ? `${subscript[1]}_${subscript[2]}` : /([A-Za-z_$][\w$]*)\s*[:=]\s*$/.exec(prefix)?.[1]);
  const name = (key ?? '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  if (!name || SECRET_PATTERNS.some((re) => re.test(name))) return `ARX_SECRET_${lineNumber}`;
  return name;
}

/** Replaces every secret string literal on the line with an env read; null if nothing safe to do. */
function fixSecretsOnLine(line: string, kind: FileKind, lineNumber: number): { line: string; osIntroduced: boolean } | null {
  let current = line;
  let osIntroduced = false;
  let changed = false;
  for (let pass = 0; pass < 8; pass++) {
    const lits = stringLiterals(current, kind);
    if (!lits) break;
    const target = lits.find((lit) => isSecretLiteral(current, lit));
    if (!target) break;
    const envName = deriveEnvName(current.slice(0, target.start), lineNumber);
    const replacement = kind === 'py' ? `os.environ.get("${envName}", "")` : `process.env.${envName} ?? ''`;
    current = current.slice(0, target.start) + replacement + current.slice(target.end);
    if (kind === 'py') osIntroduced = true;
    changed = true;
  }
  return changed ? { line: current, osIntroduced } : null;
}

/** Insertion point for `import os`: after shebang, leading comments, module docstring, __future__. */
function osImportInsertIndex(lines: readonly string[]): number {
  let i = 0;
  if (lines[0]?.startsWith('#!')) i = 1;
  while (i < lines.length) {
    const t = lines[i]!.trim();
    if (t !== '' && !t.startsWith('#')) break;
    i++;
  }
  const doc = /^\s*[rRbBuUfF]{0,2}("""|''')/.exec(lines[i] ?? '');
  if (doc) {
    const q = doc[1]!;
    const rest = lines[i]!.slice(doc[0].length);
    if (rest.includes(q)) i++;
    else {
      i++;
      while (i < lines.length && !lines[i]!.includes(q)) i++;
      if (i < lines.length) i++;
    }
  }
  while (i < lines.length && /^\s*from\s+__future__\s+import\b/.test(lines[i]!)) {
    while (i < lines.length && lines[i]!.trimEnd().endsWith('\\')) i++;
    i++;
  }
  return i;
}

// ---------------------------------------------------------------------------------------------
// WF-UNSAFE-MCP-TRANSPORT
// ---------------------------------------------------------------------------------------------
function fixTransportLine(line: string): { line: string; description: string } | null {
  let out = line;
  const notes: string[] = [];
  const bind = out.replace(/(['"])0\.0\.0\.0\1/g, '$1127.0.0.1$1').replace(/(?<![\w.])0\.0\.0\.0(?![\w.])/g, '127.0.0.1');
  if (bind !== out) { notes.push('wildcard bind 0.0.0.0 -> 127.0.0.1'); out = bind; }
  const https = out.replace(/http:\/\/([^\s'"`/?#]+)([^\s'"`]*)/g, (m, host: string, rest: string) => {
    const lower = host.toLowerCase();
    const bareHost = lower.startsWith('[') ? lower.slice(0, lower.indexOf(']') + 1) : lower.split(':')[0]!;
    if (bareHost === 'localhost' || bareHost === '127.0.0.1' || bareHost === '[::1]') return m;
    return `https://${host}${rest}`;
  });
  if (https !== out) { notes.push('plaintext http:// -> https://'); out = https; }
  // rules.ts also flags `transport: sse|streamable-http`; stdio is the local-only MCP transport.
  const stdio = out.replace(/(\btransport['"]?\s*[:=]\s*)(['"])(?:sse|streamable-http)\2/g, '$1$2stdio$2');
  if (stdio !== out) { notes.push('network MCP transport -> stdio'); out = stdio; }
  return out === line ? null : { line: out, description: notes.join('; ') };
}

// ---------------------------------------------------------------------------------------------
// WF-UNBOUNDED-AGENT-LOOP
// ---------------------------------------------------------------------------------------------
interface ClosePos { line: number; col: number; }

/**
 * Finds the closing paren of the call opened at (startLine, openCol), tracking nesting and
 * skipping strings/comments. Returns null (fail-safe) on anything it cannot track exactly:
 * block comments, JS regex/division slashes, unclosed strings, spans beyond MAX_CALL_SPAN.
 */
function findCallClose(lines: readonly string[], startLine: number, openCol: number, kind: FileKind): { close: ClosePos; commas: ClosePos[] } | null {
  const commas: ClosePos[] = [];
  let depth = 1;
  let i = startLine;
  let j = openCol + 1;
  const maxLine = Math.min(lines.length, startLine + MAX_CALL_SPAN);
  while (i < maxLine) {
    const line = lines[i]!;
    while (j < line.length) {
      const c = line[j]!;
      if (kind === 'py' && c === '#') break; // comment runs to end of line
      if (kind === 'js' && c === '/') return null; // comment, regex or division: cannot track safely
      if (c === "'" || c === '"' || (kind === 'js' && c === '`')) {
        const triple = kind === 'py' && line.startsWith(c.repeat(3), j);
        const q = triple ? c.repeat(3) : c;
        j += q.length;
        let closed = false;
        while (j < line.length) {
          if (line[j] === '\\') { j += 2; continue; }
          if (line.startsWith(q, j)) { j += q.length; closed = true; break; }
          j++;
        }
        if (!closed) {
          if (kind !== 'js' || q !== '`') return null;
          // Multi-line template literal: resume after its closing backtick.
          i++;
          let found = false;
          while (i < maxLine) {
            const l = lines[i]!;
            let k = 0;
            while (k < l.length) {
              if (l[k] === '\\') { k += 2; continue; }
              if (l[k] === '`') { j = k + 1; found = true; break; }
              k++;
            }
            if (found) break;
            i++;
          }
          if (!found) return null;
          continue;
        }
        continue;
      }
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') {
        depth--;
        if (depth === 0) return { close: { line: i, col: j }, commas };
      } else if (c === ',' && depth === 1) commas.push({ line: i, col: j });
      j++;
    }
    i++;
    j = 0;
  }
  return null;
}

/** Inserts a Python keyword cap before the call's closing paren (positional-arg safe). */
function insertPyCap(lines: string[], close: ClosePos, cap: string): boolean {
  const line = lines[close.line]!;
  const before = line.slice(0, close.col);
  const rest = line.slice(close.col);
  if (before.trim() === '') {
    // Closing paren alone on its line (multi-line call): add an argument line above it,
    // indented like the existing arguments (not like the closing paren).
    let p = close.line - 1;
    while (p >= 0 && lines[p]!.trim() === '') p--;
    if (p < 0) return false;
    const prev = lines[p]!.trimEnd();
    const prevIndent = /^\s*/.exec(lines[p]!)![0];
    const indent = prev.endsWith('(') ? `${prevIndent}    ` : prevIndent;
    if (prev.endsWith(',') || prev.endsWith('(')) {
      // Embedded LF keeps every other line index stable for the remaining findings.
      lines[close.line] = `${indent}${cap},\n${rest}`;
    } else if (!prev.includes('#')) {
      lines[p] = `${prev},`;
      lines[close.line] = `${indent}${cap}\n${rest}`;
    } else {
      return false;
    }
    return true;
  }
  const prevChar = before.trimEnd().slice(-1);
  const sep = prevChar === ',' ? ' ' : prevChar === '(' ? '' : ', ';
  lines[close.line] = before + sep + cap + rest;
  return true;
}

/** Inserts `cap` into the first object-literal argument of a JS call on this line. */
function insertJsObjectCap(line: string, callRe: RegExp, cap: string): string | null {
  const m = callRe.exec(line);
  if (!m) return null;
  const open = m.index + m[0].length;
  let k = open;
  while (k < line.length && /\s/.test(line[k]!)) k++;
  if (line[k] === '{') {
    let b = k + 1;
    while (b < line.length && /\s/.test(line[b]!)) b++;
    const insert = line[b] === '}' ? ` ${cap} ` : `${b === k + 1 ? ' ' : ''}${cap}, `;
    return line.slice(0, b) + insert + line.slice(b);
  }
  if (line[k] === ')') return line.slice(0, open) + `{ ${cap} }` + line.slice(k);
  return null;
}

/** Caps a single-line JS `.invoke(input[, { ... }])` call with recursionLimit: 25. */
function capJsInvoke(line: string): string | null {
  const m = /\.invoke\s*\(/.exec(line);
  if (!m) return null;
  const open = m.index + m[0].length - 1;
  const walk = findCallClose([line], 0, open, 'js');
  if (!walk || walk.close.line !== 0) return null;
  const args = line.slice(open + 1, walk.close.col);
  if (args.trim() === '' || /\brecursionLimit\b/.test(args)) return null;
  if (walk.commas.length === 0) {
    return line.slice(0, walk.close.col) + ', { recursionLimit: 25 }' + line.slice(walk.close.col);
  }
  if (walk.commas.length !== 1) return null;
  let k = walk.commas[0]!.col + 1;
  while (k < line.length && /\s/.test(line[k]!)) k++;
  if (line[k] !== '{') return null; // second arg is not an inline config object: cannot merge safely
  let b = k + 1;
  while (b < line.length && /\s/.test(line[b]!)) b++;
  const insert = line[b] === '}' ? ' recursionLimit: 25 ' : `${b === k + 1 ? ' ' : ''}recursionLimit: 25, `;
  return line.slice(0, b) + insert + line.slice(b);
}

/** Applies the unbounded-loop codemod at the finding line; returns a description or null (skip). */
function fixUnboundedLoop(lines: string[], idx: number, kind: FileKind): string | null {
  const line = lines[idx]!;
  if (kind === 'js') {
    if (/^\s*while\s*\(\s*true\s*\)/.test(line)) {
      lines[idx] = line.replace(/^(\s*)while\s*\(\s*true\s*\)/, '$1for (let __arxIter = 0; __arxIter < 25; __arxIter++)');
      let capped = 0;
      for (let j = idx + 1; j < Math.min(lines.length, idx + 1 + LOOP_BODY_SPAN); j++) {
        const fixed = capJsInvoke(lines[j]!);
        if (fixed) { lines[j] = fixed; capped++; }
      }
      return `bounded while(true) to 25 iterations${capped > 0 ? `; capped ${capped} .invoke call(s) with recursionLimit: 25` : ''}`;
    }
    const obj = insertJsObjectCap(line, /\b(?:AgentExecutor|Crew|create_react_agent)\s*\(/, 'maxIterations: 10');
    if (obj) { lines[idx] = obj; return 'inserted maxIterations: 10 cap'; }
    const inv = capJsInvoke(line);
    if (inv) { lines[idx] = inv; return 'inserted recursionLimit: 25 cap on .invoke'; }
    const runner = /\bRunner\.run\w*\s*\(/.exec(line);
    if (runner) {
      const open = runner.index + runner[0].length - 1;
      const walk = findCallClose([line], 0, open, 'js');
      if (walk && walk.close.line === 0 && walk.commas.length === 1) {
        lines[idx] = line.slice(0, walk.close.col) + ', { maxTurns: 10 }' + line.slice(walk.close.col);
        return 'inserted maxTurns: 10 cap';
      }
    }
    return null;
  }
  if (kind === 'py') {
    if (/^\s*while\s+True\s*:/.test(line)) {
      lines[idx] = line.replace(/^(\s*)while\s+True\s*:/, '$1for _arx_iter in range(25):');
      return 'bounded while True to 25 iterations';
    }
    const call = /\b(AgentExecutor|Crew|create_react_agent|Runner\.run\w*)\s*\(/.exec(line);
    if (call) {
      const open = call.index + call[0].length - 1;
      const walk = findCallClose(lines, idx, open, 'py');
      if (!walk) return null;
      const cap = call[1]!.startsWith('Runner') ? 'max_turns=10' : 'max_iterations=10';
      if (insertPyCap(lines, walk.close, cap)) return `inserted ${cap} cap`;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// WF-MUTABLE-SUPPLY-CHAIN
// ---------------------------------------------------------------------------------------------
function fixPinnedUses(line: string, kind: FileKind, pinMap: Readonly<Record<string, string>> | undefined): { line: string; description: string } | null {
  if (kind !== 'yaml' || !pinMap) return null;
  const m = /\buses:\s*(['"]?)([\w.-]+\/[\w./-]+@(?:main|master|latest|HEAD))\1/.exec(line);
  if (!m) return null;
  const ref = m[2]!;
  const pinned = pinMap[ref];
  if (typeof pinned !== 'string') return null;
  const repo = ref.slice(0, ref.lastIndexOf('@'));
  let sha: string | null = null;
  if (/^[0-9a-fA-F]{40}$/.test(pinned)) sha = pinned;
  else {
    const full = /^([\w.-]+\/[\w./-]+)@([0-9a-fA-F]{40})$/.exec(pinned);
    if (full && full[1] === repo) sha = full[2]!;
  }
  if (!sha) return null; // never fabricate or accept unverified pins
  return { line: line.replace(ref, `${repo}@${sha}`), description: `pinned ${ref} to verified commit ${sha}` };
}

// ---------------------------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------------------------
/**
 * Applies deterministic Tier-0 repairs for WF-HARDCODED-SECRET, WF-UNSAFE-MCP-TRANSPORT,
 * WF-UNBOUNDED-AGENT-LOOP and (with verified pins) WF-MUTABLE-SUPPLY-CHAIN. Accepts
 * WorkflowFindings, FindingProofs, or minimal `{ ruleId, path, startLine }` refs. Findings that
 * cannot be rewritten safely are skipped and their rule reported in `unhandledRuleIds`.
 */
export function applyTier0WorkflowCodemods(
  beforeFiles: Readonly<Record<string, string>>,
  findings: readonly (FindingProof | Tier0FindingRef)[],
  options: Tier0CodemodOptions = {},
): Tier0CodemodResult {
  const before: Record<string, string> = {};
  const afterFiles: Record<string, string> = {};
  for (const [rawPath, rawText] of Object.entries(beforeFiles)) {
    const p = rawPath.replace(/\\/g, '/');
    const text = normalizeLf(rawText);
    before[p] = text;
    afterFiles[p] = text;
  }

  const byFile = new Map<string, { ruleId: WfRuleId; startLine: number }[]>();
  const seen = new Set<string>();
  for (const f of findings) {
    const ref = toRef(f);
    if (!ref || !WF_IDS.has(ref.ruleId)) continue;
    const ruleId = ref.ruleId as WfRuleId;
    const filePath = ref.path.replace(/\\/g, '/');
    const key = `${ruleId}|${filePath}|${ref.startLine}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const list = byFile.get(filePath) ?? [];
    list.push({ ruleId, startLine: ref.startLine });
    byFile.set(filePath, list);
  }

  const unhandled = new Set<WfRuleId>();
  const appliedFixes: Tier0CodemodFix[] = [];
  for (const [filePath, refs] of [...byFile.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
    const text = afterFiles[filePath];
    const kind = fileKindOf(filePath);
    if (text === undefined || !kind || options.isProtectedPath?.(filePath)) {
      for (const r of refs) unhandled.add(r.ruleId);
      continue;
    }
    const lines = text.split('\n');
    let osIntroduced = false;
    refs.sort((a, b) => a.startLine - b.startLine || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0));
    for (const ref of refs) {
      const idx = ref.startLine - 1;
      if (idx < 0 || idx >= lines.length) { unhandled.add(ref.ruleId); continue; }
      let description: string | null = null;
      switch (ref.ruleId) {
        case WF_RULE_IDS.HARDCODED_SECRET: {
          if (kind !== 'js' && kind !== 'py') break;
          const fixed = fixSecretsOnLine(lines[idx]!, kind, ref.startLine);
          if (fixed) {
            lines[idx] = fixed.line;
            osIntroduced = osIntroduced || fixed.osIntroduced;
            description = kind === 'py'
              ? 'replaced hardcoded secret literal(s) with os.environ.get reads'
              : 'replaced hardcoded secret literal(s) with process.env reads';
          }
          break;
        }
        case WF_RULE_IDS.UNSAFE_MCP_TRANSPORT: {
          const fixed = fixTransportLine(lines[idx]!);
          if (fixed) { lines[idx] = fixed.line; description = fixed.description; }
          break;
        }
        case WF_RULE_IDS.UNBOUNDED_AGENT_LOOP:
          description = fixUnboundedLoop(lines, idx, kind);
          break;
        case WF_RULE_IDS.MUTABLE_SUPPLY_CHAIN: {
          const fixed = fixPinnedUses(lines[idx]!, kind, options.actionPinMap);
          if (fixed) { lines[idx] = fixed.line; description = fixed.description; }
          break;
        }
        default:
          break;
      }
      if (description) appliedFixes.push({ ruleId: ref.ruleId, filePath, startLine: ref.startLine, description });
      else unhandled.add(ref.ruleId);
    }
    if (osIntroduced && !lines.some((l) => /^\s*(?:import\s+os\b|from\s+os\s+import\b)/.test(l))) {
      lines.splice(osImportInsertIndex(lines), 0, 'import os');
    }
    afterFiles[filePath] = lines.join('\n');
  }

  const changedFiles = Object.keys(afterFiles).filter((p) => afterFiles[p] !== before[p]).sort();
  return { afterFiles, changedFiles, appliedFixes, unhandledRuleIds: [...unhandled].sort() };
}
