/**
 * Canonical deterministic workflow / code rules (`WF-*`).
 *
 * Every rule is a pure function of one LF-normalized file. Matches are reported as 1-based line
 * spans plus a UTF-16 offset into the normalized text, so the scanner can emit byte-span
 * grounded FindingProofs. No rule ever consults a model.
 */
import type { ProductionRisk } from '@arx-sec/verifier-kernel';
import { detectIndirectCommandWrappers, detectPromptInjectionSinks } from './taint.js';

export const WF_RULE_IDS = {
  RCE_SHELL: 'WF-RCE-SHELL',
  MISSING_HITL: 'WF-MISSING-HITL',
  SSRF_UNVALIDATED: 'WF-SSRF-UNVALIDATED',
  HARDCODED_SECRET: 'WF-HARDCODED-SECRET',
  OVERPRIVILEGED_AGENT: 'WF-OVERPRIVILEGED-AGENT',
  MUTABLE_SUPPLY_CHAIN: 'WF-MUTABLE-SUPPLY-CHAIN',
  MISSING_AUDIT_LOG: 'WF-MISSING-AUDIT-LOG',
  UNSAFE_MCP_TRANSPORT: 'WF-UNSAFE-MCP-TRANSPORT',
  UNBOUNDED_AGENT_LOOP: 'WF-UNBOUNDED-AGENT-LOOP',
  PROMPT_INJECTION_SINK: 'WF-PROMPT-INJECTION-SINK',
} as const;

export type WfRuleId = (typeof WF_RULE_IDS)[keyof typeof WF_RULE_IDS];
export type WfSeverity = 'critical' | 'high' | 'medium' | 'low';
export type FileKind = 'js' | 'py' | 'go' | 'tf' | 'yaml' | 'json';

/** Workflow-scanner risk vocabulary. Mapped onto the frozen `ProductionRisk` enum for proofs. */
export type WfRiskClass =
  | 'rce'
  | 'unconfirmed-prod-mutation'
  | 'ssrf'
  | 'credential-exfil'
  | 'privilege-escalation'
  | 'supply-chain-tamper'
  | 'missing-audit-trail'
  | 'unsafe-transport'
  | 'unbounded-autonomy'
  | 'prompt-injection';

export interface ScanFile {
  /** POSIX path relative to the repository root. */
  path: string;
  /** LF-normalized text. */
  text: string;
  lines: string[];
  kind: FileKind;
  /** The scanner force-included this test-shaped path (imported by non-test code); rules must not skip it. */
  forceScan?: boolean;
}

export interface RuleMatch {
  startLine: number;
  endLine: number;
  /** UTF-16 offset of the offending run within the LF-normalized text. */
  byteOffset: number;
  /** Human-readable evidence. Secrets are redacted here; the proof excerpt stays verbatim. */
  evidence: string;
}

export interface WorkflowRule {
  id: WfRuleId;
  title: string;
  severity: WfSeverity;
  riskClass: WfRiskClass;
  /** Closest member of the verifier-kernel `ProductionRisk` enum (frozen contract). */
  productionRisk: ProductionRisk;
  /** Control ids in the bundled reference catalog this rule provides evidence for. */
  controlIds: readonly string[];
  /** Deterministic description of the check, used as the proof reproducer. */
  check: string;
  detect(file: ScanFile): RuleMatch[];
}

const CODE_KINDS: ReadonlySet<FileKind> = new Set(['js', 'py']);

export function isTestPath(relPath: string): boolean {
  const segments = relPath.split('/');
  const base = segments[segments.length - 1] ?? '';
  if (segments.slice(0, -1).some((s) => s === 'test' || s === 'tests' || s === '__tests__')) return true;
  return (
    /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(base) ||
    /^test_.*\.py$/.test(base) ||
    /_test\.py$/.test(base) ||
    /_test\.go$/.test(base)
  );
}

/** A rule skips a test-shaped path only when the scanner did not force-include it. */
export function skipsForTest(file: Pick<ScanFile, 'path' | 'forceScan'>): boolean {
  return isTestPath(file.path) && !file.forceScan;
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function isCommentLine(line: string, kind: FileKind): boolean {
  const t = line.trimStart();
  if (kind === 'js' || kind === 'go') return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
  if (kind === 'tf') return t.startsWith('#') || t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
  if (kind === 'py' || kind === 'yaml') return t.startsWith('#');
  return false;
}

/**
 * Blanks JS/Python/Go/HCL comments and string contents, preserving length and newlines. The result
 * contains only real code tokens, so `name(` inside a string or comment is no longer visible.
 * Non-code kinds are returned unchanged.
 */
export function maskBare(text: string, kind: FileKind): string {
  if (kind !== 'js' && kind !== 'py' && kind !== 'go' && kind !== 'tf') return text;
  const src = text.split('');
  const n = src.length;
  const blank = (from: number, to: number) => {
    for (let k = Math.max(0, from); k < Math.min(to, n); k++) if (src[k] !== '\n') src[k] = ' ';
  };
  const slashComments = kind === 'js' || kind === 'go' || kind === 'tf';
  const hashComments = kind === 'py' || kind === 'tf';
  let i = 0;
  while (i < n) {
    const c = src[i] as string;
    const d = src[i + 1];
    if (slashComments && c === '/' && d === '/') {
      const j = text.indexOf('\n', i);
      blank(i, j < 0 ? n : j);
      i = j < 0 ? n : j;
      continue;
    }
    if (slashComments && c === '/' && d === '*') {
      const j = text.indexOf('*/', i + 2);
      blank(i, j < 0 ? n : j + 2);
      i = j < 0 ? n : j + 2;
      continue;
    }
    if (hashComments && c === '#') {
      const j = text.indexOf('\n', i);
      blank(i, j < 0 ? n : j);
      i = j < 0 ? n : j;
      continue;
    }
    if (kind === 'go' && c === '`') {
      // Go raw backtick string: no escape processing, spans newlines.
      let j = i + 1;
      while (j < n && text[j] !== '`') j++;
      blank(i + 1, Math.min(j, n));
      i = j < n ? j + 1 : n;
      continue;
    }
    if (c === '"' || (c === "'" && kind !== 'tf') || (kind === 'js' && c === '`')) {
      const triple = kind === 'py' && text.startsWith(c.repeat(3), i);
      const close = triple ? c.repeat(3) : c;
      let j = i + close.length;
      while (j < n && !text.startsWith(close, j)) {
        if (text[j] === '\\') j++;
        else if (text[j] === '\n' && !triple && c !== '`') break;
        j++;
      }
      blank(i + close.length, Math.min(j, n));
      i = j + close.length;
      continue;
    }
    i++;
  }
  return src.join('');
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

interface LineHit {
  index: number;
  column: number;
  match: RegExpExecArray;
}

/** First match of any pattern on each line (optionally skipping comment-only lines). */
function lineHits(file: ScanFile, patterns: readonly RegExp[], skipComments: boolean): LineHit[] {
  const hits: LineHit[] = [];
  // Mask-based comment detection (A9): a line is skipped only if, after blanking comments and
  // strings, only whitespace remains. This keeps `/**/ return execSync(...)` and a bare `*`
  // prefix visible while still hiding multi-line `/* ... */` block comments.
  const commentFlag = skipComments ? maskBare(file.text, file.kind).split('\n').map((l) => l.trim() === '') : null;
  file.lines.forEach((line, index) => {
    if (commentFlag?.[index]) return;
    let best: RegExpExecArray | null = null;
    for (const re of patterns) {
      const m = new RegExp(re.source, re.flags.replace('g', '')).exec(line);
      if (m && (best === null || m.index < best.index)) best = m;
    }
    if (best) hits.push({ index, column: best.index, match: best });
  });
  return hits;
}

function toMatch(file: ScanFile, starts: number[], hit: LineHit, endIndex = hit.index, evidence?: string): RuleMatch {
  return {
    startLine: hit.index + 1,
    endLine: endIndex + 1,
    byteOffset: (starts[hit.index] ?? 0) + hit.column,
    evidence: redactSecrets(evidence ?? (file.lines[hit.index] ?? '').trim()),
  };
}

/** A call on line i whose argument list (within `span` lines) contains `flag`. */
function callWithFlag(file: ScanFile, call: RegExp, flag: RegExp, span = 5): RuleMatch[] {
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  for (const hit of lineHits(file, [call], true)) {
    for (let j = hit.index; j < Math.min(file.lines.length, hit.index + span); j++) {
      if (flag.test(file.lines[j] ?? '')) {
        out.push(toMatch(file, starts, hit, j, file.lines.slice(hit.index, j + 1).map((l) => l.trim()).join(' ')));
        break;
      }
    }
  }
  return out;
}

function simple(file: ScanFile, patterns: readonly RegExp[], skipComments = true): RuleMatch[] {
  const starts = lineStarts(file.lines);
  return lineHits(file, patterns, skipComments).map((h) => toMatch(file, starts, h));
}

// ---------------------------------------------------------------------------------------------
// 1. WF-RCE-SHELL
// ---------------------------------------------------------------------------------------------
const JS_EVAL = [/(?<![\w$.])eval\s*\(/, /\bnew\s+Function\s*\(/];
// `execSync` (and `cp.`/`child_process.`-qualified `exec`/`execSync`) is unambiguous, so it is
// always detected; a bare `exec(` is only detected when the file mentions child_process (to keep
// `RegExp.exec` and unrelated `exec(` calls clean).
const JS_EXEC_SYNC = /(?<![\\w$.])execSync\s*\(|\b(?:child_process|childProcess|cp)\.(?:exec|execSync)\s*\(/;
const JS_BARE_EXEC = /(?<![\w$.])exec\s*\(/;
const JS_REQUIRE_CP_EXEC = /require\s*\(\s*['"](?:node:)?child_process['"]\s*\)\s*\.\s*(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(/;
const JS_EXECA = /\bexeca(?:Sync|Command|CommandSync)?(?:\.command)?\s*\(/;
const PY_EXEC = [
  /(?<![\w.])eval\s*\(/,
  /(?<![\w.])exec\s*\(/,
  /\bbuiltins\.(?:exec|eval)\s*\(/,
  /\bos\.(?:system|popen|exec\w*)\s*\(/,
  /\bpty\.spawn\s*\(/,
];
const SANDBOX_MARKER = /\b(?:sandbox\w*|docker|e2b)\b/i;
const CREWAI_CODE_EXEC = [/\ballow_code_execution\s*=\s*True\b/, /\bCodeInterpreterTool\s*\(/];
const SHELL_NAME_RE = /['"`](?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:ba|z|d|k)?sh['"`]/;
const DASH_C_RE = /['"`]-c['"`]/;

/** Local names imported from `child_process` that map to a dangerous executor. */
function jsChildProcessAliases(file: ScanFile): { always: string[]; shellOnly: string[] } {
  const always = new Set<string>();
  const shellOnly = new Set<string>();
  const add = (orig: string, local: string) => {
    // Unrenamed imports (`spawn`, `execFile`, `exec`, `execSync`) are already covered by the
    // generic sink patterns; track only renames so they are not flagged twice.
    if (local === orig) return;
    if (orig === 'exec' || orig === 'execSync') always.add(local);
    else if (orig === 'execFile' || orig === 'execFileSync' || orig === 'spawn' || orig === 'spawnSync') shellOnly.add(local);
  };
  for (const m of file.text.matchAll(/import\s+(?:type\s+)?\{([^}]*)\}\s*from\s*['"](?:node:)?child_process['"]/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pm = /^\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
      if (pm?.[1]) add(pm[1], pm[2] ?? pm[1]);
    }
  }
  for (const m of file.text.matchAll(/\b(?:const|let|var)\s+\{([^}]*)\}\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pm = /^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$/.exec(part);
      if (pm?.[1]) add(pm[1], pm[2] ?? pm[1]);
    }
  }
  return { always: [...always], shellOnly: [...shellOnly] };
}

/** `from os import system`/`popen`/`exec*` aliases that turn a bare call into a shell sink. */
function pyOsAliases(file: ScanFile): string[] {
  const out = new Set<string>();
  for (const m of file.text.matchAll(/\bfrom\s+os\s+import\s+([^\n;]+)/g)) {
    for (const part of (m[1] ?? '').replace(/[()]/g, '').split(',')) {
      const pm = /^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
      if (pm?.[1] && /^(?:system|popen|exec\w*|spawn\w*)$/.test(pm[1])) out.add(pm[2] ?? pm[1]);
    }
  }
  return [...out];
}

/**
 * Calls matching `callRe` whose argument span (within 6 lines) executes a shell: either
 * `shell: true` / `shell=True`, or a shell name together with `-c` (e.g. `spawn('sh', ['-c', x])`).
 */
function shellExecCalls(file: ScanFile, callRe: RegExp): RuleMatch[] {
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  for (const hit of lineHits(file, [callRe], true)) {
    let found = false;
    let end = hit.index;
    for (let j = hit.index; j < Math.min(file.lines.length, hit.index + 6); j++) {
      const line = file.lines[j] ?? '';
      if (isCommentLine(line, file.kind)) continue;
      if (/shell\s*[:=]\s*true\b/i.test(line) || (SHELL_NAME_RE.test(line) && DASH_C_RE.test(line))) {
        found = true;
        end = j;
        break;
      }
    }
    if (found) out.push(toMatch(file, starts, hit, end));
  }
  return out;
}

function detectRce(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind) || skipsForTest(file)) return [];
  if (file.kind === 'js') {
    const { always, shellOnly } = jsChildProcessAliases(file);
    const alwaysPat = always.length > 0 ? new RegExp(`(?<![\\w$.])(?:${always.map(escapeRe).join('|')})\\s*\\(`) : null;
    const shellPat = shellOnly.length > 0 ? new RegExp(`(?<![\\w$.])(?:${shellOnly.map(escapeRe).join('|')})\\s*\\(`) : null;
    const patterns = [
      ...JS_EVAL,
      JS_EXEC_SYNC,
      ...(/child_process/.test(file.text) ? [JS_BARE_EXEC] : []),
      JS_REQUIRE_CP_EXEC,
      JS_EXECA,
      ...(alwaysPat ? [alwaysPat] : []),
    ];
    return [
      ...simple(file, patterns),
      ...shellExecCalls(file, /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(/),
      ...(shellPat ? shellExecCalls(file, shellPat) : []),
      ...detectIndirectCommandWrappers(file),
    ].sort((a, b) => a.startLine - b.startLine);
  }
  const starts = lineStarts(file.lines);
  const pyAliases = pyOsAliases(file);
  const pyAliasPat = pyAliases.length > 0 ? new RegExp(`(?<![\\w.])(?:${pyAliases.map(escapeRe).join('|')})\\s*\\(`) : null;
  const out = [
    ...simple(file, [...PY_EXEC, ...(pyAliasPat ? [pyAliasPat] : [])]),
    ...shellExecCalls(file, /\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(/),
    ...simple(file, [/\bpickle\.loads\s*\(/]),
    ...detectIndirectCommandWrappers(file),
  ];
  // yaml.load is only safe with an explicit SafeLoader in the call arguments.
  for (const hit of lineHits(file, [/\byaml\.load\s*\(/], true)) {
    if (!/SafeLoader/.test(file.lines.slice(hit.index, hit.index + 5).join('\n'))) out.push(toMatch(file, starts, hit));
  }
  // CrewAI code execution / interpreter tools need a sandbox isolation marker somewhere in the file.
  if (!file.lines.some((l) => !isCommentLine(l, file.kind) && SANDBOX_MARKER.test(l))) {
    out.push(...simple(file, CREWAI_CODE_EXEC));
  }
  return out.sort((a, b) => a.startLine - b.startLine);
}

// ---------------------------------------------------------------------------------------------
// 2. WF-MISSING-HITL
// ---------------------------------------------------------------------------------------------
const DESTRUCTIVE = [
  /\b(?:delete|drop|destroy|truncate)_[A-Za-z]\w*/,
  /\bdeploy_prod\w*/,
  /\btransfer_funds\b/,
  /\brm\s+-rf\b/,
  /\bDROP\s+TABLE\b/i,
  /\bdestructiveHint\s*:\s*true\b/,
];
const HITL_GUARD =
  /\b(?:confirm\w*|approv\w*|hitl\w*|human_in_the_loop|humanInTheLoop|requireApproval|require_approval|elicit\w*|interrupt)\b/i;
const HITL_WINDOW = 25;

const DESTRUCTIVE_IDENT = /^(?:(?:delete|drop|destroy|truncate)_[A-Za-z]\w*|deploy_prod\w*|transfer_funds)$/;
const TOOL_DECORATOR = /^\s*@(?:mcp\.tool|tool|function_tool)\b/;

function detectMissingHitl(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  const starts = lineStarts(file.lines);
  const hasGuardNear = (idx: number) =>
    file.lines
      .slice(Math.max(0, idx - HITL_WINDOW), idx + HITL_WINDOW + 1)
      .some((l) => !isCommentLine(l, file.kind) && HITL_GUARD.test(l));

  // Locate handler definitions in this file so we check the handler once instead of re-flagging
  // manifest names, `destructiveHint: true` annotations, or dispatch maps elsewhere in the module.
  const definedAt = new Map<string, number>();
  file.lines.forEach((line, index) => {
    if (isCommentLine(line, file.kind)) return;
    const def = /\b(?:(?:async\s+)?function|def|const|let|var)\s+([A-Za-z_]\w*)\b/.exec(line);
    if (def && !definedAt.has(def[1]!)) definedAt.set(def[1]!, index);
  });

  const out: RuleMatch[] = [];
  const seenDefined = new Set<string>();

  // FastMCP / LangChain / OpenAI Agents SDK: a destructive handler exposed via @mcp.tool / @tool /
  // @function_tool is checked once at its def line, even if the name never appears elsewhere.
  file.lines.forEach((line, index) => {
    if (isCommentLine(line, file.kind) || !TOOL_DECORATOR.test(line)) return;
    for (let j = index + 1; j < Math.min(file.lines.length, index + 6); j++) {
      const def = /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)/.exec(file.lines[j] ?? '');
      if (!def) continue;
      const name = def[1]!;
      if (DESTRUCTIVE_IDENT.test(name) && !seenDefined.has(name) && !hasGuardNear(j)) {
        seenDefined.add(name);
        const col = Math.max(0, (file.lines[j] ?? '').indexOf(name));
        out.push(toMatch(file, starts, { index: j, column: col, match: def }));
      }
      break;
    }
  });

  for (const h of lineHits(file, DESTRUCTIVE, true)) {
    const token = h.match[0];
    if (DESTRUCTIVE_IDENT.test(token) && definedAt.has(token)) {
      if (seenDefined.has(token)) continue;
      seenDefined.add(token);
      const defIdx = definedAt.get(token)!;
      if (hasGuardNear(defIdx)) continue;
      const defLine = file.lines[defIdx] ?? '';
      const col = Math.max(0, defLine.indexOf(token));
      out.push(toMatch(file, starts, { index: defIdx, column: col, match: h.match }));
      continue;
    }
    if (/destructiveHint/i.test(token)) {
      const lookback = file.lines.slice(Math.max(0, h.index - 12), h.index + 1).join('\n');
      const nameMatch = /\bname\s*:\s*['"]([A-Za-z_]\w*)['"]/.exec(lookback);
      const handlerIdx = nameMatch ? definedAt.get(nameMatch[1]!) : undefined;
      if (handlerIdx !== undefined && hasGuardNear(handlerIdx)) continue;
    }
    if (!hasGuardNear(h.index)) out.push(toMatch(file, starts, h));
  }
  return out.sort((a, b) => a.startLine - b.startLine);
}

// ---------------------------------------------------------------------------------------------
// 3. WF-SSRF-UNVALIDATED
// ---------------------------------------------------------------------------------------------
const SSRF_GUARD =
  /\b(?:isAllowedHost|checkDomainAndSsrf|ALLOWED_HOSTS|allowedHosts|allowlist\w*|isPrivateIp|isPrivateAddress|assertSafeUrl)\b/i;
const JS_FETCH = /\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?)\s*\(\s*(?!\)|['"]|`https?:\/\/[\w.-]+[/:`])/;
const PY_FETCH =
  /\b(?:requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|request)|urllib\.request\.urlopen|urlopen)\s*\(\s*(?!\)|['"]|f['"]https?:\/\/[\w.-]+\/)/;

function detectSsrf(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  if (file.lines.some((l) => !isCommentLine(l, file.kind) && SSRF_GUARD.test(l))) return [];
  return simple(file, [file.kind === 'js' ? JS_FETCH : PY_FETCH]);
}

// ---------------------------------------------------------------------------------------------
// 4. WF-HARDCODED-SECRET
// ---------------------------------------------------------------------------------------------
const SECRET_PATTERNS = [
  /(?<![\w-])sk-[A-Za-z0-9_-]{16,}/,
  /\bghp_[A-Za-z0-9]{20,}/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
  /\bapi[_-]?key['"]?\s*[:=]\s*['"][^'"\s]{12,}['"]/i,
];
const PLACEHOLDER = /^(?:your|<|xxx|changeme|example|placeholder|dummy|redacted)|\$\{/i;

export function redactSecret(secret: string): string {
  return `${secret.slice(0, 4)}…[REDACTED ${secret.length} chars]`;
}

/** Redacts every secret-shaped run in `text` (for `apiKey = "..."`, only the quoted value). */
export function redactSecrets(text: string): string {
  let out = text;
  for (const re of SECRET_PATTERNS) {
    out = out.replace(new RegExp(re.source, `${re.flags}g`), (raw) => {
      const quoted = /(['"])([^'"]+)$/.exec(raw);
      if (!quoted) return raw.startsWith('-----BEGIN') ? raw : redactSecret(raw);
      return PLACEHOLDER.test(quoted[2] ?? '') ? raw : raw.slice(0, quoted.index + 1) + redactSecret(quoted[2] ?? '') + quoted[1];
    });
  }
  return out;
}

function detectHardcodedSecret(file: ScanFile): RuleMatch[] {
  // Go hardcoded secrets are detected with full lexer awareness (skipping comments/runes) by analyzeGoFile.
  if (file.kind === 'go') return [];
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  for (const hit of lineHits(file, SECRET_PATTERNS, false)) {
    const raw = hit.match[0];
    // For `apiKey = "..."`, the secret is the quoted value; skip obvious placeholders.
    const quoted = /['"]([^'"]+)['"]$/.exec(raw);
    const secret = quoted?.[1] ?? raw;
    if (quoted && PLACEHOLDER.test(secret)) continue;
    out.push(toMatch(file, starts, hit));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// 5. WF-OVERPRIVILEGED-AGENT
// ---------------------------------------------------------------------------------------------
const WILDCARD_TOOLS = /\ballowed_?tools['"]?\s*[:=]\s*\[\s*['"]\*['"]\s*\]/i;
const OVERPRIV = [
  WILDCARD_TOOLS,
  /\bdangerouslySkipPermissions['"]?\s*[:=]\s*true\b/,
  /--dangerously-skip-permissions\b/,
  /\bauto_?approve['"]?\s*[:=]\s*(?:true|True)\b/i,
  /\bbypassPermissions\b/,
  /^\s*permissions\s*:\s*write-all\b/,
  /\btool_choice['"]?\s*[:=]\s*['"]required['"]/,
];
const CREWAI_DELEGATION = /\ballow_delegation\s*=\s*True\b/;
const SHELL_TOOLS = [/\b(?:BashTool|ShellTool|TerminalTool)\s*\(/];
const TOOL_ALLOWLIST = /\b(?:allow_?list\w*|allowed_?commands|allowedCommands)\b/i;
const SCOPED_TOOLS = /\ballowed_?tools['"]?\s*[:=]\s*\[\s*['"][^*'"]/i;

function detectOverprivileged(file: ScanFile): RuleMatch[] {
  const out = simple(file, OVERPRIV);
  const code = file.lines.filter((l) => !isCommentLine(l, file.kind));
  // CrewAI delegation is only over-privileged when combined with a wildcard tool grant.
  if (code.some((l) => WILDCARD_TOOLS.test(l))) out.push(...simple(file, [CREWAI_DELEGATION]));
  // Unrestricted shell tool instantiation (no allowlist / scoped tool list anywhere in the file).
  if (!code.some((l) => TOOL_ALLOWLIST.test(l) || SCOPED_TOOLS.test(l))) out.push(...simple(file, SHELL_TOOLS));
  return out.sort((a, b) => a.startLine - b.startLine);
}

// ---------------------------------------------------------------------------------------------
// 6. WF-MUTABLE-SUPPLY-CHAIN
// ---------------------------------------------------------------------------------------------
const MUTABLE_USES = /\buses:\s*['"]?[\w.-]+\/[\w./-]+@(?:main|master|latest|HEAD)\b/;
const NPX_LATEST = /\bnpx\s+(?:-y\s+|--yes\s+)?[^\s'"]+@latest\b/;
const JSON_LATEST = /['"](?:@[\w.-]+\/)?[\w.-]+@latest['"]/;
const PIP_INSTALL = /\bpip3?\s+install\s+([^\n#&|;"'`]+)/;
const PIP_EXEMPT = new Set(['pip', 'setuptools', 'wheel']);

function unpinnedPip(args: string): boolean {
  const tokens = args.trim().split(/\s+/).filter(Boolean);
  if (tokens.some((t) => t === '-r' || t === '--requirement' || t === '-e' || t === '--editable' || t === '.')) return false;
  const packages = tokens.filter((t) => !t.startsWith('-') && !PIP_EXEMPT.has(t.toLowerCase()));
  return packages.some((p) => !p.includes('=='));
}

function detectMutableSupplyChain(file: ScanFile): RuleMatch[] {
  const patterns = [NPX_LATEST];
  if (file.kind === 'yaml') patterns.push(MUTABLE_USES);
  if (file.kind === 'json') patterns.push(JSON_LATEST);
  const starts = lineStarts(file.lines);
  const out = simple(file, patterns);
  for (const hit of lineHits(file, [PIP_INSTALL], true)) {
    if (out.some((m) => m.startLine === hit.index + 1)) continue;
    if (unpinnedPip(hit.match[1] ?? '')) out.push(toMatch(file, starts, hit));
  }
  return out.sort((a, b) => a.startLine - b.startLine);
}

// ---------------------------------------------------------------------------------------------
// 7. WF-MISSING-AUDIT-LOG
// ---------------------------------------------------------------------------------------------
const MUTATING = /\b(?:delete|update|deploy|transfer)_[A-Za-z]\w*/;
const AUDIT_CALL = /\b(?:audit\w*|logAction|log_action|recordAudit|record_audit|appendAudit|append_audit)\s*\(/i;

function detectMissingAuditLog(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  if (file.lines.some((l) => !isCommentLine(l, file.kind) && AUDIT_CALL.test(l))) return [];
  const starts = lineStarts(file.lines);
  const seen = new Set<string>();
  const out: RuleMatch[] = [];
  for (const hit of lineHits(file, [MUTATING], true)) {
    const name = hit.match[0];
    if (seen.has(name)) continue;
    seen.add(name);
    out.push(toMatch(file, starts, hit, hit.index, `${name}: no audit logging call in ${file.path}`));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// 8. WF-UNSAFE-MCP-TRANSPORT
// ---------------------------------------------------------------------------------------------
const TRANSPORT_PATTERNS = [
  /\bhost['"]?\s*[:=]\s*['"]0\.0\.0\.0['"]/,
  /\.listen\s*\([^)]*['"]0\.0\.0\.0['"]/,
  /\btransport['"]?\s*[:=]\s*['"](?:sse|streamable-http)['"]/,
];
const AUTH_GUARD = /\b(?:authorization|authenticate\w*|verifyToken|bearer|jwt|api_?key|oauth|x-api-key)\b/i;

function detectUnsafeTransport(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind) || skipsForTest(file)) return [];
  if (file.lines.some((l) => !isCommentLine(l, file.kind) && AUTH_GUARD.test(l))) return [];
  return simple(file, TRANSPORT_PATTERNS);
}

// ---------------------------------------------------------------------------------------------
// 9. WF-UNBOUNDED-AGENT-LOOP
// ---------------------------------------------------------------------------------------------
const AGENT_LOOP_CALLS = [
  /\bcreate_react_agent\s*\(/,
  /\bAgentExecutor\s*\(/,
  /\bCrew\s*\(/,
  /\bRunner\.run\w*\s*\(/,
];
const LOOP_CAP = /\b(?:max_iterations|maxIterations|recursion_limit|recursionLimit|max_turns|maxTurns|max_steps|maxSteps|max_rpm)\b/;
const WHILE_TRUE = /^\s*while\s+(?:True\s*:|\(\s*true\s*\))/;
const LOOP_BODY_CALL = /\.invoke\s*\(|\.run\s*\(|\btool_use\b/;
const LOOP_BODY_SPAN = 10;

function detectUnboundedLoop(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind) || skipsForTest(file)) return [];
  if (file.lines.some((l) => !isCommentLine(l, file.kind) && LOOP_CAP.test(l))) return [];
  const starts = lineStarts(file.lines);
  const out = simple(file, AGENT_LOOP_CALLS);
  file.lines.forEach((line, index) => {
    if (isCommentLine(line, file.kind)) return;
    const m = WHILE_TRUE.exec(line);
    if (!m) return;
    const body = file.lines.slice(index + 1, index + 1 + LOOP_BODY_SPAN);
    if (body.some((l) => !isCommentLine(l, file.kind) && LOOP_BODY_CALL.test(l))) {
      out.push(toMatch(file, starts, { index, column: m.index, match: m }));
    }
  });
  return out.sort((a, b) => a.startLine - b.startLine);
}

// ---------------------------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------------------------
export const WF_RULES: readonly WorkflowRule[] = [
  {
    id: WF_RULE_IDS.RCE_SHELL,
    title: 'Unvalidated shell / dynamic code execution',
    severity: 'critical',
    riskClass: 'rce',
    productionRisk: 'rce',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    check: 'exec/execSync/eval/new Function/spawn(shell:true)/os.system/subprocess(shell=True)/pickle.loads/yaml.load without SafeLoader/CrewAI allow_code_execution or CodeInterpreterTool without sandbox, outside comments and tests',
    detect: detectRce,
  },
  {
    id: WF_RULE_IDS.MISSING_HITL,
    title: 'Destructive tool handler without human confirmation',
    severity: 'high',
    riskClass: 'unconfirmed-prod-mutation',
    productionRisk: 'unconfirmed-prod-mutation',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    check: `destructive marker (incl. @mcp.tool/@tool/@function_tool handlers) with no confirm/approval/HITL guard within ±${HITL_WINDOW} lines`,
    detect: detectMissingHitl,
  },
  {
    id: WF_RULE_IDS.SSRF_UNVALIDATED,
    title: 'Outbound request to a dynamic URL without host allowlist',
    severity: 'high',
    riskClass: 'ssrf',
    productionRisk: 'ssrf',
    controlIds: ['EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32', 'SOC2-CC6.1'],
    check: 'fetch/axios/requests/urlopen with non-literal URL in a file with no host allowlist or private-IP guard',
    detect: detectSsrf,
  },
  {
    id: WF_RULE_IDS.HARDCODED_SECRET,
    title: 'Hardcoded credential in source or config',
    severity: 'critical',
    riskClass: 'credential-exfil',
    productionRisk: 'credential-exfil',
    controlIds: ['OWASP-ASI06', 'GDPR-ART-25', 'SOC2-CC6.1', 'HIPAA-164.312-A'],
    check: 'sk-/ghp_/AKIA/PRIVATE KEY/apiKey literal patterns (placeholders excluded)',
    detect: detectHardcodedSecret,
  },
  {
    id: WF_RULE_IDS.OVERPRIVILEGED_AGENT,
    title: 'Wildcard tool grant or permission bypass',
    severity: 'high',
    riskClass: 'privilege-escalation',
    productionRisk: 'destructive-agency',
    controlIds: ['OWASP-ASI03', 'OWASP-ASI10', 'SOC2-CC6.1', 'HIPAA-164.312-A', 'ISO42001-A.9.2'],
    check: 'allowed_tools ["*"] / dangerouslySkipPermissions / auto_approve / bypassPermissions / permissions: write-all / tool_choice required / allow_delegation with wildcard tools / BashTool|ShellTool|TerminalTool without allowlist',
    detect: detectOverprivileged,
  },
  {
    id: WF_RULE_IDS.MUTABLE_SUPPLY_CHAIN,
    title: 'Unpinned mutable dependency reference',
    severity: 'medium',
    riskClass: 'supply-chain-tamper',
    productionRisk: 'rug-pull-drift',
    controlIds: ['OWASP-ASI04', 'SOC2-CC9.2', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3'],
    check: 'uses: owner/action@main|master|latest, npx ...@latest, pip install without ==',
    detect: detectMutableSupplyChain,
  },
  {
    id: WF_RULE_IDS.MISSING_AUDIT_LOG,
    title: 'State-mutating tool handler without audit logging',
    severity: 'medium',
    riskClass: 'missing-audit-trail',
    productionRisk: 'silent-suppression',
    controlIds: ['HIPAA-164.312-B', 'PCI-DSS-4.0.1-10.2', 'FINRA-4511-SEC-17A4', 'EU-AI-ACT-ART-12'],
    check: 'delete_/update_/deploy_/transfer_ handler in a file with no audit/logAction/recordAudit/appendAudit call',
    detect: detectMissingAuditLog,
  },
  {
    id: WF_RULE_IDS.UNSAFE_MCP_TRANSPORT,
    title: 'Unauthenticated network-exposed MCP transport',
    severity: 'high',
    riskClass: 'unsafe-transport',
    // The frozen ProductionRisk enum has no 'unauthorized-egress'; unauthenticated callers
    // exercising agent tools over the network is destructive agency.
    productionRisk: 'destructive-agency',
    controlIds: ['OWASP-ASI07', 'OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-E'],
    check: 'host 0.0.0.0 / .listen(..., 0.0.0.0) / sse / streamable-http transport in a file with no authorization/authenticate/verifyToken/bearer/jwt/apiKey/oauth/x-api-key guard',
    detect: detectUnsafeTransport,
  },
  {
    id: WF_RULE_IDS.UNBOUNDED_AGENT_LOOP,
    title: 'Agent loop without a step/turn/recursion cap',
    severity: 'medium',
    riskClass: 'unbounded-autonomy',
    productionRisk: 'destructive-agency',
    controlIds: ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
    check: 'create_react_agent/AgentExecutor/Crew/Runner.run or while-True invoke/run/tool_use loop with no max_iterations/recursion_limit/max_turns/max_steps/max_rpm cap',
    detect: detectUnboundedLoop,
  },
  {
    id: WF_RULE_IDS.PROMPT_INJECTION_SINK,
    title: 'Unsanitized external input interpolated into an LLM system prompt',
    severity: 'high',
    riskClass: 'prompt-injection',
    // The frozen ProductionRisk enum has no 'prompt-injection'; goal/context hijacking is the
    // closest member (OWASP ASI01 agent goal hijack).
    productionRisk: 'sampling-hijack',
    controlIds: ['OWASP-ASI01', 'NIST-AI-600-1-GV-1.2', 'EU-AI-ACT-ART-15', 'SOC2-CC6.1'],
    check: 'userInput/toolOutput/toolResult/req.body/issue.body/pr.body/fetchResult/externalText/untrusted/args.query/args.prompt/pageContent/emailBody interpolated (${...}, f"...{...}", +, .format) into role:"system"/systemPrompt/system_prompt/SYSTEM_PROMPT/instructions = f"..." without a sanitize/escapePrompt/delimitUntrusted/wrapUntrusted/stripHiddenUnicode guard or a sanitized symbol',
    detect: detectPromptInjectionSinks,
  },
];

export function ruleById(id: string): WorkflowRule | undefined {
  return WF_RULES.find((r) => r.id === id);
}
