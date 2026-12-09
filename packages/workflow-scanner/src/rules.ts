/**
 * Canonical deterministic workflow / code rules (`WF-*`).
 *
 * Every rule is a pure function of one LF-normalized file. Matches are reported as 1-based line
 * spans plus a UTF-16 offset into the normalized text, so the scanner can emit byte-span
 * grounded FindingProofs. No rule ever consults a model.
 */
import type { ProductionRisk } from '@arx-sec/verifier-kernel';

export const WF_RULE_IDS = {
  RCE_SHELL: 'WF-RCE-SHELL',
  MISSING_HITL: 'WF-MISSING-HITL',
  SSRF_UNVALIDATED: 'WF-SSRF-UNVALIDATED',
  HARDCODED_SECRET: 'WF-HARDCODED-SECRET',
  OVERPRIVILEGED_AGENT: 'WF-OVERPRIVILEGED-AGENT',
  MUTABLE_SUPPLY_CHAIN: 'WF-MUTABLE-SUPPLY-CHAIN',
  MISSING_AUDIT_LOG: 'WF-MISSING-AUDIT-LOG',
} as const;

export type WfRuleId = (typeof WF_RULE_IDS)[keyof typeof WF_RULE_IDS];
export type WfSeverity = 'critical' | 'high' | 'medium' | 'low';
export type FileKind = 'js' | 'py' | 'yaml' | 'json';

/** Workflow-scanner risk vocabulary. Mapped onto the frozen `ProductionRisk` enum for proofs. */
export type WfRiskClass =
  | 'rce'
  | 'unconfirmed-prod-mutation'
  | 'ssrf'
  | 'credential-exfil'
  | 'privilege-escalation'
  | 'supply-chain-tamper'
  | 'missing-audit-trail';

export interface ScanFile {
  /** POSIX path relative to the repository root. */
  path: string;
  /** LF-normalized text. */
  text: string;
  lines: string[];
  kind: FileKind;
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
  return /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(base) || /^test_.*\.py$/.test(base) || /_test\.py$/.test(base);
}

export function isCommentLine(line: string, kind: FileKind): boolean {
  const t = line.trimStart();
  if (kind === 'js') return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
  if (kind === 'py' || kind === 'yaml') return t.startsWith('#');
  return false;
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
  file.lines.forEach((line, index) => {
    if (skipComments && isCommentLine(line, file.kind)) return;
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
const JS_CHILD_EXEC = /(?:\b(?:child_process|childProcess|cp)\.|(?<![\w$.]))(?:exec|execSync)\s*\(/;
const PY_EXEC = [/\bos\.(?:system|popen)\s*\(/, /(?<![\w.])(?:eval|exec)\s*\(/];

function detectRce(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind) || isTestPath(file.path)) return [];
  if (file.kind === 'js') {
    const patterns = /child_process/.test(file.text) ? [...JS_EVAL, JS_CHILD_EXEC] : JS_EVAL;
    return [...simple(file, patterns), ...callWithFlag(file, /\bspawn(?:Sync)?\s*\(/, /\bshell\s*:\s*true\b/)];
  }
  return [
    ...simple(file, PY_EXEC),
    ...callWithFlag(file, /\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(/, /\bshell\s*=\s*True\b/),
  ];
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
  return out;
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
const OVERPRIV = [
  /\ballowed_?tools['"]?\s*[:=]\s*\[\s*['"]\*['"]\s*\]/i,
  /\bdangerouslySkipPermissions['"]?\s*[:=]\s*true\b/,
  /--dangerously-skip-permissions\b/,
  /\bauto_?approve['"]?\s*[:=]\s*(?:true|True)\b/i,
  /\bbypassPermissions\b/,
  /^\s*permissions\s*:\s*write-all\b/,
];

function detectOverprivileged(file: ScanFile): RuleMatch[] {
  return simple(file, OVERPRIV);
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
    check: 'exec/execSync/eval/new Function/spawn(shell:true)/os.system/subprocess(shell=True) outside comments and tests',
    detect: detectRce,
  },
  {
    id: WF_RULE_IDS.MISSING_HITL,
    title: 'Destructive tool handler without human confirmation',
    severity: 'high',
    riskClass: 'unconfirmed-prod-mutation',
    productionRisk: 'unconfirmed-prod-mutation',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    check: `destructive marker with no confirm/approval/HITL guard within ±${HITL_WINDOW} lines`,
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
    check: 'allowed_tools ["*"] / dangerouslySkipPermissions / auto_approve / bypassPermissions / permissions: write-all',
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
];

export function ruleById(id: string): WorkflowRule | undefined {
  return WF_RULES.find((r) => r.id === id);
}
