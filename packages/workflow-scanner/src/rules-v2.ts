/**
 * Enterprise agentic rules (`WF-*-V2`) for the workflow scanner.
 *
 * Each rule is a pure function of one LF-normalized file, reported as 1-based line spans plus a
 * UTF-16 offset into the normalized text (the exact grounding convention of `rules.ts`). The
 * frozen `ProductionRisk` enum from `@arx-sec/verifier-kernel` is narrower than the workflow
 * vocabulary, so each rule keeps the richer class in `riskClass` and maps it onto the closest
 * frozen `productionRisk` member — exactly like the canonical `WF_RULES`.
 */
import { isCommentLine, redactSecrets, type FileKind, type RuleMatch, type ScanFile, type WorkflowRule } from './rules.js';
import type { EnterpriseRulesConfig } from './enterprise-rules.js';

export const WF_RULE_IDS_V2 = {
  PII_TO_LLM_SINK: 'WF-PII-TO-LLM-SINK',
  RAG_CROSS_TENANT_LEAK: 'WF-RAG-CROSS-TENANT-LEAK',
  CROSS_TOOL_INJECTION: 'WF-CROSS-TOOL-INJECTION',
  CONFUSED_DEPUTY_IAM: 'WF-CONFUSED-DEPUTY-IAM',
  UNPINNED_MODEL_ENDPOINT: 'WF-UNPINNED-MODEL-ENDPOINT',
  MISSING_OUTPUT_VALIDATION: 'WF-MISSING-OUTPUT-VALIDATION',
  UNRESTRICTED_FILESYSTEM_TOOL: 'WF-UNRESTRICTED-FILESYSTEM-TOOL',
  MISSING_RATE_COST_CAP: 'WF-MISSING-RATE-COST-CAP',
} as const;

export type WfRuleIdV2 = (typeof WF_RULE_IDS_V2)[keyof typeof WF_RULE_IDS_V2];

/**
 * Structurally identical to `WorkflowRule` except the id uses the V2 union. `rules.ts`'s
 * `WfRuleId` is a closed union of the canonical ids, so V2 rules cannot reuse it verbatim.
 */
export interface WorkflowRuleV2 extends Omit<WorkflowRule, 'id'> {
  id: WfRuleIdV2;
}

const CODE_KINDS: ReadonlySet<FileKind> = new Set(['js', 'py']);

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Word-bounded alternation of the given (literal) tokens, or null when empty. */
function wordAlt(base: readonly string[], extra?: readonly string[]): RegExp | null {
  const tokens = [...new Set([...base, ...(extra ?? [])].map((t) => t.trim()).filter(Boolean))];
  if (tokens.length === 0) return null;
  return new RegExp(`\\b(?:${tokens.map(escapeRe).join('|')})\\b`);
}

/** Call-required alternation: any token followed by `(`, or null when empty. */
function callAlt(names: readonly string[]): RegExp | null {
  const tokens = [...new Set(names.map((t) => t.trim()).filter(Boolean))];
  if (tokens.length === 0) return null;
  return new RegExp(`(?<![\\w$])(?:${tokens.map(escapeRe).join('|')})\\s*\\(`);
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
}

/** First (leftmost) match of any pattern on each non-comment line. */
function lineHits(file: ScanFile, patterns: readonly RegExp[]): LineHit[] {
  const hits: LineHit[] = [];
  file.lines.forEach((line, index) => {
    if (isCommentLine(line, file.kind)) return;
    let best = -1;
    for (const re of patterns) {
      const m = new RegExp(re.source, re.flags.replace('g', '')).exec(line);
      if (m && (best === -1 || m.index < best)) best = m.index;
    }
    if (best !== -1) hits.push({ index, column: best });
  });
  return hits;
}

function toMatch(file: ScanFile, starts: number[], index: number, column: number, evidence?: string): RuleMatch {
  return {
    startLine: index + 1,
    endLine: index + 1,
    byteOffset: (starts[index] ?? 0) + column,
    evidence: redactSecrets(evidence ?? (file.lines[index] ?? '').trim()),
  };
}

function sortUniq(matches: RuleMatch[]): RuleMatch[] {
  const seen = new Set<string>();
  const out: RuleMatch[] = [];
  for (const m of matches) {
    const k = `${m.startLine}:${m.byteOffset}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(m);
  }
  return out.sort((a, b) => a.startLine - b.startLine || a.byteOffset - b.byteOffset);
}

// ---------------------------------------------------------------------------------------------
// 1. WF-PII-TO-LLM-SINK
// ---------------------------------------------------------------------------------------------
const BASE_PII = ['ssn', 'dob', 'mrn', 'patient_id', 'patientId', 'card_number', 'cardNumber', 'cvv', 'tax_id', 'medical_record', 'socialSecurityNumber'];
const PII_REDACTORS = ['redactPii', 'redactPhi', 'maskPii', 'anonymize'];
const LLM_OR_LOG_SINK = [
  /completions\.create\s*\(/,
  /messages\.create\s*\(/,
  /generateContent\s*\(/,
  /\.invoke\s*\(/,
  /console\.log\s*\(/,
  /\bprint\s*\(/,
  /logger\.(?:info|debug)\s*\(/,
];

const PII_WINDOW = 25;

function detectPiiToLlm(file: ScanFile, cfg: EnterpriseRulesConfig): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  // A redactor only counts when actually CALLED — `anonymize = false` or a bare mention is not a redaction (A11).
  const redactor = callAlt([...PII_REDACTORS, ...(cfg.approvedSanitizers.piiRedactor ?? [])]);
  const fields = [...BASE_PII, ...cfg.protectedDataClasses.map(escapeRe)].sort((a, b) => b.length - a.length);
  const pii = new RegExp(`\\b(?:${fields.join('|')})\\b`);
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  for (const sink of lineHits(file, LLM_OR_LOG_SINK)) {
    const lo = Math.max(0, sink.index - PII_WINDOW);
    const hi = Math.min(file.lines.length, sink.index + PII_WINDOW + 1);
    let piiIndex = -1;
    let piiCol = 0;
    let piiToken = '';
    for (let j = lo; j < hi; j++) {
      const line = file.lines[j] ?? '';
      if (isCommentLine(line, file.kind)) continue;
      const m = pii.exec(line);
      if (m) {
        piiIndex = j;
        piiCol = m.index;
        piiToken = m[0] ?? '';
        break;
      }
    }
    if (piiIndex < 0) continue;
    // Redaction must happen near the sink (same function), not anywhere in the file.
    let redacted = false;
    for (let j = lo; j < hi; j++) {
      const line = file.lines[j] ?? '';
      if (isCommentLine(line, file.kind)) continue;
      if (redactor?.test(line)) {
        redacted = true;
        break;
      }
    }
    if (redacted) continue;
    out.push(toMatch(file, starts, piiIndex, piiCol, `PII field "${piiToken}" flows to an LLM/log sink`));
  }
  return sortUniq(out);
}

// ---------------------------------------------------------------------------------------------
// 2. WF-RAG-CROSS-TENANT-LEAK
// ---------------------------------------------------------------------------------------------
const DIRECT_RAG = /similarity_search|similaritySearch|pinecone|qdrant|weaviate|chroma/;
const VECTOR_CTX = /\b(?:vector|index|embedding|collection)\b/i;
// Real tenant isolation: the marker is passed INTO the query (`tenant_id:`, `filter=`, `namespace:`) —
// a bare `filter` / `namespace` token elsewhere in the file is not isolation (A11).
const TENANT_USED = /\b(?:tenant_id|tenantId|org_id|orgId|namespace)\s*[:=]|\bfilter\s*[=:]/;
const RAG_WINDOW = 10;

function detectRagCrossTenant(file: ScanFile, cfg: EnterpriseRulesConfig): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  const custom = wordAlt(cfg.approvedSanitizers.tenantFilter ?? []);
  const starts = lineStarts(file.lines);
  const hits: LineHit[] = [...lineHits(file, [DIRECT_RAG])];
  for (const hit of lineHits(file, [/\.query\s*\(/])) {
    const win = file.lines.slice(Math.max(0, hit.index - 8), Math.min(file.lines.length, hit.index + 9)).join('\n');
    if (VECTOR_CTX.test(win)) hits.push(hit);
  }
  const out: RuleMatch[] = [];
  for (const hit of hits) {
    const win = file.lines.slice(Math.max(0, hit.index - RAG_WINDOW), Math.min(file.lines.length, hit.index + RAG_WINDOW + 1));
    const isolated = win.some((l) => !isCommentLine(l, file.kind) && (TENANT_USED.test(l) || (custom?.test(l) ?? false)));
    if (isolated) continue;
    out.push(toMatch(file, starts, hit.index, hit.column, 'RAG/vector search without tenant isolation'));
  }
  return sortUniq(out);
}

// ---------------------------------------------------------------------------------------------
// 3. WF-CROSS-TOOL-INJECTION
// ---------------------------------------------------------------------------------------------
const TOOL_SRC = /\b(?:web_search|fetch_url|read_email|scrape|mcp\.callTool|call_tool)\b/;
const FRAME_GUARD = /\b(?:wrapUntrustedData|sanitizeUntrustedText|escapePrompt)\b/;
const SYSTEM_ANCHOR = /role\s*:\s*['"`]system['"`]|\b(?:systemPrompt|system_prompt|instructions)\b/;

function interpolatedRefs(line: string, kind: FileKind): string[] {
  const ids: string[] = [];
  const collect = (expr: string) => {
    for (const m of expr.matchAll(/[A-Za-z_$][\w$]*/g)) if (!ids.includes(m[0]!)) ids.push(m[0]!);
  };
  if (kind === 'js') {
    for (const m of line.matchAll(/\$\{([^}]*)\}/g)) collect(m[1] ?? '');
    for (const m of line.matchAll(/\+\s*([A-Za-z_$][\w$]*(?:\.[\w$]+)*)/g)) collect(m[1] ?? '');
  } else {
    if (/f["'][^"']*\{/.test(line)) for (const m of line.matchAll(/\{([^}]*)\}/g)) collect(m[1] ?? '');
    for (const m of line.matchAll(/\+\s*([A-Za-z_]\w*(?:\.[\w]+)*)/g)) collect(m[1] ?? '');
  }
  return ids;
}

function detectCrossToolInjection(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  const tainted = new Set<string>();
  for (const line of file.lines) {
    if (isCommentLine(line, file.kind)) continue;
    const m = /([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?([^;\n]+)/.exec(line);
    if (m && TOOL_SRC.test(m[2] ?? '')) tainted.add(m[1] ?? '');
  }
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i] ?? '';
    if (isCommentLine(line, file.kind)) continue;
    const refs = interpolatedRefs(line, file.kind);
    const direct = TOOL_SRC.test(line) && /\$\{|f["'][^"']*\{|\+\s*/.test(line);
    const taintedRef = refs.find((r) => tainted.has(r));
    if (!taintedRef && !direct) continue;
    const ctx = file.lines.slice(Math.max(0, i - 2), Math.min(file.lines.length, i + 3));
    if (!ctx.some((l) => !isCommentLine(l, file.kind) && SYSTEM_ANCHOR.test(l))) continue;
    const guard = file.lines
      .slice(Math.max(0, i - 15), Math.min(file.lines.length, i + 16))
      .some((l) => !isCommentLine(l, file.kind) && FRAME_GUARD.test(l));
    if (guard) continue;
    const col = direct ? Math.max(0, line.search(TOOL_SRC)) : Math.max(0, line.indexOf(taintedRef ?? ''));
    out.push(toMatch(file, starts, i, col, 'external tool output interpolated into a system prompt without framing'));
  }
  return sortUniq(out);
}

// ---------------------------------------------------------------------------------------------
// 4. WF-CONFUSED-DEPUTY-IAM
// ---------------------------------------------------------------------------------------------
const CONFUSED_DEPUTY = [
  /\bAdministratorAccess\b/,
  /\broles\/owner\b/,
  /\bSUPABASE_SERVICE_ROLE_KEY\b/,
  /['"]SUPABASE_['"]\s*\+\s*['"]SERVICE_ROLE_KEY['"]/,
  /arn:aws:iam::aws:policy\/AdministratorAccess/,
  /\bPowerUserAccess\b/,
  // `service_role` only as a credential value / env key read — never an equality comparison (A16a).
  /\b(?:["']\s*)?service_role\s*["']?\s*[:=]\s*["']/,
  /\b(?:process\.env|environ|getenv)\s*(?:\.\s*|\[\s*["']|\(\s*['"])service_role\b/,
  // IAM confused-deputy: wildcard Action+Resource or action iam:* (A11).
  /["']Action["']\s*:\s*["']\*["']\s*,\s*["']Resource["']\s*:\s*["']\*["']/,
  /["']Action["']\s*:\s*["']iam:\*["']/,
];

function detectConfusedDeputy(file: ScanFile): RuleMatch[] {
  const starts = lineStarts(file.lines);
  return lineHits(file, CONFUSED_DEPUTY).map((h) => toMatch(file, starts, h.index, h.column));
}

// ---------------------------------------------------------------------------------------------
// 5. WF-UNPINNED-MODEL-ENDPOINT
// ---------------------------------------------------------------------------------------------
const UNPINNED_MODEL = /gpt-4o-latest|gpt-4-turbo-preview|claude-3-5-sonnet-latest|claude-sonnet-latest|gemini-pro(?![\w.-])|gemini-flash-latest/;
const HTTP_BASEURL_ANCHOR = /\b(?:baseURL|base_url|endpoint)\b/i;

function detectUnpinnedModel(file: ScanFile): RuleMatch[] {
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = lineHits(file, [UNPINNED_MODEL]).map((h) => toMatch(file, starts, h.index, h.column));
  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i] ?? '';
    if (isCommentLine(line, file.kind)) continue;
    if (!HTTP_BASEURL_ANCHOR.test(line)) continue;
    const httpIdx = line.indexOf('http://');
    if (httpIdx < 0) continue;
    const host = /http:\/\/([^\s"'`/]+)/.exec(line.slice(httpIdx))?.[1] ?? '';
    if (/^(?:localhost|127\.0\.0\.1|0\.0\.0\.0)/.test(host)) continue;
    out.push(toMatch(file, starts, i, httpIdx, 'unencrypted non-localhost http:// LLM endpoint'));
  }
  return sortUniq(out);
}

// ---------------------------------------------------------------------------------------------
// 6. WF-MISSING-OUTPUT-VALIDATION
// ---------------------------------------------------------------------------------------------
const RAW_LLM_OUT = /choices\[0\]|response\.text|completion\.content|message\.content/;
const JSON_PARSE = /JSON\.parse\s*\(|json\.loads\s*\(/;
// Real schema validators only — `path.parse` / `URL.parse` / `JSON.parse` are not validators (A11).
const SCHEMA_VALIDATOR = /\bzod\b|\.safeParse\s*\(|\bpydantic\b|\bBaseModel\b|model_validate|\bajv\b|\bjsonschema\b/;
const OUT_VALIDATION_WINDOW = 10;

function detectMissingOutputValidation(file: ScanFile, cfg: EnterpriseRulesConfig): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  const custom = wordAlt([], cfg.approvedSanitizers.outputValidator);
  const hasValidator = (l: string) => SCHEMA_VALIDATOR.test(l) || (custom?.test(l) ?? false);
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  for (const hit of lineHits(file, [JSON_PARSE])) {
    const win = file.lines.slice(Math.max(0, hit.index - 2), hit.index + 1).join('\n');
    if (!RAW_LLM_OUT.test(win)) continue;
    // Validation must be applied near the raw-output parse, not on some distant line (A11).
    const nearby = file.lines.slice(Math.max(0, hit.index - OUT_VALIDATION_WINDOW), Math.min(file.lines.length, hit.index + OUT_VALIDATION_WINDOW + 1));
    const validated = nearby.some((l) => !isCommentLine(l, file.kind) && hasValidator(l));
    if (validated) continue;
    out.push(toMatch(file, starts, hit.index, hit.column, 'raw LLM output parsed without schema validation'));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// 7. WF-UNRESTRICTED-FILESYSTEM-TOOL
// ---------------------------------------------------------------------------------------------
const PY_FS = /\bopen\s*\(/;
const PATH_CONFINE_TOKENS = ['confineRelPath', 'is_relative_to', 'commonpath'];
const TOOL_MARKER = /\bargs\.|\bparams\.|\binput\.|@mcp\.tool\b|@tool\b|@function_tool\b|server\.tool\s*\(/;
const FS_WINDOW = 10;

/** `readFile`/`writeFile` family imported directly from `fs` / `node:fs` / `fs/promises`. */
function fsImportAliases(file: ScanFile): string[] {
  const out = new Set<string>();
  for (const m of file.text.matchAll(/import\s+\{([^}]*)\}\s*from\s*['"](?:node:)?fs(?:\/promises)?['"]/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pm = /^\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
      if (pm?.[1] && /^(?:readFile|readFileSync|writeFile|writeFileSync)$/.test(pm[1])) out.add(pm[2] ?? pm[1]);
    }
  }
  return [...out];
}

function detectUnrestrictedFs(file: ScanFile, cfg: EnterpriseRulesConfig): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  const confine = callAlt([...PATH_CONFINE_TOKENS, ...(cfg.approvedSanitizers.pathConfinement ?? [])]);
  if (!file.lines.some((l) => !isCommentLine(l, file.kind) && TOOL_MARKER.test(l))) return [];
  // Dynamic path identifiers: args/input/params members, path-ish field names, and destructured
  // parameter aliases (`async ({ path: p }) => fs.readFileSync(p)`).
  const dynWords = new Set(['file_path', 'filePath']);
  for (const m of file.text.matchAll(/\{\s*([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*(?:[},])/g)) {
    const key = (m[1] ?? '').toLowerCase();
    if (['path', 'file', 'filename', 'filepath', 'file_path', 'dir', 'name', 'folder'].includes(key)) {
      dynWords.add(m[2] ?? m[1] ?? '');
    }
  }
  const dyn = new RegExp(`\\b(?:args|input|params)\\s*\\.\\s*[A-Za-z_$][\\w$]*|\\b(?:${[...dynWords].map(escapeRe).join('|')})\\b`);
  const fsAliases = fsImportAliases(file);
  const aliasPat = fsAliases.length > 0 ? `|(?<![\\w$.])(?:${fsAliases.map(escapeRe).join('|')})\\s*\\(` : '';
  const fsRe =
    file.kind === 'js'
      ? new RegExp(`fs\\.promises\\.(?:readFile|writeFile)\\s*\\(|fs\\.(?:readFileSync|writeFileSync)\\s*\\(${aliasPat}`)
      : PY_FS;
  const starts = lineStarts(file.lines);
  const out: RuleMatch[] = [];
  for (const hit of lineHits(file, [fsRe])) {
    const line = file.lines[hit.index] ?? '';
    if (!dyn.test(line)) continue;
    // Confinement must guard the FS path near this sink, not `process.version.startsWith` (A11).
    const nearby = file.lines.slice(Math.max(0, hit.index - FS_WINDOW), Math.min(file.lines.length, hit.index + FS_WINDOW + 1));
    const confined = nearby.some((l) => !isCommentLine(l, file.kind) && (confine?.test(l) ?? false));
    if (confined) continue;
    out.push(toMatch(file, starts, hit.index, hit.column, 'filesystem call with a dynamic path, no confinement'));
  }
  return sortUniq(out);
}

// ---------------------------------------------------------------------------------------------
// 8. WF-MISSING-RATE-COST-CAP
// ---------------------------------------------------------------------------------------------
const LLM_COMPLETION = /completions\.create\s*\(|messages\.create\s*\(|generateContent\s*\(/;
const CAP_MARKER = /\b(?:max_tokens|maxTokens|maxOutputTokens|max_output_tokens|timeout|rateLimit)\b/;

function detectMissingRateCap(file: ScanFile): RuleMatch[] {
  if (!CODE_KINDS.has(file.kind)) return [];
  if (file.lines.some((l) => !isCommentLine(l, file.kind) && CAP_MARKER.test(l))) return [];
  const starts = lineStarts(file.lines);
  return lineHits(file, [LLM_COMPLETION]).map((h) => toMatch(file, starts, h.index, h.column, 'LLM completion call without a token/timeout/rate cap'));
}

// ---------------------------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------------------------
const EMPTY: EnterpriseRulesConfig = { approvedSanitizers: {}, protectedDataClasses: [], customDenyPatterns: [] };

export function buildRulesV2(config?: EnterpriseRulesConfig | null): WorkflowRuleV2[] {
  const cfg = config ?? EMPTY;
  return [
    {
      id: WF_RULE_IDS_V2.PII_TO_LLM_SINK,
      title: 'PII/PHI/PAN field reaches an LLM or log sink without redaction',
      severity: 'high',
      riskClass: 'credential-exfil',
      productionRisk: 'credential-exfil',
      controlIds: ['OWASP-ASI06', 'GDPR-ART-25', 'HIPAA-164.312-A', 'SOC2-CC6.1'],
      check: 'ssn/dob/mrn/patient_id/patientId/card_number/cardNumber/cvv/tax_id/medical_record or config.protectedDataClasses within ±5 lines of completions.create/messages.create/generateContent/.invoke/console.log/print/logger.info|debug in a file with no redactPii/redactPhi/maskPii/anonymize or approved piiRedactor',
      detect: (f) => detectPiiToLlm(f, cfg),
    },
    {
      id: WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK,
      title: 'Vector/RAG search without tenant isolation',
      severity: 'high',
      riskClass: 'privilege-escalation',
      productionRisk: 'destructive-agency',
      controlIds: ['OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-A', 'ISO42001-A.9.2'],
      check: 'similarity_search/similaritySearch/pinecone/qdrant/weaviate/chroma or .query() near vector/index in a file with no tenant_id/tenantId/org_id/orgId/namespace/filter or approved tenantFilter',
      detect: (f) => detectRagCrossTenant(f, cfg),
    },
    {
      id: WF_RULE_IDS_V2.CROSS_TOOL_INJECTION,
      title: 'External read-tool output interpolated into a system prompt without framing',
      severity: 'high',
      riskClass: 'prompt-injection',
      productionRisk: 'sampling-hijack',
      controlIds: ['OWASP-ASI01', 'NIST-AI-600-1-GV-1.2', 'EU-AI-ACT-ART-15', 'SOC2-CC6.1'],
      check: 'web_search/fetch_url/read_email/scrape/mcp.callTool/call_tool output interpolated (${}, f-string, +) into role:"system"/systemPrompt/system_prompt/instructions with no wrapUntrustedData/sanitizeUntrustedText/escapePrompt framing',
      detect: detectCrossToolInjection,
    },
    {
      id: WF_RULE_IDS_V2.CONFUSED_DEPUTY_IAM,
      title: 'Static super-admin / service-role credential in agent config or handler',
      severity: 'critical',
      riskClass: 'privilege-escalation',
      productionRisk: 'destructive-agency',
      controlIds: ['OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-A', 'GDPR-ART-25'],
      check: 'AdministratorAccess/roles:owner/SUPABASE_SERVICE_ROLE_KEY/service_role/arn:aws:iam::aws:policy/AdministratorAccess/PowerUserAccess in a JS/TS/Python/YAML/JSON file',
      detect: detectConfusedDeputy,
    },
    {
      id: WF_RULE_IDS_V2.UNPINNED_MODEL_ENDPOINT,
      title: 'Mutable unpinned model alias or unencrypted LLM endpoint',
      severity: 'medium',
      riskClass: 'supply-chain-tamper',
      productionRisk: 'rug-pull-drift',
      controlIds: ['OWASP-ASI04', 'SOC2-CC9.2', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3'],
      check: 'gpt-4o-latest/gpt-4-turbo-preview/claude-3-5-sonnet-latest/claude-sonnet-latest/gemini-pro/gemini-flash-latest or a non-localhost http:// baseURL/base_url/endpoint',
      detect: detectUnpinnedModel,
    },
    {
      id: WF_RULE_IDS_V2.MISSING_OUTPUT_VALIDATION,
      title: 'Raw LLM output parsed without schema validation',
      severity: 'high',
      riskClass: 'unconfirmed-prod-mutation',
      productionRisk: 'unconfirmed-prod-mutation',
      controlIds: ['OWASP-ASI02', 'EU-AI-ACT-ART-14', 'SOC2-CC6.1', 'ISO42001-A.9.2'],
      check: 'choices[0]/response.text/completion.content/message.content passed to JSON.parse/json.loads in a file with no zod/.parse/.safeParse/pydantic/BaseModel/model_validate/ajv/jsonschema or approved outputValidator',
      detect: (f) => detectMissingOutputValidation(f, cfg),
    },
    {
      id: WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL,
      title: 'Tool handler reads/writes files with a dynamic path and no confinement',
      severity: 'critical',
      riskClass: 'rce',
      productionRisk: 'rce',
      controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
      check: 'fs.readFileSync/fs.writeFileSync/fs.promises.readFile/fs.promises.writeFile/open() called with args./input./params./file_path/filePath in a tool-handler file with no confineRelPath/startsWith/is_relative_to/commonpath or approved pathConfinement',
      detect: (f) => detectUnrestrictedFs(f, cfg),
    },
    {
      id: WF_RULE_IDS_V2.MISSING_RATE_COST_CAP,
      title: 'LLM completion call without a token/timeout/rate cap',
      severity: 'medium',
      riskClass: 'unbounded-autonomy',
      productionRisk: 'destructive-agency',
      controlIds: ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
      check: 'completions.create/messages.create/generateContent in a file with no max_tokens/maxTokens/maxOutputTokens/max_output_tokens/timeout/rateLimit',
      detect: detectMissingRateCap,
    },
  ];
}
