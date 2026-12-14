/**
 * Zero-dependency Infrastructure-as-Code (Terraform HCL + Kubernetes Multi-Doc YAML) security
 * extractor for `WorkflowGraphIR` and grounded `WF-*` findings.
 *
 * Security & performance guarantees:
 * - Zero external dependencies; O(n) single-pass HCL lexing + bounded structural parsing.
 * - YAML parser strictly caps docs (<= 128), nesting depth (<= 64), and total nodes (<= 10,000),
 *   and NEVER expands YAML anchors/aliases (`&` / `*`) — immune to billion-laughs attacks.
 * - Helm template directives (`{{- ... }}` / `{{ ... }}`) are tolerated without crashing or
 *   producing false positives on Helm charts.
 */
import path from 'node:path';
import { normalizeLf } from '@arx-sec/verifier-kernel';
import type { ExtractedFinding, TextFileInput, WorkflowGraphNode } from './types.js';

export interface IacExtractionResult {
  nodes: WorkflowGraphNode[];
  findings: ExtractedFinding[];
}

export const MAX_YAML_DOCS = 128;
export const MAX_YAML_DEPTH = 64;
export const MAX_YAML_NODES = 10_000;
const MAX_HCL_DEPTH = 64;
const MAX_EMBEDDED_JSON_BYTES = 262_144;

// ---------------------------------------------------------------------------------------
// Shared line/offset helpers
// ---------------------------------------------------------------------------------------

function buildLineStarts(lines: readonly string[]): number[] {
  const starts: number[] = [];
  let off = 0;
  for (const line of lines) {
    starts.push(off);
    off += line.length + 1;
  }
  return starts;
}

function normalizeFileInput(file: TextFileInput): { path: string; text: string; lines: readonly string[]; starts: number[] } {
  const text = normalizeLf(file.text);
  const lines = text.split('\n');
  return { path: file.path.replace(/\\/g, '/'), text, lines, starts: buildLineStarts(lines) };
}

function dedupeFindings(findings: ExtractedFinding[]): ExtractedFinding[] {
  const seen = new Set<string>();
  const out: ExtractedFinding[] = [];
  for (const f of findings) {
    const key = `${f.ruleId}:${f.startLine}:${f.byteOffset}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out.sort((a, b) => a.startLine - b.startLine || a.byteOffset - b.byteOffset || a.ruleId.localeCompare(b.ruleId));
}

// ---------------------------------------------------------------------------------------
// Part 1: Zero-Dependency Terraform HCL Lexer & Structural Inspector
// ---------------------------------------------------------------------------------------

type HclTokKind = 'ident' | 'string' | 'heredoc' | 'number' | 'punct' | 'eof';

interface HclToken {
  kind: HclTokKind;
  value: string;
  raw: string;
  line: number;
  offset: number;
  end: number;
  /** For heredocs, the 1-based line where the body starts (line after `<<EOF`). */
  bodyStartLine?: number;
}

function tokenizeHcl(src: string): HclToken[] {
  const tokens: HclToken[] = [];
  const n = src.length;
  let i = 0;
  let line = 1;

  while (i < n) {
    const ch = src[i] as string;
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\f') {
      i++;
      continue;
    }
    if (ch === '\n') {
      line++;
      i++;
      continue;
    }

    // `#` or `//` line comment
    if (ch === '#' || (ch === '/' && src[i + 1] === '/')) {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }

    // `/* ... */` block comment
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n) {
        if (src[i] === '*' && src[i + 1] === '/') {
          i += 2;
          break;
        }
        if (src[i] === '\n') line++;
        i++;
      }
      continue;
    }

    // Heredoc `<<EOF` or `<<-EOF`
    if (ch === '<' && src[i + 1] === '<') {
      const m = /^<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*(?:\n|$)/.exec(src.slice(i));
      if (m) {
        const start = i;
        const startLine = line;
        const indented = m[1] === '-';
        const delim = m[2] as string;
        i += m[0].length;
        if (m[0].endsWith('\n')) line++;
        const bodyStart = i;
        const bodyStartLine = line;
        let bodyEnd = n;
        while (i < n) {
          let lineEnd = src.indexOf('\n', i);
          if (lineEnd < 0) lineEnd = n;
          const curLine = src.slice(i, lineEnd);
          const candidate = indented ? curLine.trim() : curLine.trimEnd();
          if (candidate === delim) {
            bodyEnd = i;
            i = lineEnd < n ? lineEnd + 1 : n;
            if (lineEnd < n) line++;
            break;
          }
          i = lineEnd < n ? lineEnd + 1 : n;
          if (lineEnd < n) line++;
        }
        const value = src.slice(bodyStart, bodyEnd);
        tokens.push({
          kind: 'heredoc',
          value,
          raw: src.slice(start, i),
          line: startLine,
          offset: start,
          end: i,
          bodyStartLine,
        });
        continue;
      }
    }

    // Double-quoted HCL string (handles escapes and `${...}` interpolations containing quotes)
    if (ch === '"') {
      const start = i;
      const startLine = line;
      i++;
      let interpDepth = 0;
      let val = '';
      while (i < n) {
        const c = src[i] as string;
        if (c === '\n') {
          line++;
          val += c;
          i++;
          continue;
        }
        if (c === '\\' && i + 1 < n) {
          const nxt = src[i + 1] as string;
          val += nxt === 'n' ? '\n' : nxt === 't' ? '\t' : nxt === 'r' ? '\r' : nxt;
          i += 2;
          continue;
        }
        if (c === '$' && src[i + 1] === '{') {
          interpDepth++;
          val += '${';
          i += 2;
          continue;
        }
        if (interpDepth > 0) {
          if (c === '{') interpDepth++;
          else if (c === '}') interpDepth--;
          val += c;
          i++;
          continue;
        }
        if (c === '"') {
          i++;
          break;
        }
        val += c;
        i++;
      }
      tokens.push({ kind: 'string', value: val, raw: src.slice(start, i), line: startLine, offset: start, end: i });
      continue;
    }

    // Identifier
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i++;
      while (i < n && /[A-Za-z0-9_-]/.test(src[i] as string)) i++;
      const raw = src.slice(start, i);
      tokens.push({ kind: 'ident', value: raw, raw, line, offset: start, end: i });
      continue;
    }

    // Number
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < n && /[0-9._eE+-]/.test(src[i] as string)) {
        if ((src[i] === '+' || src[i] === '-') && !/[eE]/.test(src[i - 1] ?? '')) break;
        i++;
      }
      const raw = src.slice(start, i);
      tokens.push({ kind: 'number', value: raw, raw, line, offset: start, end: i });
      continue;
    }

    // Single-char punctuator/operator
    tokens.push({ kind: 'punct', value: ch, raw: ch, line, offset: i, end: i + 1 });
    i++;
  }

  tokens.push({ kind: 'eof', value: '', raw: '', line, offset: n, end: n });
  return tokens;
}

interface HclValue {
  kind: 'string' | 'number' | 'bool' | 'null' | 'list' | 'object' | 'expr';
  value: unknown;
  line: number;
  offset: number;
}

interface HclBlock {
  type: string;
  labels: string[];
  attrs: Map<string, HclValue>;
  blocks: HclBlock[];
  startLine: number;
  endLine: number;
  offset: number;
}

function matchHclBrace(tokens: readonly HclToken[], openIdx: number, open: string, close: string): number {
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i++) {
    const t = tokens[i] as HclToken;
    if (t.kind === 'eof') return i;
    if (t.kind === 'punct') {
      if (t.value === open) depth++;
      else if (t.value === close) {
        depth--;
        if (depth === 0) return i;
      }
    }
  }
  return tokens.length - 1;
}

function parseHclExpr(tokens: readonly HclToken[], pos: number, depth: number): { val: HclValue; next: number } {
  const tok = tokens[pos] as HclToken;
  if (depth > MAX_HCL_DEPTH || tok.kind === 'eof') {
    return { val: { kind: 'null', value: null, line: tok.line, offset: tok.offset }, next: Math.min(pos + 1, tokens.length - 1) };
  }

  // String or heredoc
  if (tok.kind === 'string' || tok.kind === 'heredoc') {
    return { val: { kind: 'string', value: tok.value, line: tok.line, offset: tok.offset }, next: pos + 1 };
  }

  // Number
  if (tok.kind === 'number') {
    return { val: { kind: 'number', value: Number(tok.value), line: tok.line, offset: tok.offset }, next: pos + 1 };
  }

  // List `[...]`
  if (tok.kind === 'punct' && tok.value === '[') {
    const closeIdx = matchHclBrace(tokens, pos, '[', ']');
    const items: HclValue[] = [];
    let k = pos + 1;
    while (k < closeIdx) {
      const cur = tokens[k] as HclToken;
      if (cur.kind === 'punct' && cur.value === ',') {
        k++;
        continue;
      }
      // Handle `for x in y : z` list comprehension gracefully by skipping to close
      if (cur.kind === 'ident' && cur.value === 'for') {
        return { val: { kind: 'expr', value: '[for ...]', line: tok.line, offset: tok.offset }, next: closeIdx + 1 };
      }
      const res = parseHclExpr(tokens, k, depth + 1);
      items.push(res.val);
      k = Math.max(res.next, k + 1);
    }
    return { val: { kind: 'list', value: items, line: tok.line, offset: tok.offset }, next: closeIdx + 1 };
  }

  // Object `{ ... }`
  if (tok.kind === 'punct' && tok.value === '{') {
    const closeIdx = matchHclBrace(tokens, pos, '{', '}');
    const obj = new Map<string, HclValue>();
    let k = pos + 1;
    while (k < closeIdx) {
      const keyTok = tokens[k] as HclToken;
      if (keyTok.kind === 'punct' && (keyTok.value === ',' || keyTok.value === ';')) {
        k++;
        continue;
      }
      if (keyTok.kind === 'ident' && keyTok.value === 'for') {
        return { val: { kind: 'expr', value: '{for ...}', line: tok.line, offset: tok.offset }, next: closeIdx + 1 };
      }
      if ((keyTok.kind === 'ident' || keyTok.kind === 'string') && tokens[k + 1]?.kind === 'punct' && (tokens[k + 1]?.value === '=' || tokens[k + 1]?.value === ':')) {
        const res = parseHclExpr(tokens, k + 2, depth + 1);
        obj.set(keyTok.value, res.val);
        k = Math.max(res.next, k + 2);
      } else {
        k++;
      }
    }
    return { val: { kind: 'object', value: obj, line: tok.line, offset: tok.offset }, next: closeIdx + 1 };
  }

  // Function call `jsonencode(...)` or other call / identifier reference
  if (tok.kind === 'ident') {
    if (tok.value === 'true' || tok.value === 'false') {
      return { val: { kind: 'bool', value: tok.value === 'true', line: tok.line, offset: tok.offset }, next: pos + 1 };
    }
    if (tok.value === 'null') {
      return { val: { kind: 'null', value: null, line: tok.line, offset: tok.offset }, next: pos + 1 };
    }
    if (tok.value === 'jsonencode' && tokens[pos + 1]?.kind === 'punct' && tokens[pos + 1]?.value === '(') {
      const closeIdx = matchHclBrace(tokens, pos + 1, '(', ')');
      const inner = parseHclExpr(tokens, pos + 2, depth + 1);
      return { val: inner.val, next: closeIdx + 1 };
    }
    // Consume dotted/indexed reference or function call expression (e.g. `data.aws_caller_identity.current.id`)
    let k = pos + 1;
    const parts = [tok.value];
    while (k < tokens.length) {
      const cur = tokens[k] as HclToken;
      if (cur.kind === 'punct' && cur.value === '.' && tokens[k + 1]?.kind === 'ident') {
        parts.push('.', (tokens[k + 1] as HclToken).value);
        k += 2;
      } else if (cur.kind === 'punct' && cur.value === '(') {
        const c = matchHclBrace(tokens, k, '(', ')');
        parts.push('(...)');
        k = c + 1;
      } else if (cur.kind === 'punct' && cur.value === '[') {
        const c = matchHclBrace(tokens, k, '[', ']');
        parts.push('[...]');
        k = c + 1;
      } else {
        break;
      }
    }
    // Skip trailing binary ops on same line (e.g. `var.days * 86400`)
    while (
      k < tokens.length &&
      tokens[k]?.line === tok.line &&
      tokens[k]?.kind === 'punct' &&
      ['+', '-', '*', '/', '?', ':'].includes((tokens[k] as HclToken).value)
    ) {
      const rhs = parseHclExpr(tokens, k + 1, depth + 1);
      k = Math.max(rhs.next, k + 1);
    }
    return { val: { kind: 'expr', value: parts.join(''), line: tok.line, offset: tok.offset }, next: k };
  }

  // Parenthesized expression
  if (tok.kind === 'punct' && tok.value === '(') {
    const closeIdx = matchHclBrace(tokens, pos, '(', ')');
    const inner = parseHclExpr(tokens, pos + 1, depth + 1);
    return { val: inner.val, next: closeIdx + 1 };
  }

  return { val: { kind: 'expr', value: tok.raw, line: tok.line, offset: tok.offset }, next: pos + 1 };
}

function parseHclBlockBody(
  tokens: readonly HclToken[],
  openBraceIdx: number,
  closeBraceIdx: number,
  depth: number,
): { attrs: Map<string, HclValue>; blocks: HclBlock[] } {
  const attrs = new Map<string, HclValue>();
  const blocks: HclBlock[] = [];
  if (depth > MAX_HCL_DEPTH) return { attrs, blocks };

  let i = openBraceIdx + 1;
  while (i < closeBraceIdx) {
    const t = tokens[i] as HclToken;
    if (t.kind !== 'ident') {
      i++;
      continue;
    }

    // Attribute assignment: `key = expr`
    if (tokens[i + 1]?.kind === 'punct' && tokens[i + 1]?.value === '=') {
      const res = parseHclExpr(tokens, i + 2, depth + 1);
      attrs.set(t.value, res.val);
      i = Math.max(res.next, i + 2);
      continue;
    }

    // Nested block: `type ["label" ...] { ... }`
    let k = i + 1;
    const labels: string[] = [];
    while (k < closeBraceIdx && (tokens[k]?.kind === 'string' || tokens[k]?.kind === 'ident')) {
      labels.push((tokens[k] as HclToken).value);
      k++;
    }
    if (k < closeBraceIdx && tokens[k]?.kind === 'punct' && tokens[k]?.value === '{') {
      const nestedClose = matchHclBrace(tokens, k, '{', '}');
      const body = parseHclBlockBody(tokens, k, nestedClose, depth + 1);
      blocks.push({
        type: t.value,
        labels,
        attrs: body.attrs,
        blocks: body.blocks,
        startLine: t.line,
        endLine: (tokens[nestedClose] as HclToken).line,
        offset: t.offset,
      });
      i = nestedClose + 1;
      continue;
    }

    i++;
  }

  return { attrs, blocks };
}

function parseHclTopLevel(tokens: readonly HclToken[]): HclBlock[] {
  const blocks: HclBlock[] = [];
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i] as HclToken;
    if (t.kind === 'eof') break;
    if (t.kind !== 'ident') {
      i++;
      continue;
    }
    let k = i + 1;
    const labels: string[] = [];
    while (k < tokens.length && (tokens[k]?.kind === 'string' || tokens[k]?.kind === 'ident')) {
      labels.push((tokens[k] as HclToken).value);
      k++;
    }
    if (tokens[k]?.kind === 'punct' && tokens[k]?.value === '{') {
      const closeIdx = matchHclBrace(tokens, k, '{', '}');
      const body = parseHclBlockBody(tokens, k, closeIdx, 1);
      blocks.push({
        type: t.value,
        labels,
        attrs: body.attrs,
        blocks: body.blocks,
        startLine: t.line,
        endLine: (tokens[closeIdx] as HclToken).line,
        offset: t.offset,
      });
      i = closeIdx + 1;
      continue;
    }
    i++;
  }
  return blocks;
}

function hclValToJs(v: HclValue | undefined, depth = 0): unknown {
  if (!v || depth > MAX_HCL_DEPTH) return undefined;
  if (v.kind === 'list') return (v.value as HclValue[]).map((item) => hclValToJs(item, depth + 1));
  if (v.kind === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, val] of v.value as Map<string, HclValue>) {
      out[k] = hclValToJs(val, depth + 1);
    }
    return out;
  }
  return v.value;
}

function checkJsonNestingDepth(text: string, maxDepth: number): boolean {
  let depth = 0;
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    if (inStr) {
      if (c === '\\') {
        i++;
        continue;
      }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') {
      inStr = true;
      continue;
    }
    if (c === '{' || c === '[') {
      depth++;
      if (depth > maxDepth) return false;
    } else if (c === '}' || c === ']') {
      depth = Math.max(0, depth - 1);
    }
  }
  return true;
}

function safeParseEmbeddedJson(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed.length > MAX_EMBEDDED_JSON_BYTES) return null;
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return null;
  if (!checkJsonNestingDepth(trimmed, MAX_HCL_DEPTH)) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

function toStringList(v: unknown): string[] {
  if (typeof v === 'string') return [v];
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string');
  return [];
}

function extractPrincipalStrings(principal: unknown): string[] {
  if (typeof principal === 'string') return [principal];
  if (Array.isArray(principal)) return principal.filter((x): x is string => typeof x === 'string');
  if (principal && typeof principal === 'object') {
    const out: string[] = [];
    for (const val of Object.values(principal as Record<string, unknown>)) {
      out.push(...toStringList(val));
    }
    return out;
  }
  return [];
}

const KMS_SCOPED_ACTIONS = new Set([
  'kms:decrypt',
  'kms:describekey',
  'kms:generatedatakey',
  'kms:generatedatakey*',
  'kms:generatedatakeywithoutplaintext',
  'kms:encrypt',
  'kms:reencrypt*',
  'kms:reencryptfrom',
  'kms:reencryptto',
  'kms:creategrant',
  'kms:listgrants',
  'kms:revokegrant',
]);

interface NormalizedIamStatement {
  effect: string;
  actions: string[];
  resources: string[];
  principals: string[];
  line: number;
  offset: number;
}

function inspectIamStatement(
  stmt: NormalizedIamStatement,
  resourceType: string,
  lines: readonly string[],
  findings: ExtractedFinding[],
): void {
  const effect = stmt.effect.toLowerCase();
  // Zero-FP exemption 1: NEVER flag Deny statements
  if (effect === 'deny') return;

  const actionsLower = stmt.actions.map((a) => a.toLowerCase());
  const hasWildcardAction = actionsLower.includes('*') || actionsLower.includes('*:*');
  const hasIamWildcard = actionsLower.includes('iam:*');
  const hasServiceWildcard = actionsLower.some((a) => /^[a-z0-9-]+:\*$/.test(a));
  const hasAssumeRole = actionsLower.includes('sts:assumerole') || actionsLower.includes('sts:*');
  const hasWildcardResource = stmt.resources.some((r) => r.trim() === '*');
  const hasWildcardPrincipal = stmt.principals.some((p) => p.trim() === '*');

  // Zero-FP exemption 2: AWS KMS key policies (root-account delegation and scoped KMS usage on Resource="*")
  if (resourceType === 'aws_kms_key' && !hasWildcardPrincipal) {
    const isRootDelegation =
      stmt.principals.some((p) => /:root$/i.test(p.trim())) &&
      actionsLower.length > 0 &&
      actionsLower.every((a) => a === 'kms:*' || KMS_SCOPED_ACTIONS.has(a));
    const isScopedKmsUsage =
      actionsLower.length > 0 && actionsLower.every((a) => KMS_SCOPED_ACTIONS.has(a));
    if (isRootDelegation || isScopedKmsUsage) return;
  }

  let reason: string | null = null;
  if (hasWildcardAction) {
    reason = 'IAM Allow statement grants wildcard Action "*"';
  } else if (hasIamWildcard) {
    reason = 'IAM Allow statement grants wildcard "iam:*" privileges';
  } else if (hasAssumeRole && (hasWildcardResource || hasWildcardPrincipal)) {
    reason = 'IAM Allow statement permits sts:AssumeRole with wildcard Resource or Principal';
  } else if (hasWildcardPrincipal) {
    reason = 'IAM Allow statement grants access to wildcard Principal "*"';
  } else if (hasServiceWildcard && hasWildcardResource) {
    reason = 'IAM Allow statement grants broad service wildcard action on Resource "*"';
  }

  if (reason) {
    const evidence = (lines[stmt.line - 1] ?? '').trim() || reason;
    findings.push({
      ruleId: 'WF-CONFUSED-DEPUTY-IAM',
      startLine: stmt.line,
      endLine: stmt.line,
      byteOffset: stmt.offset,
      evidence: evidence.slice(0, 240),
      checkDetail: `Terraform ${resourceType}: ${reason}`,
    });
  }
}

function getCaseInsensitive(obj: Record<string, unknown>, key: string): unknown {
  const lower = key.toLowerCase();
  for (const [k, v] of Object.entries(obj)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}

function inspectJsonPolicyObject(
  policyObj: unknown,
  resourceType: string,
  fallbackLine: number,
  fallbackOffset: number,
  lines: readonly string[],
  findings: ExtractedFinding[],
): void {
  if (!policyObj || typeof policyObj !== 'object' || Array.isArray(policyObj)) return;
  const topRec = policyObj as Record<string, unknown>;
  const rawStmts = getCaseInsensitive(topRec, 'statement');
  const stmts = Array.isArray(rawStmts)
    ? rawStmts
    : rawStmts && typeof rawStmts === 'object'
      ? [rawStmts]
      : getCaseInsensitive(topRec, 'action') !== undefined || getCaseInsensitive(topRec, 'actions') !== undefined
        ? [topRec]
        : [];
  for (const s of stmts) {
    if (!s || typeof s !== 'object' || Array.isArray(s)) continue;
    const rec = s as Record<string, unknown>;
    const effectRaw = getCaseInsensitive(rec, 'effect');
    const effect = typeof effectRaw === 'string' ? effectRaw : 'Allow';
    const actions = toStringList(getCaseInsensitive(rec, 'action') ?? getCaseInsensitive(rec, 'actions'));
    const resources = toStringList(getCaseInsensitive(rec, 'resource') ?? getCaseInsensitive(rec, 'resources'));
    const principals = extractPrincipalStrings(getCaseInsensitive(rec, 'principal') ?? getCaseInsensitive(rec, 'principals'));
    inspectIamStatement(
      { effect, actions, resources, principals, line: fallbackLine, offset: fallbackOffset },
      resourceType,
      lines,
      findings,
    );
  }
}

function inspectHclStatementBlock(
  stmtBlock: HclBlock,
  resourceType: string,
  lines: readonly string[],
  findings: ExtractedFinding[],
): void {
  const effectVal = hclValToJs(stmtBlock.attrs.get('effect'));
  // In HCL `aws_iam_policy_document`, omitted `effect` defaults to `"Allow"`.
  const effect = typeof effectVal === 'string' ? effectVal : 'Allow';
  const actions = toStringList(hclValToJs(stmtBlock.attrs.get('actions')));
  const resources = toStringList(hclValToJs(stmtBlock.attrs.get('resources')));
  const principals: string[] = [];
  for (const nested of stmtBlock.blocks) {
    if (nested.type === 'principals') {
      principals.push(...toStringList(hclValToJs(nested.attrs.get('identifiers'))));
    } else if (nested.type === 'dynamic' && nested.labels[0] === 'principals') {
      for (const contentBlk of nested.blocks) {
        if (contentBlk.type === 'content') {
          principals.push(...toStringList(hclValToJs(contentBlk.attrs.get('identifiers'))));
        }
      }
    }
  }
  inspectIamStatement(
    { effect, actions, resources, principals, line: stmtBlock.startLine, offset: stmtBlock.offset },
    resourceType,
    lines,
    findings,
  );
}

function findPolicyLineInHcl(
  val: HclValue,
  rawLines: readonly string[],
  starts: readonly number[],
): { line: number; offset: number } {
  // If we have a heredoc or jsonencode spanning multiple lines, try to pinpoint the first wildcard line inside it
  const startIdx = Math.max(0, val.line - 1);
  for (let i = startIdx; i < Math.min(rawLines.length, startIdx + 40); i++) {
    const l = rawLines[i] ?? '';
    if (/["'](?:Action|Resource|Principal)["']?\s*[:=]\s*(?:\[\s*)?["'](?:\*|iam:\*)["']/i.test(l)) {
      return { line: i + 1, offset: (starts[i] ?? 0) + Math.max(0, l.search(/\S/)) };
    }
  }
  return { line: val.line, offset: val.offset };
}

export function extractTerraformFindings(file: TextFileInput): IacExtractionResult {
  const norm = normalizeFileInput(file);
  const tokens = tokenizeHcl(norm.text);
  const topBlocks = parseHclTopLevel(tokens);
  const nodes: WorkflowGraphNode[] = [];
  const findings: ExtractedFinding[] = [];

  for (const blk of topBlocks) {
    if (blk.type !== 'resource' && blk.type !== 'data') continue;
    const resourceType = blk.labels[0] ?? 'unknown';
    const resourceName = blk.labels[1] ?? 'unnamed';
    const symbolName = `${resourceType}.${resourceName}`;

    nodes.push({
      id: `${norm.path}::${blk.type}.${symbolName}`,
      filePath: norm.path,
      symbolName,
      kind: 'iac-resource',
      language: 'hcl',
      startLine: blk.startLine,
      endLine: blk.endLine,
      exported: true,
      framework: 'terraform',
      sinks: [],
      guards: [],
      callees: [],
    });

    // Exemption: Azure NSGs / security rules are network rules, never IAM confused-deputy
    if (resourceType === 'azurerm_network_security_group' || resourceType === 'azurerm_network_security_rule') {
      continue;
    }

    // 1. Inspect `policy` / `assume_role_policy` attributes (heredoc JSON or jsonencode({...}))
    for (const attrName of ['policy', 'assume_role_policy'] as const) {
      const val = blk.attrs.get(attrName);
      if (!val) continue;
      const loc = findPolicyLineInHcl(val, norm.lines, norm.starts);
      if (val.kind === 'string' && typeof val.value === 'string') {
        const parsed = safeParseEmbeddedJson(val.value);
        if (parsed) inspectJsonPolicyObject(parsed, resourceType, loc.line, loc.offset, norm.lines, findings);
      } else if (val.kind === 'object') {
        inspectJsonPolicyObject(hclValToJs(val), resourceType, loc.line, loc.offset, norm.lines, findings);
      }
    }

    // 2. Inspect `inline_policy { policy = ... }` nested blocks
    for (const nested of blk.blocks) {
      if (nested.type === 'inline_policy') {
        const val = nested.attrs.get('policy');
        if (!val) continue;
        const loc = findPolicyLineInHcl(val, norm.lines, norm.starts);
        if (val.kind === 'string' && typeof val.value === 'string') {
          const parsed = safeParseEmbeddedJson(val.value);
          if (parsed) inspectJsonPolicyObject(parsed, resourceType, loc.line, loc.offset, norm.lines, findings);
        } else if (val.kind === 'object') {
          inspectJsonPolicyObject(hclValToJs(val), resourceType, loc.line, loc.offset, norm.lines, findings);
        }
      }
    }

    // 3. Inspect `data "aws_iam_policy_document"` `statement { ... }` and `dynamic "statement" { content { ... } }`
    if (resourceType === 'aws_iam_policy_document') {
      for (const nested of blk.blocks) {
        if (nested.type === 'statement') {
          inspectHclStatementBlock(nested, resourceType, norm.lines, findings);
        } else if (nested.type === 'dynamic' && nested.labels[0] === 'statement') {
          for (const contentBlk of nested.blocks) {
            if (contentBlk.type === 'content') {
              inspectHclStatementBlock(contentBlk, resourceType, norm.lines, findings);
            }
          }
        }
      }
    }

    // 4. AWS managed admin policy attachments (`policy_arn` and `aws_iam_role.managed_policy_arns`)
    const policyArn = blk.attrs.get('policy_arn');
    if (policyArn && typeof policyArn.value === 'string' && /\/(?:AdministratorAccess|PowerUserAccess|IAMFullAccess)\b/.test(policyArn.value)) {
      findings.push({
        ruleId: 'WF-CONFUSED-DEPUTY-IAM',
        startLine: policyArn.line,
        endLine: policyArn.line,
        byteOffset: policyArn.offset,
        evidence: (norm.lines[policyArn.line - 1] ?? '').trim().slice(0, 240),
        checkDetail: `Terraform ${resourceType} attaches broad AWS managed policy "${policyArn.value}"`,
      });
    }
    const managedPolicyArns = blk.attrs.get('managed_policy_arns');
    if (managedPolicyArns && managedPolicyArns.kind === 'list') {
      for (const item of managedPolicyArns.value as HclValue[]) {
        if (typeof item.value === 'string' && /\/(?:AdministratorAccess|PowerUserAccess|IAMFullAccess)\b/.test(item.value)) {
          findings.push({
            ruleId: 'WF-CONFUSED-DEPUTY-IAM',
            startLine: item.line,
            endLine: item.line,
            byteOffset: item.offset,
            evidence: (norm.lines[item.line - 1] ?? '').trim().slice(0, 240),
            checkDetail: `Terraform ${resourceType} attaches broad AWS managed policy "${item.value}" via managed_policy_arns`,
          });
        }
      }
    }

    // 5. GCP IAM broad roles (`roles/owner`, `roles/editor`)
    if (/^google_.*_iam_(?:member|binding)$/.test(resourceType)) {
      const roleAttr = blk.attrs.get('role');
      if (roleAttr && typeof roleAttr.value === 'string' && /^roles\/(?:owner|editor)$/i.test(roleAttr.value.trim())) {
        findings.push({
          ruleId: 'WF-CONFUSED-DEPUTY-IAM',
          startLine: roleAttr.line,
          endLine: roleAttr.line,
          byteOffset: roleAttr.offset,
          evidence: (norm.lines[roleAttr.line - 1] ?? '').trim().slice(0, 240),
          checkDetail: `Terraform ${resourceType} grants broad GCP primitive role "${roleAttr.value}"`,
        });
      }
    }

    // 6. Azure IAM subscription-root Owner / Contributor role assignments
    if (resourceType === 'azurerm_role_assignment') {
      const roleAttr = blk.attrs.get('role_definition_name');
      const scopeAttr = blk.attrs.get('scope');
      if (roleAttr && typeof roleAttr.value === 'string' && /^(?:Owner|Contributor)$/i.test(roleAttr.value.trim())) {
        const scopeText = typeof scopeAttr?.value === 'string' ? scopeAttr.value : '';
        const isNarrowResource =
          /\/(?:resourceGroups|providers|vaults|storageAccounts|containers)\//i.test(scopeText) &&
          !/^\/subscriptions\/[^/]+\/?$/i.test(scopeText);
        if (!isNarrowResource) {
          findings.push({
            ruleId: 'WF-CONFUSED-DEPUTY-IAM',
            startLine: roleAttr.line,
            endLine: roleAttr.line,
            byteOffset: roleAttr.offset,
            evidence: (norm.lines[roleAttr.line - 1] ?? '').trim().slice(0, 240),
            checkDetail: `Terraform azurerm_role_assignment grants broad Azure role "${roleAttr.value}" at subscription scope`,
          });
        }
      }
    }
  }

  return { nodes, findings: dedupeFindings(findings) };
}

// ---------------------------------------------------------------------------------------
// Part 2: Bounded, Anchor-Safe, Line-Tracked YAML Parser (Shared with OpenAPI)
// ---------------------------------------------------------------------------------------

export interface YamlNode {
  kind: 'map' | 'seq' | 'scalar';
  /** Map: Record<string, YamlNode>; Seq: YamlNode[]; Scalar: string | number | boolean | null. */
  value: unknown;
  /** 1-based line number in the original file. */
  line: number;
  /** UTF-16 byte offset in the normalized file. */
  offset: number;
}

interface YamlLine {
  indent: number;
  content: string;
  line: number;
  offset: number;
}

function stripYamlInlineComment(line: string): string {
  let inS = false;
  let inD = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i] as string;
    if (inS) {
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '\\') {
        i++;
        continue;
      }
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
    if (c === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i);
    }
  }
  return line;
}

function isHelmTemplateLine(trimmed: string): boolean {
  return /^\{\{-?[\s\S]*-?\}\}$/.test(trimmed);
}

/** Splits `key: rest` at the first `:` outside quotes/Helm braces followed by whitespace or EOL. */
function splitYamlKeyVal(text: string): { key: string; rest: string } | null {
  let inS = false;
  let inD = false;
  let braceDepth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    if (inS) {
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '\\') {
        i++;
        continue;
      }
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
    if (c === '{') {
      braceDepth++;
      continue;
    }
    if (c === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
      continue;
    }
    if (c === ':' && braceDepth === 0) {
      const next = text[i + 1];
      if (next === undefined || next === ' ' || next === '\t') {
        const rawKey = text.slice(0, i).trim();
        const key = unquoteScalarKey(rawKey);
        if (key === '') return null;
        return { key, rest: text.slice(i + 1).trim() };
      }
    }
  }
  return null;
}

function unquoteScalarKey(raw: string): string {
  if ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) {
    return raw.slice(1, -1);
  }
  return raw;
}

/** Strips any leading YAML anchor `&name` or tag `!!type` without ever storing or expanding it. */
function stripAnchorOrTag(raw: string): string {
  let s = raw.trim();
  while (s.startsWith('&') || s.startsWith('!')) {
    const sp = s.search(/\s/);
    if (sp < 0) return '';
    s = s.slice(sp + 1).trim();
  }
  return s;
}

function splitFlowItems(inner: string): string[] {
  const out: string[] = [];
  let cur = '';
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i] as string;
    if (inS) {
      cur += c;
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      cur += c;
      if (c === '\\' && i + 1 < inner.length) {
        cur += inner[++i] as string;
        continue;
      }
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
    if (c === '[' || c === '{') {
      depth++;
      cur += c;
      continue;
    }
    if (c === ']' || c === '}') {
      depth = Math.max(0, depth - 1);
      cur += c;
      continue;
    }
    if (c === ',' && depth === 0) {
      if (cur.trim() !== '') out.push(cur.trim());
      cur = '';
      continue;
    }
    cur += c;
  }
  if (cur.trim() !== '') out.push(cur.trim());
  return out;
}

function parseYamlScalarNode(
  rawText: string,
  line: number,
  offset: number,
  depth: number,
  budget: { nodes: number },
): YamlNode {
  if (++budget.nodes > MAX_YAML_NODES || depth > MAX_YAML_DEPTH) {
    return { kind: 'scalar', value: null, line, offset };
  }
  const t = stripAnchorOrTag(rawText);
  if (t === '' || t === 'null' || t === '~') return { kind: 'scalar', value: null, line, offset };
  // Never expand YAML aliases (`*anchor`) — keep as opaque literal string!
  if (t.startsWith('*')) return { kind: 'scalar', value: t, line, offset };
  if (t === 'true' || t === 'True' || t === 'TRUE') return { kind: 'scalar', value: true, line, offset };
  if (t === 'false' || t === 'False' || t === 'FALSE') return { kind: 'scalar', value: false, line, offset };
  if (/^-?\d+(?:\.\d+)?$/.test(t)) return { kind: 'scalar', value: Number(t), line, offset };

  // Flow sequence `[a, b]`
  if (t.startsWith('[') && t.endsWith(']')) {
    const items = splitFlowItems(t.slice(1, -1)).map((p) => parseYamlScalarNode(p, line, offset, depth + 1, budget));
    return { kind: 'seq', value: items, line, offset };
  }

  // Flow map `{ a: 1, b: 2 }` (ignore Helm `{{ ... }}`)
  if (t.startsWith('{') && t.endsWith('}') && !t.startsWith('{{')) {
    const map: Record<string, YamlNode> = {};
    for (const part of splitFlowItems(t.slice(1, -1))) {
      const kv = splitYamlKeyVal(part);
      if (kv) map[kv.key] = parseYamlScalarNode(kv.rest, line, offset, depth + 1, budget);
    }
    return { kind: 'map', value: map, line, offset };
  }

  if (t.startsWith("'") && t.endsWith("'") && t.length >= 2) {
    return { kind: 'scalar', value: t.slice(1, -1).replace(/''/g, "'"), line, offset };
  }
  if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) {
    const unescaped = t.slice(1, -1).replace(/\\([\\"ntr])/g, (_, c: string) =>
      c === 'n' ? '\n' : c === 't' ? '\t' : c === 'r' ? '\r' : c,
    );
    return { kind: 'scalar', value: unescaped, line, offset };
  }

  return { kind: 'scalar', value: t, line, offset };
}

/**
 * Parses a single YAML document into a line-tracked `YamlNode` tree.
 * Enforces `MAX_YAML_DEPTH` (64) and `MAX_YAML_NODES` (10,000), skips Helm template directives,
 * and NEVER expands YAML anchors or aliases.
 */
export function parseBoundedYaml(
  docLines: readonly string[],
  startLine1Based: number,
  fileLineStarts: readonly number[],
): YamlNode | null {
  const rows: YamlLine[] = [];
  for (let i = 0; i < docLines.length; i++) {
    const raw = docLines[i] ?? '';
    const trimmedAll = raw.trim();
    if (trimmedAll === '' || trimmedAll === '...' || isHelmTemplateLine(trimmedAll)) continue;
    const stripped = stripYamlInlineComment(raw).trimEnd();
    const content = stripped.trim();
    if (content === '' || isHelmTemplateLine(content)) continue;
    const indent = stripped.length - stripped.trimStart().length;
    const lineNum = startLine1Based + i;
    const lineOff = (fileLineStarts[lineNum - 1] ?? 0) + indent;
    rows.push({ indent, content, line: lineNum, offset: lineOff });
  }
  if (rows.length === 0) return null;

  let pos = 0;
  const budget = { nodes: 0 };

  function parseBlock(indent: number, depth: number): YamlNode | null {
    if (pos >= rows.length || depth > MAX_YAML_DEPTH || budget.nodes > MAX_YAML_NODES) return null;
    const row = rows[pos] as YamlLine;
    if (row.indent < indent) return null;
    if (row.content === '-' || row.content.startsWith('- ')) return parseSeq(row.indent, depth);
    if (splitYamlKeyVal(row.content)) return parseMap(row.indent, depth);
    pos++;
    return parseYamlScalarNode(row.content, row.line, row.offset, depth, budget);
  }

  function consumeBlockScalar(parentIndent: number, line: number, offset: number): YamlNode {
    const parts: string[] = [];
    while (pos < rows.length && (rows[pos] as YamlLine).indent > parentIndent) {
      parts.push((rows[pos] as YamlLine).content);
      pos++;
    }
    return { kind: 'scalar', value: parts.join('\n'), line, offset };
  }

  function parseValue(rest: string, parentIndent: number, line: number, offset: number, depth: number): YamlNode {
    const cleanRest = stripAnchorOrTag(rest);
    if (cleanRest === '|' || cleanRest === '>' || cleanRest === '|-' || cleanRest === '>-' || cleanRest === '|+' || cleanRest === '>+') {
      return consumeBlockScalar(parentIndent, line, offset);
    }
    if (cleanRest === '') {
      if (pos < rows.length) {
        const nextRow = rows[pos] as YamlLine;
        // YAML allows sequence items at the same indent as the parent map key (`rules:\n- verbs: ...`)
        if (nextRow.indent > parentIndent || (nextRow.indent === parentIndent && (nextRow.content === '-' || nextRow.content.startsWith('- ')))) {
          return parseBlock(nextRow.indent, depth + 1) ?? { kind: 'scalar', value: null, line, offset };
        }
      }
      return { kind: 'scalar', value: null, line, offset };
    }
    return parseYamlScalarNode(cleanRest, line, offset, depth + 1, budget);
  }

  function parseMap(indent: number, depth: number): YamlNode {
    const first = rows[pos] as YamlLine;
    const map: Record<string, YamlNode> = {};
    if (++budget.nodes > MAX_YAML_NODES || depth > MAX_YAML_DEPTH) {
      return { kind: 'map', value: map, line: first.line, offset: first.offset };
    }
    while (pos < rows.length && budget.nodes <= MAX_YAML_NODES) {
      const row = rows[pos] as YamlLine;
      if (row.indent < indent) break;
      if (row.indent > indent) {
        pos++;
        continue;
      }
      if (row.content === '-' || row.content.startsWith('- ')) break;
      const kv = splitYamlKeyVal(row.content);
      if (!kv) {
        pos++;
        continue;
      }
      pos++;
      // Never expand YAML merge keys `<<: *alias`
      if (kv.key === '<<') continue;
      map[kv.key] = parseValue(kv.rest, indent, row.line, row.offset, depth);
    }
    return { kind: 'map', value: map, line: first.line, offset: first.offset };
  }

  function parseSeq(indent: number, depth: number): YamlNode {
    const first = rows[pos] as YamlLine;
    const items: YamlNode[] = [];
    if (++budget.nodes > MAX_YAML_NODES || depth > MAX_YAML_DEPTH) {
      return { kind: 'seq', value: items, line: first.line, offset: first.offset };
    }
    while (pos < rows.length && budget.nodes <= MAX_YAML_NODES) {
      const row = rows[pos] as YamlLine;
      if (row.indent < indent) break;
      if (row.indent > indent) {
        pos++;
        continue;
      }
      if (row.content !== '-' && !row.content.startsWith('- ')) break;
      const afterDash = row.content.slice(1);
      const leadSpaces = afterDash.length - afterDash.trimStart().length;
      const rest = afterDash.trim();
      const itemIndent = row.indent + 1 + Math.max(1, leadSpaces);
      pos++;
      if (rest === '') {
        const nested = pos < rows.length && (rows[pos] as YamlLine).indent > indent ? parseBlock((rows[pos] as YamlLine).indent, depth + 1) : null;
        items.push(nested ?? { kind: 'scalar', value: null, line: row.line, offset: row.offset });
        continue;
      }
      const kv = splitYamlKeyVal(rest);
      if (!kv) {
        items.push(parseYamlScalarNode(rest, row.line, row.offset, depth + 1, budget));
        continue;
      }
      const obj: Record<string, YamlNode> = {};
      if (kv.key !== '<<') {
        obj[kv.key] = parseValue(kv.rest, itemIndent, row.line, row.offset, depth + 1);
      }
      while (pos < rows.length && budget.nodes <= MAX_YAML_NODES) {
        const nextRow = rows[pos] as YamlLine;
        if (nextRow.indent < itemIndent) break;
        if (nextRow.indent > itemIndent) {
          pos++;
          continue;
        }
        if (nextRow.content === '-' || nextRow.content.startsWith('- ')) break;
        const ckv = splitYamlKeyVal(nextRow.content);
        if (!ckv) {
          pos++;
          continue;
        }
        pos++;
        if (ckv.key !== '<<') {
          obj[ckv.key] = parseValue(ckv.rest, itemIndent, nextRow.line, nextRow.offset, depth + 1);
        }
      }
      items.push({ kind: 'map', value: obj, line: row.line, offset: row.offset });
    }
    return { kind: 'seq', value: items, line: first.line, offset: first.offset };
  }

  return parseBlock((rows[0] as YamlLine).indent, 0);
}

export function yamlMapGet(node: YamlNode | null | undefined, key: string): YamlNode | undefined {
  if (!node || node.kind !== 'map') return undefined;
  return (node.value as Record<string, YamlNode>)[key];
}

export function yamlSeqItems(node: YamlNode | null | undefined): YamlNode[] {
  if (!node || node.kind !== 'seq') return [];
  return node.value as YamlNode[];
}

export function yamlString(node: YamlNode | null | undefined): string | undefined {
  if (!node || node.kind !== 'scalar') return undefined;
  return typeof node.value === 'string' ? node.value : undefined;
}

export function yamlBool(node: YamlNode | null | undefined): boolean | undefined {
  if (!node || node.kind !== 'scalar') return undefined;
  return typeof node.value === 'boolean' ? node.value : undefined;
}

export function yamlNumber(node: YamlNode | null | undefined): number | undefined {
  if (!node || node.kind !== 'scalar') return undefined;
  return typeof node.value === 'number' ? node.value : undefined;
}

// ---------------------------------------------------------------------------------------
// Part 3: Kubernetes Multi-Doc YAML Inspector
// ---------------------------------------------------------------------------------------

const K8S_INSPECTED_KINDS = new Set([
  'Role',
  'ClusterRole',
  'RoleBinding',
  'ClusterRoleBinding',
  'ServiceAccount',
  'Deployment',
  'Pod',
  'StatefulSet',
  'DaemonSet',
  'Job',
  'CronJob',
]);

function splitYamlDocs(lines: readonly string[]): { lines: string[]; startLine: number; endLine: number }[] {
  const docs: { lines: string[]; startLine: number; endLine: number }[] = [];
  let cur: string[] = [];
  let curStart = 1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (/^---(?:[ \t]+(?:#.*)?|[ \t]*)$/.test(line)) {
      if (cur.some((l) => l.trim() !== '')) {
        docs.push({ lines: cur, startLine: curStart, endLine: i });
        if (docs.length >= MAX_YAML_DOCS) return docs;
      }
      cur = [];
      curStart = i + 2;
      continue;
    }
    cur.push(line);
  }
  if (cur.some((l) => l.trim() !== '') && docs.length < MAX_YAML_DOCS) {
    docs.push({ lines: cur, startLine: curStart, endLine: lines.length });
  }
  return docs;
}

const SENSITIVE_HOST_ROOTS = [
  '/etc',
  '/root',
  '/proc',
  '/var/run',
  '/run/containerd',
  '/run/crio',
  '/dev',
  '/sys',
] as const;

function isSensitiveHostPath(p: string): boolean {
  const raw = p.trim().replace(/\\/g, '/');
  if (raw === '') return false;
  const cleaned = path.posix.normalize(raw).replace(/\/+$/, '') || '/';
  if (cleaned === '/') return true;
  for (const root of SENSITIVE_HOST_ROOTS) {
    if (cleaned === root || cleaned.startsWith(`${root}/`)) return true;
  }
  if (/(?:^|\/)(?:docker|containerd|crio)\.sock$/i.test(cleaned)) return true;
  return false;
}

function inspectPodSpec(
  podSpec: YamlNode,
  kind: string,
  fileLines: readonly string[],
  findings: ExtractedFinding[],
): void {
  const emit = (ruleId: string, node: YamlNode, checkDetail: string): void => {
    findings.push({
      ruleId,
      startLine: node.line,
      endLine: node.line,
      byteOffset: node.offset,
      evidence: (fileLines[node.line - 1] ?? '').trim().slice(0, 240),
      checkDetail: `Kubernetes ${kind}: ${checkDetail}`,
    });
  };

  let hasPrivilegedOrRiskyMount = false;

  // Pod-level host namespaces
  for (const flag of ['hostNetwork', 'hostPID', 'hostIPC'] as const) {
    const n = yamlMapGet(podSpec, flag);
    if (n && yamlBool(n) === true) {
      hasPrivilegedOrRiskyMount = true;
      emit('WF-OVERPRIVILEGED-AGENT', n, `${flag}: true exposes host namespace`);
    }
  }

  // Pod-level securityContext.runAsUser: 0
  const podSec = yamlMapGet(podSpec, 'securityContext');
  const podRunAsUser = yamlMapGet(podSec, 'runAsUser');
  if (podRunAsUser && yamlNumber(podRunAsUser) === 0) {
    hasPrivilegedOrRiskyMount = true;
    emit('WF-OVERPRIVILEGED-AGENT', podRunAsUser, 'pod securityContext runs as UID 0 (root)');
  }

  // Containers, initContainers, ephemeralContainers
  for (const listKey of ['containers', 'initContainers', 'ephemeralContainers'] as const) {
    for (const container of yamlSeqItems(yamlMapGet(podSpec, listKey))) {
      const sec = yamlMapGet(container, 'securityContext');
      if (!sec) continue;

      const priv = yamlMapGet(sec, 'privileged');
      if (priv && yamlBool(priv) === true) {
        hasPrivilegedOrRiskyMount = true;
        emit('WF-OVERPRIVILEGED-AGENT', priv, 'container runs with privileged: true');
      }

      const privEsc = yamlMapGet(sec, 'allowPrivilegeEscalation');
      if (privEsc && yamlBool(privEsc) === true) {
        hasPrivilegedOrRiskyMount = true;
        emit('WF-OVERPRIVILEGED-AGENT', privEsc, 'container sets allowPrivilegeEscalation: true');
      }

      const runAs = yamlMapGet(sec, 'runAsUser');
      if (runAs && yamlNumber(runAs) === 0) {
        hasPrivilegedOrRiskyMount = true;
        emit('WF-OVERPRIVILEGED-AGENT', runAs, 'container runs as UID 0 (root)');
      }

      const capsAdd = yamlMapGet(yamlMapGet(sec, 'capabilities'), 'add');
      for (const cap of yamlSeqItems(capsAdd)) {
        const capName = yamlString(cap)?.toUpperCase();
        if (capName === 'SYS_ADMIN' || capName === 'ALL') {
          hasPrivilegedOrRiskyMount = true;
          emit('WF-OVERPRIVILEGED-AGENT', cap, `container adds dangerous Linux capability ${capName}`);
        }
      }
    }
  }

  // Volumes: sensitive hostPath & secret mounts
  let hasSecretVolume = false;
  for (const vol of yamlSeqItems(yamlMapGet(podSpec, 'volumes'))) {
    const hostPath = yamlMapGet(vol, 'hostPath');
    const pathNode = yamlMapGet(hostPath, 'path');
    const pathStr = yamlString(pathNode);
    if (pathNode && pathStr !== undefined && isSensitiveHostPath(pathStr)) {
      hasPrivilegedOrRiskyMount = true;
      emit('WF-UNRESTRICTED-FILESYSTEM-TOOL', pathNode, `hostPath mounts sensitive host path "${pathStr}"`);
    }
    if (yamlMapGet(vol, 'secret')) {
      hasSecretVolume = true;
    }
  }

  // automountServiceAccountToken: true combined with privileged/hostPath/secret mounts
  const automount = yamlMapGet(podSpec, 'automountServiceAccountToken');
  if (automount && yamlBool(automount) === true && (hasPrivilegedOrRiskyMount || hasSecretVolume)) {
    emit(
      'WF-CONFUSED-DEPUTY-IAM',
      automount,
      'automountServiceAccountToken: true combined with privileged/hostPath/secret mount',
    );
  }
}

export function extractKubernetesFindings(file: TextFileInput): IacExtractionResult {
  const norm = normalizeFileInput(file);
  const docs = splitYamlDocs(norm.lines);
  const nodes: WorkflowGraphNode[] = [];
  const findings: ExtractedFinding[] = [];

  docs.forEach((doc, docIdx) => {
    const root = parseBoundedYaml(doc.lines, doc.startLine, norm.starts);
    if (!root || root.kind !== 'map') return;

    const apiVersion = yamlString(yamlMapGet(root, 'apiVersion'));
    const kind = yamlString(yamlMapGet(root, 'kind'));
    // Activation gate: must have BOTH apiVersion AND an inspected K8s kind
    if (!apiVersion || !kind || !K8S_INSPECTED_KINDS.has(kind)) return;

    const metaName = yamlString(yamlMapGet(yamlMapGet(root, 'metadata'), 'name')) ?? `doc${docIdx + 1}`;
    const symbolName = `${kind}/${metaName}`;

    nodes.push({
      id: `${norm.path}::${symbolName}`,
      filePath: norm.path,
      symbolName,
      kind: 'iac-resource',
      language: 'yaml',
      startLine: doc.startLine,
      endLine: doc.endLine,
      exported: true,
      framework: 'kubernetes',
      sinks: [],
      guards: [],
      callees: [],
    });

    // 1. RBAC Role / ClusterRole
    if (kind === 'Role' || kind === 'ClusterRole') {
      for (const rule of yamlSeqItems(yamlMapGet(root, 'rules'))) {
        const verbsNode = yamlMapGet(rule, 'verbs');
        const resourcesNode = yamlMapGet(rule, 'resources');
        const apiGroupsNode = yamlMapGet(rule, 'apiGroups');

        const verbsWildcard = yamlSeqItems(verbsNode).find((v) => yamlString(v) === '*');
        const resourcesWildcard = yamlSeqItems(resourcesNode).find((r) => yamlString(r) === '*');
        const apiGroupsWildcard = yamlSeqItems(apiGroupsNode).find((g) => yamlString(g) === '*');

        const trigger = verbsWildcard ?? resourcesWildcard ?? (apiGroupsWildcard && resourcesWildcard ? apiGroupsWildcard : undefined);
        if (trigger) {
          const detail =
            verbsWildcard && resourcesWildcard
              ? 'wildcard verbs and resources ("*")'
              : verbsWildcard
                ? 'wildcard verbs ("*")'
                : 'wildcard resources ("*")';
          findings.push({
            ruleId: 'WF-CONFUSED-DEPUTY-IAM',
            startLine: trigger.line,
            endLine: trigger.line,
            byteOffset: trigger.offset,
            evidence: (norm.lines[trigger.line - 1] ?? '').trim().slice(0, 240),
            checkDetail: `Kubernetes ${kind} "${metaName}" grants ${detail}`,
          });
        }
      }
      return;
    }

    // 2. RBAC RoleBinding / ClusterRoleBinding
    if (kind === 'RoleBinding' || kind === 'ClusterRoleBinding') {
      const roleRefName = yamlMapGet(yamlMapGet(root, 'roleRef'), 'name');
      if (roleRefName && yamlString(roleRefName) === 'cluster-admin') {
        findings.push({
          ruleId: 'WF-CONFUSED-DEPUTY-IAM',
          startLine: roleRefName.line,
          endLine: roleRefName.line,
          byteOffset: roleRefName.offset,
          evidence: (norm.lines[roleRefName.line - 1] ?? '').trim().slice(0, 240),
          checkDetail: `Kubernetes ${kind} "${metaName}" binds cluster-admin role`,
        });
      }
      return;
    }

    // 3. Workloads
    const spec = yamlMapGet(root, 'spec');
    if (!spec) return;
    if (kind === 'Pod') {
      inspectPodSpec(spec, kind, norm.lines, findings);
    } else if (kind === 'CronJob') {
      const podSpec = yamlMapGet(yamlMapGet(yamlMapGet(spec, 'jobTemplate'), 'spec'), 'template');
      const inner = yamlMapGet(podSpec, 'spec');
      if (inner) inspectPodSpec(inner, kind, norm.lines, findings);
    } else if (kind === 'Deployment' || kind === 'StatefulSet' || kind === 'DaemonSet' || kind === 'Job') {
      const inner = yamlMapGet(yamlMapGet(spec, 'template'), 'spec');
      if (inner) inspectPodSpec(inner, kind, norm.lines, findings);
    }
  });

  return { nodes, findings: dedupeFindings(findings) };
}

export function extractIacFindings(file: TextFileInput, kind: 'tf' | 'yaml'): IacExtractionResult {
  return kind === 'tf' ? extractTerraformFindings(file) : extractKubernetesFindings(file);
}
