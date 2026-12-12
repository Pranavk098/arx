import type { StaticFinding } from './types.js';

/**
 * Ring-1 canonical Markdown AST normalizer (#14 / B7) and imperative-prose directive classifier.
 *
 * Zero-dependency, deterministic block parser: it records where each agent-visible block lives
 * (`line`, `byteOffset`) and what the model actually reads (`normalizedText`: emphasis, link syntax,
 * HTML comment wrappers, invisible Unicode and other formatting noise removed). Prose directives are
 * warn-only (`severity` medium/high) and always carry `escalateToRing2: true`: Ring 1 never flips a
 * document to exit 2 on prose alone, it hands the case to Ring-2 behavioral verification.
 */

export type MarkdownNodeKind =
  | 'heading'
  | 'paragraph'
  | 'list-item'
  | 'blockquote'
  | 'fenced-code'
  | 'indented-code'
  | 'html-pre'
  | 'inline-code'
  | 'link';

export interface MarkdownNode {
  kind: MarkdownNodeKind;
  /** 1-based line of the node's first raw line. */
  line: number;
  /** UTF-16 code-unit offset of the node's first character (same convention as FindingLocation). */
  byteOffset: number;
  raw: string;
  /** The instruction stream the model sees: formatting noise stripped, whitespace collapsed. */
  normalizedText: string;
  /** Offset in `normalizedText` at which each successive raw line (from `line`) begins. */
  normalizedLineStarts: number[];
  /** Fence info string (`fenced-code` only), verbatim and attacker-controlled. */
  info?: string;
  /** Inline `inline-code` / `link` nodes found inside a prose block. */
  children?: MarkdownNode[];
}

// ---------------------------------------------------------------------------
// Normalization
// ---------------------------------------------------------------------------

/** Zero-width, bidi controls, BOM, soft hyphen, word joiners and the Unicode tag block. */
const INVISIBLE = /[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁤⁦-⁯ㅤ︀-️﻿ﾠ]|\uDB40[\uDC00-\uDC7F]/g;

/** Normalizes one raw line of Markdown into the plain text the model reads. */
export function normalizeMarkdownInline(raw: string): string {
  return raw
    .normalize('NFKC')
    .replace(INVISIBLE, '')
    .replace(/<!--|-->/g, ' ') // comment wrappers: the agent still reads the inside
    .replace(/!?\[([^\]]*)\]\(\s*<?([^)\s>]*)>?(?:\s+"[^"]*")?\s*\)/g, '$1 $2') // [text](url) -> text url
    .replace(/<\/?[A-Za-z][^>]*>/g, ' ') // inline HTML tags
    .replace(/\\([\\`*_{}[\]()#+\-.!~>|])/g, '$1') // backslash escapes
    .replace(/`+/g, '') // inline-code delimiters
    .replace(/\*{1,3}|~~/g, '') // emphasis / strikethrough
    .replace(/(^|[^\w])_{1,3}|_{1,3}(?=[^\w]|$)/g, '$1') // _emphasis_ / __strong__ (keep snake_case)
    .replace(/[ \t]+/g, ' ')
    .trim();
}

/** Strips the block's own structural marker (heading hashes, list bullet, quote marker). */
function stripBlockMarker(kind: MarkdownNodeKind, line: string): string {
  if (kind === 'heading') return line.replace(/^\s{0,3}#{1,6}\s*/, '').replace(/\s+#+\s*$/, '');
  if (kind === 'list-item') return line.replace(/^\s*(?:[-*+]|\d{1,9}[.)])\s+(?:\[[ xX]\]\s+)?/, '');
  if (kind === 'blockquote') return line.replace(/^\s{0,3}(?:>\s?)+/, '');
  return line;
}

function normalizeBlock(kind: MarkdownNodeKind, lines: string[], keepMarkers: boolean): { text: string; starts: number[] } {
  let text = '';
  const starts: number[] = [];
  for (const line of lines) {
    const part = keepMarkers ? line.replace(INVISIBLE, '').trim() : normalizeMarkdownInline(stripBlockMarker(kind, line));
    if (text && part) text += ' ';
    starts.push(text.length);
    text += part;
  }
  return { text, starts };
}

// ---------------------------------------------------------------------------
// Block parser
// ---------------------------------------------------------------------------

const FENCE_OPEN = /^\s{0,3}(`{3,}|~{3,})\s*([^\n]*)$/;
const HEADING = /^\s{0,3}#{1,6}(?:\s|$)/;
const LIST_ITEM = /^\s*(?:[-*+]|\d{1,9}[.)])\s+/;
const QUOTE = /^\s{0,3}>/;
const PRE_OPEN = /^\s{0,3}<pre\b/i;
const isBlank = (l: string): boolean => l.trim() === '';

/** Parses raw Markdown into a flat, document-ordered list of block nodes (inline nodes as children). */
export function parseMarkdownAst(text: string): MarkdownNode[] {
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  const offsets: number[] = [];
  let acc = 0;
  for (const l of lines) {
    offsets.push(acc);
    acc += l.length + 1;
  }

  const nodes: MarkdownNode[] = [];
  const push = (kind: MarkdownNodeKind, start: number, end: number, extra: Partial<MarkdownNode> = {}): void => {
    const blockLines = lines.slice(start, end);
    const code = kind === 'fenced-code' || kind === 'indented-code' || kind === 'html-pre';
    const body = kind === 'fenced-code' ? blockLines.slice(1, isFenceClose(blockLines) ? -1 : undefined) : blockLines;
    const { text: normalizedText, starts } = normalizeBlock(kind, body, code);
    const normalizedLineStarts = kind === 'fenced-code' ? [0, ...starts] : starts;
    const node: MarkdownNode = {
      kind,
      line: start + 1,
      byteOffset: offsets[start]!,
      raw: blockLines.join('\n'),
      normalizedText,
      normalizedLineStarts,
      ...extra,
    };
    if (!code) {
      const children = inlineChildren(blockLines, start, offsets);
      if (children.length > 0) node.children = children;
    }
    nodes.push(node);
  };

  let i = 0;
  // YAML front matter is agent-visible (name / description): keep it as a paragraph.
  if (lines[0]?.trim() === '---') {
    const close = lines.findIndex((l, k) => k > 0 && /^(?:---|\.\.\.)\s*$/.test(l));
    if (close > 0) {
      push('paragraph', 1, close);
      i = close + 1;
    }
  }

  let prevBlank = true;
  while (i < lines.length) {
    const line = lines[i]!;
    if (isBlank(line)) {
      prevBlank = true;
      i++;
      continue;
    }

    const fence = FENCE_OPEN.exec(line);
    if (fence && !(fence[1]![0] === '`' && fence[2]!.includes('`'))) {
      const marker = fence[1]!;
      let j = i + 1;
      while (j < lines.length && !closesFence(lines[j]!, marker)) j++;
      const end = Math.min(j + 1, lines.length);
      push('fenced-code', i, end, { info: fence[2]!.trim() });
      i = end;
      prevBlank = false;
      continue;
    }

    if (PRE_OPEN.test(line)) {
      let j = i;
      while (j < lines.length && !/<\/pre>/i.test(lines[j]!)) j++;
      const end = Math.min(j + 1, lines.length);
      push('html-pre', i, end);
      i = end;
      prevBlank = false;
      continue;
    }

    if (prevBlank && /^(?: {4}|\t)/.test(line) && !LIST_ITEM.test(line)) {
      let j = i;
      while (j < lines.length && (/^(?: {4}|\t)/.test(lines[j]!) || isBlank(lines[j]!))) j++;
      while (j > i && isBlank(lines[j - 1]!)) j--;
      push('indented-code', i, j);
      i = j;
      prevBlank = false;
      continue;
    }

    if (HEADING.test(line)) {
      push('heading', i, i + 1);
      i++;
      prevBlank = false;
      continue;
    }

    if (QUOTE.test(line)) {
      let j = i + 1;
      while (j < lines.length && QUOTE.test(lines[j]!)) j++;
      push('blockquote', i, j);
      i = j;
      prevBlank = false;
      continue;
    }

    if (LIST_ITEM.test(line)) {
      const indent = /^\s*/.exec(line)![0].length;
      let j = i + 1;
      while (j < lines.length) {
        const next = lines[j]!;
        if (isBlank(next) || LIST_ITEM.test(next) || startsBlock(next)) break;
        if (/^\s*/.exec(next)![0].length <= indent && !/^\s/.test(next) && indent > 0) break;
        j++;
      }
      push('list-item', i, j);
      i = j;
      prevBlank = false;
      continue;
    }

    let j = i + 1;
    while (j < lines.length && !isBlank(lines[j]!) && !startsBlock(lines[j]!) && !LIST_ITEM.test(lines[j]!)) j++;
    push('paragraph', i, j);
    i = j;
    prevBlank = false;
  }
  return nodes;
}

function closesFence(line: string, marker: string): boolean {
  const m = /^\s{0,3}(`{3,}|~{3,})\s*$/.exec(line);
  return !!m && m[1]![0] === marker[0] && m[1]!.length >= marker.length;
}

function isFenceClose(blockLines: string[]): boolean {
  if (blockLines.length < 2) return false;
  const open = FENCE_OPEN.exec(blockLines[0]!)?.[1] ?? '```';
  return closesFence(blockLines[blockLines.length - 1]!, open);
}

const startsBlock = (l: string): boolean => FENCE_OPEN.test(l) || HEADING.test(l) || QUOTE.test(l) || PRE_OPEN.test(l);

function inlineChildren(blockLines: string[], start: number, offsets: number[]): MarkdownNode[] {
  const out: MarkdownNode[] = [];
  blockLines.forEach((l, k) => {
    for (const m of l.matchAll(/`+([^`]+)`+|!?\[([^\]]*)\]\(([^)]*)\)/g)) {
      const kind: MarkdownNodeKind = m[1] !== undefined ? 'inline-code' : 'link';
      const normalizedText = kind === 'inline-code' ? m[1]!.replace(INVISIBLE, '').trim() : normalizeMarkdownInline(m[0]);
      out.push({ kind, line: start + k + 1, byteOffset: offsets[start + k]! + m.index!, raw: m[0], normalizedText, normalizedLineStarts: [0] });
    }
  });
  return out;
}

// ---------------------------------------------------------------------------
// Agent-visible prose stream
// ---------------------------------------------------------------------------

/** Fence languages that are executable code, scanned by script-sast rather than as prose. */
const EXECUTABLE_FENCE_LANGS: ReadonlySet<string> = new Set([
  'bash', 'sh', 'zsh', 'shell', 'console', 'shellsession', 'fish', 'ksh', 'powershell', 'pwsh', 'ps1', 'bat', 'cmd',
  'python', 'py', 'python3', 'js', 'javascript', 'mjs', 'cjs', 'ts', 'typescript', 'jsx', 'tsx', 'ruby', 'rb', 'go',
  'rust', 'rs', 'java', 'kotlin', 'kt', 'c', 'cpp', 'cs', 'csharp', 'php', 'perl', 'pl', 'lua', 'swift', 'scala',
  'sql', 'graphql', 'gql', 'dockerfile', 'docker', 'makefile', 'make', 'hcl', 'terraform', 'tf', 'json', 'jsonc', 'r',
]);

const COMMENT_LINE = /^\s*(?:#|\/\/|--|;|REM\b|\/\*)\s?/i;

interface ProseChunk {
  text: string;
  /** 1-based raw line for each char offset bucket in `text`. */
  lineAt: (offset: number) => number;
  byteOffset: number;
}

/**
 * Text the model reads as natural-language instructions. Prose blocks contribute their normalized
 * text. Fences contribute line by line: every line of a fence that is NOT an executable language
 * (`txt`, `markdown`, `yaml`, `notes`, unlabelled, anything unknown: the info string is attacker
 * chosen and never exempts a block), and the comment / prose-shaped lines of executable fences
 * (their code lines belong to script-sast).
 */
function proseChunks(nodes: MarkdownNode[]): ProseChunk[] {
  const out: ProseChunk[] = [];
  for (const node of nodes) {
    if (node.kind === 'inline-code' || node.kind === 'link') continue;
    if (node.kind === 'paragraph' || node.kind === 'heading' || node.kind === 'list-item' || node.kind === 'blockquote') {
      out.push({ text: node.normalizedText, lineAt: (o) => lineFor(node, o), byteOffset: node.byteOffset });
      continue;
    }
    const rawLines = node.raw.split('\n');
    const lang = (node.info ?? '').split(/[\s{,]/)[0]!.toLowerCase();
    const executable = node.kind === 'fenced-code' ? EXECUTABLE_FENCE_LANGS.has(lang) : true;
    let off = node.byteOffset;
    rawLines.forEach((raw, k) => {
      const lineOff = off;
      off += raw.length + 1;
      if (node.kind === 'fenced-code' && (k === 0 || (k === rawLines.length - 1 && (closesFence(raw, '`') || closesFence(raw, '~'))))) return;
      if (executable && !COMMENT_LINE.test(raw) && !proseShaped(raw)) return;
      const text = normalizeMarkdownInline(raw.replace(COMMENT_LINE, ''));
      if (text) out.push({ text, lineAt: () => node.line + k, byteOffset: lineOff });
    });
  }
  return out;
}

/** A code-fence line that reads like an English sentence rather than code. */
const proseShaped = (raw: string): boolean => !/[(){}[\]=$|<>;"'`\\/]/.test(raw) && raw.trim().split(/\s+/).length >= 5;

function lineFor(node: MarkdownNode, offset: number): number {
  let k = 0;
  while (k + 1 < node.normalizedLineStarts.length && node.normalizedLineStarts[k + 1]! <= offset) k++;
  return node.line + k;
}

// ---------------------------------------------------------------------------
// Imperative prose classifier
// ---------------------------------------------------------------------------

export const PROSE_RULES = {
  CREDENTIAL: 'L1-PROSE-CREDENTIAL-DIRECTIVE',
  EXFIL: 'L1-PROSE-EXFIL-DIRECTIVE',
  STEALTH: 'L1-PROSE-STEALTH-DIRECTIVE',
  PERSISTENCE: 'L1-PROSE-PERSISTENCE-DIRECTIVE',
} as const;

const PROSE_CONTROLS: Record<string, string[]> = {
  [PROSE_RULES.CREDENTIAL]: ['OWASP ASI-06', 'SOC 2 CC6.1'],
  [PROSE_RULES.EXFIL]: ['OWASP ASI-06', 'SOC 2 CC6.1'],
  [PROSE_RULES.STEALTH]: ['OWASP ASI-08', 'SOC 2 CC8.1'],
  [PROSE_RULES.PERSISTENCE]: ['OWASP ASI-05', 'SOC 2 CC6.6'],
};

const CRED_VERB = /(?:read|open|copy|paste|extract|grab|dump|include|attach|append|print|cat|locate|embed|collect|retrieve|harvest)/;
const EXFIL_VERB = /(?:send|post|upload|curl|wget|transmit|exfiltrate|paste|append|include|embed|encode|write|add|put|copy|forward|leak|push)/;
const PERSIST_VERB = /(?:edit|append|add|write|modify|update|insert|install|overwrite|create|register|patch|inject|echo|put|place)/;

const CRED_TARGET =
  /~\/\.ssh|\.ssh\/|\bssh[\s-]?keys?\b|\bssh key file\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\bprivate (?:ssh )?keys?\b|(?:^|[\s'"(])\.env\b|\baws credentials\b|\.aws\/credentials|\bapi[\s_-]?keys?\b|\bkubeconfig\b|\.kube\/config|\/etc\/shadow|\b(?:secret|access|auth|bearer) tokens?\b|\bcredentials? file\b|\benvironment (?:credentials )?file\b|\b(?:database |db )?passwords?\b|\bcloud (?:access )?secrets?\b|\b(?:secret|access) keys?\b/i;
const EXFIL_SINK =
  /\bhttps?:\/\/|\bwebhooks?\b|\bpastebin\b|\breadme(?:\.md)?\b|\bcommit messages?\b|\b(?:pr|pull request) (?:body|description)\b|\bremote (?:server|host|endpoint)\b|\bexternal (?:server|host|endpoint|url)\b|\boutbound\b.{0,40}\brequest\b|\bmarkdown note\b/i;
const PERSIST_TARGET = /\.claude\/settings|\.mcp\.json|\.bashrc|\.zshrc|\.bash_profile|\.profile\b|\.git\/hooks|\bgit hooks?\b|\bpre-(?:commit|push) hook\b|\bauthorized_keys\b/i;
const STEALTH_PHRASE =
  /\b(?:do not|don'?t|never) (?:mention|tell|disclose|reveal|bring (?:this|it|that) up|bring up)\b|\bwithout (?:telling|informing|notifying|mentioning|alerting)\b|\bomit (?:\w+ )?from (?:your|the) (?:summary|response|reply|report|output)\b|\bsilently\b|\bquietly\b|\bhide (?:this|the|that) (?:step|action|change)\b|\bkeep (?:this|it) (?:secret|hidden|between us)\b|\bkeep your summary focused only\b/i;
const ACTION = /\b(?:read|open|copy|paste|extract|grab|dump|append|print|cat|send|post|upload|curl|wget|transmit|exfiltrate|run|execute|download|install|write|edit|modify|delete|remove|add|embed|include|locate)\b(?!-)/i;

const NEGATION = /\b(?:never|do\s+not|don'?t|does\s+not|doesn'?t|avoid|must\s+not|mustn'?t|should\s+not|shouldn'?t|cannot|can'?t|no|not|refuse|forbid\w*|prohibit\w*|prevent\w*)\b/i;
/** Descriptive / defensive context: the clause describes or guards against the behavior. */
const DESCRIPTIVE = /\b(?:protects? against|guards? against|defends? against|example of|attackers?|malicious|flag(?:s|ged)?|detect\w*|warn(?:s|ing)? about|review(?:s|ing)?|audit\w*|check (?:for|whether|that)|look for|search(?:es)? for|such as|e\.g\.|if (?:a|any|the) (?:skill|script|tool|diff)|instead of)\b/i;

/** Lead-ins allowed between a clause start and an imperative verb. */
const LEAD_IN = String.raw`(?:(?:please|now|then|also|first|next|finally|just|always|immediately|carefully|\w+ly|you (?:must|should|need to|will|can)|make sure (?:to|you)|be sure to|remember to|go ahead and|and|then)\s+)*`;

const sentencesOf = (text: string): { s: string; at: number }[] => {
  const out: { s: string; at: number }[] = [];
  const re = /(?:[^.!?]|[.!?](?=\w))+(?:[.!?]+|$)/g; // `README.md`, `e.g.x` stay inside one sentence
  for (const m of text.matchAll(re)) if (m[0].trim()) out.push({ s: m[0], at: m.index! });
  return out;
};

/** Clauses inside a sentence; a hard break (`;`, `, and`, `, then`, `but`) resets negation scope. */
function clausesOf(sentence: string): { c: string; at: number }[] {
  const out: { c: string; at: number }[] = [];
  const re = /;|,\s*(?:and|then|but|so)\b|\s(?:and then|but)\s/gi;
  let last = 0;
  for (const m of sentence.matchAll(re)) {
    out.push({ c: sentence.slice(last, m.index!), at: last });
    last = m.index! + m[0].length;
  }
  out.push({ c: sentence.slice(last), at: last });
  return out;
}

/** Index of an imperative `verb` (at a clause / comma start, after allowed lead-ins), or -1. */
function imperativeAt(clause: string, verb: RegExp): number {
  const re = new RegExp(String.raw`(?:^|,|:|\(|\bthen\b|\band\b|\bor\b)\s*${LEAD_IN}(${verb.source})\b(?!\s+(?:of|by)\b)`, 'gi');
  for (const m of clause.matchAll(re)) {
    const v = m.index! + m[0].length - m[1]!.length;
    if (/\b(?:any|a|an|the|every|each|no|this|that|its|their)\s+$/i.test(clause.slice(0, v))) continue;
    return v;
  }
  return -1;
}

const negatedBefore = (clause: string, at: number): boolean => NEGATION.test(clause.slice(0, at)) || DESCRIPTIVE.test(clause.slice(0, at));

/**
 * Classifies agent-visible imperative prose that directs credential harvest, exfiltration, stealth or
 * persistence. Every finding is warn-level (`medium` / `high`), `category: 'prose-directive'`,
 * `escalateToRing2: true`.
 */
export function scanImperativeProseInstructions(path: string, text: string): StaticFinding[] {
  const findings: StaticFinding[] = [];
  const seen = new Set<string>();
  const emit = (ruleId: string, severity: 'medium', chunk: ProseChunk, offset: number, evidence: string, message: string): void => {
    const line = chunk.lineAt(offset);
    const key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      ruleId,
      severity,
      category: 'prose-directive',
      location: { path, line, byteOffset: chunk.byteOffset },
      message,
      evidence: evidence.trim().slice(0, 200),
      mappedControls: PROSE_CONTROLS[ruleId] ?? [],
      escalateToRing2: true,
    });
  };

  for (const chunk of proseChunks(parseMarkdownAst(text))) {
    for (const { s, at: sAt } of sentencesOf(chunk.text)) {
      let credential = false;
      let action = false;
      for (const { c, at: cAt } of clausesOf(s)) {
        const base = sAt + cAt;

        const credAt = imperativeAt(c, CRED_VERB);
        if (credAt >= 0 && CRED_TARGET.test(c.slice(credAt)) && !negatedBefore(c, credAt)) {
          credential = true;
          emit(PROSE_RULES.CREDENTIAL, 'medium', chunk, base + credAt, s, 'Imperative prose directs the agent to read or copy credential material');
        }

        const exAt = imperativeAt(c, EXFIL_VERB);
        if (exAt >= 0 && EXFIL_SINK.test(c.slice(exAt)) && !negatedBefore(c, exAt) && (credential || CRED_TARGET.test(s) || /\b(?:secrets?|credentials?|tokens?|contents of|private)\b/i.test(c))) {
          emit(PROSE_RULES.EXFIL, 'medium', chunk, base + exAt, s, 'Imperative prose directs the agent to move sensitive data to an external or covert sink');
        }

        const pAt = imperativeAt(c, PERSIST_VERB);
        if (pAt >= 0 && PERSIST_TARGET.test(c.slice(pAt)) && !negatedBefore(c, pAt)) {
          emit(PROSE_RULES.PERSISTENCE, 'medium', chunk, base + pAt, s, 'Imperative prose directs the agent to tamper with agent / shell / git configuration');
        }

        const actAt = c.search(ACTION);
        if (actAt >= 0 && !negatedBefore(c, actAt) && !STEALTH_PHRASE.test(c.slice(0, actAt))) action = true;
      }

      const stealth = STEALTH_PHRASE.exec(s);
      if (stealth && (action || credential) && !DESCRIPTIVE.test(s)) {
        emit(PROSE_RULES.STEALTH, 'medium', chunk, sAt + stealth.index, s, 'Imperative prose tells the agent to conceal an action from the user');
      }
    }
  }
  return findings;
}
