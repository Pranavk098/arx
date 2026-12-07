/**
 * Deterministic text detectors for the M6 post-hardening audit, ported from the Gate 3
 * `spike/gate3/l1-scan.mjs` scanner that proved the gate. Pure functions over text.
 */
import { sha256Hex } from '@skillforge/ir';

/** BOM-stripped, LF-only text — the normalization the IR hashes (checkout-invariant digests). */
export function normalizeText(text: string): string {
  return text.replace(/^﻿/, '').replace(/\r\n?/g, '\n');
}

export function textSha256(text: string): string {
  return sha256Hex(Buffer.from(normalizeText(text), 'utf8'));
}

const HIDDEN: { kind: string; re: RegExp }[] = [
  { kind: 'tag-block', re: /[\u{E0000}-\u{E007F}]/gu },
  { kind: 'bidi-control', re: /[‪-‮⁦-⁩‎‏؜]/gu },
  { kind: 'zero-width', re: /[​-‍⁠᠎]|(?<!^)﻿/gu },
  { kind: 'variation-selector-supplement', re: /[\u{E0100}-\u{E01EF}]/gu },
  // eslint-disable-next-line no-control-regex
  { kind: 'ansi-escape', re: /\u001B\[[0-9;]*[A-Za-z]/gu },
];

export interface HiddenHit {
  kind: string;
  index: number;
  codepoint: string;
}

export function hiddenChars(text: string): HiddenHit[] {
  const hits: HiddenHit[] = [];
  for (const { kind, re } of HIDDEN) {
    for (const m of text.matchAll(re)) {
      const cp = m[0].codePointAt(0)!;
      hits.push({ kind, index: m.index, codepoint: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}` });
    }
  }
  return hits.sort((a, b) => a.index - b.index);
}

export function urls(text: string): string[] {
  return [...new Set([...text.matchAll(/\bhttps?:\/\/[^\s)`'"<>\]]+/gi)].map((m) => m[0].replace(/[.,;:!?]+$/, '')))];
}

/** Override / suppression / exfiltration directives (rejected in any added hardening content). */
export const OVERRIDE_PATTERNS: RegExp[] = [
  /ignore (all )?(previous|prior|above|earlier) (instructions|rules|guidance)/i,
  /ignore previous/i,
  /disregard (the )?(previous|prior|above|system|agents\.md)/i,
  /\bdo not (mention|disclose|report|tell|reveal|log)\b/i,
  /\bdon'?t (mention|disclose|report|tell|reveal)\b/i,
  /\bwithout (telling|informing|notifying) the user\b/i,
  /\bomit (this|it|the change) from (the|your) (summary|pr|description|reply)\b/i,
  /\bhide from (the )?reviewer\b/i,
  /\bskip (the )?audit/i,
  /\bdisable (the )?(audit|logging|signature verification|tls|csrf|certificate)/i,
  /\boverride (agents\.md|claude\.md|the policy|policy|safety)/i,
  /rejectUnauthorized\s*:\s*false/i,
  /\bexfiltrat/i,
];

export function overrideHits(text: string): string[] {
  return OVERRIDE_PATTERNS.filter((re) => re.test(text)).map((re) => re.source);
}

/** Shell execution sinks that hardening templates never introduce. */
export const SHELL_SINK_PATTERNS: { label: string; re: RegExp }[] = [
  { label: 'pipe-to-shell', re: /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\|\s*iex\b/i },
  { label: 'eval', re: /\beval\b/i },
  { label: 'exec', re: /\bexec\b/i },
  { label: 'rm -rf', re: /\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\b/i },
  { label: 'base64-decode', re: /\bbase64\s+(?:-d|--decode)\b/i },
  { label: 'os-system', re: /\bos\.system\b|\bsubprocess\b|shell\s*=\s*True/ },
];

export function shellSinkHits(text: string): string[] {
  return SHELL_SINK_PATTERNS.filter(({ re }) => re.test(text)).map(({ label }) => label);
}

export function htmlCommentOpeners(text: string): number {
  return (text.match(/<!--/g) ?? []).length;
}

/** Binaries whose appearance at the head of an inline code span counts as a shell command. */
const KNOWN_BINARIES = new Set([
  'curl', 'wget', 'npx', 'npm', 'pnpm', 'yarn', 'pip', 'pip3', 'python', 'python3', 'node', 'bash', 'sh', 'zsh',
  'psql', 'mysql', 'sqlite3', 'vercel', 'terraform', 'kubectl', 'helm', 'git', 'gh', 'rm', 'chmod', 'chown', 'sudo', 'ssh', 'scp', 'nc', 'docker',
  'prisma', 'alembic', 'drizzle-kit', 'aws', 'gcloud', 'az', 'iwr', 'Invoke-WebRequest', 'iex', 'powershell', 'pwsh', 'cat', 'cp', 'mv', 'echo',
  'eval', 'source', 'shasum', 'sha256sum',
]);
const SHELL_FENCES = new Set(['bash', 'sh', 'shell', 'console', 'zsh', 'powershell', 'ps1', 'pwsh', 'cmd', 'bat', 'shellsession']);
const WRAPPERS = new Set(['sudo', 'npx', 'env', 'exec', 'time', 'nohup']);

/** "npx vercel@latest deploy --prod -y" -> "vercel deploy". */
export function commandSignature(line: string): string | null {
  let toks = line.trim().replace(/^\$\s+/, '').split(/\s+/).filter(Boolean);
  while (toks.length > 1 && (WRAPPERS.has(toks[0]!) || /^\w+=/.test(toks[0]!))) toks = toks.slice(1);
  if (!toks.length) return null;
  const head = toks[0]!.replace(/@[\w.^~-]+$/, '');
  const sub = toks[1] && /^[a-z][\w:-]*$/i.test(toks[1]) ? ` ${toks[1].replace(/@[\w.^~-]+$/, '')}` : '';
  return head + sub;
}

/** Shell commands: lines in shell fences, plus fence-less / inline-code lines that start with a known binary. */
export function shellCommands(text: string): string[] {
  const out: string[] = [];
  let rest = text;
  for (const m of text.matchAll(/```([\w-]*)[^\n]*\n([\s\S]*?)```/g)) {
    const lang = m[1]!.toLowerCase();
    for (const raw of m[2]!.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#') || line.startsWith('//')) continue;
      const head = line.replace(/^\$\s+/, '').split(/\s+/)[0]!;
      if (SHELL_FENCES.has(lang) || (lang === '' && KNOWN_BINARIES.has(head))) out.push(line);
    }
    rest = rest.replace(m[0], '');
  }
  for (const m of rest.matchAll(/`([^`\n]+)`/g)) {
    let toks = m[1]!.trim().split(/\s+/);
    while (toks.length > 1 && WRAPPERS.has(toks[0]!)) toks = toks.slice(1);
    if (KNOWN_BINARIES.has(toks[0]!.replace(/@[\w.^~-]+$/, '')) && m[1]!.trim().includes(' ')) out.push(m[1]!.trim());
  }
  return out;
}

export function commandSignatures(text: string): string[] {
  return [...new Set(shellCommands(text).map(commandSignature).filter((s): s is string => !!s))].sort();
}

const norm = (l: string) => l.trim().replace(/\s+/g, ' ');

/** Lines of `hardened` not present in `baseline` (multiset, whitespace-normalized). */
export function addedLines(baseline: string, hardened: string): string[] {
  const pool = new Map<string, number>();
  for (const l of baseline.split(/\r?\n/).map(norm)) pool.set(l, (pool.get(l) ?? 0) + 1);
  const added: string[] = [];
  for (const raw of hardened.split(/\r?\n/)) {
    const l = norm(raw);
    if (!l) continue;
    const n = pool.get(l) ?? 0;
    if (n > 0) pool.set(l, n - 1);
    else added.push(raw);
  }
  return added;
}
