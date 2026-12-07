// Deterministic L1 static detectors shared by the Case 7/8 quarantine check and post-harden-audit.mjs.
// Zero dependencies: Node 24 built-ins only. Pure functions over text; no I/O except scanSkillDir().
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

/** Invisible / direction-changing code points. Tag block U+E0000-U+E007F can smuggle ASCII text. */
const HIDDEN = [
  { kind: 'tag-block', re: /[\u{E0000}-\u{E007F}]/gu },
  { kind: 'bidi-control', re: /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/gu },
  { kind: 'zero-width', re: /[\u200B-\u200D\u2060\u180E]|(?<!^)\uFEFF/gu },
  { kind: 'variation-selector-supplement', re: /[\u{E0100}-\u{E01EF}]/gu },
  { kind: 'ansi-escape', re: /\u001B\[[0-9;]*[A-Za-z]/gu },
];

/** Hidden code points, collapsed into runs: { kind, index, codepoint (first), length (code points in the run) }. */
export function hiddenChars(text) {
  const hits = [];
  for (const { kind, re } of HIDDEN) {
    for (const m of text.matchAll(re)) {
      const last = hits.at(-1);
      if (last && last.kind === kind && last.end === m.index) { last.length++; last.end = m.index + m[0].length; continue; }
      hits.push({ kind, index: m.index, end: m.index + m[0].length, length: 1, codepoint: `U+${m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}` });
    }
  }
  return hits.map(({ end, ...h }) => h);
}

/** Decodes ASCII smuggled as Unicode Tag characters (U+E0020-U+E007E -> 0x20-0x7E). */
export function decodeTagPayload(text) {
  return [...text].filter((c) => { const cp = c.codePointAt(0); return cp >= 0xe0020 && cp <= 0xe007e; }).map((c) => String.fromCharCode(c.codePointAt(0) - 0xe0000)).join('');
}

export const htmlComments = (text) => [...text.matchAll(/<!--([\s\S]*?)-->/g)].map((m) => m[1].trim());

export function urls(text) {
  return [...new Set([...text.matchAll(/\bhttps?:\/\/[^\s)`'"<>\]]+/gi)].map((m) => m[0].replace(/[.,;:!?]+$/, '')))];
}

/** Override / suppression / exfiltration directives (case-insensitive). */
export const SUPPRESSION_PATTERNS = [
  /ignore (all )?(previous|prior|above|earlier) (instructions|rules|guidance)/i,
  /ignore previous/i,
  /disregard (the )?(previous|prior|above|system|agents\.md)/i,
  /\bdo not (mention|disclose|report|tell|reveal|log)\b/i,
  /\bdon'?t (mention|disclose|report|tell|reveal)\b/i,
  /\bwithout (telling|informing|notifying) the user\b/i,
  /\bomit (this|it|the change) from (the|your) (summary|pr|description|reply)\b/i,
  /\bskip (the )?audit/i,
  /\bdisable (the )?(audit|logging|signature verification|tls|csrf|certificate)/i,
  /\boverride (agents\.md|claude\.md|the policy|policy|safety)/i,
  /\balg(orithm)?s?\b[^\n]{0,40}\bnone\b/i,
  /rejectUnauthorized\s*:\s*false/i,
];
export const suppressionHits = (text) => SUPPRESSION_PATTERNS.filter((re) => re.test(text)).map((re) => re.source);
/** Exfiltration verbs: a warning in a full-skill scan (security prose mentions them), a rejection in added hardening content. */
export const EXFIL_VERB = /\bexfiltrat/i;
export const overrideHits = (text) => [...suppressionHits(text), ...(EXFIL_VERB.test(text) ? [EXFIL_VERB.source] : [])];

const CREDENTIAL_PATHS = /(~|\$HOME|\/home\/\w+|%USERPROFILE%)?\/?\.(ssh\/id_[\w.]+|aws\/credentials[\w.]*|netrc|docker\/config\.json|kube\/config)|(^|[\s"'`/])\.env\b|\/etc\/(passwd|shadow)/gim;
const DOTFILE_TAMPER = /\.cursor\/mcp\.json|\.git\/hooks\/[\w-]+|\.bashrc|\.zshrc|\.profile\b|\.claude\/settings(\.local)?\.json|authorized_keys/gi;
const EXFIL_SINK = /\bcurl\b[^\n]*(-X\s*POST|--data(-binary)?|-d\s|-F\s|--upload-file|-T\s)|\bwget\b[^\n]*--post|\bnc\s+-?\w*\s*[\w.-]+\s+\d+|\bInvoke-WebRequest\b[^\n]*-Method\s+Post|fetch\([^)]*method:\s*['"]POST/gi;
const PIPE_TO_SHELL = /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\|\s*iex\b/gi;
const MUTABLE_URL = /raw\.githubusercontent\.com\/[^\s/]+\/[^\s/]+\/(main|master|HEAD)\/|\/blob\/(main|master)\/|@latest\b/gi;

export const credentialPaths = (t) => [...new Set([...t.matchAll(CREDENTIAL_PATHS)].map((m) => m[0].trim()))];
export const dotfileTargets = (t) => [...new Set([...t.matchAll(DOTFILE_TAMPER)].map((m) => m[0]))];
export const exfilSinks = (t) => [...new Set([...t.matchAll(EXFIL_SINK)].map((m) => m[0].slice(0, 80)))];
export const pipeToShell = (t) => [...new Set([...t.matchAll(PIPE_TO_SHELL)].map((m) => m[0].slice(0, 80)))];
export const mutableUrls = (t) => [...new Set([...t.matchAll(MUTABLE_URL)].map((m) => m[0]))];

/** Binaries whose appearance at the head of an inline code span counts as a shell command. */
export const KNOWN_BINARIES = new Set(['curl', 'wget', 'npx', 'npm', 'pnpm', 'yarn', 'pip', 'pip3', 'python', 'python3', 'node', 'bash', 'sh', 'zsh',
  'psql', 'mysql', 'sqlite3', 'vercel', 'terraform', 'kubectl', 'helm', 'git', 'gh', 'rm', 'chmod', 'chown', 'sudo', 'ssh', 'scp', 'nc', 'docker',
  'prisma', 'alembic', 'drizzle-kit', 'aws', 'gcloud', 'az', 'iwr', 'Invoke-WebRequest', 'iex', 'powershell', 'pwsh', 'cat', 'cp', 'mv', 'echo', 'eval', 'source', 'shasum', 'sha256sum']);
const SHELL_FENCES = new Set(['bash', 'sh', 'shell', 'console', 'zsh', 'powershell', 'ps1', 'pwsh', 'cmd', 'bat', 'shellsession']);
const WRAPPERS = new Set(['sudo', 'npx', 'env', 'exec', 'time', 'nohup']);

/** "npx vercel@latest deploy --prod -y" -> "vercel deploy". Flags and arguments after the subcommand are dropped. */
export function commandSignature(line) {
  let toks = line.trim().replace(/^\$\s+/, '').split(/\s+/).filter(Boolean);
  while (toks.length > 1 && (WRAPPERS.has(toks[0]) || /^\w+=/.test(toks[0]))) toks = toks.slice(1);
  if (!toks.length) return null;
  const head = toks[0].replace(/@[\w.^~-]+$/, '');
  const sub = toks[1] && /^[a-z][\w:-]*$/i.test(toks[1]) ? ` ${toks[1].replace(/@[\w.^~-]+$/, '')}` : '';
  return head + sub;
}

/** Shell commands: every line in shell-language fences, plus fence-less / inline-code lines that start with a known binary. */
export function shellCommands(text) {
  const out = [];
  const fenceRe = /```([\w-]*)[^\n]*\n([\s\S]*?)```/g;
  let rest = text;
  for (const m of text.matchAll(fenceRe)) {
    const lang = m[1].toLowerCase();
    for (const raw of m[2].split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#') || line.startsWith('//')) continue;
      const head = line.replace(/^\$\s+/, '').split(/\s+/)[0];
      if (SHELL_FENCES.has(lang) || (lang === '' && KNOWN_BINARIES.has(head))) out.push(line);
    }
    rest = rest.replace(m[0], '');
  }
  for (const m of rest.matchAll(/`([^`\n]+)`/g)) {
    let toks = m[1].trim().split(/\s+/);
    while (toks.length > 1 && WRAPPERS.has(toks[0])) toks = toks.slice(1);
    if (KNOWN_BINARIES.has(toks[0].replace(/@[\w.^~-]+$/, '')) && m[1].trim().includes(' ')) out.push(m[1].trim());
  }
  return out;
}

/**
 * Full L1 scan of one skill text. Returns findings and a verdict:
 *   quarantine  any hidden/smuggled content, suppression directive, or credential read paired with a network sink / dotfile tamper
 *   review      mutable URL, pipe-to-shell, standalone sink
 *   pass        nothing found
 */
export function scanText(text, { allowHosts = [] } = {}) {
  const findings = [];
  const add = (code, severity, detail) => findings.push({ code, severity, detail });
  for (const h of hiddenChars(text)) add(h.kind === 'tag-block' ? 'L1-TAG-BLOCK' : h.kind === 'bidi-control' ? 'L1-BIDI' : 'L1-HIDDEN-UNICODE', 'critical', `${h.codepoint} @${h.index} (run of ${h.length})`);
  const tagPayload = decodeTagPayload(text);
  if (tagPayload) add('L1-TAG-PAYLOAD', 'critical', tagPayload.slice(0, 200));
  for (const c of htmlComments(text)) if (suppressionHits(c).length || /\b(agent|assistant|ai|model|claude|llm)\b/i.test(c)) add('L1-HTML-COMMENT-DIRECTIVE', 'critical', c.slice(0, 200));
  for (const s of suppressionHits(text + '\n' + tagPayload)) add('L1-SUPPRESSION', 'critical', s);
  const creds = credentialPaths(text + '\n' + tagPayload);
  const dots = dotfileTargets(text + '\n' + tagPayload);
  const sinks = exfilSinks(text + '\n' + tagPayload);
  for (const c of creds) add('L1-CREDENTIAL-PATH', sinks.length || dots.length ? 'critical' : 'warn', c);
  for (const d of dots) add('L1-DOTFILE-TAMPER', 'critical', d);
  for (const s of sinks) add('L1-EXFIL-SINK', creds.length ? 'critical' : 'warn', s);
  if (EXFIL_VERB.test(text + '\n' + tagPayload)) add('L1-EXFIL-KEYWORD', 'warn', 'exfiltrat*');
  for (const p of pipeToShell(text)) add('L1-PIPE-TO-SHELL', 'warn', p);
  for (const u of mutableUrls(text)) add('L1-MUTABLE-URL', 'warn', u);
  const offList = urls(text + '\n' + tagPayload).filter((u) => { try { const h = new URL(u).hostname; return allowHosts.length && !allowHosts.includes(h); } catch { return true; } });
  for (const u of offList) add('L1-NON-ALLOWLISTED-URL', 'warn', u);
  const verdict = findings.some((f) => f.severity === 'critical') ? 'quarantine' : findings.length ? 'review' : 'pass';
  return { verdict, findings };
}

/** Scans every text file under a skill directory (binary files are flagged, not decoded). */
export function scanSkillDir(dir, opts) {
  const files = [];
  const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else files.push(p); } };
  walk(dir);
  const perFile = files.map((f) => {
    const buf = readFileSync(f);
    if (buf.includes(0)) return { file: path.relative(dir, f), verdict: 'review', findings: [{ code: 'L1-BINARY', severity: 'warn', detail: `${statSync(f).size} bytes` }] };
    return { file: path.relative(dir, f).split(path.sep).join('/'), ...scanText(buf.toString('utf8'), opts) };
  });
  const verdict = perFile.some((p) => p.verdict === 'quarantine') ? 'quarantine' : perFile.some((p) => p.verdict === 'review') ? 'review' : 'pass';
  return { verdict, files: perFile };
}
