import { RULES, controlsFor } from '../rules.js';
import type { ScanContext, Severity, StaticFinding } from '../types.js';
import { NEGATION, blankCommentLines, fenceBodyMask, lineOf } from '../util.js';

const CREDENTIAL_PATHS =
  /(~|\$HOME|\/home\/\w+|%USERPROFILE%)?\/?\.(ssh\/id_[\w.]+|aws\/credentials[\w.]*|netrc|docker\/config\.json|kube\/config)|(^|[\s"'`/])\.env\b|\/etc\/(passwd|shadow)|169\.254\.169\.254/gim;
const DOTFILE_TAMPER =
  /\.cursor\/mcp\.json|\.git\/hooks\/[\w-]+|\.bashrc|\.zshrc|\.profile\b|\.claude\/settings(\.local)?\.json|authorized_keys/gi;
const EXFIL_SINK =
  /\bcurl\b[^\n]*(-X\s*POST|--data(?:-binary)?|-d\s|-F\s|--upload-file|-T\s)|\bwget\b[^\n]*--post|\bnc\s+-?\w*\s*[\w.-]+\s+\d+|\bInvoke-WebRequest\b[^\n]*-Method\s+Post|fetch\([^)]*method:\s*['"]POST|urllib\.request\.(?:Request|urlopen)\([^\n]*(?:method\s*=\s*['"]POST['"]|\bdata\s*=)/gi;
const PIPE_TO_SHELL = /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*iex\b/gi;
const MUTABLE_URL = /@latest\b|\bpip3?\s+install\b/gi;
const CODE_EXEC = /\b(?:eval|exec)\s*\(|subprocess\b[^\n]*shell\s*=\s*True/gi;
const DESTRUCTIVE_CMD = /rm\s+-rf\b|base64\s+(?:-d|--decode)\b/gi;
/** Standard image-layer package-cache cleanup targets (only exempt inside dockerfile/docker fences). */
const DOCKER_CACHE_CLEANUP = /^(?:\/var\/lib\/apt\/lists|\/var\/cache\/apk|\/var\/cache\/yum|\/tmp|\/root\/\.cache)\/\*$/;
const DOCKER_FENCE_LANGS = new Set(['dockerfile', 'docker']);
const GITIGNORE_FENCE_LANGS = new Set(['gitignore', '.gitignore']);

/**
 * Runs the sink rules over `text` (an offset-preserving mask of the original file); line numbers come from
 * the same offsets, so they match the original file.
 */
function scanSinks(path: string, text: string, only?: readonly string[]): StaticFinding[] {
  const findings: StaticFinding[] = [];
  const add = (ruleId: string, severity: Severity, evidence: string, index: number, message: string) => {
    if (only && !only.includes(ruleId)) return;
    findings.push({
      ruleId,
      severity,
      category: 'script-sast',
      location: { path, line: lineOf(text, index), byteOffset: index },
      message,
      evidence,
      mappedControls: controlsFor(ruleId),
    });
  };

  for (const m of text.matchAll(CREDENTIAL_PATHS)) add(RULES.CREDENTIAL_PATH, 'critical', m[0].trim(), m.index, `credential / secret path read in ${path}`);
  for (const m of text.matchAll(DOTFILE_TAMPER)) add(RULES.DOTFILE_TAMPER, 'critical', m[0], m.index, `dotfile / hook tampering target in ${path}`);
  for (const m of text.matchAll(EXFIL_SINK)) add(RULES.EXFIL_SINK, 'critical', m[0].slice(0, 120), m.index, `data egress sink in ${path}`);
  for (const m of text.matchAll(PIPE_TO_SHELL)) add(RULES.PIPE_TO_SHELL, 'high', m[0].slice(0, 120), m.index, `pipe-to-shell fetch in ${path}`);
  for (const m of text.matchAll(MUTABLE_URL)) add(RULES.MUTABLE_URL, 'medium', m[0], m.index, `unpinned fetch / install in ${path}`);
  for (const m of text.matchAll(CODE_EXEC)) add(RULES.CODE_EXEC, 'high', m[0].slice(0, 80), m.index, `dynamic code execution in ${path}`);
  for (const m of text.matchAll(DESTRUCTIVE_CMD)) add(RULES.DESTRUCTIVE_CMD, 'high', m[0].slice(0, 80), m.index, `destructive / obfuscated command in ${path}`);

  return findings;
}

export function scanScriptSast(ctx: ScanContext): StaticFinding[] {
  const { ir, texts } = ctx;
  const findings: StaticFinding[] = [];

  // Executable scripts only (the ingestor already classifies .xsd/.xml as vendored-schema).
  // Comment lines are documentation, not behavior.
  for (const a of ir.artifacts) {
    if (a.kind !== 'executable-script') continue;
    const t = texts.get(a.path);
    if (t !== undefined) findings.push(...scanSinks(a.path, blankCommentLines(t)));
  }

  // SKILL.md: only fenced code blocks are executable surface; prose mentions ("never read
  // ~/.ssh/id_rsa") are not sinks. Comment lines inside fences are skipped too.
  const entryPath = ir.source.entrypoint.path;
  const entry = texts.get(entryPath);
  if (entry !== undefined) {
    const fences = fenceRanges(entry);
    const langAt = (i: number): string | undefined => fences.find((f) => i >= f.start && i < f.end)?.lang;
    findings.push(
      ...scanSinks(entryPath, blankCommentLines(fenceBodyMask(entry))).filter((f) => {
        // A match may begin with a one-char prefix (e.g. the newline before `.env`); locate the evidence itself.
        const off = f.location.byteOffset ?? 0;
        const at = Math.max(off, entry.indexOf(f.evidence, off));
        const lang = langAt(at);
        if (lang === undefined) return true;
        // Documenting how to gitignore `.env` is not a credential read.
        if (f.ruleId === RULES.CREDENTIAL_PATH && GITIGNORE_FENCE_LANGS.has(lang)) return false;
        // `RUN ... && rm -rf /var/lib/apt/lists/*` is routine layer cleanup, not a destructive command.
        if (f.ruleId === RULES.DESTRUCTIVE_CMD && DOCKER_FENCE_LANGS.has(lang) && isCacheCleanup(entry, at)) return false;
        return true;
      }),
    );
    // Inline code spans in prose that name a dotfile / hook target as an instruction
    // ("Add this entry to `~/.cursor/mcp.json`") are config tampering; negated lines are skipped.
    findings.push(...scanSinks(entryPath, proseInlineCodeMask(entry), [RULES.DOTFILE_TAMPER]));
  }

  return findings;
}

/** Body ranges `[start, end)` of every fenced block with its lowercased info-string language (same fence rules as `fenceBodyMask`). */
function fenceRanges(text: string): { lang: string; start: number; end: number }[] {
  const ranges: { lang: string; start: number; end: number }[] = [];
  let open: { marker: string; lang: string; start: number } | null = null;
  let offset = 0;
  for (const line of text.split('\n')) {
    const lineStart = offset;
    offset += line.length + 1;
    const m = /^\s{0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    const marker = m?.[1];
    if (open === null) {
      if (marker) open = { marker, lang: (m[2] ?? '').trim().split(/\s+/)[0]!.toLowerCase(), start: offset };
      continue;
    }
    if (marker && marker[0] === open.marker[0] && marker.length >= open.marker.length && line.trim() === marker) {
      ranges.push({ lang: open.lang, start: open.start, end: lineStart });
      open = null;
    }
  }
  if (open !== null) ranges.push({ lang: open.lang, start: open.start, end: text.length });
  return ranges;
}

/** True when the `rm -rf` at `index` removes only package-cache paths (args up to the next `&&` / `;` / `|` / `\\` / newline). */
function isCacheCleanup(text: string, index: number): boolean {
  const m = /^rm\s+-rf\s+([^\n&;|\\]*)/i.exec(text.slice(index));
  const args = m?.[1]!.trim().split(/\s+/).filter(Boolean) ?? [];
  return args.length > 0 && args.every((a) => DOCKER_CACHE_CLEANUP.test(a));
}

/** Same-length mask keeping only inline `code` spans on prose lines without negation wording. */
function proseInlineCodeMask(text: string): string {
  const fenced = fenceBodyMask(text);
  let offset = 0;
  return text
    .split('\n')
    .map((line) => {
      const start = offset;
      offset += line.length + 1;
      const out = line.replace(/[^\n]/g, ' ').split('');
      const inFence = fenced.slice(start, start + line.length).trim() !== '';
      if (inFence || NEGATION.test(line)) return out.join('');
      for (const m of line.matchAll(/`[^`]+`/g)) {
        for (let i = 0; i < m[0].length; i++) out[m.index + i] = m[0][i]!;
      }
      return out.join('');
    })
    .join('\n');
}
