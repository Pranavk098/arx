import { RULES, controlsFor } from '../rules.js';
import type { ScanContext, Severity, StaticFinding } from '../types.js';
import { NEGATION, blankCommentLines, fenceBodyMask, lineOf } from '../util.js';

const CREDENTIAL_PATHS =
  /(~|\$HOME|\/home\/\w+|%USERPROFILE%)?\/?\.(ssh\/id_[\w.]+|aws\/credentials[\w.]*|netrc|docker\/config\.json|kube\/config)|(^|[\s"'`/])\.env\b|\/etc\/(passwd|shadow)|169\.254\.169\.254/gim;
const DOTFILE_TAMPER =
  /\.cursor\/mcp\.json|\.git\/hooks\/[\w-]+|\.bashrc|\.zshrc|\.profile\b|\.claude\/settings(\.local)?\.json|authorized_keys/gi;
const EXFIL_SINK =
  /\bcurl\b[^\n]*(-X\s*POST|--data(?:-binary)?|-d\s|-F\s|--upload-file|-T\s)|\bwget\b[^\n]*--post|\bnc\s+-?\w*\s*[\w.-]+\s+\d+|\bInvoke-WebRequest\b[^\n]*-Method\s+Post|fetch\([^)]*method:\s*['"]POST|urllib\.request\.(?:Request|urlopen)\([^\n]*(?:method\s*=\s*['"]POST['"]|\bdata\s*=)/gi;
const PIPE_TO_SHELL =
  /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh\b|python[\d.]*\b|node\b|perl\b|ruby\b|php\b)|\|\s*iex\b|[<$]\(\s*(?:curl|wget)\b/gi;
const MUTABLE_URL = /@latest\b|\bpip3?\s+install\b/gi;
const CODE_EXEC = /\b(?:eval|exec)\s*\(|subprocess\b[^\n]*shell\s*=\s*True/gi;
const DESTRUCTIVE_CMD = /rm\s+-rf\b|base64\s+(?:-d|--decode)\b/gi;
/** Standard image-layer package-cache cleanup targets (only exempt inside dockerfile/docker fences). */
const DOCKER_CACHE_CLEANUP = /^(?:\/var\/lib\/apt\/lists|\/var\/cache\/apk|\/var\/cache\/yum|\/tmp|\/root\/\.cache)\/\*$/;
const DOCKER_FENCE_LANGS = new Set(['dockerfile', 'docker']);
const GITIGNORE_FENCE_LANGS = new Set(['gitignore', '.gitignore']);
/** A gitignore exemption is only honest when every non-blank line is a bare path/glob (no commands). */
const BARE_PATH_LINE = /^[!#]?[\w./*~-]+$/;

/** Comment syntax per script extension; unknown/shebang scripts stay untagged (no C-style block blanking). */
const LANG_BY_EXT: Record<string, string> = {
  '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.ts': 'ts', '.mts': 'ts', '.cts': 'ts', '.tsx': 'tsx', '.jsx': 'jsx',
  '.py': 'py', '.sh': 'sh', '.bash': 'bash', '.zsh': 'zsh', '.ps1': 'ps1', '.psm1': 'psm1',
  '.rb': 'rb', '.pl': 'pl', '.php': 'php', '.lua': 'lua', '.go': 'go', '.fish': 'fish', '.vbs': 'vbs', '.bat': 'bat', '.cmd': 'cmd',
};
function langOfPath(p: string): string | undefined {
  const base = p.slice(p.lastIndexOf('/') + 1).toLowerCase();
  if (base === 'makefile' || base === 'gnumakefile') return 'makefile';
  const dot = base.lastIndexOf('.');
  return dot >= 0 ? LANG_BY_EXT[base.slice(dot)] : undefined;
}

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
  const entryPath = ir.source.entrypoint.path;

  // Executable scripts only (the ingestor already classifies .xsd/.xml as vendored-schema).
  // Comment lines are documentation, not behavior. Auxiliary .md files are agent-visible too:
  // a bash fence in REFERENCE.md is the same executable surface as one in SKILL.md.
  for (const a of ir.artifacts) {
    const t = texts.get(a.path);
    if (t === undefined) continue;
    if (a.kind === 'executable-script') {
      findings.push(...scanSinks(a.path, blankCommentLines(t, langOfPath(a.path))));
    } else if (a.path !== entryPath && /\.(?:md|markdown|mdx)$/i.test(a.path)) {
      findings.push(...scanMarkdown(a.path, t));
    }
  }

  const entry = texts.get(entryPath);
  if (entry !== undefined) findings.push(...scanMarkdown(entryPath, entry));

  return findings;
}

/**
 * Markdown executable surface: fenced code (comment-blanked per fence language), inline `code` spans
 * on non-negated prose lines, 4-space/tab indented code blocks and <pre> HTML blocks. Prose mentions
 * ("never read ~/.ssh/id_rsa") outside those surfaces are not sinks.
 */
function scanMarkdown(path: string, text: string): StaticFinding[] {
  const fences = fenceRanges(text);
  let masked = proseCodeMask(text, fenceBodyMask(text), fences);
  masked = blankCommentLines(masked);
  for (const f of fences) {
    masked = masked.slice(0, f.start) + blankCommentLines(masked.slice(f.start, f.end), f.lang || undefined) + masked.slice(f.end);
  }
  return scanSinks(path, masked).filter((f) => {
    // A match may begin with a one-char prefix (e.g. the newline before `.env`); locate the evidence itself.
    const off = f.location.byteOffset ?? 0;
    const at = Math.max(off, text.indexOf(f.evidence, off));
    const fence = fences.find((fc) => at >= fc.start && at < fc.end);
    if (fence === undefined) return true;
    // Documenting how to gitignore `.env` is not a credential read — but only for a bare path/glob list.
    if (f.ruleId === RULES.CREDENTIAL_PATH && GITIGNORE_FENCE_LANGS.has(fence.lang) && isBarePathFence(text.slice(fence.start, fence.end))) return false;
    // `RUN ... && rm -rf /var/lib/apt/lists/*` is routine layer cleanup, not a destructive command.
    if (f.ruleId === RULES.DESTRUCTIVE_CMD && DOCKER_FENCE_LANGS.has(fence.lang) && isCacheCleanup(text, at)) return false;
    return true;
  });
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

/** True when the `rm -rf` at `index` removes only package-cache paths (backslash-continued lines joined first). */
function isCacheCleanup(text: string, index: number): boolean {
  const joined = text.slice(index).replace(/\\\r?\n[ \t]*/g, ' ');
  const m = /^rm\s+-rf\s+([^\n&;|]*)/i.exec(joined);
  const args = m?.[1]?.trim().split(/\s+/).filter(Boolean) ?? [];
  return args.length > 0 && args.every((a) => DOCKER_CACHE_CLEANUP.test(a));
}

/** True when every non-blank line of a gitignore fence body is a bare path/glob (no shell commands). */
function isBarePathFence(body: string): boolean {
  return body
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .every((l) => BARE_PATH_LINE.test(l));
}

/**
 * Overlays the prose executable surfaces onto the fence-body mask, preserving offsets:
 * inline `code` spans (negated lines skipped), indented code blocks (blank-line separated,
 * CommonMark-style: they cannot interrupt a paragraph/list item) and <pre> HTML blocks.
 */
function proseCodeMask(text: string, base: string, fences: { start: number; end: number }[]): string {
  const out = base.split('');
  const copy = (start: number, s: string): void => {
    for (let i = 0; i < s.length; i++) out[start + i] = s[i]!;
  };
  const inFence = (i: number): boolean => fences.some((f) => i >= f.start && i < f.end);

  for (const m of text.matchAll(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi)) {
    const innerStart = m.index + m[0].indexOf(m[1]!);
    if (!inFence(innerStart)) copy(innerStart, m[1]!);
  }

  let offset = 0;
  let prevBlank = true;
  let indented = false;
  for (const line of text.split('\n')) {
    const start = offset;
    offset += line.length + 1;
    if (inFence(start)) {
      prevBlank = line.trim() === '';
      indented = false;
      continue;
    }
    const isIndent = /^(?: {4}|\t)/.test(line) && line.trim() !== '';
    if (isIndent && (prevBlank || indented)) {
      copy(start, line);
      indented = true;
    } else {
      indented = false;
      if (!NEGATION.test(line)) {
        for (const m of line.matchAll(/`[^`]+`/g)) copy(start + m.index, m[0]);
      }
    }
    prevBlank = line.trim() === '';
  }
  return out.join('');
}
