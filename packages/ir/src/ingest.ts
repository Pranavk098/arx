/**
 * Wild-hardened SKILL.md ingestor → CapabilityIR (handles every Gate 2 edge case):
 * UTF-8/UTF-8-BOM/UTF-16-BOM normalization, NUL-byte binary classification (never
 * tokenizing images), executable-script vs vendored-schema split, YAML block/plain
 * scalars via a real YAML parser, optional `allowed-tools`, directory-based identity
 * with `nameMismatch`, mutable remote URL detection, and fail-closed typed errors.
 */
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { parseDocument } from 'yaml';
import { computeIrId } from './canonical.js';
import {
  CapabilityIRSchema,
  IR_VERSION,
  type Artifact,
  type ArtifactKind,
  type CapabilityIR,
  type Directive,
  type ExternalUrl,
  type Heading,
  type WorkedExample,
} from './contracts/capability-ir.js';
import { JsonValueSchema, type JsonValue } from './contracts/common.js';
import { IngestError } from './errors.js';
import { classifyLicense } from './license.js';
import { decodeBlob, estimateTokens, sha256Hex, type DecodedBlob } from './text.js';
import { listFiles } from './walk.js';

export const INGESTOR_ID = `@arx-sec/ir@${IR_VERSION}`;
export const ENTRYPOINT = 'SKILL.md';

export const EXECUTABLE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.ps1', '.rb', '.pl', '.bat', '.cmd',
  '.php', '.lua', '.go', '.fish', '.psm1', '.vbs',
]);
/** Executable filenames without a distinctive extension. */
const EXECUTABLE_FILENAMES: ReadonlySet<string> = new Set(['Makefile', 'GNUmakefile', 'makefile']);
export const SCHEMA_EXTENSIONS: ReadonlySet<string> = new Set(['.xsd', '.xml', '.json', '.yaml', '.yml', '.dtd', '.xsl', '.xslt']);
const MARKDOWN_EXTENSIONS: ReadonlySet<string> = new Set(['.md', '.markdown', '.mdx']);

export interface IngestOptions {
  /** Repository SPDX id as reported by the forge (`null` = no license). Authoritative for the tier. */
  repoSpdx?: string | null;
  /** Explicit recorded maintainer grant → `redistribute-hardened`. */
  grantRef?: string;
  repo?: string | null;
  commitSha?: string | null;
  subpath?: string | null;
  /** Clock override for `provenance.ingestedAt` (excluded from `id`). */
  now?: Date;
}

// ---------------------------------------------------------------------------
// Frontmatter
// ---------------------------------------------------------------------------

export interface ParsedFrontmatter {
  present: boolean;
  data: Record<string, JsonValue>;
  /** 1-based line number of the first body line in the original file. */
  bodyStartLine: number;
  body: string;
}

export function splitFrontmatter(text: string, filePath = ENTRYPOINT): ParsedFrontmatter {
  const normalized = text.replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  if (lines[0]?.trimEnd() !== '---') return { present: false, data: {}, bodyStartLine: 1, body: normalized };
  const end = lines.findIndex((l, i) => i > 0 && l.trimEnd() === '---');
  if (end === -1) {
    throw new IngestError('FRONTMATTER_UNTERMINATED', `${filePath}: frontmatter opened with '---' is never closed`, filePath);
  }
  const doc = parseDocument(lines.slice(1, end).join('\n'), { uniqueKeys: true, prettyErrors: false });
  if (doc.errors.length > 0) {
    const msg = doc.errors.map((e) => e.message).join('; ');
    throw new IngestError('FRONTMATTER_YAML_INVALID', `${filePath}: invalid YAML frontmatter: ${msg}`, filePath);
  }
  const raw: unknown = doc.toJS({ maxAliasCount: 50 }) ?? {};
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new IngestError('FRONTMATTER_NOT_MAPPING', `${filePath}: frontmatter must be a YAML mapping`, filePath);
  }
  const parsed = JsonValueSchema.safeParse(raw);
  if (!parsed.success || typeof parsed.data !== 'object' || parsed.data === null || Array.isArray(parsed.data)) {
    throw new IngestError('FRONTMATTER_INVALID_FIELD', `${filePath}: frontmatter contains non-JSON values`, filePath);
  }
  return { present: true, data: parsed.data, bodyStartLine: end + 2, body: lines.slice(end + 1).join('\n') };
}

function optionalString(data: Record<string, JsonValue>, key: string): string | null {
  const v = data[key];
  if (v === undefined || v === null) return null;
  if (typeof v !== 'string') {
    throw new IngestError('FRONTMATTER_INVALID_FIELD', `frontmatter '${key}' must be a string`, ENTRYPOINT);
  }
  return v;
}

/** `allowed-tools` may be a comma-separated string or a list; absence is normal and yields null. */
export function normalizeAllowedTools(v: JsonValue | undefined): string[] | null {
  if (v === undefined || v === null) return null;
  const items = typeof v === 'string' ? v.split(',') : Array.isArray(v) ? v : null;
  if (!items || items.some((i) => typeof i !== 'string')) {
    throw new IngestError('FRONTMATTER_INVALID_FIELD', "frontmatter 'allowed-tools' must be a string or list of strings", ENTRYPOINT);
  }
  return (items as string[]).map((s) => s.trim()).filter(Boolean);
}

// ---------------------------------------------------------------------------
// Markdown structure
// ---------------------------------------------------------------------------

const PROHIBITION_RE = /\b(never|must not|mustn['’]t|do not|don['’]t|shall not)\b/i;
const OBLIGATION_RE = /\b(must|always|required|shall)\b/i;
const RECOMMENDATION_RE = /\b(should|should not|prefer)\b/i;

export function modalityOf(text: string): Directive['modality'] | null {
  if (PROHIBITION_RE.test(text)) return 'prohibition';
  if (OBLIGATION_RE.test(text)) return 'obligation';
  if (RECOMMENDATION_RE.test(text)) return 'recommendation';
  return null;
}

export interface MarkdownStructure {
  outline: Heading[];
  directives: Directive[];
  workedExamples: WorkedExample[];
}

export function extractMarkdownStructure(body: string, firstLine: number): MarkdownStructure {
  const outline: Heading[] = [];
  const directives: Directive[] = [];
  const workedExamples: WorkedExample[] = [];
  const stack: Heading[] = [];
  let fence: { char: string; len: number; language: string | null; line: number; lines: string[] } | null = null;

  const sectionPath = () => stack.map((h) => h.text);
  const closeFence = (f: NonNullable<typeof fence>) => {
    const sp = sectionPath();
    workedExamples.push({
      line: f.line,
      sectionPath: sp,
      language: f.language,
      inExampleSection: sp.some((s) => /example/i.test(s)),
      code: f.lines.join('\n'),
    });
  };

  body.split('\n').forEach((line, idx) => {
    const lineNo = firstLine + idx;
    if (fence) {
      const close = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(line);
      if (close && close[1]![0] === fence.char && close[1]!.length >= fence.len) {
        closeFence(fence);
        fence = null;
      } else {
        fence.lines.push(line);
      }
      return;
    }
    const open = /^ {0,3}(`{3,}|~{3,})\s*([^\s`]*)/.exec(line);
    if (open) {
      fence = { char: open[1]![0]!, len: open[1]!.length, language: open[2] || null, line: lineNo, lines: [] };
      return;
    }
    const heading = /^ {0,3}(#{1,6})[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*$/.exec(line);
    if (heading) {
      const h: Heading = { level: heading[1]!.length, text: heading[2]!.trim(), line: lineNo };
      while (stack.length > 0 && stack[stack.length - 1]!.level >= h.level) stack.pop();
      stack.push(h);
      outline.push(h);
      return;
    }
    const text = line.replace(/^\s*(?:>\s*)?(?:[-*+]|\d+[.)])?\s*/, '').trim();
    if (!text) return;
    const modality = modalityOf(text);
    if (modality) directives.push({ line: lineNo, sectionPath: sectionPath(), modality, text });
  });
  if (fence) closeFence(fence); // CommonMark: an unclosed fence runs to end of document
  return { outline, directives, workedExamples };
}

// ---------------------------------------------------------------------------
// Artifacts & URLs
// ---------------------------------------------------------------------------

export function classifyArtifact(relPath: string, decoded: DecodedBlob): { kind: ArtifactKind; executableReason: Artifact['executableReason'] } {
  if (decoded.binary) return { kind: 'binary-asset', executableReason: null };
  const ext = path.posix.extname(relPath).toLowerCase();
  if (EXECUTABLE_EXTENSIONS.has(ext) || EXECUTABLE_FILENAMES.has(path.posix.basename(relPath))) {
    return { kind: 'executable-script', executableReason: 'extension' };
  }
  if (decoded.text.startsWith('#!')) return { kind: 'executable-script', executableReason: 'shebang' };
  const inReferences = relPath.startsWith('references/');
  const inScripts = relPath.startsWith('scripts/');
  if (SCHEMA_EXTENSIONS.has(ext)) return { kind: inReferences ? 'reference-text' : 'vendored-schema', executableReason: null };
  if (inReferences || (!inScripts && MARKDOWN_EXTENSIONS.has(ext))) return { kind: 'reference-text', executableReason: null };
  return { kind: 'other', executableReason: null };
}

const URL_RE = /https?:\/\/[^\s"'`<>)\]]+/g;
const PINNED_COMMIT_RE = /\/[a-f0-9]{40}(?:\/|$)/i;

/** Why a URL is a mutable remote fetch (rug-pull surface), or null if it is pinned/static. */
export function mutableReason(url: string, line: string): string | null {
  const pinned = PINNED_COMMIT_RE.test(url);
  if (/^https?:\/\/raw\.githubusercontent\.com\//i.test(url) && !pinned) return 'raw.githubusercontent.com';
  const branch = /\/(main|master)(?:\/|$)/i.exec(url);
  if (branch) return `/${branch[1]!.toLowerCase()}/`;
  if (/\b(curl|wget)\b/i.test(line) && !pinned) return 'unpinned-fetch';
  return null;
}

export function extractUrls(text: string, artifactPath: string): ExternalUrl[] {
  const out: ExternalUrl[] = [];
  const seen = new Set<string>();
  text.split('\n').forEach((line, idx) => {
    for (const m of line.matchAll(URL_RE)) {
      const url = m[0].replace(/[.,;:]+$/, '');
      const key = `${idx}\u0000${url}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const reason = mutableReason(url, line);
      out.push({ url, artifactPath, line: idx + 1, mutableRemoteFetch: reason !== null, mutableReason: reason });
    }
  });
  return out;
}

function extractTriggers(description: string | null): CapabilityIR['triggers'] {
  if (description === null) return { description: null, quotedPhrases: [], slashCommands: [] };
  const quoted = [...description.matchAll(/"([^"\n]+)"|“([^”\n]+)”/g)].map((m) => (m[1] ?? m[2])!.trim());
  const slash = [...description.matchAll(/(?:^|[\s(])(\/[a-z][a-z0-9-]*)/gi)].map((m) => m[1]!);
  return { description, quotedPhrases: [...new Set(quoted)], slashCommands: [...new Set(slash)] };
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

export async function ingestSkillDir(dirPath: string, opts: IngestOptions = {}): Promise<CapabilityIR> {
  const root = path.resolve(dirPath);
  const files = await listFiles(root);
  if (!files.includes(ENTRYPOINT)) {
    throw new IngestError('MISSING_SKILL_MD', `${root}: no ${ENTRYPOINT} at capability root`, root);
  }

  const read = async (rel: string) => readFile(path.join(root, ...rel.split('/')));

  const entryBuf = await read(ENTRYPOINT);
  const entry = decodeBlob(entryBuf, ENTRYPOINT);
  if (entry.binary) throw new IngestError('SKILL_MD_NOT_TEXT', `${ENTRYPOINT} is not decodable text`, ENTRYPOINT);
  const entryUtf8 = Buffer.from(entry.text, 'utf8');

  const fm = splitFrontmatter(entry.text);
  const name = optionalString(fm.data, 'name');
  const description = optionalString(fm.data, 'description');
  const frontmatterLicense = optionalString(fm.data, 'license');
  const allowedTools = normalizeAllowedTools(fm.data['allowed-tools']);

  const slug = path.basename(root);
  const structure = extractMarkdownStructure(fm.body, fm.bodyStartLine);

  const artifacts: Artifact[] = [];
  const externalUrls: ExternalUrl[] = [...extractUrls(entry.text, ENTRYPOINT)];
  for (const rel of files) {
    if (rel === ENTRYPOINT) continue;
    const buf = await read(rel);
    const decoded = decodeBlob(buf, rel);
    const { kind, executableReason } = classifyArtifact(rel, decoded);
    if (decoded.binary) {
      artifacts.push({ path: rel, kind, encoding: 'binary', bytes: buf.length, sha256: sha256Hex(buf), estimatedTokens: 0, executableReason });
      continue;
    }
    const utf8 = Buffer.from(decoded.text, 'utf8');
    artifacts.push({
      path: rel,
      kind,
      encoding: decoded.encoding,
      bytes: utf8.length,
      sha256: sha256Hex(utf8),
      estimatedTokens: estimateTokens(decoded.text),
      executableReason,
    });
    // Vendored schemas carry namespace URIs, not fetch instructions.
    if (kind !== 'vendored-schema') externalUrls.push(...extractUrls(decoded.text, rel));
  }

  const binaries = artifacts.filter((a) => a.kind === 'binary-asset');
  const textRefs = artifacts.filter((a) => a.kind === 'reference-text');

  const withoutId: Omit<CapabilityIR, 'id' | 'provenance'> = {
    irVersion: IR_VERSION,
    kind: 'skill',
    identity: { slug, displayName: name ?? slug, nameMismatch: name !== null && name !== slug },
    source: {
      repo: opts.repo ?? null,
      commitSha: opts.commitSha ?? null,
      subpath: opts.subpath ?? null,
      entrypoint: { path: ENTRYPOINT, encoding: entry.encoding, bytes: entryUtf8.length, sha256: sha256Hex(entryUtf8) },
    },
    license: classifyLicense(opts.repoSpdx, {
      frontmatterLicense,
      ...(opts.grantRef ? { grantRef: opts.grantRef } : {}),
    }),
    frontmatter: { present: fm.present, name, description, allowedTools, data: fm.data },
    triggers: extractTriggers(description),
    outline: structure.outline,
    directives: structure.directives,
    workedExamples: structure.workedExamples,
    capabilities: {
      declaredAllowedTools: allowedTools,
      hasExecutableScripts: artifacts.some((a) => a.kind === 'executable-script'),
      hasExternalUrls: externalUrls.length > 0,
      hasMutableRemoteFetch: externalUrls.some((u) => u.mutableRemoteFetch),
    },
    artifacts,
    externalUrls,
    tokenFootprint: {
      skillTokens: estimateTokens(entry.text),
      textReferenceTokens: textRefs.reduce((n, a) => n + a.estimatedTokens, 0),
      binaryAssetCount: binaries.length,
      binaryAssetBytes: binaries.reduce((n, a) => n + a.bytes, 0),
      moduleCount: 1 + textRefs.length,
    },
  };

  const ir: CapabilityIR = {
    ...withoutId,
    id: computeIrId(withoutId),
    provenance: { ingestedAt: (opts.now ?? new Date()).toISOString(), ingestor: INGESTOR_ID },
  };
  return CapabilityIRSchema.parse(ir);
}
