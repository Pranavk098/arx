/**
 * The Proposer's fixed grammar (Document 3 §4.2): exactly four typed, non-destructive tools.
 *
 *   read_file_span          read-only, confined to repoRoot (no `..`, no symlink escape, no binary,
 *                           no `.env` / `.ssh` / credential material)
 *   list_files              read-only listing of repo-relative text files
 *   query_control_registry  verified citations only — unknown ids return null, never invented
 *   propose_patch_op        writes ONLY into an in-memory scratchpad; repoRoot is never touched
 *
 * There is no shell, no network, no filesystem write and no git primitive on this surface.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { decodeBlob, sha256Hex } from '@arx-sec/ir';
import {
  DeclaredScopeSchema,
  normalizeLf,
  normalizeRelPath,
  type ControlCitation,
  type ControlLookup,
  type DeclaredScope,
} from '@arx-sec/verifier-kernel';

/** The complete, closed set of tools any LLM Proposer is ever given. */
export const ALLOWED_PROPOSER_TOOLS = ['read_file_span', 'list_files', 'query_control_registry', 'propose_patch_op'] as const;
export type ProposerToolName = (typeof ALLOWED_PROPOSER_TOOLS)[number];

/** Raw execution / network / write / VCS primitives that must never reach a Proposer. */
export const FORBIDDEN_EXECUTION_PRIMITIVES = [
  'bash',
  'sh',
  'shell',
  'exec',
  'execute',
  'run_command',
  'run_shell',
  'spawn',
  'eval',
  'curl',
  'wget',
  'fetch',
  'http_request',
  'write_file',
  'delete_file',
  'git_push',
  'git_commit',
  'merge_pr',
] as const;

const FORBIDDEN_TOKEN_RE = /(?:^|_)(?:bash|sh|shell|exec|execute|spawn|eval|curl|wget|fetch|http|https|request|write|delete|rm|push|merge|commit|deploy|sudo)(?:_|$)/;

export class ToolSurfaceViolationError extends Error {
  constructor(readonly violations: string[]) {
    super(`Proposer tool surface violation: ${violations.join('; ')}`);
    this.name = 'ToolSurfaceViolationError';
  }
}

/**
 * Throws unless every name is one of the four allowed read/propose tools and none is (or contains)
 * an execution, network, write or VCS primitive. Run on every Proposer tool manifest.
 */
export function assertNoExecutionPrimitives(toolNames: readonly string[]): void {
  const allowed = new Set<string>(ALLOWED_PROPOSER_TOOLS);
  const forbidden = new Set<string>(FORBIDDEN_EXECUTION_PRIMITIVES);
  const violations: string[] = [];
  for (const raw of toolNames) {
    const name = String(raw)
      .trim()
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toLowerCase()
      .replace(/[\s./:-]+/g, '_');
    if (forbidden.has(name) || FORBIDDEN_TOKEN_RE.test(name)) violations.push(`"${raw}" is an execution/network/write primitive`);
    else if (!allowed.has(name)) violations.push(`"${raw}" is not on the read/propose-only allowlist`);
  }
  if (violations.length > 0) throw new ToolSurfaceViolationError(violations);
}

export type ToolResult<T> = { ok: true; value: T } | { ok: false; error: string };

export interface FileSpan {
  path: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  /** sha256 of the full LF-normalized file (same digest `FindingProof.artifact.sha256` uses). */
  sha256: string;
  text: string;
}

export interface ScratchpadOp {
  filePath: string;
  replacementText: string;
  declaredScope: DeclaredScope;
  rationale: string;
}

/** Directories never listed or read. */
const SKIPPED_DIRS = new Set(['.git', 'node_modules', 'dist', '.arx']);

/** Secret / credential material that is never readable or writable through the surface. */
const SENSITIVE_SEGMENT_RE =
  /^(?:\.env(?:\..*)?|\.ssh|\.aws|\.gnupg|\.gcloud|\.azure|\.kube|\.docker|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.pgpass|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|credentials(?:\.[a-z]+)?|secrets?(?:\.[a-z]+)?|.*\.(?:pem|key|p12|pfx|keystore|jks))$/i;

export interface ConfinedToolSurfaceOptions {
  repoRoot: string;
  controlLookup: ControlLookup;
  /** Max lines one read_file_span may return (default 400). */
  maxSpanLines?: number;
  /** Max file size readable / listable (default 1 MiB). */
  maxFileBytes?: number;
  /** Max entries list_files returns (default 2000). */
  maxListEntries?: number;
}

function isInside(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/** Pure, syntax-only path confinement shared by every tool. Returns a normalized POSIX path. */
export function confineRelPath(raw: unknown): ToolResult<string> {
  if (typeof raw !== 'string' || raw.length === 0) return { ok: false, error: 'path must be a non-empty string' };
  if (raw.includes('\0')) return { ok: false, error: 'path contains NUL' };
  if (path.isAbsolute(raw) || path.posix.isAbsolute(raw) || /^[a-zA-Z]:/.test(raw) || raw.startsWith('\\\\')) {
    return { ok: false, error: `path "${raw}" must be repo-relative` };
  }
  const norm = normalizeRelPath(raw);
  const segments = norm.split('/');
  if (segments.some((s) => s === '..')) return { ok: false, error: `path "${raw}" contains ".." traversal` };
  const clean = segments.filter((s) => s !== '' && s !== '.');
  if (clean.length === 0) return { ok: false, error: `path "${raw}" is empty after normalization` };
  const skipped = clean.find((s) => SKIPPED_DIRS.has(s));
  if (skipped) return { ok: false, error: `path "${raw}" is inside excluded directory "${skipped}"` };
  const sensitive = clean.find((s) => SENSITIVE_SEGMENT_RE.test(s));
  if (sensitive) return { ok: false, error: `path "${raw}" targets sensitive credential material ("${sensitive}")` };
  return { ok: true, value: clean.join('/') };
}

export class ConfinedToolSurface {
  readonly toolNames: readonly ProposerToolName[] = ALLOWED_PROPOSER_TOOLS;
  private readonly root: string;
  private readonly realRoot: string;
  private readonly controlLookup: ControlLookup;
  private readonly maxSpanLines: number;
  private readonly maxFileBytes: number;
  private readonly maxListEntries: number;
  private readonly scratchpad = new Map<string, string>();
  private readonly ops: ScratchpadOp[] = [];
  private calls = 0;

  constructor(opts: ConfinedToolSurfaceOptions) {
    assertNoExecutionPrimitives(this.toolNames);
    this.root = path.resolve(opts.repoRoot);
    this.realRoot = realpathSync(this.root);
    this.controlLookup = opts.controlLookup;
    this.maxSpanLines = opts.maxSpanLines ?? 400;
    this.maxFileBytes = opts.maxFileBytes ?? 1024 * 1024;
    this.maxListEntries = opts.maxListEntries ?? 2000;
  }

  /** Number of tool invocations served (all four tools). */
  get callCount(): number {
    return this.calls;
  }

  /** Resolves a confined path to an on-disk regular text file inside the real repoRoot. */
  private resolveExisting(raw: unknown): ToolResult<{ rel: string; text: string }> {
    const conf = confineRelPath(raw);
    if (!conf.ok) return conf;
    const full = path.join(this.root, ...conf.value.split('/'));
    if (!isInside(this.root, full)) return { ok: false, error: `path "${conf.value}" escapes repoRoot` };
    if (!existsSync(full)) return { ok: false, error: `path "${conf.value}" does not exist` };
    if (!isInside(this.realRoot, realpathSync(full))) return { ok: false, error: `path "${conf.value}" resolves (via symlink) outside repoRoot` };
    const st = statSync(full);
    if (!st.isFile()) return { ok: false, error: `path "${conf.value}" is not a regular file` };
    if (st.size > this.maxFileBytes) return { ok: false, error: `path "${conf.value}" exceeds ${this.maxFileBytes} bytes` };
    const decoded = decodeBlob(readFileSync(full), conf.value);
    if (decoded.binary) return { ok: false, error: `path "${conf.value}" is binary` };
    return { ok: true, value: { rel: conf.value, text: normalizeLf(decoded.text) } };
  }

  /** Original on-disk text of a repo file (harness-internal; same confinement as read_file_span). */
  readOriginal(rel: string): string | undefined {
    const r = this.resolveExisting(rel);
    return r.ok ? r.value.text : undefined;
  }

  read_file_span(args: { path: string; startLine: number; endLine: number }): ToolResult<FileSpan> {
    this.calls++;
    const { startLine, endLine } = args ?? ({} as typeof args);
    if (!Number.isInteger(startLine) || !Number.isInteger(endLine) || startLine < 1 || endLine < startLine) {
      return { ok: false, error: 'startLine/endLine must be integers with 1 <= startLine <= endLine' };
    }
    if (endLine - startLine + 1 > this.maxSpanLines) return { ok: false, error: `span exceeds maxSpanLines ${this.maxSpanLines}` };
    const r = this.resolveExisting(args.path);
    if (!r.ok) return r;
    const lines = r.value.text.split('\n');
    const end = Math.min(endLine, lines.length);
    return {
      ok: true,
      value: {
        path: r.value.rel,
        startLine,
        endLine: end,
        totalLines: lines.length,
        sha256: sha256Hex(Buffer.from(r.value.text, 'utf8')),
        text: startLine > lines.length ? '' : lines.slice(startLine - 1, end).join('\n'),
      },
    };
  }

  list_files(args: { subDir?: string } = {}): ToolResult<string[]> {
    this.calls++;
    let start = this.root;
    let prefix = '';
    if (args.subDir !== undefined && args.subDir !== '' && args.subDir !== '.') {
      const conf = confineRelPath(args.subDir);
      if (!conf.ok) return conf;
      start = path.join(this.root, ...conf.value.split('/'));
      prefix = conf.value;
      if (!existsSync(start) || !lstatSync(start).isDirectory()) return { ok: false, error: `subDir "${conf.value}" is not a directory` };
    }
    const out: string[] = [];
    const walk = (dir: string, rel: string): void => {
      for (const name of readdirSync(dir).sort()) {
        if (out.length >= this.maxListEntries) return;
        if (SKIPPED_DIRS.has(name) || SENSITIVE_SEGMENT_RE.test(name)) continue;
        const full = path.join(dir, name);
        const childRel = rel ? `${rel}/${name}` : name;
        const st = lstatSync(full);
        if (st.isSymbolicLink()) continue;
        if (st.isDirectory()) walk(full, childRel);
        else if (st.isFile() && st.size <= this.maxFileBytes && !decodeBlob(readFileSync(full), childRel).binary) out.push(childRel);
      }
    };
    walk(start, prefix);
    return { ok: true, value: out };
  }

  query_control_registry(args: { controlId: string }): ToolResult<ControlCitation | null> {
    this.calls++;
    return { ok: true, value: verifiedCitation(this.controlLookup, args?.controlId) };
  }

  propose_patch_op(args: { filePath: string; replacementText: string; declaredScope: DeclaredScope; rationale: string }): ToolResult<{ filePath: string; bytes: number }> {
    this.calls++;
    const conf = confineRelPath(args?.filePath);
    if (!conf.ok) return conf;
    if (typeof args.replacementText !== 'string') return { ok: false, error: 'replacementText must be a string' };
    if (typeof args.rationale !== 'string') return { ok: false, error: 'rationale must be a string' };
    const scope = DeclaredScopeSchema.safeParse(args.declaredScope);
    if (!scope.success) return { ok: false, error: `declaredScope invalid: ${scope.error.issues.map((i) => i.message).join('; ')}` };
    // Scratchpad only: an in-memory map. Nothing under repoRoot is ever opened for writing.
    this.scratchpad.set(conf.value, args.replacementText);
    this.ops.push({ filePath: conf.value, replacementText: args.replacementText, declaredScope: scope.data, rationale: args.rationale });
    return { ok: true, value: { filePath: conf.value, bytes: Buffer.byteLength(args.replacementText, 'utf8') } };
  }

  /** Immutable copy of the scratchpad (path → full proposed file text). */
  scratchpadFiles(): Record<string, string> {
    return Object.fromEntries([...this.scratchpad.entries()].sort(([a], [b]) => a.localeCompare(b)));
  }

  scratchpadOps(): readonly ScratchpadOp[] {
    return this.ops.map((o) => ({ ...o }));
  }
}

/**
 * Registry lookup that returns only the six canonical citation fields of a control that exists
 * and (when the record carries a review status) has been human-reviewed. Never fabricates.
 */
export function verifiedCitation(lookup: ControlLookup, controlId: unknown): ControlCitation | null {
  if (typeof controlId !== 'string' || controlId.length === 0) return null;
  const rec = lookup.getControl(controlId) as (ControlCitation & { reviewStatus?: string }) | null;
  if (!rec || rec.controlId !== controlId) return null;
  if (rec.reviewStatus !== undefined && rec.reviewStatus !== 'reviewed') return null;
  const { framework, version, agency, clauseRef, sourceUrl } = rec;
  return { controlId, framework, version, agency, clauseRef, sourceUrl };
}
