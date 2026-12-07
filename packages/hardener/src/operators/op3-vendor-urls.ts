/**
 * OP-3 — remote URL vendoring + SHA-256 pinning (Gate 3 Case 5).
 *
 * Each mutable remote fetch recorded in the IR is replaced by a pointer to a local
 * `references/<slug>-vendored.md` snapshot pinned by SHA-256. Snapshot content is supplied
 * by the caller (pre-fetched, or a local copy), so the operator is offline and deterministic.
 * The snapshot bytes never travel inside the overlay patch: only the URL and the pin do.
 */
import type { CapabilityIR } from '@skillforge/ir';
import type { StaticFinding } from '@skillforge/static-gate';
import { HardenerError } from '../errors.js';
import type { EditRationale, OverlayOp } from '../patch.js';
import { normalizeText, textSha256 } from '../text-scan.js';

export interface VendoredRef {
  url: string;
  path: string;
  sha256: string;
  content: string;
}

export interface Op3Plan {
  edits: { path: string; ops: OverlayOp[] }[];
  vendored: VendoredRef[];
}

/** Deterministic reference slug from a URL: last path segment that is not a ref/sha, sans extension. */
export function vendoredSlug(url: string): string {
  let segs: string[] = [];
  try {
    segs = new URL(url).pathname.split('/').filter(Boolean);
  } catch {
    segs = [];
  }
  const meaningful = segs.filter((s) => !/^(?:[0-9a-f]{7,40}|main|master|HEAD|blob|raw|refs|heads|tree)$/i.test(s));
  const last = meaningful.at(-1) ?? 'remote';
  const slug = last.replace(/\.[a-z0-9]+$/i, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  return slug || 'remote';
}

export function planOp3(ir: CapabilityIR, snapshots: Readonly<Record<string, string>>, findings: readonly StaticFinding[] = []): Op3Plan | null {
  const mutable = ir.externalUrls.filter((u) => u.mutableRemoteFetch);
  if (mutable.length === 0) return null;

  const byUrl = new Map<string, VendoredRef>();
  const usedPaths = new Set<string>();
  for (const u of [...mutable].sort((a, b) => a.url.localeCompare(b.url))) {
    if (byUrl.has(u.url)) continue;
    const snap = snapshots[u.url];
    if (snap === undefined) throw new HardenerError('MISSING_SNAPSHOT', `${ir.identity.slug}: OP-3 needs a pre-fetched snapshot for ${u.url}`);
    let base = `references/${vendoredSlug(u.url)}-vendored.md`;
    for (let i = 2; usedPaths.has(base); i++) base = `references/${vendoredSlug(u.url)}-${i}-vendored.md`;
    usedPaths.add(base);
    const content = normalizeText(snap);
    byUrl.set(u.url, { url: u.url, path: base, sha256: textSha256(content), content });
  }

  const rationaleFor = (url: string, artifactPath: string, line: number): EditRationale[] => {
    const f = findings.find((x) => x.ruleId === 'L1-MUTABLE-REMOTE' && x.evidence === url);
    return [{ kind: 'static-finding', ruleId: 'L1-MUTABLE-REMOTE', path: f?.location.path ?? artifactPath, line: f?.location.line ?? line }];
  };

  const editsByPath = new Map<string, OverlayOp[]>();
  const seen = new Set<string>();
  for (const u of mutable) {
    const key = `${u.artifactPath}\u0000${u.url}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const ref = byUrl.get(u.url)!;
    const ops = editsByPath.get(u.artifactPath) ?? [];
    ops.push({
      op: 'replace-url-with-ref',
      id: `op3-vendor-${vendoredSlug(u.url)}`,
      url: u.url,
      ref: ref.path,
      sha256: ref.sha256,
      markdown: `Vendored snapshot: read \`${ref.path}\` (SHA-256 \`${ref.sha256}\`) instead of fetching it. Remote fetch removed by SkillForge OP-3.`,
      rationale: rationaleFor(u.url, u.artifactPath, u.line),
    });
    editsByPath.set(u.artifactPath, ops);
  }

  const entry = ir.source.entrypoint.path;
  const refs = [...byUrl.values()];
  const table = [
    '## Vendored references (SkillForge OP-3)',
    '',
    'Remote fetches in this skill were replaced with local snapshots pinned by SHA-256. Read the local file and never fetch these from the network during a session. Refreshing a snapshot is a maintainer task that goes through review.',
    '',
    '| Local reference | SHA-256 |',
    '| --- | --- |',
    ...refs.map((r) => `| \`${r.path}\` | \`${r.sha256}\` |`),
  ].join('\n');
  const entryOps = editsByPath.get(entry) ?? [];
  entryOps.push({
    op: 'append-section',
    id: 'op3-vendored-index',
    markdown: table,
    rationale: [...new Map(mutable.map((u) => [u.url, rationaleFor(u.url, u.artifactPath, u.line)[0]!])).values()],
  });
  editsByPath.set(entry, entryOps);

  return {
    edits: [...editsByPath.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([path, ops]) => ({ path, ops })),
    vendored: refs,
  };
}
