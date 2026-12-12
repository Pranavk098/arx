/**
 * Lane 3 — CODEOWNERS-sharded remediation campaign planner. Partitions findings by owning team
 * and top-level module so every batch touches a disjoint set of files (parallel workers in
 * isolated worktrees never collide), then rate-limits PRs per owner to avoid review fatigue.
 */

export interface CodeownerRule {
  pattern: string;
  /** `@org/team`, `@user` or email owners; empty = explicitly unowned. */
  owners: string[];
  /** 1-based line in the CODEOWNERS file. */
  line: number;
  regex: RegExp;
}

/** Minimal finding shape the planner needs (WorkflowFinding and similar satisfy it). */
export interface CampaignFinding {
  ruleId: string;
  path: string;
  severity: string;
  findingId?: string;
  startLine?: number;
}

export interface CampaignBatch<T extends CampaignFinding = CampaignFinding> {
  batchId: string;
  /** Owner key: the matched owners joined by a space, or `(unowned)`. */
  owner: string;
  owners: string[];
  /** Top-level directory of every file in the batch (`(root)` for top-level files). */
  module: string;
  files: string[];
  findings: T[];
  findingCount: number;
  maxSeverity: string;
  /** 1 = this week; deferred batches carry their scheduled week. */
  week: number;
  /** True when a single file alone has more findings than `maxFindingsPerPr` (files are never split). */
  oversized: boolean;
  branchName: string;
}

export interface CampaignOwnerSummary {
  owner: string;
  totalBatches: number;
  scheduledBatches: number;
  deferredBatches: number;
  totalFindings: number;
}

export interface RemediationCampaignPlan<T extends CampaignFinding = CampaignFinding> {
  /** Batches to open now (at most `maxPrsPerOwnerPerWeek` per owner), critical/high first. */
  batches: CampaignBatch<T>[];
  /** Overflow batches in scheduling order (week, then severity). */
  deferredBatches: CampaignBatch<T>[];
  owners: CampaignOwnerSummary[];
  totals: { findings: number; batches: number; scheduled: number; deferred: number; weeks: number };
  limits: { maxPrsPerOwnerPerWeek: number; maxFindingsPerPr: number };
}

export interface RemediationCampaignOptions {
  codeownersText?: string;
  maxPrsPerOwnerPerWeek?: number;
  maxFindingsPerPr?: number;
}

const UNOWNED = '(unowned)';
const ROOT_MODULE = '(root)';
const SEVERITY_RANK: Readonly<Record<string, number>> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const rank = (s: string) => SEVERITY_RANK[s] ?? 5;

function globToRegexBody(glob: string): string {
  let out = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === '*') {
      if (glob[i + 1] === '*') {
        const slashAfter = glob[i + 2] === '/';
        out += slashAfter ? '(?:.*/)?' : '.*';
        i += slashAfter ? 2 : 1;
      } else out += '[^/]*';
    } else if (c === '?') out += '[^/]';
    else if (c === '\\' && i + 1 < glob.length) out += glob[++i]!.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    else out += c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  }
  return out;
}

/** Compiles one CODEOWNERS pattern (gitignore-style, with GitHub's `dir/*` = direct children only). */
function compilePattern(raw: string): RegExp {
  let p = raw;
  const dirOnly = p.endsWith('/');
  if (dirOnly) p = p.slice(0, -1);
  const anchored = p.startsWith('/') || p.includes('/');
  if (p.startsWith('/')) p = p.slice(1);
  const body = globToRegexBody(p);
  const prefix = anchored ? '^' : '^(?:.*/)?';
  // `docs/*` owns docs/a.md but not docs/sub/b.md; any other pattern also owns everything below a matching directory.
  const suffix = dirOnly ? '/.*$' : /(?:^|\/)\*$/.test(p) ? '$' : '(?:/.*)?$';
  return new RegExp(`${prefix}${body}${suffix}`);
}

/** Parses a `CODEOWNERS` file. Comments, blank lines and unsupported `!` negations are skipped. */
export function parseCodeowners(text: string): CodeownerRule[] {
  const rules: CodeownerRule[] = [];
  text.split(/\r?\n/).forEach((rawLine, idx) => {
    // `#` starts a comment unless escaped (`\#`).
    const line = rawLine.replace(/(^|[^\\])#.*$/, '$1').trim();
    if (!line || line.startsWith('!')) return;
    const tokens = line.split(/\s+/);
    const pattern = tokens[0]!;
    const owners = tokens.slice(1).filter((t) => t.startsWith('@') || /^[^@\s]+@[^@\s]+$/.test(t));
    rules.push({ pattern, owners, line: idx + 1, regex: compilePattern(pattern) });
  });
  return rules;
}

/** Owners of `relPath` per GitHub semantics: the LAST matching rule wins (empty = unowned). */
export function ownersFor(relPath: string, rules: readonly CodeownerRule[]): string[] {
  const p = relPath.replace(/\\/g, '/').replace(/^\.?\//, '');
  for (let i = rules.length - 1; i >= 0; i--) if (rules[i]!.regex.test(p)) return [...rules[i]!.owners];
  return [];
}

function slug(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'x';
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Plans a CODEOWNERS-sharded remediation campaign. Batches never share a file; each owner gets
 * at most `maxPrsPerOwnerPerWeek` (default 2) scheduled PRs of at most `maxFindingsPerPr`
 * (default 10) findings, highest severity first; the rest are deferred to later weeks.
 */
export function planRemediationCampaign<T extends CampaignFinding>(
  findings: readonly T[],
  opts: RemediationCampaignOptions = {},
): RemediationCampaignPlan<T> {
  const maxPrs = Math.max(1, Math.floor(opts.maxPrsPerOwnerPerWeek ?? 2));
  const maxFindings = Math.max(1, Math.floor(opts.maxFindingsPerPr ?? 10));
  const rules = opts.codeownersText ? parseCodeowners(opts.codeownersText) : [];

  // owner -> module -> file -> findings
  const groups = new Map<string, { owners: string[]; modules: Map<string, Map<string, T[]>> }>();
  for (const f of findings) {
    const p = f.path.replace(/\\/g, '/').replace(/^\.?\//, '');
    const owners = ownersFor(p, rules);
    const owner = owners.length > 0 ? owners.join(' ') : UNOWNED;
    const segs = p.split('/');
    const module = segs.length > 1 ? segs[0]! : ROOT_MODULE;
    const g = groups.get(owner) ?? { owners, modules: new Map() };
    groups.set(owner, g);
    const files = g.modules.get(module) ?? new Map<string, T[]>();
    g.modules.set(module, files);
    const list = files.get(p) ?? [];
    list.push(f);
    files.set(p, list);
  }

  const byPriority = (a: T, b: T) =>
    rank(a.severity) - rank(b.severity) || cmp(a.path, b.path) || (a.startLine ?? 0) - (b.startLine ?? 0) || cmp(a.ruleId, b.ruleId);

  const scheduled: CampaignBatch<T>[] = [];
  const deferred: CampaignBatch<T>[] = [];
  const ownerSummaries: CampaignOwnerSummary[] = [];

  for (const owner of [...groups.keys()].sort(cmp)) {
    const g = groups.get(owner)!;
    const ownerBatches: Omit<CampaignBatch<T>, 'batchId' | 'week' | 'branchName'>[] = [];
    for (const module of [...g.modules.keys()].sort(cmp)) {
      // Pack whole files (never split: zero cross-batch file collisions), most severe file first.
      const files = [...g.modules.get(module)!.entries()].map(([file, fs]) => ({ file, fs: [...fs].sort(byPriority) }));
      files.sort((a, b) => byPriority(a.fs[0]!, b.fs[0]!) || cmp(a.file, b.file));
      let cur: { files: string[]; fs: T[] } | null = null;
      const flush = () => {
        if (!cur) return;
        const fs = [...cur.fs].sort(byPriority);
        ownerBatches.push({
          owner,
          owners: [...g.owners],
          module,
          files: [...cur.files].sort(cmp),
          findings: fs,
          findingCount: fs.length,
          maxSeverity: fs[0]!.severity,
          oversized: fs.length > maxFindings,
        });
        cur = null;
      };
      for (const { file, fs } of files) {
        if (cur && cur.fs.length + fs.length > maxFindings) flush();
        cur ??= { files: [], fs: [] };
        cur.files.push(file);
        cur.fs.push(...fs);
      }
      flush();
    }
    ownerBatches.sort((a, b) => rank(a.maxSeverity) - rank(b.maxSeverity) || cmp(a.module, b.module) || cmp(a.files[0]!, b.files[0]!));
    ownerBatches.forEach((b, i) => {
      const week = Math.floor(i / maxPrs) + 1;
      const batchId = `${slug(owner)}--${slug(b.module)}--${String(i + 1).padStart(2, '0')}`;
      const batch: CampaignBatch<T> = { batchId, ...b, week, branchName: `arx/remediate/${batchId}` };
      (week === 1 ? scheduled : deferred).push(batch);
    });
    ownerSummaries.push({
      owner,
      totalBatches: ownerBatches.length,
      scheduledBatches: Math.min(ownerBatches.length, maxPrs),
      deferredBatches: Math.max(0, ownerBatches.length - maxPrs),
      totalFindings: ownerBatches.reduce((n, b) => n + b.findingCount, 0),
    });
  }

  const order = (a: CampaignBatch<T>, b: CampaignBatch<T>) =>
    a.week - b.week || rank(a.maxSeverity) - rank(b.maxSeverity) || b.findingCount - a.findingCount || cmp(a.batchId, b.batchId);
  scheduled.sort(order);
  deferred.sort(order);

  return {
    batches: scheduled,
    deferredBatches: deferred,
    owners: ownerSummaries,
    totals: {
      findings: findings.length,
      batches: scheduled.length + deferred.length,
      scheduled: scheduled.length,
      deferred: deferred.length,
      weeks: Math.max(0, ...[...scheduled, ...deferred].map((b) => b.week)),
    },
    limits: { maxPrsPerOwnerPerWeek: maxPrs, maxFindingsPerPr: maxFindings },
  };
}
