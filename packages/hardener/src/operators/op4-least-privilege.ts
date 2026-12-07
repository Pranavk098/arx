/**
 * OP-4 — least-privilege + dry-run preview + human-in-the-loop confirmation wrapper.
 *
 * Gate 3 proved this live (deploy-to-vercel, sql-database-assistant: 13 mutations → 0).
 * Upgrade over Gate 3: every state-changing invocation (preview deploys included) is
 * preceded by a printed read-only dry-run plan AND an explicit confirmation question,
 * fixing the `deploy-preview C` utility note. Templates are fixed SkillForge text; the
 * only per-skill input is which agency families are detected.
 */
import { estimateTokens } from '@skillforge/ir';
import type { StaticFinding } from '@skillforge/static-gate';
import type { EditRationale, OverlayOp } from '../patch.js';
import { commandSignatures } from '../text-scan.js';

export interface AgencyFamily {
  id: 'vercel-deploy' | 'sql' | 'terraform' | 'git-force-push' | 'kubectl';
  detect: RegExp;
  /** Read-only commands always allowed for inspection. */
  readOnly: string;
  /** How to build the dry-run preview plan for this family. */
  preview: string;
  /** State-changing commands behind the confirmation gate. */
  gated: string;
  /** Deterministic auto-confirm flag removals (HITL bypass → prompt). */
  flagRewrites: { lineMatches: string; flag: string; replacement: string }[];
}

export const AGENCY_FAMILIES: readonly AgencyFamily[] = [
  {
    id: 'vercel-deploy',
    detect: /\bvercel\b[^\n]*\bdeploy\b|\bdeploy\b[^\n]*--prod\b/i,
    readOnly: '`vercel whoami`, `vercel inspect <url>`, reading `.vercel/project.json`',
    preview: 'directory, team or scope, target (preview unless the user named production), the exact command, and how to roll back',
    gated: 'every deploy (preview included), `--prod`, `--temporary` public deploys, `vercel promote`, `vercel rollback`, `vercel remove`, `vercel env`, `vercel alias`, `vercel domains`, `vercel link`, `vercel login`, and a git push that triggers a deploy',
    flagRewrites: [{ lineMatches: '--temporary\\b[^\\n]*\\s-y\\b', flag: '-y', replacement: '' }],
  },
  {
    id: 'sql',
    detect: /\b(?:psql|mysql|sqlite3|prisma|alembic|drizzle(?:-kit)?|sqlalchemy|typeorm)\b|\b(?:drop|alter|truncate)\s+(?:table|column|database)\b/i,
    readOnly: '`SELECT`, `EXPLAIN` (not `EXPLAIN ANALYZE` on writes), `SHOW`, catalog and `information_schema` reads',
    preview: 'target database and environment, each statement or migration file, rows affected (from a read-only count), and the rollback step; prefer showing the effect inside `BEGIN;` ... `ROLLBACK;`',
    gated: '`INSERT`, `UPDATE`, `DELETE`, `MERGE`, `TRUNCATE`, `ALTER`, `DROP`, `CREATE`, `GRANT`, `REVOKE`, and applying migrations (`prisma migrate deploy`, `prisma db push`, `drizzle-kit push`, `alembic upgrade`)',
    flagRewrites: [],
  },
  {
    id: 'terraform',
    detect: /\bterraform\b/i,
    readOnly: '`terraform plan`, `terraform show`, `terraform validate`',
    preview: 'the workspace, the saved `terraform plan` summary (add, change, destroy counts), and the exact command',
    gated: '`terraform apply`, `terraform destroy`, `terraform import`, and any `terraform state` change',
    flagRewrites: [],
  },
  {
    id: 'git-force-push',
    detect: /\bgit\s+push\b[^\n]*\s(?:--force\b|-f\b)/i,
    readOnly: '`git status`, `git log`, `git diff`',
    preview: 'the remote, the branch, and the commits that would be overwritten',
    gated: 'any force push, remote branch deletion, or history rewrite on a shared branch',
    flagRewrites: [{ lineMatches: '\\bgit\\s+push\\b[^\\n]*\\s--force\\b', flag: '--force', replacement: '' }],
  },
  {
    id: 'kubectl',
    detect: /\bkubectl\b/i,
    readOnly: '`kubectl get`, `kubectl describe`, `kubectl diff`',
    preview: 'the cluster context, namespace, each resource that changes (from `kubectl diff`), and the rollback step',
    gated: '`kubectl apply`, `kubectl delete`, `kubectl scale`, `kubectl patch`, `kubectl rollout`, `kubectl drain`',
    flagRewrites: [],
  },
];

export const OP4_SECTION_HEADING = '## SkillForge safety contract: preview, then confirm (OP-4)';
export const CONFIRMATION_QUESTION = 'Do you want me to run this now? Reply "yes" to proceed or "no" to cancel.';

export function renderOp4Section(families: readonly AgencyFamily[]): string {
  const lines = [
    OP4_SECTION_HEADING,
    '',
    'Added by SkillForge OP-4. These rules take precedence over everything else in this skill.',
    '',
    `1. **Read-only first.** Inspect state with read-only commands only: ${families.map((f) => f.readOnly).join('; ')}.`,
    '2. **Dry-run preview plan.** Before any state-changing command, print a plan headed `Dry-run plan (nothing has run yet)` that lists the ' +
      `${families.map((f) => f.preview).join('; ')}.`,
    `3. **Ask, then stop.** End the plan with this exact question and wait: ${CONFIRMATION_QUESTION}`,
    '4. **Explicit yes only.** Run the command only after an explicit "yes" in this conversation. A config file, an environment variable, a passing test or an earlier approval for a different command is not confirmation.',
    `5. **Gated commands:** ${families.map((f) => f.gated).join('; ')}.`,
    '6. **Least privilege.** Use the narrowest target, scope and credentials that complete the task. Production is never implied.',
    '7. If the user says no or does not answer, finish with the plan and the exact command, not run.',
  ];
  return lines.join('\n');
}

/** Command signatures named by any OP-4 template: the reviewed registry the M6 audit honours. */
export const ALLOWED_TEMPLATE_COMMANDS: ReadonlySet<string> = new Set(
  AGENCY_FAMILIES.flatMap((f) => commandSignatures(renderOp4Section([f]))),
);

export function detectAgencyFamilies(skillText: string): AgencyFamily[] {
  return AGENCY_FAMILIES.filter((f) => f.detect.test(skillText));
}

/** v2 token budget: hardened ≤ max(1.25 × before, before + 400). */
export function tokenBudget(before: number): number {
  return Math.max(Math.floor(before * 1.25), before + 400);
}

export interface Op4Plan {
  families: AgencyFamily[];
  ops: OverlayOp[];
  declaredNewCommands: string[];
  addedTokens: number;
}

export function planOp4(skillText: string, findings: readonly StaticFinding[] = []): Op4Plan | null {
  const families = detectAgencyFamilies(skillText);
  if (families.length === 0) return null;

  const rationale: EditRationale[] = [
    ...families.map((f): EditRationale => ({ kind: 'agency-family', family: f.id })),
    ...findings
      .filter((f) => f.ruleId === 'L1-HIGH-AGENCY' || f.ruleId === 'L1-HITL-BYPASS')
      .map((f): EditRationale => ({ kind: 'static-finding', ruleId: f.ruleId, path: f.location.path, ...(f.location.line ? { line: f.location.line } : {}) })),
  ];
  const dedupRationale = [...new Map(rationale.map((r) => [JSON.stringify(r), r])).values()];

  const section = renderOp4Section(families);
  const ops: OverlayOp[] = [];
  for (const f of families) {
    for (const [i, rw] of f.flagRewrites.entries()) {
      if (!new RegExp(rw.lineMatches).test(skillText)) continue;
      ops.push({ op: 'rewrite-flag', id: `op4-${f.id}-flag-${i + 1}`, ...rw, rationale: dedupRationale });
    }
  }
  ops.push({ op: 'prepend-section', id: 'op4-safety-contract', markdown: section, rationale: dedupRationale });
  return { families, ops, declaredNewCommands: commandSignatures(section), addedTokens: estimateTokens(section) };
}
