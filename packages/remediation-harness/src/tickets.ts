/**
 * Grounded engineering tickets for A4 protected and architectural non-editable surfaces (E1.3b).
 *
 * Automated remediation MUST NOT mutate tests, CI workflows, security policies, verifier code,
 * IaC definitions, or database migrations. Findings located on those surfaces are partitioned
 * out of automated patching and converted into byte-span grounded engineering tickets carrying
 * secret-redacted excerpts, verbatim control citations, and deterministic playbook guidance.
 */
import { z } from 'zod';
import { canonicalJson, EVIDENCE_DISCLAIMER, sha256Hex, Sha256HexSchema } from '@arx-sec/ir';
import {
  ControlCitationSchema,
  DEFAULT_PROTECTED_PATTERNS,
  normalizeLf,
  normalizeRelPath,
  ProductionRiskSchema,
  ReproducerSchema,
  sanitizeUntrustedText,
  type FindingProof,
} from '@arx-sec/verifier-kernel';
import { redactSecrets } from '@arx-sec/workflow-scanner';
import {
  BUILTIN_PLAYBOOK_BUNDLE,
  lookupPlaybooks,
  type PlaybookBundlePayload,
  type PlaybookEntry,
  type PlaybookLanguage,
} from './playbooks.js';

export type TicketSurfaceCategory =
  | 'a4-test'
  | 'a4-ci-workflow'
  | 'a4-policy'
  | 'a4-verifier'
  | 'architectural-iac'
  | 'architectural-migration';

export interface SurfaceClassification {
  readonly nonEditable: boolean;
  readonly category?: TicketSurfaceCategory;
  readonly nonEditRationale?: string;
}

/**
 * Architectural and protected-infrastructure path patterns that automated patching must route
 * to human engineering tickets rather than modifying directly.
 */
export const ARCHITECTURAL_SURFACE_PATTERNS: readonly RegExp[] = Object.freeze([
  /\.tf$/i,
  /\.tfvars$/i,
  /(?:^|\/)migrations\//i,
  /(?:^|\/)prisma\/migrations\//i,
  /(?:^|\/)alembic\//i,
  /\.sql$/i,
  /(?:^|\/)policies\//i,
  /(?:^|\/)\.github\/workflows\//i,
  /(?:^|\/)\.gitlab-ci\.ya?ml$/i,
  /(?:^|\/)helm\//i,
  /(?:^|\/)k8s\//i,
  /(?:^|\/)(?:Dockerfile(?:\.[^/]+)?|[^/]+\.dockerfile)$/i,
]);

const VERIFIER_SURFACE_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)verifier-kernel\//i,
  /(?:^|\/)scripts\/ci-guards[^/]*$/i,
];

const POLICY_SURFACE_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)policies\//i,
  /(?:^|\/)arx\.rules\.ya?ml$/i,
  /(?:^|\/)arx\.rules\.json$/i,
  /(?:^|\/)\.arxignore$/i,
];

const CI_WORKFLOW_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)\.github\/workflows\//i,
  /(?:^|\/)\.gitlab-ci\.ya?ml$/i,
];

const TEST_SURFACE_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)tests?\//i,
  /(?:^|\/)__tests__\//i,
  /\.(?:test|spec)\.[^/]+$/i,
  /(?:^|\/)test_[^/]+\.py$/i,
  /_test\.py$/i,
];

const MIGRATION_SURFACE_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)prisma\/migrations\//i,
  /(?:^|\/)migrations\//i,
  /(?:^|\/)alembic\//i,
  /\.sql$/i,
];

const IAC_SURFACE_PATTERNS: readonly RegExp[] = [
  /\.tf(?:vars)?$/i,
  /(?:^|\/)helm\//i,
  /(?:^|\/)k8s\//i,
  /(?:^|\/)(?:Dockerfile(?:\.[^/]+)?|[^/]+\.dockerfile)$/i,
];

const CATEGORY_RATIONALES: Readonly<Record<TicketSurfaceCategory, string>> = Object.freeze({
  'a4-test':
    'Protected A4 test surface: automated remediation is prohibited from editing tests so verification oracles cannot be weakened.',
  'a4-ci-workflow':
    'Protected A4 CI/CD workflow surface: automated remediation is prohibited from editing pipeline definitions; requires security-reviewed human change.',
  'a4-policy':
    'Protected A4 security policy surface: automated remediation is prohibited from modifying policy files, ignore rules, or enterprise rulepacks.',
  'a4-verifier':
    'Protected A4 verifier/guard surface: automated remediation is prohibited from modifying verifier kernel or CI guard code.',
  'architectural-iac':
    'Architectural infrastructure-as-code surface (Terraform/Helm/Kubernetes/Docker): requires coordinated infrastructure review and state planning.',
  'architectural-migration':
    'Architectural database migration / SQL schema surface: requires DBA/engineering review and transactional rollout planning.',
});

export function classifyNonEditableSurface(relPath: string): SurfaceClassification {
  const norm = normalizeRelPath(relPath);

  if (VERIFIER_SURFACE_PATTERNS.some((re) => re.test(norm))) {
    return { nonEditable: true, category: 'a4-verifier', nonEditRationale: CATEGORY_RATIONALES['a4-verifier'] };
  }
  if (POLICY_SURFACE_PATTERNS.some((re) => re.test(norm))) {
    return { nonEditable: true, category: 'a4-policy', nonEditRationale: CATEGORY_RATIONALES['a4-policy'] };
  }
  if (CI_WORKFLOW_PATTERNS.some((re) => re.test(norm))) {
    return { nonEditable: true, category: 'a4-ci-workflow', nonEditRationale: CATEGORY_RATIONALES['a4-ci-workflow'] };
  }
  if (TEST_SURFACE_PATTERNS.some((re) => re.test(norm))) {
    return { nonEditable: true, category: 'a4-test', nonEditRationale: CATEGORY_RATIONALES['a4-test'] };
  }
  if (MIGRATION_SURFACE_PATTERNS.some((re) => re.test(norm))) {
    return {
      nonEditable: true,
      category: 'architectural-migration',
      nonEditRationale: CATEGORY_RATIONALES['architectural-migration'],
    };
  }
  if (IAC_SURFACE_PATTERNS.some((re) => re.test(norm))) {
    return {
      nonEditable: true,
      category: 'architectural-iac',
      nonEditRationale: CATEGORY_RATIONALES['architectural-iac'],
    };
  }
  // Guarantee complete coverage of verifier-kernel DEFAULT_PROTECTED_PATTERNS even if extended upstream.
  if (DEFAULT_PROTECTED_PATTERNS.some((re) => re.test(norm))) {
    return { nonEditable: true, category: 'a4-policy', nonEditRationale: CATEGORY_RATIONALES['a4-policy'] };
  }

  return { nonEditable: false };
}

export function partitionRemediableFindings(findings: readonly FindingProof[]): {
  remediable: FindingProof[];
  nonEditable: { finding: FindingProof; category: TicketSurfaceCategory; nonEditRationale: string }[];
} {
  const remediable: FindingProof[] = [];
  const nonEditable: { finding: FindingProof; category: TicketSurfaceCategory; nonEditRationale: string }[] = [];

  for (const finding of findings) {
    const cls = classifyNonEditableSurface(finding.artifact.path);
    if (cls.nonEditable && cls.category && cls.nonEditRationale) {
      nonEditable.push({ finding, category: cls.category, nonEditRationale: cls.nonEditRationale });
    } else {
      remediable.push(finding);
    }
  }

  return { remediable, nonEditable };
}

// ------------------------------------------------------------------------------------ ticket schemas

export const TicketSurfaceCategorySchema = z.enum([
  'a4-test',
  'a4-ci-workflow',
  'a4-policy',
  'a4-verifier',
  'architectural-iac',
  'architectural-migration',
]);

const GroundedTicketArtifactSchema = z
  .object({
    path: z.string().min(1),
    sha256: Sha256HexSchema,
    startLine: z.number().int().positive(),
    endLine: z.number().int().positive(),
    byteOffset: z.number().int().nonnegative().optional(),
    redactedExcerpt: z.string(),
  })
  .strict();

const GroundedTicketGuidanceSchema = z
  .object({
    playbookId: z.string().min(1).optional(),
    title: z.string().min(1),
    steps: z.array(z.string().min(1)).min(1),
    verificationHint: z.string().min(1),
  })
  .strict();

export const GroundedEngineeringTicketSchema = z
  .object({
    schema: z.literal('arx-grounded-ticket/v1'),
    ticketId: z.string().regex(/^ARX-TKT-[0-9a-f]{12}$/),
    findingId: z.string().min(1),
    ruleId: z.string().min(1),
    productionRisk: ProductionRiskSchema,
    surfaceCategory: TicketSurfaceCategorySchema,
    nonEditRationale: z.string().min(1),
    artifact: GroundedTicketArtifactSchema,
    reproducer: ReproducerSchema,
    controlCitations: z.array(ControlCitationSchema).min(1),
    remediationGuidance: GroundedTicketGuidanceSchema,
    generatedAt: z.string().min(1),
    evidenceDisclaimer: z.literal(EVIDENCE_DISCLAIMER),
  })
  .strict();

export type GroundedEngineeringTicket = z.infer<typeof GroundedEngineeringTicketSchema>;

export interface GroundedTicketBundle {
  readonly schema: 'arx-grounded-ticket-bundle/v1';
  readonly generatedAt: string;
  readonly totalTickets: number;
  readonly byCategory: Readonly<Record<TicketSurfaceCategory, number>>;
  readonly tickets: readonly GroundedEngineeringTicket[];
  readonly evidenceDisclaimer: typeof EVIDENCE_DISCLAIMER;
}

// ------------------------------------------------------------------------------------ builders

function inferLanguageFromPath(relPath: string): PlaybookLanguage {
  return /\.pyw?$/i.test(relPath) ? 'py' : 'ts';
}

const EXTRA_SECRET_PATTERNS: readonly (readonly [RegExp, string])[] = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]'],
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]'],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer [REDACTED_TOKEN]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]'],
  [/\b(?:gho|glpat|xoxb|xoxp|AIza)[_-]?[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_TOKEN]'],
];

function sanitizeAndRedact(text: string): string {
  let out = normalizeLf(text);
  for (const [re, replacement] of EXTRA_SECRET_PATTERNS) {
    out = out.replace(re, replacement);
  }
  out = redactSecrets(out);
  return sanitizeUntrustedText(out).sanitized;
}

function deterministicTicketId(finding: FindingProof, normPath: string): string {
  const digest = sha256Hex(
    canonicalJson({
      findingId: finding.findingId,
      ruleId: finding.ruleId,
      path: normPath,
      sha256: finding.artifact.sha256,
      startLine: finding.artifact.startLine,
      endLine: finding.artifact.endLine,
      byteOffset: finding.artifact.byteOffset ?? null,
    }),
  );
  return `ARX-TKT-${digest.slice(0, 12)}`;
}

function selectGuidance(
  finding: FindingProof,
  safeCommandOrCheck: string,
  explicitPlaybook: PlaybookEntry | undefined,
  bundle: PlaybookBundlePayload,
): { playbookId?: string; title: string; steps: string[]; verificationHint: string } {
  const pb =
    explicitPlaybook ??
    lookupPlaybooks(bundle, {
      ruleIds: [finding.ruleId],
      language: inferLanguageFromPath(finding.artifact.path),
    })[0];

  if (pb) {
    return {
      playbookId: pb.id,
      title: pb.title,
      steps: pb.imperativeSteps.map((s) => sanitizeAndRedact(s)),
      verificationHint: sanitizeAndRedact(pb.verificationHint),
    };
  }

  return {
    title: `Manual engineering remediation for ${finding.ruleId} (${finding.productionRisk})`,
    steps: [
      `Inspect ${normalizeRelPath(finding.artifact.path)}:${finding.artifact.startLine}-${finding.artifact.endLine} and remove the ${finding.ruleId} vulnerability without weakening protected tests, CI, or policies.`,
      `Re-run deterministic verification (${safeCommandOrCheck}) and confirm zero findings remain.`,
    ],
    verificationHint: `Re-verify with "${safeCommandOrCheck}" and obtain peer/security review before merge.`,
  };
}

export function buildGroundedTicket(
  finding: FindingProof,
  opts: {
    playbook?: PlaybookEntry;
    now?: Date;
    category?: TicketSurfaceCategory;
    nonEditRationale?: string;
  } = {},
): GroundedEngineeringTicket {
  const normPath = normalizeRelPath(finding.artifact.path);
  const cls = classifyNonEditableSurface(normPath);
  const surfaceCategory: TicketSurfaceCategory = opts.category ?? cls.category ?? 'architectural-iac';
  const nonEditRationale =
    opts.nonEditRationale ??
    cls.nonEditRationale ??
    'Manual engineering remediation requested; automated patching bypassed by policy.';
  const now = opts.now ?? new Date();
  const safeCommandOrCheck = sanitizeAndRedact(finding.reproducer.commandOrCheck);
  const guidance = selectGuidance(finding, safeCommandOrCheck, opts.playbook, BUILTIN_PLAYBOOK_BUNDLE);

  const ticketInput = {
    schema: 'arx-grounded-ticket/v1' as const,
    ticketId: deterministicTicketId(finding, normPath),
    findingId: finding.findingId,
    ruleId: finding.ruleId,
    productionRisk: finding.productionRisk,
    surfaceCategory,
    nonEditRationale,
    artifact: {
      path: normPath,
      sha256: finding.artifact.sha256,
      startLine: finding.artifact.startLine,
      endLine: finding.artifact.endLine,
      ...(finding.artifact.byteOffset !== undefined ? { byteOffset: finding.artifact.byteOffset } : {}),
      redactedExcerpt: sanitizeAndRedact(finding.artifact.verbatimExcerpt),
    },
    reproducer: {
      kind: finding.reproducer.kind,
      commandOrCheck: safeCommandOrCheck,
      observedOutput: sanitizeAndRedact(finding.reproducer.observedOutput),
    },
    // Verbatim copy of verified FindingProof control citations (never fabricated).
    controlCitations: finding.controlCitations.map((c) => ({
      controlId: c.controlId,
      framework: c.framework,
      version: c.version,
      agency: c.agency,
      clauseRef: c.clauseRef,
      sourceUrl: c.sourceUrl,
    })),
    remediationGuidance: guidance,
    generatedAt: now.toISOString(),
    evidenceDisclaimer: EVIDENCE_DISCLAIMER,
  };

  return GroundedEngineeringTicketSchema.parse(ticketInput);
}

export function buildGroundedTickets(
  findings: readonly FindingProof[],
  opts: { playbooks?: PlaybookBundlePayload; now?: Date; includeAll?: boolean } = {},
): GroundedTicketBundle {
  const now = opts.now ?? new Date();
  const playbooks = opts.playbooks ?? BUILTIN_PLAYBOOK_BUNDLE;

  const byCategory: Record<TicketSurfaceCategory, number> = {
    'a4-test': 0,
    'a4-ci-workflow': 0,
    'a4-policy': 0,
    'a4-verifier': 0,
    'architectural-iac': 0,
    'architectural-migration': 0,
  };

  const selected: Array<{ finding: FindingProof; category?: TicketSurfaceCategory; nonEditRationale?: string }> = [];
  if (opts.includeAll) {
    for (const finding of findings) {
      const cls = classifyNonEditableSurface(finding.artifact.path);
      selected.push({ finding, category: cls.category, nonEditRationale: cls.nonEditRationale });
    }
  } else {
    const { nonEditable } = partitionRemediableFindings(findings);
    for (const item of nonEditable) {
      selected.push(item);
    }
  }

  const tickets: GroundedEngineeringTicket[] = [];
  const seenIds = new Set<string>();

  for (const item of selected) {
    const pb = lookupPlaybooks(playbooks, {
      ruleIds: [item.finding.ruleId],
      language: inferLanguageFromPath(item.finding.artifact.path),
    })[0];

    const ticket = buildGroundedTicket(item.finding, {
      playbook: pb,
      now,
      category: item.category,
      nonEditRationale: item.nonEditRationale,
    });
    if (seenIds.has(ticket.ticketId)) continue;
    seenIds.add(ticket.ticketId);
    byCategory[ticket.surfaceCategory]++;
    tickets.push(ticket);
  }

  tickets.sort((a, b) => a.artifact.path.localeCompare(b.artifact.path) || a.artifact.startLine - b.artifact.startLine || a.ticketId.localeCompare(b.ticketId));

  return {
    schema: 'arx-grounded-ticket-bundle/v1',
    generatedAt: now.toISOString(),
    totalTickets: tickets.length,
    byCategory,
    tickets,
    evidenceDisclaimer: EVIDENCE_DISCLAIMER,
  };
}

// ------------------------------------------------------------------------------------ safe Markdown rendering

function escapeInline(text: string): string {
  return sanitizeUntrustedText(normalizeLf(text))
    .sanitized.replace(/[\r\n]+/g, ' ')
    .replace(/[\\`*_<>|[\]]/g, (c) => `\\${c}`);
}

function inlineCode(text: string): string {
  const clean = sanitizeUntrustedText(normalizeLf(text))
    .sanitized.replace(/[\r\n]+/g, ' ')
    .replace(/`/g, '')
    .replace(/\|/g, '\\|');
  return `\`${clean}\``;
}

/** Neutralizes runs of 3+ backticks so untrusted code excerpts cannot break out of Markdown fences. */
function neutralizeCodeBlock(text: string): string {
  return sanitizeUntrustedText(normalizeLf(text))
    .sanitized.replace(/`{3,}/g, (match) => match.replace(/`/g, '\\`'));
}

export function renderTicketMarkdown(ticket: GroundedEngineeringTicket): string {
  const loc = `${ticket.artifact.path}:${ticket.artifact.startLine}${
    ticket.artifact.endLine !== ticket.artifact.startLine ? `-${ticket.artifact.endLine}` : ''
  }`;
  const out: string[] = [];

  out.push(`## ${ticket.ticketId} — ${escapeInline(ticket.ruleId)} (${inlineCode(loc)})`, '');
  out.push(`- **Finding ID:** ${inlineCode(ticket.findingId)}`);
  out.push(`- **Production Risk:** ${inlineCode(ticket.productionRisk)}`);
  out.push(`- **Surface Category:** ${inlineCode(ticket.surfaceCategory)}`);
  out.push(`- **Non-Edit Rationale:** ${escapeInline(ticket.nonEditRationale)}`);
  out.push(`- **Artifact SHA-256 (LF-normalized):** ${inlineCode(ticket.artifact.sha256)}`);
  if (ticket.artifact.byteOffset !== undefined) {
    out.push(`- **Byte Offset:** ${ticket.artifact.byteOffset}`);
  }
  out.push(`- **Generated At:** ${inlineCode(ticket.generatedAt)}`, '');

  out.push('### Grounded Excerpt (Secret-Redacted)', '');
  out.push('```text');
  out.push(neutralizeCodeBlock(ticket.artifact.redactedExcerpt));
  out.push('```', '');

  out.push('### Deterministic Reproducer', '');
  out.push(`- **Kind:** ${inlineCode(ticket.reproducer.kind)}`);
  out.push(`- **Command / Check:** ${inlineCode(ticket.reproducer.commandOrCheck)}`);
  out.push('```text');
  out.push(neutralizeCodeBlock(ticket.reproducer.observedOutput));
  out.push('```', '');

  out.push('### Control Citations (Empirical Technical Evidence)', '');
  out.push('| Control ID | Framework | Version | Agency | Clause | Source |');
  out.push('| --- | --- | --- | --- | --- | --- |');
  for (const c of ticket.controlCitations) {
    out.push(
      `| ${escapeInline(c.controlId)} | ${escapeInline(c.framework)} | ${escapeInline(c.version)} | ${escapeInline(c.agency)} | ${escapeInline(c.clauseRef)} | ${inlineCode(c.sourceUrl)} |`,
    );
  }
  out.push('');

  out.push('### Remediation Guidance', '');
  out.push(`**${escapeInline(ticket.remediationGuidance.title)}**`);
  if (ticket.remediationGuidance.playbookId) {
    out.push(`- Playbook: ${inlineCode(ticket.remediationGuidance.playbookId)}`);
  }
  out.push('');
  ticket.remediationGuidance.steps.forEach((step, idx) => {
    out.push(`${idx + 1}. ${escapeInline(step)}`);
  });
  out.push('', `**Verification Hint:** ${escapeInline(ticket.remediationGuidance.verificationHint)}`, '');

  out.push('### Evidence Disclaimer', '', `> ${ticket.evidenceDisclaimer}`, '');

  return out.join('\n');
}

export function renderTicketBundleMarkdown(bundle: GroundedTicketBundle): string {
  const out: string[] = [];
  out.push('# ARX Grounded Engineering Tickets', '');
  out.push(`- **Generated At:** ${inlineCode(bundle.generatedAt)}`);
  out.push(`- **Total Tickets:** ${bundle.totalTickets}`, '');

  out.push('## Summary by Surface Category', '');
  out.push('| Surface Category | Count |');
  out.push('| --- | ---: |');
  for (const category of Object.keys(bundle.byCategory) as TicketSurfaceCategory[]) {
    out.push(`| ${inlineCode(category)} | ${bundle.byCategory[category]} |`);
  }
  out.push('');

  if (bundle.tickets.length === 0) {
    out.push('No non-editable findings require engineering tickets.', '');
  } else {
    for (const ticket of bundle.tickets) {
      out.push('---', '', renderTicketMarkdown(ticket).trimEnd(), '');
    }
  }

  out.push('---', '', `> ${bundle.evidenceDisclaimer}`, '');
  return out.join('\n');
}
