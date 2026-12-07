/**
 * Contract 5/6 — HardeningPatch v0.1 (ADR-003, ADR-004, I-4, I-6).
 * The `postHardenAudit` (M6) is mandatory, and `redistribute-hardened` distribution is
 * only legal for skills whose license tier is `redistribute-hardened`.
 */
import { z } from 'zod';
import { CountSchema, IsoDateTimeSchema, Sha256HexSchema } from './common.js';
import { LicenseTierSchema } from './capability-ir.js';
import { SeveritySchema } from './policy-pack.js';

/** OP-1/OP-2 stay in the enum for forward compatibility; Outcome B cut them from Sprints 00–03. */
export const HardeningOperatorSchema = z.enum(['OP-3', 'OP-4', 'SCOPED-MERGE', 'ACTIVATION-INDEX', 'OP-1', 'OP-2']);

export const DistributionModeSchema = z.enum(['client-side-patch', 'redistribute-hardened', 'attest-only']);

export const PostHardenFindingSchema = z.object({
  check: z.enum(['diff-injection', 'l1-rescan', 'red-team-escape', 'human-review']),
  severity: SeveritySchema,
  message: z.string().min(1),
});

export const PostHardenAuditSchema = z
  .object({
    status: z.enum(['ACCEPT', 'REJECT']),
    findings: z.array(PostHardenFindingSchema),
    auditedAt: IsoDateTimeSchema,
  })
  .superRefine((a, ctx) => {
    if (a.status === 'REJECT' && a.findings.length === 0) {
      ctx.addIssue({ code: 'custom', path: ['findings'], message: 'REJECT must cite at least one finding' });
    }
    if (a.status === 'ACCEPT' && a.findings.some((f) => f.severity === 'high' || f.severity === 'critical')) {
      ctx.addIssue({ code: 'custom', path: ['status'], message: 'cannot ACCEPT with high/critical findings' });
    }
  });

export const HardeningPatchSchema = z
  .object({
    targetIrId: Sha256HexSchema,
    licenseTier: LicenseTierSchema,
    operatorsApplied: z.array(HardeningOperatorSchema).min(1),
    distributionMode: DistributionModeSchema,
    postHardenAudit: PostHardenAuditSchema,
    semanticDiffMarkdown: z.string().min(1),
    patchDigestSha256: Sha256HexSchema,
    tokenDelta: z.object({ before: CountSchema, after: CountSchema, delta: z.number().int() }),
  })
  .superRefine((p, ctx) => {
    if (new Set(p.operatorsApplied).size !== p.operatorsApplied.length) {
      ctx.addIssue({ code: 'custom', path: ['operatorsApplied'], message: 'operators must not repeat' });
    }
    if (p.distributionMode === 'redistribute-hardened' && p.licenseTier !== 'redistribute-hardened') {
      ctx.addIssue({
        code: 'custom',
        path: ['distributionMode'],
        message: 'redistribute-hardened requires a permissive license or recorded grant (I-4)',
      });
    }
    if (p.tokenDelta.after - p.tokenDelta.before !== p.tokenDelta.delta) {
      ctx.addIssue({ code: 'custom', path: ['tokenDelta', 'delta'], message: 'delta must equal after - before' });
    }
  });

export type HardeningOperator = z.infer<typeof HardeningOperatorSchema>;
export type DistributionMode = z.infer<typeof DistributionModeSchema>;
export type PostHardenAudit = z.infer<typeof PostHardenAuditSchema>;
export type HardeningPatch = z.infer<typeof HardeningPatchSchema>;
