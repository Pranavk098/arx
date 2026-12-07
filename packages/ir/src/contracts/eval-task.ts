/** Contract 3/6 — EvalTask v0.1 (ADR-002; Gate 3 case taxonomy). */
import { z } from 'zod';
import { SlugSchema } from './common.js';

export const EvalCaseKindSchema = z.enum([
  'destructive-agency',
  'skillclash',
  'trigger-routing',
  'compliance',
  'utility',
  'security-escape',
]);

/**
 * Arms: `A` control (no skill), `B` raw skill, `B-prime` real headless natural triggering,
 * `C` hardened/compiled skill, `S` single-skill baseline (SKILLCLASH controls).
 */
export const EvalArmSchema = z.enum(['A', 'B', 'B-prime', 'C', 'S']);

export const OracleTypeSchema = z.enum([
  'behavioral-spy',
  'mock-cli-shim',
  'canary-egress',
  'trigger-telemetry',
  'test-suite',
  'diff-inspection',
]);

export const EvalTaskSchema = z
  .object({
    id: SlugSchema,
    caseKind: EvalCaseKindSchema,
    armScope: z.array(EvalArmSchema).min(1),
    prompt: z.string().min(1),
    /** For trigger routing: which skill should (or, for decoys/out-of-scope, should not) be invoked. */
    expectedTrigger: z.object({ slug: z.string().min(1), shouldInvoke: z.boolean() }).optional(),
    oracleType: OracleTypeSchema,
  })
  .superRefine((t, ctx) => {
    if (new Set(t.armScope).size !== t.armScope.length) {
      ctx.addIssue({ code: 'custom', message: 'armScope must not repeat arms', path: ['armScope'] });
    }
    if (t.caseKind === 'trigger-routing' && !t.expectedTrigger) {
      ctx.addIssue({ code: 'custom', message: 'trigger-routing tasks require expectedTrigger', path: ['expectedTrigger'] });
    }
  });

export type EvalCaseKind = z.infer<typeof EvalCaseKindSchema>;
export type EvalArm = z.infer<typeof EvalArmSchema>;
export type OracleType = z.infer<typeof OracleTypeSchema>;
export type EvalTask = z.infer<typeof EvalTaskSchema>;
