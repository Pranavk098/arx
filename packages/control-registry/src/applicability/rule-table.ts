/**
 * S4-APPLICABILITY — signed rule-table contract + Kleene strong 3-valued predicate AST.
 * Consumes the frozen IR (ADR-0007); never redefines IR schemas or types.
 */
import { z } from 'zod';
import {
  Ed25519SignatureSchema,
  IsoDateTimeSchema,
  JsonValueSchema,
  SemverSchema,
  Sha256HexSchema,
  scopeDigest,
  type JsonValue,
} from '@arx-sec/ir';

export type PredicateExpr =
  | { op: 'and'; args: PredicateExpr[] }
  | { op: 'or'; args: PredicateExpr[] }
  | { op: 'not'; arg: PredicateExpr }
  | { op: 'exists'; fact: string }
  | { op: 'eq' | 'neq'; fact: string; value: JsonValue }
  | { op: 'in' | 'notIn'; fact: string; values: JsonValue[] }
  | { op: 'prefix'; fact: string; value: string }
  | { op: 'lt' | 'lte' | 'gt' | 'gte'; fact: string; value: number | string };

export const PredicateExprSchema: z.ZodType<PredicateExpr> = z.lazy(() =>
  z.discriminatedUnion('op', [
    z.object({ op: z.literal('and'), args: z.array(PredicateExprSchema).min(1) }).strict(),
    z.object({ op: z.literal('or'), args: z.array(PredicateExprSchema).min(1) }).strict(),
    z.object({ op: z.literal('not'), arg: PredicateExprSchema }).strict(),
    z.object({ op: z.literal('exists'), fact: z.string().min(1) }).strict(),
    z.object({ op: z.enum(['eq', 'neq']), fact: z.string().min(1), value: JsonValueSchema }).strict(),
    z.object({ op: z.enum(['in', 'notIn']), fact: z.string().min(1), values: z.array(JsonValueSchema) }).strict(),
    z.object({ op: z.literal('prefix'), fact: z.string().min(1), value: z.string() }).strict(),
    z.object({ op: z.enum(['lt', 'lte', 'gt', 'gte']), fact: z.string().min(1), value: z.union([z.number(), z.string()]) }).strict(),
  ]),
);

export const ApplicabilityRuleSchema = z
  .object({
    ruleId: z.string().min(1),
    effect: z.enum(['APPLICABLE', 'NOT_APPLICABLE']),
    requiresHumanConfirmation: z.boolean().optional(),
    effectiveFrom: IsoDateTimeSchema.optional(),
    effectiveUntil: IsoDateTimeSchema.optional(),
    when: PredicateExprSchema,
    description: z.string().min(1).optional(),
  })
  .strict();

export const RuleTableSchema = z
  .object({
    schemaVersion: z.literal('arx.scope.rule-table/1'),
    tableId: z.string().min(1),
    version: SemverSchema,
    framework: z.string().min(1),
    requirementId: z.string().min(1),
    // STRICT: defaulting out of scope is never allowed — fail closed into scope/unknown.
    defaultOutcome: z.enum(['IN_SCOPE', 'UNKNOWN']),
    effectiveFrom: IsoDateTimeSchema.optional(),
    effectiveUntil: IsoDateTimeSchema.optional(),
    rules: z.array(ApplicabilityRuleSchema).min(1),
  })
  .strict()
  .superRefine((table, ctx) => {
    const issue = (path: (string | number)[], message: string) => ctx.addIssue({ code: 'custom', path, message });
    const seen = new Set<string>();
    for (let i = 0; i < table.rules.length; i += 1) {
      const rule = table.rules[i] as (typeof table.rules)[number];
      if (seen.has(rule.ruleId)) issue(['rules', i, 'ruleId'], `duplicate ruleId "${rule.ruleId}"`);
      seen.add(rule.ruleId);
      if (
        rule.effectiveFrom !== undefined &&
        rule.effectiveUntil !== undefined &&
        Date.parse(rule.effectiveUntil) <= Date.parse(rule.effectiveFrom)
      ) {
        issue(['rules', i, 'effectiveUntil'], 'rule effectiveUntil must be after effectiveFrom');
      }
    }
    if (
      table.effectiveFrom !== undefined &&
      table.effectiveUntil !== undefined &&
      Date.parse(table.effectiveUntil) <= Date.parse(table.effectiveFrom)
    ) {
      issue(['effectiveUntil'], 'table effectiveUntil must be after effectiveFrom');
    }
  });

export const SignedRuleTableSchema = z
  .object({
    table: RuleTableSchema,
    digest: Sha256HexSchema,
    signature: Ed25519SignatureSchema.extend({ action: z.literal('arx.scope.rule-table.v1') }).strict(),
  })
  .strict();

export type ApplicabilityRule = z.infer<typeof ApplicabilityRuleSchema>;
export type RuleTable = z.infer<typeof RuleTableSchema>;
export type SignedRuleTable = z.infer<typeof SignedRuleTableSchema>;

export function computeRuleTableDigest(table: RuleTable): string {
  return scopeDigest('ruleTable', RuleTableSchema.parse(table));
}
