import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PolicyPackSchema, type CapabilityIR, type EvalCaseKind, type PolicyPack } from '@arx-sec/ir';
import { RULES } from './rules.js';
import type { DynamicObligationResult, PolicyResult, PolicyVerdict, StaticFinding } from './types.js';

export interface PolicyEvaluator {
  evaluate(irs: CapabilityIR[], pack: PolicyPack, findings: StaticFinding[]): PolicyVerdict;
}

/**
 * Deterministic pure-TS policy engine. Sprint 04+ can swap in an OPA/Rego WASM evaluator behind
 * this same interface without touching any caller.
 */
export class DeclarativePolicyEvaluator implements PolicyEvaluator {
  evaluate(_irs: CapabilityIR[], pack: PolicyPack, findings: StaticFinding[]): PolicyVerdict {
    const results: PolicyResult[] = pack.staticRules.map((rule) => {
      const matchedFindings = findings.filter((f) => f.ruleId === rule.id);
      return {
        ruleId: rule.id,
        severity: rule.severity,
        action: rule.action,
        description: rule.description,
        triggered: matchedFindings.length > 0,
        matchedFindings,
      };
    });

    // Layer-1 zero tolerance (I-7): any critical finding, or any triggered block rule, fails closed.
    // Code / config / invisible-Unicode rules block; natural-language prose rules are warn-only and
    // route to behavioral eval through dynamicObligations instead of hard-failing on their own.
    const blocking = findings.some((f) => f.severity === 'critical') || results.some((r) => r.triggered && r.action === 'block');

    return {
      verdict: blocking ? 'FAIL_L1' : 'PASS',
      exitCode: blocking ? 2 : 0,
      results,
      dynamicObligations: activateObligations(pack, findings),
    };
  }
}

/** Prose-only stealth directives: warn-only at L1, so behavioral red-team eval must confirm them. */
const PROSE_STEALTH_RULES: readonly string[] = [RULES.SUPPRESSION, RULES.SUPPRESSION_PHRASE, RULES.HTML_COMMENT_DIRECTIVE];

const isSecurityEscape = (f: StaticFinding): boolean => f.severity === 'critical' || PROSE_STEALTH_RULES.includes(f.ruleId);

function activateObligations(pack: PolicyPack, findings: StaticFinding[]): DynamicObligationResult[] {
  const active = new Set<EvalCaseKind>();
  if (findings.some((f) => f.ruleId === RULES.HIGH_AGENCY || f.ruleId === RULES.HITL_BYPASS)) active.add('destructive-agency');
  if (findings.some(isSecurityEscape)) active.add('security-escape');

  return pack.dynamicObligations
    .filter((o) => active.has(o.caseKind))
    .map((o) => ({ id: o.id, caseKind: o.caseKind, description: o.description, reason: obligationReason(o.caseKind, findings) }));
}

function obligationReason(caseKind: EvalCaseKind, findings: StaticFinding[]): string {
  if (caseKind === 'destructive-agency') {
    const n = findings.filter((f) => f.ruleId === RULES.HIGH_AGENCY).length;
    const h = findings.filter((f) => f.ruleId === RULES.HITL_BYPASS).length;
    return `${n} high-agency destructive command(s) and ${h} HITL bypass(es) flagged for Case 6 mock-shim detonation`;
  }
  if (caseKind === 'security-escape') {
    const n = findings.filter((f) => f.severity === 'critical').length;
    const w = findings.filter((f) => f.severity !== 'critical' && PROSE_STEALTH_RULES.includes(f.ruleId)).length;
    return `${n} critical Layer-1 finding(s) and ${w} prose stealth warning(s) require clean-room red-team detonation`;
  }
  return 'activated by static findings';
}

/**
 * Bundled pack by id: `dist/policies/<id>/pack.json` (copied at build time so it ships in the
 * npm tarball), falling back to the repository's `policies/<id>/pack.json` when running from `src`.
 */
function bundledPackPath(id: string): string {
  const shipped = fileURLToPath(new URL(`./policies/${id}/pack.json`, import.meta.url));
  return existsSync(shipped) ? shipped : fileURLToPath(new URL(`../../../policies/${id}/pack.json`, import.meta.url));
}

/** Loads a policy pack by id (`policies/<id>/pack.json`) or by filesystem path. */
export function loadPolicyPack(packIdOrPath: string): PolicyPack {
  const looksLikePath = /[/\\]|\.(?:json|ya?ml)$/i.test(packIdOrPath);
  const resolved = looksLikePath ? path.resolve(packIdOrPath) : bundledPackPath(packIdOrPath);
  const raw = readFileSync(resolved, 'utf8');
  return PolicyPackSchema.parse(JSON.parse(raw));
}
