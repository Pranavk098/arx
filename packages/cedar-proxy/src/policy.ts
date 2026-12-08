/**
 * Deterministic Cedar-semantics runtime policy evaluator: default-deny, and an explicit
 * `forbid` always beats `permit`. Gates run in precedence order: sampling, pinned-tool
 * allowlist, forbid rules, SSRF/domain allowlist, destructive HITL, then permit rules.
 */
import { performance } from 'node:perf_hooks';
import { canonicalJson, sha256Hex } from '@skillforge/ir';
import type { PolicyDecision, RuntimePolicyEvaluator, ToolInvocationRequest } from './types.js';
import { checkDomainAndSsrf } from './network-guard.js';
import { HitlTokenAuthority } from './hitl.js';

export interface ForbidRule {
  id: string;
  roles?: string[];
  servers?: string[];
  tools?: string[];
  /** Case-insensitive substrings searched over the canonical JSON of `arguments`. */
  argPatterns?: string[];
}

export interface PermitRule {
  id: string;
  roles?: string[];
  servers?: string[];
  tools?: string[];
  /** `true` → read-only tools only; `false` → mutating (non-read-only) tools only. */
  readOnly?: boolean;
}

export interface CedarPolicyOptions {
  allowSampling?: boolean;
  pinnedTools?: ReadonlyMap<string, ReadonlySet<string>>;
  allowedDomains?: Iterable<string>;
  requireHitlForUnannotated?: boolean;
  hitlAuthority?: HitlTokenAuthority;
  forbidRules?: readonly ForbidRule[];
  permitRules?: readonly PermitRule[];
}

export class CedarPolicyProxy implements RuntimePolicyEvaluator {
  private readonly allowSampling: boolean;
  private readonly pinnedTools?: ReadonlyMap<string, ReadonlySet<string>>;
  private readonly allowedDomains?: Iterable<string>;
  private readonly requireHitlForUnannotated: boolean;
  private readonly hitlAuthority?: HitlTokenAuthority;
  private readonly forbidRules: readonly ForbidRule[];
  private readonly permitRules: readonly PermitRule[];

  constructor(opts: CedarPolicyOptions = {}) {
    this.allowSampling = opts.allowSampling ?? false;
    this.pinnedTools = opts.pinnedTools;
    this.allowedDomains = opts.allowedDomains;
    this.requireHitlForUnannotated = opts.requireHitlForUnannotated ?? false;
    this.hitlAuthority = opts.hitlAuthority;
    this.forbidRules = opts.forbidRules ?? [];
    this.permitRules = opts.permitRules ?? [];
  }

  evaluate(req: ToolInvocationRequest): PolicyDecision {
    const start = performance.now();
    let decision: PolicyDecision;

    if (req.method === 'sampling/createMessage' && !this.allowSampling) {
      decision = this.deny(['CEDAR-FORBID-SAMPLING'], []);
    } else if (this.pinnedTools !== undefined && !this.isPinned(req)) {
      decision = this.deny(['CEDAR-UNPINNED-TOOL'], []);
    } else {
      const forbid = this.matchForbid(req);
      if (forbid.length > 0) {
        decision = this.deny(['CEDAR-FORBID'], forbid.map((r) => r.id));
      } else {
        const ssrf = this.checkSsrf(req);
        if (!ssrf.ok) {
          decision = this.deny(ssrf.reasons, []);
        } else {
          const hitl = this.evaluateHitl(req);
          if (hitl !== null) {
            decision = hitl;
          } else {
            const permit = this.matchPermit(req);
            if (permit.length === 0) {
              decision = this.deny(['CEDAR-DEFAULT-DENY'], []);
            } else {
              decision = { effect: 'PERMIT', reasons: ['CEDAR-PERMIT'], matchedRuleIds: permit.map((r) => r.id), latencyMs: 0 };
            }
          }
        }
      }
    }

    decision.latencyMs = performance.now() - start;
    return decision;
  }

  private deny(reasons: string[], matchedRuleIds: string[]): PolicyDecision {
    return { effect: 'DENY', reasons, matchedRuleIds, latencyMs: 0 };
  }

  private isPinned(req: ToolInvocationRequest): boolean {
    const tools = this.pinnedTools!.get(req.serverId);
    return tools !== undefined && tools.has(req.toolName);
  }

  private matchForbid(req: ToolInvocationRequest): ForbidRule[] {
    const matched: ForbidRule[] = [];
    for (const rule of this.forbidRules) {
      if (!ruleRolesMatch(rule.roles, req.principal.role)) continue;
      if (!listGlobMatch(rule.servers, req.serverId)) continue;
      if (!listGlobMatch(rule.tools, req.toolName)) continue;
      if (rule.argPatterns !== undefined && rule.argPatterns.length > 0) {
        const haystack = canonicalJson(req.arguments).toLowerCase();
        if (!rule.argPatterns.some((p) => haystack.includes(p.toLowerCase()))) continue;
      }
      matched.push(rule);
    }
    return matched;
  }

  private matchPermit(req: ToolInvocationRequest): PermitRule[] {
    const matched: PermitRule[] = [];
    const readOnly = req.annotations?.readOnlyHint === true;
    for (const rule of this.permitRules) {
      if (!ruleRolesMatch(rule.roles, req.principal.role)) continue;
      if (!listGlobMatch(rule.servers, req.serverId)) continue;
      if (!listGlobMatch(rule.tools, req.toolName)) continue;
      if (rule.readOnly === true && !readOnly) continue;
      if (rule.readOnly === false && readOnly) continue;
      matched.push(rule);
    }
    return matched;
  }

  private checkSsrf(req: ToolInvocationRequest): { ok: boolean; reasons: string[] } {
    const result = checkDomainAndSsrf(req.arguments, this.allowedDomains);
    if (result.ok) return { ok: true, reasons: [] };
    const reasons: string[] = [];
    for (const v of result.violations) {
      const code = v.reason === 'domain-not-allowed' ? 'CEDAR-DOMAIN-NOT-ALLOWLISTED' : 'CEDAR-SSRF-BLOCKED';
      if (!reasons.includes(code)) reasons.push(code);
    }
    return { ok: false, reasons };
  }

  private evaluateHitl(req: ToolInvocationRequest): PolicyDecision | null {
    const ann = req.annotations;
    const destructive = ann?.destructiveHint === true;
    const unannotatedMutating = this.requireHitlForUnannotated && ann?.readOnlyHint !== true;
    if (!destructive && !unannotatedMutating) return null;

    if (req.hitlToken === undefined || req.hitlToken === '') {
      return { effect: 'REQUIRE_HITL', reasons: ['CEDAR-HITL-REQUIRED'], matchedRuleIds: [], latencyMs: 0 };
    }
    if (this.hitlAuthority === undefined) {
      return this.deny(['CEDAR-HITL-DENIED'], []);
    }
    const argsSha256 = sha256Hex(canonicalJson(req.arguments));
    const verification = this.hitlAuthority.verify(req.hitlToken, {
      serverId: req.serverId,
      toolName: req.toolName,
      principalId: req.principal.id,
      argsSha256,
    });
    if (!verification.ok) {
      return this.deny(['CEDAR-HITL-DENIED'], []);
    }
    return { effect: 'PERMIT', reasons: ['CEDAR-HITL-APPROVED'], matchedRuleIds: [], latencyMs: 0 };
  }
}

function ruleRolesMatch(roles: string[] | undefined, role: string): boolean {
  return roles === undefined || roles.includes(role);
}

function listGlobMatch(patterns: string[] | undefined, value: string): boolean {
  return patterns === undefined || patterns.some((p) => globMatch(p, value));
}

/** Minimal `*` / `?` wildcard matcher over UTF-16 code units. */
function globMatch(pattern: string, value: string): boolean {
  let pi = 0;
  let vi = 0;
  let star = -1;
  let mark = 0;
  while (vi < value.length) {
    if (pi < pattern.length && (pattern[pi] === '?' || pattern[pi] === value[vi])) {
      pi++;
      vi++;
    } else if (pi < pattern.length && pattern[pi] === '*') {
      star = pi++;
      mark = vi;
    } else if (star >= 0) {
      pi = star + 1;
      mark++;
      vi = mark;
    } else {
      return false;
    }
  }
  while (pi < pattern.length && pattern[pi] === '*') pi++;
  return pi === pattern.length;
}
