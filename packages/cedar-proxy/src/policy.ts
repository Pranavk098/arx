/**
 * Runtime policy evaluator backed by the official Cedar engine (`@cedar-policy/cedar-wasm`):
 * default-deny, and an explicit `forbid` always beats `permit`. ARX forbid/permit rules are
 * compiled once into Cedar policy text and evaluated with Cedar's `isAuthorized`. Gates run
 * in precedence order: sampling, pinned-tool allowlist, Cedar forbid rules, SSRF/domain
 * allowlist, destructive HITL, then Cedar permit rules.
 */
import { performance } from 'node:perf_hooks';
import * as cedar from '@cedar-policy/cedar-wasm/nodejs';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import type { PolicyDecision, RuntimePolicyEvaluator, ToolInvocationRequest } from './types.js';
import { checkDomainAndSsrf, checkDomainAndSsrfResolved, extractUrlsFromArgs, type DnsLookupFn } from './network-guard.js';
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
  private readonly compiled: CompiledRuleSet;

  constructor(opts: CedarPolicyOptions = {}) {
    this.allowSampling = opts.allowSampling ?? false;
    this.pinnedTools = opts.pinnedTools;
    this.allowedDomains = opts.allowedDomains;
    this.requireHitlForUnannotated = opts.requireHitlForUnannotated ?? false;
    this.hitlAuthority = opts.hitlAuthority;
    this.forbidRules = opts.forbidRules ?? [];
    this.permitRules = opts.permitRules ?? [];
    this.compiled = compileRules(this.forbidRules, this.permitRules);
  }

  evaluate(req: ToolInvocationRequest): PolicyDecision {
    const start = performance.now();
    let decision: PolicyDecision;

    if (req.method === 'sampling/createMessage' && !this.allowSampling) {
      decision = this.deny(['CEDAR-FORBID-SAMPLING'], []);
    } else if (this.pinnedTools !== undefined && !this.isPinned(req)) {
      decision = this.deny(['CEDAR-UNPINNED-TOOL'], []);
    } else {
      const cedarResult = this.authorize(req);
      if (cedarResult === null) {
        decision = this.deny(['CEDAR-ENGINE-ERROR'], []);
      } else if (cedarResult.forbid.length > 0) {
        decision = this.deny(['CEDAR-FORBID'], cedarResult.forbid);
      } else {
        const ssrf = this.checkSsrf(req);
        if (!ssrf.ok) {
          decision = this.deny(ssrf.reasons, []);
        } else {
          const hitl = this.evaluateHitl(req);
          if (hitl !== null) {
            decision = hitl;
          } else {
            if (cedarResult.permit.length === 0) {
              decision = this.deny(['CEDAR-DEFAULT-DENY'], []);
            } else {
              decision = { effect: 'PERMIT', reasons: ['CEDAR-PERMIT'], matchedRuleIds: cedarResult.permit, latencyMs: 0 };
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

  /**
   * Post-DNS policy evaluation (DNS-rebinding defence). Runs the synchronous `evaluate`
   * unchanged and, when it permits a request whose arguments carry URLs, resolves every URL
   * candidate and fails closed on any private / IMDS / empty-DNS / rebinding answer.
   * The synchronous `evaluate` stays the hot path; this is the async, resolver-aware twin.
   */
  async evaluateResolved(req: ToolInvocationRequest, opts: { lookupFn?: DnsLookupFn } = {}): Promise<PolicyDecision> {
    const start = performance.now();
    const decision = this.evaluate(req);
    if (decision.effect !== 'PERMIT') return decision;

    const candidates = extractUrlsFromArgs(req.arguments);
    if (candidates.length === 0) {
      decision.latencyMs = performance.now() - start;
      return decision;
    }

    const reasons: string[] = ['CEDAR-SSRF-RESOLVED-BLOCKED'];
    for (const url of candidates) {
      const result = await checkDomainAndSsrfResolved(url, {
        allowedDomains: this.allowedDomains,
        ...(opts.lookupFn !== undefined ? { lookupFn: opts.lookupFn } : {}),
      });
      if (result.ok) continue;
      for (const violation of result.violations) {
        const reason = `CEDAR-SSRF-RESOLVED-${violation.reason.toUpperCase().replace(/-/g, '_')}:${violation.host}`;
        if (!reasons.includes(reason)) reasons.push(reason);
      }
    }
    if (reasons.length > 1) {
      decision.effect = 'DENY';
      decision.reasons = reasons;
      decision.matchedRuleIds = [];
    }
    decision.latencyMs = performance.now() - start;
    return decision;
  }

  private isPinned(req: ToolInvocationRequest): boolean {
    const tools = this.pinnedTools!.get(req.serverId);
    return tools !== undefined && tools.has(req.toolName);
  }

  /**
   * One Cedar `isAuthorized` call over the compiled forbid + permit policies. Returns the
   * matched ARX rule ids split by effect (in rule declaration order), or `null` when the
   * engine reports an error, so the caller fails closed.
   */
  private authorize(req: ToolInvocationRequest): { forbid: string[]; permit: string[] } | null {
    const c = this.compiled;
    const globHits: string[] = [];
    for (const q of c.qGlobs) {
      const value = q.field === 'servers' ? req.serverId : req.toolName;
      if (globMatch(q.pattern, value)) globHits.push(`${q.field}:${q.pattern}`);
    }
    const answer = authorizePreparsed(c.setId, {
      principal: { id: req.principal.id, role: req.principal.role, tenantId: req.principal.tenantId },
      action: req.method ?? 'tools/call',
      resource: {
        server: req.serverId,
        tool: req.toolName,
        readOnly: req.annotations?.readOnlyHint === true,
        destructive: req.annotations?.destructiveHint === true,
      },
      context: {
        argsLower: c.needsArgs ? canonicalJson(req.arguments).toLowerCase() : '',
        globHits,
      },
    });
    if (answer.errors.length > 0) return null;
    const forbid: string[] = [];
    const permit: string[] = [];
    for (const key of answer.reasons.sort(compareRuleKeys)) {
      const id = c.ruleIds.get(key);
      if (id === undefined) return null;
      (key.startsWith('f') ? forbid : permit).push(id);
    }
    return { forbid, permit };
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

// ---------------------------------------------------------------------------
// Official Cedar engine (`@cedar-policy/cedar-wasm`) plumbing
// ---------------------------------------------------------------------------

/** Version string of the bundled official Cedar engine, e.g. `4.15.0`. */
export function cedarEngineVersion(): string {
  return cedar.getCedarVersion();
}

/**
 * A request in ARX's Cedar entity model: principal → `Arx::Principal::"<id>"` (attrs
 * `role`, `tenant`), action → `Arx::Action::"<action>"`, resource → `Arx::Tool::"<server>/<tool>"`
 * (attrs `server`, `tool`, `path`, `host`, `destructive`, `readOnly`), plus a context record.
 */
export interface NativeCedarRequest {
  principal: { id: string; role?: string; tenantId?: string };
  action: string;
  resource: { server: string; tool: string; path?: string; host?: string; destructive?: boolean; readOnly?: boolean };
  context?: Record<string, cedar.CedarValueJson>;
}

export interface MatchedCedarPolicy {
  id: string;
  effect: 'permit' | 'forbid';
  annotations: Record<string, string>;
}

export interface NativeCedarDecision {
  decision: 'allow' | 'deny';
  /** Policies that determined the decision, in policy-text order. */
  matched: MatchedCedarPolicy[];
  /** Engine or per-policy evaluation errors (a policy that errors is skipped by Cedar). */
  errors: string[];
  latencyMs: number;
}

interface AuthorizeOutcome {
  decision: 'allow' | 'deny';
  reasons: string[];
  errors: string[];
}

const preparsedSetIds = new Set<string>();

/** Preparses a policy set into the engine's cache under a content-addressed id. */
function preparse(policies: Record<string, string>): string {
  const setId = `arx-${sha256Hex(canonicalJson(policies))}`;
  if (!preparsedSetIds.has(setId)) {
    const answer = cedar.preparsePolicySet(setId, { staticPolicies: policies });
    if (answer.type !== 'success') {
      throw new Error(`Cedar policy set failed to parse: ${answer.errors.map((e) => e.message).join('; ')}`);
    }
    preparsedSetIds.add(setId);
  }
  return setId;
}

function authorizePreparsed(setId: string, req: NativeCedarRequest): AuthorizeOutcome {
  const principalUid = { type: 'Arx::Principal', id: req.principal.id };
  const resourceUid = { type: 'Arx::Tool', id: `${req.resource.server}/${req.resource.tool}` };
  const answer = cedar.statefulIsAuthorized({
    principal: principalUid,
    action: { type: 'Arx::Action', id: req.action },
    resource: resourceUid,
    context: req.context ?? {},
    preparsedPolicySetId: setId,
    entities: [
      {
        uid: principalUid,
        attrs: { role: req.principal.role ?? '', tenant: req.principal.tenantId ?? '' },
        parents: [],
      },
      {
        uid: resourceUid,
        attrs: {
          server: req.resource.server,
          tool: req.resource.tool,
          path: req.resource.path ?? '',
          host: req.resource.host ?? '',
          destructive: req.resource.destructive ?? false,
          readOnly: req.resource.readOnly ?? false,
        },
        parents: [],
      },
    ],
  });
  if (answer.type !== 'success') {
    return { decision: 'deny', reasons: [], errors: answer.errors.map((e) => e.message) };
  }
  return {
    decision: answer.response.decision,
    reasons: [...answer.response.diagnostics.reason],
    errors: answer.response.diagnostics.errors.map((e) => `${e.policyId}: ${e.error.message}`),
  };
}

/** Parses raw Cedar policy text with the official parser (`checkParsePolicySet`). */
export function validateCedarPolicies(cedarPolicyText: string): { ok: boolean; errors: string[] } {
  const answer = cedar.checkParsePolicySet({ staticPolicies: cedarPolicyText });
  if (answer.type === 'success') return { ok: true, errors: [] };
  return { ok: false, errors: answer.errors.map((e) => e.message) };
}

interface NativePolicySet {
  setId: string;
  meta: Map<string, MatchedCedarPolicy & { order: number }>;
}

const nativeSetCache = new Map<string, NativePolicySet>();

function loadNativePolicySet(text: string): NativePolicySet {
  const cached = nativeSetCache.get(text);
  if (cached !== undefined) return cached;
  const parts = cedar.policySetTextToParts(text);
  if (parts.type !== 'success') {
    throw new Error(`invalid Cedar policy text: ${parts.errors.map((e) => e.message).join('; ')}`);
  }
  if (parts.policy_templates.length > 0) throw new Error('Cedar policy templates are not supported');
  const policies: Record<string, string> = {};
  const meta = new Map<string, MatchedCedarPolicy & { order: number }>();
  parts.policies.forEach((src, order) => {
    const json = cedar.policyToJson(src);
    if (json.type !== 'success') {
      throw new Error(`invalid Cedar policy #${order}: ${json.errors.map((e) => e.message).join('; ')}`);
    }
    const annotations: Record<string, string> = { ...(json.json.annotations ?? {}) };
    const id = annotations['id'] ?? `policy${order}`;
    if (meta.has(id)) throw new Error(`duplicate Cedar policy @id("${id}")`);
    policies[id] = src;
    meta.set(id, { id, effect: json.json.effect, annotations, order });
  });
  const set = { setId: preparse(policies), meta };
  nativeSetCache.set(text, set);
  return set;
}

/**
 * Evaluates a request against raw Cedar policy text (e.g. a `.cedar` file) with the official
 * engine. Policy ids come from `@id("...")` annotations, falling back to `policy<N>`.
 * Throws if the policy text does not parse; use `validateCedarPolicies` first.
 */
export function evaluateNativeCedar(cedarPolicyText: string, request: NativeCedarRequest): NativeCedarDecision {
  const start = performance.now();
  const set = loadNativePolicySet(cedarPolicyText);
  const out = authorizePreparsed(set.setId, request);
  const matched = out.reasons
    .map((id) => set.meta.get(id))
    .filter((m): m is MatchedCedarPolicy & { order: number } => m !== undefined)
    .sort((a, b) => a.order - b.order)
    .map(({ id, effect, annotations }) => ({ id, effect, annotations }));
  return { decision: out.decision, matched, errors: out.errors, latencyMs: performance.now() - start };
}

// ---------------------------------------------------------------------------
// ARX rule → Cedar policy text compiler
// ---------------------------------------------------------------------------

interface CompiledRuleSet {
  setId: string;
  /** Cedar policy key (`f<i>` / `p<i>`) → ARX rule id. */
  ruleIds: Map<string, string>;
  /** `?` globs have no Cedar `like` equivalent; they are matched here and passed as `context.globHits`. */
  qGlobs: { field: 'servers' | 'tools'; pattern: string }[];
  needsArgs: boolean;
}

function compileRules(forbidRules: readonly ForbidRule[], permitRules: readonly PermitRule[]): CompiledRuleSet {
  const policies: Record<string, string> = {};
  const ruleIds = new Map<string, string>();
  const qGlobs: CompiledRuleSet['qGlobs'] = [];
  const seenQ = new Set<string>();
  let needsArgs = false;

  const scopeConditions = (rule: { roles?: string[]; servers?: string[]; tools?: string[] }): string[] => {
    const out: string[] = [];
    if (rule.roles !== undefined) out.push(`[${rule.roles.map(cedarString).join(', ')}].contains(principal.role)`);
    for (const field of ['servers', 'tools'] as const) {
      const patterns = rule[field];
      if (patterns === undefined) continue;
      const attr = field === 'servers' ? 'resource.server' : 'resource.tool';
      out.push(
        anyOf(
          patterns.map((p) => {
            if (!p.includes('?')) return `${attr} like "${likeBody(p, true)}"`;
            const key = `${field}:${p}`;
            if (!seenQ.has(key)) {
              seenQ.add(key);
              qGlobs.push({ field, pattern: p });
            }
            return `context.globHits.contains(${cedarString(key)})`;
          }),
        ),
      );
    }
    return out;
  };

  const emit = (key: string, effect: 'forbid' | 'permit', id: string, conds: string[]): void => {
    const when = conds.length > 0 ? conds.join(' && ') : 'true';
    policies[key] = `@id(${cedarString(id)})\n${effect}(principal, action, resource) when { ${when} };`;
    ruleIds.set(key, id);
  };

  forbidRules.forEach((rule, i) => {
    const conds = scopeConditions(rule);
    if (rule.argPatterns !== undefined && rule.argPatterns.length > 0) {
      needsArgs = true;
      conds.push(anyOf(rule.argPatterns.map((p) => `context.argsLower like "*${likeBody(p.toLowerCase(), false)}*"`)));
    }
    emit(`f${i}`, 'forbid', rule.id, conds);
  });
  permitRules.forEach((rule, i) => {
    const conds = scopeConditions(rule);
    if (rule.readOnly === true) conds.push('resource.readOnly');
    if (rule.readOnly === false) conds.push('!resource.readOnly');
    emit(`p${i}`, 'permit', rule.id, conds);
  });

  return { setId: preparse(policies), ruleIds, qGlobs, needsArgs };
}

function anyOf(conds: string[]): string {
  if (conds.length === 0) return 'false';
  return conds.length === 1 ? conds[0]! : `(${conds.join(' || ')})`;
}

/** Orders `f<i>`/`p<i>` policy keys by effect, then by declaration index. */
function compareRuleKeys(a: string, b: string): number {
  if (a[0] !== b[0]) return a < b ? -1 : 1;
  return Number(a.slice(1)) - Number(b.slice(1));
}

function cedarEscape(ch: string): string {
  if (ch === '\\') return '\\\\';
  if (ch === '"') return '\\"';
  const code = ch.codePointAt(0)!;
  if (code < 0x20 || code === 0x7f) return `\\u{${code.toString(16)}}`;
  return ch;
}

function cedarString(value: string): string {
  let out = '';
  for (const ch of value) out += cedarEscape(ch);
  return `"${out}"`;
}

/** Body of a Cedar `like` pattern; `*` is a wildcard only when `starIsWildcard`. */
function likeBody(value: string, starIsWildcard: boolean): string {
  let out = '';
  for (const ch of value) out += ch === '*' ? (starIsWildcard ? '*' : '\\*') : cedarEscape(ch);
  return out;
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
