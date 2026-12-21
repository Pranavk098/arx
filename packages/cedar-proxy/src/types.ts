/**
 * Shared runtime-policy types. `RuntimePolicyEvaluator` is the pluggable seam that lets
 * an external Cedar WASM backend swap in without breaking any caller.
 */

export interface ToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface MtlsPrincipalContext {
  cn: string;
  san: string[];
  fingerprint256: string;
  issuerCn?: string;
}

export interface InvocationPrincipal {
  id: string;
  role: string;
  tenantId?: string;
  mtls?: MtlsPrincipalContext;
}

export interface ToolInvocationRequest {
  serverId: string;
  toolName: string;
  arguments: Record<string, unknown>;
  annotations?: ToolAnnotations;
  principal: InvocationPrincipal;
  hitlToken?: string;
  method?: 'tools/call' | 'sampling/createMessage' | 'server/discover';
}

export interface PolicyDecision {
  effect: 'PERMIT' | 'DENY' | 'REQUIRE_HITL';
  reasons: string[];
  matchedRuleIds: string[];
  latencyMs: number;
  auditHash?: string;
}

export interface RuntimePolicyEvaluator {
  evaluate(req: ToolInvocationRequest): PolicyDecision;
}
