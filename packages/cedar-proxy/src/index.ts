export type {
  ToolAnnotations,
  InvocationPrincipal,
  ToolInvocationRequest,
  PolicyDecision,
  RuntimePolicyEvaluator,
} from './types.js';

export {
  HitlTokenAuthority,
  type HitlAlgorithm,
  type HitlTokenPayload,
  type HitlVerification,
  type HitlVerificationReason,
  type HitlAuthorityOptions,
  type HitlIssueInput,
  type HitlVerifyInput,
} from './hitl.js';

export {
  extractUrlsFromArgs,
  checkDomainAndSsrf,
  type SsrfViolation,
  type SsrfViolationReason,
  type SsrfCheckResult,
} from './network-guard.js';

export {
  CedarPolicyProxy,
  type ForbidRule,
  type PermitRule,
  type CedarPolicyOptions,
  cedarEngineVersion,
  evaluateNativeCedar,
  validateCedarPolicies,
  type NativeCedarRequest,
  type NativeCedarDecision,
  type MatchedCedarPolicy,
} from './policy.js';

export {
  evaluatePreToolUseHook,
  generateClaudeCodeHookSettings,
  DEFAULT_HOOK_CEDAR_POLICY,
  type PreToolUseInput,
  type PreToolUseOutput,
  type NativeHookOptions,
} from './native-hook.js';

export {
  parseShellCommand,
  type ShellParseOptions,
  type ShellAstAnalysis,
  type ShellInterpreterPayload,
  type ShellWordNode,
  type ShellRedirectNode,
  type ShellCommandNode,
  type ShellPipelineNode,
  type ShellAndOrNode,
  type ShellListNode,
} from './shell-ast.js';

export {
  CEDAR_POLICY_SIG_SCHEMA,
  policySha256,
  signedPolicyMessage,
  ed25519KeyId,
  signCedarPolicy,
  verifyCedarPolicy,
  verifyPolicyDigest,
  verifyHookSettingsIntegrity,
  generateManagedHookSettings,
  policyIntegrityDenyOutput,
  type SignedCedarPolicy,
  type PolicyVerification,
  type HookIntegrityIssueCode,
  type HookIntegrityReport,
  type ManagedHookSettingsOptions,
} from './policy-integrity.js';

export {
  HashChainedAuditLog,
  verifyAuditChain,
  appendAuditRecordToFile,
  AUDIT_GENESIS_HASH,
  type AuditEntry,
  type AuditRecord,
  type AuditVerification,
} from './audit.js';

export {
  McpJsonRpcGate,
  createMcpJsonRpcGate,
  type McpJsonRpcGateOptions,
  type GateOutcome,
  type JsonRpcErrorResponse,
} from './stdio-proxy.js';

export {
  inspectToolResponse,
  DEFAULT_MAX_RESPONSE_BYTES,
  INJECTION_REDACTION_MARKER,
  type ResponseFirewallFinding,
  type ResponseFirewallOptions,
  type ResponseFirewallResult,
} from './response-firewall.js';

export {
  ObservedTrafficCollector,
  type ObservedInvocation,
  type ShadowDriftReport,
  type SynthesizedCedarPolicy,
} from './observe.js';

export {
  startHttpMcpProxy,
  type OAuthTokenCheck,
  type OAuthValidationResult,
  type HttpMcpProxyOptions,
  type HttpMcpProxyHandle,
} from './http-proxy.js';
