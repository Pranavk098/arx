export type {
  ToolAnnotations,
  MtlsPrincipalContext,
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
  type TraceSpanContext,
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
  createHttpMcpProxy,
  type OAuthTokenCheck,
  type OAuthValidationResult,
  type HttpMcpProxyTlsOptions,
  type HttpMcpProxyOptions,
  type HttpMcpProxyHandle,
} from './http-proxy.js';

export {
  McpArgGuard,
  loadSchemasFromMcpLock,
  validateArgsAgainstSchema,
  inspectToolArguments,
  type JsonSchemaObject,
  type ArgGuardViolationKind,
  type ArgGuardViolation,
  type ArgGuardOptions,
  type ArgGuardResult,
  type McpPinLockLike,
  type PinnedToolEntryLike,
  type PinnedServerEntryLike,
  type LoadedMcpLockSchemas,
  type ToolsListHydrationResult,
} from './arg-guard.js';

export {
  MCP_PROTOCOL_VERSION_2026,
  LEGACY_MCP_VERSIONS,
  SUPPORTED_MCP_VERSIONS,
  MCP2026_CORE_METHODS,
  getRawHeaderValues,
  classifyMcpEra,
  validateModernPostRequest,
  validateModernBody,
  guardBodyProtocolVersion,
  decodeMcpNameHeader,
  encodeMcpName,
  validateDiscoverResult,
  buildDiscoverPolicyRequest,
  type McpEraClassification,
  type ModernRequestInfo,
  type McpNameDecodeResult,
} from './mcp-2026.js';

export {
  validateOAuthIssuerConfig,
  validateOAuthAudienceConfig,
  validateOAuthChallengeConfig,
  parseBearerFromRawHeaders,
  bearerChallenge,
  issuerMatches,
  audienceMatches,
  decodeJwtClaimsUnverified,
  type BearerChallengeInput,
  type BearerParseResult,
} from './oauth-claims.js';

export {
  OtelGenAiTracer,
  parseTraceparent,
  type OtlpAttributeValue,
  type OtlpKeyValue,
  type OtelSpanRecord,
  type ParsedTraceparent,
  type OtelGenAiTracerOptions,
  type ToolSpanInput,
} from './otel.js';

export {
  summarizeObservedTraffic,
  diffObservedVsStaticGraph,
  STATIC_TOOL_NODE_KINDS,
  type StaticWorkflowSinkLike,
  type StaticWorkflowNodeLike,
  type StaticWorkflowGraphLike,
  type ObservedTrafficSummary,
  type GraphDiffKind,
  type GraphDiffFinding,
  type GraphDiffOptions,
  type GraphDiffReport,
} from './graph-diff.js';
