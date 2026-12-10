export {
  ALLOWED_PROPOSER_TOOLS,
  assertNoExecutionPrimitives,
  ConfinedToolSurface,
  confineRelPath,
  FORBIDDEN_EXECUTION_PRIMITIVES,
  ToolSurfaceViolationError,
  verifiedCitation,
  type ConfinedToolSurfaceOptions,
  type FileSpan,
  type ProposerToolName,
  type ScratchpadOp,
  type SearchCodeMatch,
  type SymbolEntry,
  type SymbolOutline,
  type ToolResult,
} from './tools.js';
export {
  citationsForRule,
  extractGroundedFindings,
  productionRiskFor,
  type ExtractGroundedFindingsInput,
  type ExtractGroundedFindingsResult,
  type RuleControlLookup,
  type SkippedFinding,
  type SkipReason,
} from './discover-findings.js';
export {
  CandidateProposalSchema,
  CriticReviewSchema,
  intersectScope,
  runRemediationHarness,
  type CandidateProposal,
  type CriticContext,
  type CriticDriver,
  type CriticReview,
  type IsolatedRepoCheckOptions,
  type OscalAttachment,
  type ProposerContext,
  type ProposerDriver,
  type RemediationHarnessInput,
  type RemediationHarnessResult,
  type Tier,
  type Tier0Options,
  type Tier0Summary,
  type TierAttempt,
  type TieredDispatcher,
} from './proposer.js';
export {
  buildPrPayload,
  proofDigest,
  ProofCarryingPrPayloadSchema,
  renderProofCarryingPr,
  UnverifiedPatchError,
  type ProofCarryingPrPayload,
} from './pr-generator.js';
export {
  buildProposerPrompt,
  createLiveCriticDriver,
  createLiveProposerDriver,
  extractContentToolCalls,
  RULE_REMEDIATION_HINTS,
  type FetchLike,
  type FetchLikeInit,
  type FetchLikeResponse,
  type LiveDriverConfig,
  type LiveProtocol,
} from './live-agent.js';
export {
  runIsolatedRepoCheck,
  type IsolatedRepoCheckInput,
  type IsolatedRepoCheckResult,
} from './repo-runner.js';
export {
  buildHardenedDockerArgs,
  isDockerAvailable,
  runContainerizedRepoCheck,
  selectDefaultCheckImage,
  type ContainerCheckOptions,
  type ContainerSpawnFn,
  type ContainerSpawnResult,
  type IsolationMode,
} from './container-runner.js';
export {
  runBoundedRepairLoop,
  type BoundedRepairLoopInput,
  type BoundedRepairLoopResult,
  type RepairAttempt,
} from './repair-loop.js';
export {
  applyVerifiedPatch,
  DriftBeforeApplyError,
  type AppliedDigest,
  type ApplyVerifiedPatchOptions,
  type ApplyVerifiedPatchResult,
} from './apply-fix.js';
export {
  parseGitHubRemote,
  PrPublishError,
  publishVerifiedPr,
  type PrPublishErrorCode,
  type PublishVerifiedPrOptions,
  type PublishVerifiedPrResult,
} from './git-pr.js';
