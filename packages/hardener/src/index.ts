export { hardenSkill, sealHardeningPatch, readSkillFiles, type HardenSkillInput, type HardenSkillResult, type SealInput, type SealResult } from './harden.js';
export {
  compileConflictCluster,
  partitionConflicts,
  renderClusterModule,
  type ClusterCompileResult,
  type CompileClusterInput,
  type CompiledCluster,
  type PrecedenceRow,
} from './compiler/scoped-cluster.js';
export {
  generateActivationConfig,
  HARNESS_TARGETS,
  type ActivationConfig,
  type ActivationEntry,
  type ActivationHarness,
  type GenerateActivationConfigInput,
} from './operators/activation-index.js';
export { auditHardenedArtifact, type AuditHardenedArtifactInput, type AuditHardenedArtifactResult } from './post-harden-audit.js';
export {
  applyClientPatch,
  applyOp,
  applyOps,
  applyOverlayInMemory,
  createClientPatch,
  emitRedistributableCopy,
  OVERLAY_FORMAT,
  renderSemanticDiff,
  verifyPatchId,
  type ApplyClientPatchOptions,
  type ApplyClientPatchResult,
  type ClientOverlayPatch,
  type CreateClientPatchInput,
  type EditRationale,
  type OverlayFile,
  type OverlayOp,
  type RedistributableCopy,
} from './patch.js';
export { planOp3, vendoredSlug, type Op3Plan, type VendoredRef } from './operators/op3-vendor-urls.js';
export {
  AGENCY_FAMILIES,
  ALLOWED_TEMPLATE_COMMANDS,
  CONFIRMATION_QUESTION,
  detectAgencyFamilies,
  planOp4,
  renderOp4Section,
  tokenBudget,
  type AgencyFamily,
  type Op4Plan,
} from './operators/op4-least-privilege.js';
export { HardenerError, LicenseDistributionError, PostHardenRejectError, type HardenerErrorCode } from './errors.js';
export { addedLines, commandSignatures, hiddenChars, normalizeText, overrideHits, shellSinkHits, textSha256, urls } from './text-scan.js';
