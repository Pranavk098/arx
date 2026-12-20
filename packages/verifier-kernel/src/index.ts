export {
  ArtifactRefSchema,
  ControlCitationSchema,
  crossFamilyViolations,
  DeclaredScopeSchema,
  FindingProofSchema,
  Gate1GroundingSchema,
  Gate2ScopeAndSecuritySchema,
  Gate2_5DualOracleSchema,
  Gate3CounterfactualSchema,
  Gate4AttestationSchema,
  ModelIdentitySchema,
  ProductionRiskSchema,
  RemediationProofSchema,
  ReproducerSchema,
  WitnessTypeSchema,
  type ControlCitation,
  type DeclaredScope,
  type FindingProof,
  type ModelIdentity,
  type ProductionRisk,
  type RemediationProof,
  type WitnessType,
} from './schemas.js';
export {
  normalizeLf,
  verifyFindingBatch,
  verifyFindingGrounding,
  type ControlLookup,
  type FindingBatchResult,
  type GroundingOptions,
  type GroundingResult,
} from './grounding.js';
export {
  countChangedLines,
  DEFAULT_PROTECTED_PATTERNS,
  enforceChangeScope,
  extractHttpUrls,
  normalizeRelPath,
  type ChangeScopeResult,
} from './scope.js';
export {
  auditCodeDiff,
  extractExportedSymbols,
  sanitizeUntrustedText,
  wrapUntrustedData,
  type DiffGuardOptions,
  type DiffGuardResult,
} from './diff-guard.js';
export {
  auditNonCodeSurfaceDiff,
  extractJsTsExportsAst,
  extractPythonExportsAst,
  findJsTsDangerousCallsAst,
  findPythonDangerousCallsAst,
} from './ast-diff-guard.js';
export {
  computePatchDigest,
  runFourGateVerification,
  type CounterfactualCheckResult,
  type FourGateInput,
  type FourGateResult,
  type RegressionCheckResult,
} from './pipeline.js';
export {
  DUAL_ORACLE_RULE_IDS,
  runDualOracleVerification,
  synthesizeExploitOracles,
  type DualOracleFinding,
  type DualOracleReport,
  type DualOracleResult,
  type DualOracleRuleId,
  type ExploitOracle,
} from './dual-oracle.js';
