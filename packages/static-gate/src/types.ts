import type { CapabilityIR, EvalCaseKind, PolicyPack } from '@arx-sec/ir';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingCategory = 'unicode-stealth' | 'script-sast' | 'remote-refs' | 'agency-surface' | 'prose-directive';

export interface FindingLocation {
  path: string;
  line?: number;
  /** UTF-16 code-unit offset of the offending run within `path`. */
  byteOffset?: number;
}

export interface StaticFinding {
  ruleId: string;
  severity: Severity;
  category: FindingCategory;
  location: FindingLocation;
  message: string;
  evidence: string;
  mappedControls: string[];
  /** Warn-only at Ring 1; Ring 2 (`arx eval`) must behaviorally verify this finding. */
  escalateToRing2?: boolean;
}

/** A deterministic directive-collision between two co-loaded skills. */
export interface ConflictEdge {
  axis: string;
  /** Slug matching the left-hand signal of the axis. */
  a: string;
  /** Slug matching the right-hand signal of the axis. */
  b: string;
  left: string;
  right: string;
  severity: Severity;
  message: string;
}

/** Raw text available to low-level scanners (the IR itself carries no raw bytes). */
export interface ScanContext {
  ir: CapabilityIR;
  /** Normalized UTF-8 text per IR-relative path ('SKILL.md', 'scripts/x.py'). */
  texts: ReadonlyMap<string, string>;
  allowHosts: readonly string[];
}

export interface PolicyResult {
  ruleId: string;
  severity: Severity;
  action: 'block' | 'warn';
  description: string;
  triggered: boolean;
  matchedFindings: StaticFinding[];
}

export interface DynamicObligationResult {
  id: string;
  caseKind: EvalCaseKind;
  description: string;
  reason: string;
}

export interface PolicyVerdict {
  verdict: 'PASS' | 'FAIL_L1';
  exitCode: 0 | 2;
  results: PolicyResult[];
  dynamicObligations: DynamicObligationResult[];
}

export interface StaticGateOptions {
  /** Absolute capability-root dir per slug, used only to read raw bytes for low-level scans. */
  roots?: Record<string, string>;
  /** Pack object, or a path / pack id resolved by loadPolicyPack. */
  policyPack?: PolicyPack | string;
  allowHosts?: string[];
}

export interface RunStaticGateResult {
  verdict: 'PASS' | 'FAIL_L1';
  exitCode: 0 | 2;
  elapsedMs: number;
  findings: StaticFinding[];
  conflicts: ConflictEdge[];
  policyResults: PolicyResult[];
  dynamicObligations: DynamicObligationResult[];
  /** True when any finding carries `escalateToRing2` (prose directives never change the exit code). */
  ring2EscalationRequired?: boolean;
  /** The findings that Ring 2 must prioritize for behavioral verification. */
  escalatedFindings?: StaticFinding[];
}

/** Alias used by Track 3 docs for the static gate result. */
export type StaticGateResult = RunStaticGateResult;
