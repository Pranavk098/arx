/**
 * Bounded self-correcting remediation loop.
 *
 * Wraps `runRemediationHarness`: Tier 0 first (LLM-free), then up to `maxRepairAttempts` confined
 * proposer attempts, each audited by an optional cross-family critic and judged by the 4-gate
 * Verifier Kernel. On rejection the deterministic Kernel rejection reasons are fed back to the
 * proposer for the next attempt. Stops on VERIFIED; otherwise returns REJECTED — an unverified
 * patch is never emitted.
 */
import type { BundleSigner } from '@arx-sec/attest';
import type { CapabilityIR, DeltaScorecard } from '@arx-sec/ir';
import type { CounterfactualCheckResult, DeclaredScope } from '@arx-sec/verifier-kernel';
import type { RuleControlLookup } from './discover-findings.js';
import {
  runRemediationHarness,
  type CriticDriver,
  type IsolatedRepoCheckOptions,
  type ProposerDriver,
  type RemediationHarnessInput,
  type RemediationHarnessResult,
  type Tier0Options,
} from './proposer.js';
import { runIsolatedRepoCheck } from './repo-runner.js';

export interface RepairAttempt {
  attempt: number;
  verdict: 'VERIFIED' | 'REJECTED';
  rejectionReasons: string[];
}

export interface BoundedRepairLoopInput {
  skillDir: string;
  ir?: CapabilityIR;
  controlLookup: RuleControlLookup;
  proposer: ProposerDriver;
  critic?: CriticDriver;
  findings?: readonly unknown[];
  changeScope?: DeclaredScope;
  tier0?: Tier0Options;
  signer?: BundleSigner;
  scorecard?: DeltaScorecard | ((afterIr: CapabilityIR) => DeltaScorecard);
  policyPack?: string;
  attestationOutDir?: string;
  now?: Date;
  /** Target project check command run in the isolated scratchpad (Gate 2 regression check). */
  checkCommand?: string[];
  checkTimeoutMs?: number;
  envAllowlist?: string[];
  /** Gate 3 counterfactual re-scan of the proposed after-files. */
  afterFindingsCheck?: (afterFiles: Readonly<Record<string, string>>) => Promise<CounterfactualCheckResult>;
  /** Max proposer attempts (default 3, capped at 5). */
  maxRepairAttempts?: number;
}

export interface BoundedRepairLoopResult extends RemediationHarnessResult {
  attemptHistory: RepairAttempt[];
  maxRepairAttempts: number;
}

export async function runBoundedRepairLoop(input: BoundedRepairLoopInput): Promise<BoundedRepairLoopResult> {
  const maxRepairAttempts = Math.min(Math.max(1, input.maxRepairAttempts ?? 3), 5);

  const isolatedRepoCheck = input.checkCommand
    ? async (opts: IsolatedRepoCheckOptions) =>
        runIsolatedRepoCheck({
          repoRoot: opts.repoRoot,
          afterFiles: opts.afterFiles,
          command: input.checkCommand!,
          ...(input.checkTimeoutMs ? { timeoutMs: input.checkTimeoutMs } : {}),
          ...(input.envAllowlist ? { envAllowlist: input.envAllowlist } : {}),
        })
    : undefined;

  const attemptHistory: RepairAttempt[] = [];
  let last: RemediationHarnessResult | undefined;
  let feedback: string[] | undefined;

  for (let attempt = 1; attempt <= maxRepairAttempts; attempt++) {
    const harnessInput: RemediationHarnessInput = {
      skillDir: input.skillDir,
      ...(input.ir ? { ir: input.ir } : {}),
      controlLookup: input.controlLookup,
      proposer: input.proposer,
      ...(input.critic ? { critic: input.critic } : {}),
      ...(input.findings ? { findings: input.findings } : {}),
      ...(input.changeScope ? { changeScope: input.changeScope } : {}),
      ...(input.tier0 ? { tier0: input.tier0 } : {}),
      ...(input.signer ? { signer: input.signer } : {}),
      ...(input.scorecard ? { scorecard: input.scorecard } : {}),
      ...(input.policyPack ? { policyPack: input.policyPack } : {}),
      ...(input.attestationOutDir ? { attestationOutDir: input.attestationOutDir } : {}),
      ...(input.now ? { now: input.now } : {}),
      ...(isolatedRepoCheck ? { isolatedRepoCheck } : {}),
      ...(input.afterFindingsCheck ? { afterFindingsCheck: input.afterFindingsCheck } : {}),
      ...(feedback && feedback.length > 0 ? { repairFeedback: feedback } : {}),
    };

    const result = await runRemediationHarness(harnessInput);
    const rejectionReasons = [...result.harnessRejectionReasons, ...(result.proof?.rejectionReasons ?? [])];
    attemptHistory.push({ attempt, verdict: result.verdict, rejectionReasons });
    last = result;

    if (result.verdict === 'VERIFIED') break;
    if (result.proof === undefined) break; // never reached the Kernel; a deterministic re-run cannot change it
    feedback = result.proof.rejectionReasons; // deterministic Kernel rejection only
  }

  return { ...last!, attemptHistory, maxRepairAttempts };
}
