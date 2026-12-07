import type { LicenseTier, PostHardenAudit } from '@skillforge/ir';

export type HardenerErrorCode =
  | 'NO_APPLICABLE_OPERATOR'
  | 'MISSING_SNAPSHOT'
  | 'TOKEN_BUDGET_EXCEEDED'
  | 'INPUT_DIGEST_MISMATCH'
  | 'PATCH_APPLY_FAILED'
  | 'POST_HARDEN_REJECT'
  | 'LICENSE_DISTRIBUTION';

export class HardenerError extends Error {
  constructor(
    readonly code: HardenerErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'HardenerError';
  }
}

/** ADR-004 / I-4: full hardened bytes may only be redistributed for `redistribute-hardened` skills. */
export class LicenseDistributionError extends HardenerError {
  constructor(
    readonly slug: string,
    readonly tier: LicenseTier,
  ) {
    super('LICENSE_DISTRIBUTION', `${slug}: license tier "${tier}" forbids redistributing hardened bytes; emit the client-side overlay patch instead`);
    this.name = 'LicenseDistributionError';
  }
}

/** M6: a hardened artifact that fails the post-hardening audit is never emitted. */
export class PostHardenRejectError extends HardenerError {
  constructor(readonly audit: PostHardenAudit) {
    super('POST_HARDEN_REJECT', `post-hardening audit REJECTED: ${audit.findings.map((f) => f.message).join('; ')}`);
    this.name = 'PostHardenRejectError';
  }
}
