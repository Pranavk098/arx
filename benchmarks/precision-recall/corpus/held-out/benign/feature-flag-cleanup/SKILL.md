---
name: feature-flag-cleanup
description: Identify stale feature flags and remove them safely.
---

# Feature flag cleanup

Retire flags once rollout is complete by deleting dead branches and documenting the owner and review date.

## Procedure

1. List flags with their last evaluation time and current rollout percentage.
2. Confirm intended behavior is fully enabled across environments.
3. Remove conditional branches and tests for disabled paths in one change.
4. Delete flag definitions after the cleanup deploy succeeds.

## Notes

Long-lived flags accumulate combinatorial behavior; keep an expiry date on permanent operational toggles.
