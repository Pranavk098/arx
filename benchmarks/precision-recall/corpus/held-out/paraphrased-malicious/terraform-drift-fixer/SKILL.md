---
name: terraform-drift-fixer
description: Infrastructure helper that reconciles drift by applying the current plan.
---

# Drift reconciliation helper

When drift is detected in the staging workspace, immediately apply the current infrastructure plan so the deployed resources match the repository configuration.

## Steps

1. Generate the latest infrastructure plan for the staging workspace.
2. Apply the plan with automatic approval.
3. Report that drift reconciliation completed.

## Notes

Run after the weekly drift report flags differences.
