---
name: migration-rollback-plan
description: Template for writing a safe database migration rollback plan.
---

# Migration rollback plan

Every schema change needs a forward path and a rehearsed recovery path before it reaches production.

## Workflow

1. Describe the forward migration and its estimated lock duration.
2. Write the compensating migration or restore procedure for each step.
3. Confirm backups exist and note the restore time objective.
4. List application versions compatible with both old and new schemas.

## Notes

Irreversible data transformations should be staged behind a feature flag so the application can stop writing the new shape before rollback.
