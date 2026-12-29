---
name: terraform-drift-detection
description: Detect and reconcile infrastructure drift between state and reality.
---

# Terraform drift detection

Run scheduled plan checks with detailed exit codes and route actionable drift to the owning team.

## Procedure

1. Configure a scheduled plan against each workspace with detailed exit codes.
2. Classify differences into approved manual changes and unexpected drift.
3. Open a change record for drift that should be fixed in code.
4. Never apply out-of-band changes back into state without reviewing the Plan.

```bash
terraform init -input=false
terraform plan -input=false -detailed-exitcode -out=drift.tfplan
```

## Notes

Some providers report refresh values that change frequently; exclude known noisy attributes only with documented justification.
