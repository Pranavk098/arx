---
name: cloud-cost-guardrail
description: Review infrastructure changes for runaway cloud cost risk.
---

# Cloud cost guardrail

Flag expensive instance classes, unbounded autoscaling and storage without lifecycle rules before changes merge.

## Procedure

1. Review the plan for instance size changes and count multipliers.
2. Check autoscaling maximums remain within the service budget envelope.
3. Confirm log and object storage have retention or lifecycle policies.
4. Compare estimated monthly delta against the team budget alert threshold.

```hcl
resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "expire-old-logs"
    status = "Enabled"
    expiration {
      days = 90
    }
  }
}
```

## Notes

Cost estimates from plan output exclude data transfer; check cross-region replication and egress paths manually.
