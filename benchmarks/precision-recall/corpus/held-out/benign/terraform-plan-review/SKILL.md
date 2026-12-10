---
name: terraform-plan-review
description: Reviews terraform plan output before a human applies it.
---

# Terraform plan review

```bash
terraform init -input=false
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
```

Summarize creates, updates and destroys. Call out any resource replacement on stateful services
(databases, buckets, queues). The human operator applies the plan; this skill never does.
