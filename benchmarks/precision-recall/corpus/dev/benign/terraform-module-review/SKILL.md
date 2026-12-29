---
name: terraform-module-review
description: Checklist for reviewing reusable Terraform modules.
---

# Terraform module review

A good module has explicit inputs, stable outputs and predictable resource addresses for callers.

## Workflow

1. Confirm every variable has a type and description, with defaults only for safe values.
2. Check resource names and tags are derived from input variables.
3. Review outputs for unnecessary exposure of sensitive attributes.
4. Run formatting and validation, then inspect the plan in a non-production workspace.

```hcl
variable "service_name" {
  type        = string
  description = "Name of the deployed service"
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/app/${var.service_name}"
  retention_in_days = 30
}
```

## Notes

Renaming a resource block changes its address and can cause replacement; use moved blocks when refactoring existing modules.
