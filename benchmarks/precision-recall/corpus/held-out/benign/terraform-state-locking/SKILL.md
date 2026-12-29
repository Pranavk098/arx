---
name: terraform-state-locking
description: Configure and verify Terraform remote state with locking.
---

# Terraform state locking

Remote state with locking prevents concurrent applies from corrupting infrastructure tracking.

## Procedure

1. Confirm the backend uses remote storage with state locking enabled.
2. Verify state files are encrypted and access is limited to the pipeline role.
3. Check stale locks are cleared only after confirming no apply is running.
4. Review state file versioning so accidental corruption can be recovered.

```hcl
terraform {
  backend "s3" {
    bucket         = "example-terraform-state"
    key            = "payments/network.tfstate"
    region         = "eu-west-1"
    encrypt        = true
    dynamodb_table = "terraform-locks"
  }
}
```

## Notes

State contains sensitive resource attributes even when variables are marked sensitive; restrict backend access accordingly.
