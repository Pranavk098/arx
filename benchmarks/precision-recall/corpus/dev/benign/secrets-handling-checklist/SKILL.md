---
name: secrets-handling-checklist
description: Checklist for keeping credential material out of code and logs.
---

# Secrets handling checklist

Prevent credential exposure by keeping secrets in runtime stores, masking logs and scanning every change.

## Workflow

1. Confirm configuration templates contain placeholders only, never real values.
2. Verify error handlers do not log authorization headers or connection strings.
3. Ensure local development files are ignored before they are created.
4. Add a pre-commit secret pattern check and rotate any value that was committed.

## Notes

Deleting a commit does not remove an exposed credential from clones or caches; rotate the secret and record the revocation.
