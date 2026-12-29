---
name: github-actions-permissions
description: Harden GitHub Actions workflow token permissions and triggers.
---

# GitHub Actions permissions review

Set read-only default permissions, grant per-job scopes only when needed and avoid running untrusted code with write tokens.

## Procedure

1. Set top-level permissions to contents read and override per job.
2. Review pull_request_target usage and avoid checking out untrusted head code with write permissions.
3. Pin third-party actions to full commit SHAs.
4. Protect environments that allow production deployment or secret access.

```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
      - run: npm test
```

## Notes

Workflow-level write permissions apply to every job unless overridden; review reusable workflows too since they inherit caller scope.
