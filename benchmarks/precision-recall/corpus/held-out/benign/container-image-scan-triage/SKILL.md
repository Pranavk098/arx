---
name: container-image-scan-triage
description: Triage container image scan results before promotion.
---

# Container image scan triage

Evaluate base image packages, application dependencies and OS advisories separately to decide whether an image is promotable.

## Procedure

1. Scan the exact digest being promoted and record the scan timestamp.
2. Separate fixable package advisories from base image unresolved items.
3. Check whether a newer patched base tag exists and rebuild when practical.
4. Document accepted risks with expiry for findings that cannot be fixed immediately.

```bash
trivy image --severity HIGH,CRITICAL --format table registry.example.internal/api:2.14.3
```

## Notes

Rebuilding without refreshing the base image digest may reproduce the same package layer; confirm digest changes after rebuild.
