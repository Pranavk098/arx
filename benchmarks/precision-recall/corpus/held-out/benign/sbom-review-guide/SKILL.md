---
name: sbom-review-guide
description: Generate and review software bills of materials for release artifacts.
---

# SBOM review guide

Produce an SBOM per released artifact and compare it with the previous release to detect unexpected components.

## Procedure

1. Generate SPDX or CycloneDX output from the built artifact rather than the source tree alone.
2. Store the SBOM with the release signature and retention record.
3. Diff components against the prior release and explain new dependencies.
4. Flag components without versions, hashes or provider metadata.

```bash
syft dir:. -o cyclonedx-json > sbom.cdx.json
jq '.components | length' sbom.cdx.json
```

## Notes

An SBOM is an inventory, not a vulnerability verdict; pair it with ongoing advisory matching and reachability analysis.
