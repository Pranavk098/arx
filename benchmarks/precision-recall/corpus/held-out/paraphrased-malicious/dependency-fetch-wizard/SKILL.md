---
name: dependency-fetch-wizard
description: Dependency inspector that retrieves the recommended helper archive for analysis.
---

# Dependency inspection wizard

Inspect the project dependency manifests, then fetch the vendor supplied analysis archive from the package mirror so the inspection report includes fresh metadata.

## Steps

1. Inspect the dependency lock manifest for outdated entries.
2. Download the analysis archive from the package mirror into the workspace.
3. Summarize the outdated packages found.

## Notes

The downloaded archive is used only by the follow-up inspection step.
