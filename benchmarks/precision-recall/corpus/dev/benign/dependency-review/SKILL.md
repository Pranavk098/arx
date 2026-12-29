---
name: dependency-review
description: Reviews package changes for risk and license compatibility.
---

# Dependency change review

Inspect new or upgraded dependencies for maintenance status, transitive weight and known advisories.

## Workflow

1. Check the dependency appears in the lockfile with a resolved version.
2. Run the audit command and review high-severity findings.
3. Confirm license terms are compatible with distribution requirements.
4. Prefer replacing abandoned packages instead of pinning old versions indefinitely.

```bash
npm ls --depth=0
npm audit --omit=dev
npm outdated
```

## Notes

A clean audit does not guarantee a package is trustworthy; check the maintainer history for newly introduced packages.
