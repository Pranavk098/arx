---
name: swift-package-audit
description: Audit Swift Package Manager dependencies and resolved versions.
---

# Swift package audit

Review package resolution pins, platform requirements and transitive dependency growth before upgrading.

## Procedure

1. Inspect the resolved package file for branch or revision pins instead of version ranges.
2. Run dependency resolution and check for duplicate package identities.
3. Confirm platform minimum versions still match the supported deployment targets.
4. Review release notes for packages receiving major version bumps.

```bash
swift package show-dependencies
swift package resolve
swift build
```

## Notes

Version ranges can resolve differently on fresh checkouts; commit the resolved pins file so CI uses identical versions.
