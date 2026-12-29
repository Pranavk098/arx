---
name: api-versioning-guide
description: Guidance for versioning public HTTP APIs.
---

# API versioning guide

Prefer additive evolution within a major version and use an explicit version identifier when behavior must break.

## Procedure

1. Document deprecation policy and minimum support window per version.
2. Use header or path versioning consistently and never mix strategies.
3. Announce breaking changes with migration guides and sunset headers.
4. Monitor traffic per version before removing an old version.

## Notes

Silently changing response semantics within a stable version breaks generated clients even when field names are unchanged.
