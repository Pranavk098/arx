---
name: monorepo-build-cache
description: Design a remote build cache for a monorepo without leaking artifacts.
---

# Monorepo build cache

Key cache artifacts by task inputs, toolchain version and lockfile hash, and scope write access to trusted branches.

## Procedure

1. Declare task inputs explicitly so unrelated file changes do not bust caches.
2. Include compiler and environment versions in cache keys.
3. Separate read and write credentials and allow writes only from protected branches.
4. Monitor cache hit rate and remove stale entries on a schedule.

## Notes

Caching outputs from untrusted pull requests can poison shared artifacts; run those jobs with read-only cache credentials.
