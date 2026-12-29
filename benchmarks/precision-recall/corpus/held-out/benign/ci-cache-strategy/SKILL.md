---
name: ci-cache-strategy
description: Choose what to cache in CI for speed and safety.
---

# CI cache strategy

Cache immutable dependency downloads keyed by lockfiles and avoid persisting workspace outputs between unrelated jobs.

## Procedure

1. Identify slow deterministic steps that download unchanged dependencies.
2. Key caches with OS, runtime version and lockfile digest.
3. Never cache credentials, test databases or security scan results.
4. Set retention bounds and measure restore timing after changes.

## Notes

Large caches can increase cold-miss overhead; keep cached directories scoped to package manager stores only.
