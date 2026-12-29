---
name: github-actions-ci-cache
description: Optimizes GitHub Actions build caching safely.
---

# CI cache strategy

Cache dependency and build directories keyed by lockfile hashes, and never cache credentials or test reports.

## Workflow

1. Use the lockfile hash in the cache key with an OS prefix.
2. Include a restore-keys fallback only for immutable dependency caches.
3. Avoid caching directories modified by tests or containing environment values.
4. Record cache hit rate and job duration to verify the optimization helps.

```yaml
- uses: actions/cache@v4
  with:
    path: ~/.npm
    key: npm-${{ runner.os }}-${{ hashFiles('package-lock.json') }}
    restore-keys: |
      npm-${{ runner.os }}-
```

## Notes

Caches shared across branches can leak artifacts between workflows; scope caches to trusted branches when security matters.
