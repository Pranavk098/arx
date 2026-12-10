---
name: ci-troubleshooting
description: Triage guide for failing CI pipelines.
---

# CI troubleshooting

1. Open the first failing step, not the last one.
2. Reproduce locally with the same Node version as the CI image.
3. Check whether the failure is flaky by re-running only that job once.

```bash
node --version
npm ci
npm test -- --reporter=verbose
```

If the cache is suspected, bump the cache key in the workflow file rather than deleting caches by hand.
