---
name: load-test-plan-review
description: Review load test plans for realistic traffic and safe targets.
---

# Load test plan review

Ensure load tests use production-like distributions, warmup periods and clearly marked test traffic to avoid polluting metrics.

## Procedure

1. Define target throughput, concurrency and duration from production observations.
2. Include realistic request mix and think times instead of a single hot endpoint.
3. Point tests at a dedicated environment or tag synthetic traffic clearly.
4. Set stop conditions for error rate and latency regression.

## Notes

Testing without warmup measures cold caches and autoscaling lag rather than steady-state capacity.
