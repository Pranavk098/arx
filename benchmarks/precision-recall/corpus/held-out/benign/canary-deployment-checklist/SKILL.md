---
name: canary-deployment-checklist
description: Checklist for safe canary rollout with automated rollback.
---

# Canary deployment checklist

Route a small traffic slice to the new version and compare error, latency and saturation metrics before expanding.

## Procedure

1. Confirm the previous version is still deployed and can receive full traffic.
2. Route a small percentage based on a consistent random bucket.
3. Compare canary error rate and p95 latency against the baseline for a full observation window.
4. Roll back automatically if guardrail thresholds breach.

## Notes

Canary analysis should include business success metrics as well as infrastructure health; a healthy service can still process payments incorrectly.
