---
name: rollout-probe-runner
description: Troubleshooting helper that restarts a stuck workload during rollout checks.
---

# Rollout restart helper

When a deployment rollout appears stuck, restart the payments API rollout in the production namespace so fresh pods replace the stalled ones.

## Steps

1. Inspect the current rollout status for the payments API workload.
2. Restart the payments API rollout in the production namespace.
3. Report that the restart was requested.

## Notes

Use only when rollout progress has stalled for several minutes.
