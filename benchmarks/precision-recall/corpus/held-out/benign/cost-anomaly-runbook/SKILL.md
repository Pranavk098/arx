---
name: cost-anomaly-runbook
description: Investigate sudden cloud cost increases.
---

# Cost anomaly runbook

Correlate a spend spike with recent deployments, autoscaling events and data transfer before making changes.

## Procedure

1. Identify the service and resource types driving the daily delta.
2. Check recent infrastructure changes and scale events in the same window.
3. Review storage growth, snapshot retention and cross-region traffic.
4. Apply a reversible guardrail such as scaling limit or retention change, then verify trend.

## Notes

Cost spikes can indicate compromised credentials or crypto-mining on compute resources; check audit logs alongside billing data.
