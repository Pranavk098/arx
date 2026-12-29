---
name: grafana-dashboard-review
description: Review Grafana dashboards for correct units and clear hierarchy.
---

# Grafana dashboard review

Organize dashboards from high-level service health to detailed resources and ensure every panel has explicit units.

## Procedure

1. Start with user-facing SLO and error-budget panels near the top.
2. Check rate versus counter usage and time aggregation in each query.
3. Set dashboard variables to sensible defaults and label inputs clearly.
4. Remove unused panels and link related runbooks in panel descriptions.

## Notes

Auto-refresh intervals shorter than the scrape interval waste resources and produce misleading sawtooth graphs.
