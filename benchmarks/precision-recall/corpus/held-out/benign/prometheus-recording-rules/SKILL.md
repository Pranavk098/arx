---
name: prometheus-recording-rules
description: Design recording rules that reduce query cost and keep labels stable.
---

# Prometheus recording rules

Aggregate expensive queries into consistently named series and avoid high-cardinality labels in rule output.

## Procedure

1. Move repeated dashboard and alert expressions into recording rules.
2. Keep label sets small and consistent across rules.
3. Validate rule syntax and unit behavior with promtool.
4. Version rules with the application that emits the underlying metrics.

```yaml
groups:
  - name: api-recording
    interval: 30s
    rules:
      - record: api:request_rate:5m
        expr: sum(rate(http_requests_total[5m])) by (service, method)
```

## Notes

Recording rules evaluate on their own interval and can add load; check rule evaluation duration after rollout.
