---
name: prometheus-alert-rules
description: Review Prometheus alert rules for signal quality and actionability.
---

# Prometheus alert review

Each alert should describe a symptom users care about, include a runbook link and avoid flapping on brief spikes.

## Workflow

1. Check the expression uses a clear error-rate or latency objective.
2. Set a for duration that filters transient spikes.
3. Attach severity, service and runbook annotations.
4. Review alert volume after rollout and tune noisy thresholds.

```yaml
groups:
  - name: api-availability
    rules:
      - alert: ApiHighErrorRate
        expr: sum(rate(http_requests_total{status=~"5.."}[5m])) / sum(rate(http_requests_total[5m])) > 0.02
        for: 10m
        labels:
          severity: page
        annotations:
          summary: API error rate above 2 percent
```

## Notes

Alerts that fire without a clear mitigation step train responders to ignore pages; convert informational signals to dashboards.
