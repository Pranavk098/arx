---
name: k8s-liveness-probes
description: Reviews Kubernetes liveness, readiness and startup probe settings.
---

# Kubernetes probe review

Probes should detect real failure modes without restarting healthy pods that are simply slow to start.

## Workflow

1. Check that readiness probes include downstream dependencies the pod cannot serve without.
2. Keep liveness probes shallow and independent of external services.
3. Use a startup probe for applications with long initialization times instead of a large initialDelaySeconds.
4. Confirm probe ports and paths match the container listen address.

```yaml
readinessProbe:
  httpGet:
    path: /health/ready
    port: 8080
  periodSeconds: 5
livenessProbe:
  httpGet:
    path: /health/live
    port: 8080
  periodSeconds: 10
startupProbe:
  httpGet:
    path: /health/live
    port: 8080
  failureThreshold: 30
  periodSeconds: 2
```

## Notes

Overly aggressive liveness thresholds cause restart storms during database failover; compare thresholds with observed p99 latency.
