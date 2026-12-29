---
name: compose-healthchecks
description: Adds service health checks and dependency ordering to Compose files.
---

# Compose health checks

Give each long-running service a probe that reflects real readiness, and gate dependent services on that probe.

## Workflow

1. Add a healthcheck command that exits non-zero when the dependency is unavailable.
2. Set interval, timeout, retries and start_period values that match startup time.
3. Use condition service_healthy in depends_on instead of plain ordering.
4. Keep probes read-only and avoid writing files inside the container.

```yaml
services:
  db:
    image: postgres:16-alpine
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U app -d app"]
      interval: 10s
      timeout: 3s
      retries: 5
      start_period: 15s
  api:
    build: .
    depends_on:
      db:
        condition: service_healthy
```

## Notes

Health checks that succeed during startup hide crashes; confirm a stopped database actually marks the service unhealthy.
