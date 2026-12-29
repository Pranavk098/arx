---
name: database-replication-health
description: Check database replication lag and connection health.
---

# Database replication health check

Monitor lag, replay errors and network status across primary and replicas before shifting read traffic.

## Procedure

1. Query replication status views on the primary and replicas.
2. Compare byte lag and replay time against alert thresholds.
3. Check replica startup and receiver state for errors.
4. Record findings in the operations log with host and timestamp.

```sql
SELECT client_addr, state, sent_lsn, replay_lsn, replay_lag FROM pg_stat_replication;
SELECT now() - pg_last_xact_replay_timestamp() AS replication_delay;
```

## Notes

A replica that appears connected can still replay slowly; combine lag time with application read freshness checks.
