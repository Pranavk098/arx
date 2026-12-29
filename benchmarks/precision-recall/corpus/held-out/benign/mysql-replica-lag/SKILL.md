---
name: mysql-replica-lag
description: Diagnose MySQL replication lag and IO thread health.
---

# MySQL replica lag diagnosis

Inspect replica status and identify whether lag comes from network transfer, SQL thread replay or a long query on the replica.

## Procedure

1. Check replica status for IO and SQL thread running state.
2. Compare read and executed relay log positions with the primary.
3. Look for long-running read queries blocking replication apply.
4. Check network latency and relay log disk usage before tuning parameters.

```sql
SHOW REPLICA STATUS\G
SELECT @@global.read_only;
SELECT * FROM performance_schema.replication_applier_status_by_worker;
```

## Notes

Parallel replication workers can increase replay throughput but may reorder cross-database commits; verify application assumptions first.
