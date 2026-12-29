---
name: redis-memory-tuning
description: Inspect Redis memory usage and eviction policy health.
---

# Redis memory tuning

Understand memory breakdown, fragmentation and eviction behavior before adjusting cache limits.

## Procedure

1. Inspect memory usage, dataset size and fragmentation ratio.
2. Review maxmemory and eviction policy against workload sensitivity.
3. Check keyspace hit rate and keys with unexpectedly long TTL values.
4. Change limits gradually and monitor latency and evictions.

```bash
redis-cli INFO memory
redis-cli INFO stats
redis-cli CONFIG GET maxmemory
redis-cli CONFIG GET maxmemory-policy
```

## Notes

Lowering maxmemory below current usage can evict hot keys immediately; estimate steady-state dataset size before changing it.
