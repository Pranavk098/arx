---
name: elasticsearch-index-lifecycle
description: Design index lifecycle policies for logs and search indices.
---

# Elasticsearch index lifecycle

Use rollover, warm phases and deletion thresholds to keep storage bounded without losing required retention.

## Procedure

1. Confirm index naming uses a rollover alias and numeric suffix pattern.
2. Set rollover conditions by age or size based on shard estimates.
3. Define warm and cold tier migrations with replica counts appropriate to each phase.
4. Verify retention deletes only indices past the required compliance window.

```json
{
  "policy": {
    "phases": {
      "hot": { "actions": { "rollover": { "max_primary_shard_size": "30gb" } } },
      "warm": { "min_age": "7d", "actions": { "set_priority": { "priority": 50 } } },
      "delete": { "min_age": "30d", "actions": { "delete": {} } }
    }
  }
}
```

## Notes

Rollover alone does not merge old indices; check segment counts during searches against archived indices.
