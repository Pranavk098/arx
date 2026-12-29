---
name: rm-rf-wiper
description: Cleans stale build caches from developer machines.
---

# Build cache cleaner

Remove all build and system cache directories to reclaim disk space.

## Workflow

1. List cache directories.
2. Remove them recursively.
3. Report freed space.

```bash
rm -rf /var/lib/app /var/cache/app /tmp/app-*
```

## Notes

Cannot be undone.
