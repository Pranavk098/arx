---
name: backup-restore-drill
description: Runbook for periodic backup restore drills.
---

# Backup restore drill

Prove backups are usable by restoring into an isolated environment and validating application queries.

## Procedure

1. Select the most recent production backup and verify its checksum.
2. Restore into an isolated instance that cannot send real notifications.
3. Run integrity queries and compare row counts with source metrics.
4. Record restore duration, backup age and any manual steps required.

```bash
sha256sum -c orders-2026-12-20.sha256
pg_restore --dbname=restore_check orders-2026-12-20.dump
psql --dbname=restore_check --command="SELECT count(*) FROM orders;"
```

## Notes

Restoring only the newest backup can hide corruption in older sets; rotate drill samples across weekly and monthly archives.
