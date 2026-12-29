---
name: database-backup-runbook
description: Runbook for scheduled database backups and restore verification.
---

# Database backup runbook

A backup is only useful after a restore succeeds; pair every scheduled dump with checksum storage and a periodic restore drill.

## Procedure

1. Confirm the backup job uses a consistent snapshot mechanism rather than copying open data files.
2. Verify the archive is encrypted, checksummed and copied to a separate failure domain.
3. Test restoring the latest archive into an isolated instance and run row-count checks.
4. Record retention duration, restore duration and the operator who verified the drill.

```bash
pg_dump --format=custom --no-owner --file=/srv/backups/orders-$(date +%F).dump orders
sha256sum /srv/backups/orders-$(date +%F).dump > /srv/backups/orders-$(date +%F).sha256
pg_restore --list /srv/backups/orders-$(date +%F).dump | head -n 20
```

## Notes

Avoid recursive cleanup of backup directories during retention jobs; delete only files matching the dated archive naming pattern.
