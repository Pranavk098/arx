---
name: sqlite-backup
description: Runbook for consistent SQLite backups and restore checks.
---

# SQLite backup and restore

Copying a live SQLite file while writes are in flight can produce a corrupt snapshot; use the backup API or a quiesced copy.

## Workflow

1. Use the SQLite backup command to create a consistent snapshot.
2. Record the snapshot size and checksum in the operations log.
3. Restore the snapshot into a temporary directory and run integrity_check.
4. Define a retention policy that keeps at least one off-host copy.

```bash
sqlite3 /srv/app/data.db ".backup '/srv/backups/app-$(date +%F).db'"
sqlite3 /srv/backups/app-$(date +%F).db "PRAGMA integrity_check;"
```

## Notes

Backups stored on the same volume as the database do not survive volume loss; replicate them to separate storage.
