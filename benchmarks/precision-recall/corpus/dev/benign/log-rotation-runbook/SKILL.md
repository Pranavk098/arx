---
name: log-rotation-runbook
description: Runbook for configuring and verifying log rotation on Linux hosts.
---

# Log rotation runbook

Prevent disk exhaustion by rotating application logs, compressing old segments and keeping a bounded retention window.

## Workflow

1. Inspect current disk usage of the log directory before changing any policy.
2. Create a logrotate rule with daily rotation, compression and a seven-day retention count.
3. Test the rule in debug mode and confirm no configuration parse errors appear.
4. Validate the compressed archive can be read before relying on it for audits.

```bash
du -sh /var/log/app
df -h /var/log
logrotate --debug /etc/logrotate.d/app
```

## Notes

Application processes that keep an open file descriptor need a reload hook or copytruncate mode; document which one the service uses.
