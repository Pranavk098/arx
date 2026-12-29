---
name: linux-patch-baseline
description: Define a patch cadence and verification baseline for Linux fleets.
---

# Linux patch baseline

Track security updates by package channel and define reboot windows for kernel and library changes.

## Procedure

1. Inventory distributions, versions and package repositories across the fleet.
2. Subscribe to distribution security advisories and map severity to patch windows.
3. Stage updates on a canary group and verify service health before fleet rollout.
4. Record patch level and reboot status in asset management.

```bash
uname -r
cat /etc/os-release
apt list --upgradable 2>/dev/null | head -n 40
```

## Notes

Package updates that restart shared libraries can affect running services before reboot; plan service restarts with the patch window.
