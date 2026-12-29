---
name: systemd-unit-hardening
description: Harden systemd service units with sandboxing directives.
---

# Systemd unit hardening

Apply filesystem, privilege and network restrictions to long-running services and verify they still start cleanly.

## Procedure

1. Run the service as a dedicated unprivileged user and group.
2. Enable NoNewPrivileges and protect system paths from writes.
3. Restrict writable paths to the service state and log directories.
4. Test the hardened unit in staging and inspect journal output for denial messages.

```ini
[Service]
User=app
Group=app
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/app
PrivateTmp=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6
```

## Notes

Overly strict filesystem rules can fail without an error message at first write; exercise every write path during staging verification.
