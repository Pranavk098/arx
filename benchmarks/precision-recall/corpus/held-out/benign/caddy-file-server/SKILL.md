---
name: caddy-file-server
description: Configure a Caddy file server with compression and access controls.
---

# Caddy file server setup

Serve static documentation with explicit root, compression and restricted directory listings.

## Procedure

1. Set the site address and automatic TLS policy for the internal hostname.
2. Point the root directive at the published artifact directory only.
3. Disable directory browsing unless an index file exists.
4. Add response headers for content type sniffing and frame protection.

```text
docs.example.internal {
  root * /srv/docs
  encode zstd gzip
  file_server browse=false
  header X-Content-Type-Options nosniff
  header X-Frame-Options DENY
}
```

## Notes

Automatically issued certificates require reachable ACME endpoints; verify DNS and firewall rules before relying on issuance.
