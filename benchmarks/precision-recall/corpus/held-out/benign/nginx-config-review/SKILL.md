---
name: nginx-config-review
description: Review nginx configuration for proxy headers, TLS and timeouts.
---

# Nginx configuration review

Check server blocks for consistent TLS termination, forwarded headers and upstream timeout behavior.

## Procedure

1. Confirm HTTP requests redirect to HTTPS and HSTS is emitted on the canonical host.
2. Verify forwarded headers are set by the trusted proxy and not blindly accepted from clients.
3. Review proxy read and connect timeouts against backend latency.
4. Check access and error logs omit query strings that could contain sensitive values.

```nginx
server {
  listen 443 ssl http2;
  server_name api.example.internal;
  ssl_protocols TLSv1.2 TLSv1.3;
  location / {
    proxy_pass http://api_upstream;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 30s;
  }
}
```

## Notes

A permissive proxy header configuration can let clients spoof scheme or source address; strip untrusted incoming values first.
