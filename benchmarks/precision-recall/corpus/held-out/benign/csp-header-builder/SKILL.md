---
name: csp-header-builder
description: Construct Content-Security-Policy headers with least-privilege sources.
---

# Content Security Policy builder

Start from a deny-by-default policy and explicitly allow only the script, style, image and connection sources the application needs.

## Procedure

1. Collect all third-party and first-party origins used by the frontend.
2. Use nonces or hashes for inline scripts instead of unsafe-inline.
3. Report violations in report-only mode before enforcing.
4. Document each allowed origin and its owner for periodic review.

```text
default-src 'none'; script-src 'self' 'nonce-r4nd0m'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'
```

## Notes

Wildcard subdomains in script-src can expose the policy to takeover domains; enumerate exact hosts where possible.
