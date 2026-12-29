---
name: oauth-scope-audit
description: Audit OAuth client scopes against actual API usage.
---

# OAuth scope audit

Reduce token blast radius by comparing granted scopes with observed endpoint calls over a representative period.

## Procedure

1. Export client grants and map each scope to the endpoints it unlocks.
2. Compare grants with access log usage and flag unused or overly broad scopes.
3. Propose a minimal scope set and confirm integration owners can migrate.
4. Revoke excess grants after a grace period and document exceptions.

## Notes

Offline tokens and refresh grants can outlive a revoked client configuration; check token lifetimes during the audit.
