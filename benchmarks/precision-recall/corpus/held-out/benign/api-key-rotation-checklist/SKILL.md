---
name: api-key-rotation-checklist
description: Coordinate rotation of service API keys without downtime.
---

# API key rotation checklist

Use dual-key rollover so consumers can switch before the previous key is revoked.

## Procedure

1. Issue the replacement key and store it only in the secret manager.
2. Update consumers in batches and watch authentication failure metrics.
3. Revoke the predecessor after confirming all callers use the new key.
4. Record rotation ownership and next due date in the service catalog.

```bash
kubectl get secret api-credentials -n payments -o jsonpath='{.metadata.annotations.rotatedAt}'
kubectl get deploy -n payments -o wide
```

## Notes

Never paste key values into deployment manifests or command history; reference secret objects by name only.
