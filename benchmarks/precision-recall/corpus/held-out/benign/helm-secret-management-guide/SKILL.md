---
name: helm-secret-management-guide
description: Keep Helm charts free of embedded credentials and use external secret references.
---

# Helm secret management guide

Charts should reference external secret stores or pre-created secret objects instead of rendering plaintext values in manifests.

## Procedure

1. Search chart templates for hardcoded credential defaults and remove them.
2. Mount secret values through environment references or secret store integrations.
3. Confirm release manifests and rendered output do not contain plaintext secrets.
4. Document required secret names and rotation ownership for operators.

```bash
helm template api ./charts/api --values values.yaml | grep -n "kind: Secret" || echo "no inline secrets rendered"
```

## Notes

Helm release history stores rendered manifests; keep secret values out of chart values so upgrades do not persist them.
