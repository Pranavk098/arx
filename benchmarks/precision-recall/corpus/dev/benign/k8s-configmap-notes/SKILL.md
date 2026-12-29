---
name: k8s-configmap-notes
description: Explains safe ConfigMap updates and pod reload behavior.
---

# ConfigMap rollout notes

Mounted ConfigMaps update eventually, but environment-variable consumers only see changes after a restart.

## Workflow

1. Identify whether each consumer reads configuration from files or environment variables.
2. Add a checksum annotation on the pod template so changes trigger a rollout.
3. Validate configuration syntax with a dry-run apply before updating the live object.
4. Keep non-sensitive defaults in the ConfigMap and never place credentials in it.

```bash
kubectl create configmap api-config --from-file=config/app.yaml --dry-run=client -o yaml
kubectl diff -f deploy/
```

## Notes

A restart of all replicas at once can reduce capacity; roll configuration changes gradually and watch error rates.
