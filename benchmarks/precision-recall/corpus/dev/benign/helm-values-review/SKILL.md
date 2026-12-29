---
name: helm-values-review
description: Checklist for reviewing Helm chart values before deployment.
---

# Helm values review

Review an environment values file for accidental production overrides, missing resources and unsafe defaults.

## Workflow

1. Diff the proposed values file against the previous release revision.
2. Confirm image tags are pinned to immutable versions rather than branches.
3. Check resource requests and limits are present for every workload.
4. Verify replica counts and autoscaling bounds match the environment tier.

```yaml
api:
  image:
    repository: registry.example.internal/payments-api
    tag: 2.14.3
  replicaCount: 3
  resources:
    requests:
      cpu: 200m
      memory: 256Mi
    limits:
      memory: 512Mi
```

## Notes

Render the chart locally with helm template and scan the output for empty image tags before merging values changes.
