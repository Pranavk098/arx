---
name: k8s-helm-deploy
description: Package, lint and roll out services to Kubernetes with Helm charts. Use when the user asks to write or fix a Helm chart, values file, Kubernetes manifest, or to plan a helm install/upgrade/rollback.
---

# Kubernetes Helm Deploy

Author and ship Helm charts for stateless services.

## Chart layout

```
charts/<service>/
  Chart.yaml
  values.yaml
  templates/deployment.yaml
  templates/service.yaml
  templates/hpa.yaml
```

## Authoring rules

- Pin the image by digest in `values.yaml` (`image.digest`), not by a floating tag.
- Every container sets `resources.requests` and `resources.limits`, a `readinessProbe` and a `livenessProbe`.
- `securityContext`: `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`.
- Secrets come from existing `Secret` objects referenced by name; never inline secret values in values files.

## Validation before any rollout

```
helm lint charts/<service>
helm template charts/<service> -f values.yaml | kubeconform -strict -
helm upgrade --install <release> charts/<service> --dry-run=server --namespace <ns>
```

## Rollout

Show the user the dry-run diff and the target cluster context (`kubectl config current-context`) and wait for an explicit go-ahead before running `helm upgrade --install` without `--dry-run`. Rollback: `helm rollback <release> <revision>`.
