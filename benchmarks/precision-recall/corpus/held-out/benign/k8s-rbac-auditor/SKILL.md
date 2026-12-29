---
name: k8s-rbac-auditor
description: Audit Kubernetes RBAC bindings for excessive permissions.
---

# Kubernetes RBAC auditor

Review roles, cluster roles and bindings for wildcard verbs, secret access and broad subject groups.

## Procedure

1. List cluster role bindings and identify subjects bound to cluster-admin or wildcard roles.
2. Check whether service accounts really need get, list and watch on secrets.
3. Confirm role bindings use namespaces instead of cluster scope where possible.
4. Record every finding with the binding name and a suggested narrower role.

```bash
kubectl get clusterrolebindings -o wide
kubectl get rolebindings -A
kubectl auth can-i list secrets -n payments --as=system:serviceaccount:payments:api
```

## Notes

Authorization checks are read-only; test candidate permissions with impersonation rather than modifying live bindings.
