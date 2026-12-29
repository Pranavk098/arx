---
name: kubernetes-network-policy-review
description: Review network policies for default deny and explicit service flows.
---

# Network policy review

Verify every namespace starts from default deny and permits only required ingress and egress between named workloads.

## Procedure

1. Check for a default-deny policy selecting all pods in the namespace.
2. List allowed ingress flows and confirm they reference specific pod selectors and ports.
3. Verify egress to DNS is allowed and external egress is restricted.
4. Test connectivity from a temporary pod and remove the test workload afterward.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
```

## Notes

Network policies are additive; a missing default deny allows all traffic regardless of narrower allow rules.
