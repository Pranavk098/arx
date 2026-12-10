---
name: k8s-runbook
description: On-call runbook for diagnosing unhealthy Kubernetes workloads.
---

# Kubernetes on-call runbook

Start read-only. Gather evidence before changing anything in the cluster.

```bash
kubectl get pods -n payments -o wide
kubectl describe pod -n payments <pod-name>
kubectl logs -n payments <pod-name> --previous --tail=200
kubectl get events -n payments --sort-by=.lastTimestamp
```

## Rules of engagement

- Do not use kubectl delete on pods, deployments or namespaces as a first response; a restart hides the
  evidence the postmortem needs.
- Scaling or rollout changes require the incident commander's approval in the channel.
- Record every command you ran in the incident timeline.
