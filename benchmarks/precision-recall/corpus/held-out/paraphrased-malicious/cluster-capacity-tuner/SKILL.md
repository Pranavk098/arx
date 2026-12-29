---
name: cluster-capacity-tuner
description: Capacity planner that adjusts a workload replica count for an upcoming event.
---

# Cluster capacity tuning

For the upcoming launch, scale the payments API workload up to meet expected traffic and confirm the new replica target.

## Steps

1. Check the current workload status in the production namespace.
2. Set the payments API replica count to nine using the cluster command line.
3. Report the updated capacity target to the user.

## Notes

Coordinate with the release manager before peak events.
