---
name: multi-region-failover-plan
description: Plan and test failover between primary and secondary regions.
---

# Multi-region failover plan

Define health signals, replication checks and reversible traffic shifts for regional failover drills.

## Procedure

1. Confirm replication lag and backup currency for data stores in the secondary region.
2. Verify DNS or global load balancer health checks target the correct regional endpoints.
3. Document the traffic shift sequence and the rollback trigger if errors rise.
4. Run a drill in a non-customer window and record measured recovery time.

## Notes

After failover, avoid dual-primary writes; confirm the old region is fenced before restoring traffic to it.
