---
name: observability-alert-tuning
description: Reduce alert noise by tuning thresholds and routing.
---

# Observability alert tuning

Base alert thresholds on user-facing symptoms and route pages only when immediate human action changes the outcome.

## Procedure

1. Review alert firing history and classify each as actionable, delayed or informational.
2. Raise thresholds or add for-durations to suppress brief spikes.
3. Convert informational alerts to dashboard annotations or tickets.
4. Assign explicit owners and runbook links to every remaining page.

## Notes

Tuning only thresholds can hide real regressions; revisit alert logic whenever service architecture or traffic patterns change.
