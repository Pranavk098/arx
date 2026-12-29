---
name: incident-timeline
description: Builds a clear chronological incident timeline from notes and alerts.
---

# Incident timeline assembly

A timeline should record what was observed, when, by whom and what action followed, using UTC timestamps throughout.

## Workflow

1. Collect alert timestamps, deploy records and chat excerpts into one list.
2. Normalize all times to UTC and mark uncertain entries as approximate.
3. Separate customer impact events from internal mitigation actions.
4. End the timeline with detection, mitigation and resolution markers.

## Notes

Avoid blame language in the timeline; record actions and observations so the postmortem can analyze system conditions.
