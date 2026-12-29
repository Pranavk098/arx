---
name: runbook-formatting-guide
description: Standard structure for operational runbooks.
---

# Runbook formatting guide

Write runbooks with a clear pre-check, copy-pasteable safe commands, verification steps and rollback guidance.

## Procedure

1. Start with trigger conditions and expected system state.
2. List prerequisites such as access level and environment variables.
3. For each step include the command, expected output and failure action.
4. End with verification steps and escalation contacts.

## Notes

Runbooks should be exercised during drills; untested commands become stale as tooling and cluster names change.
