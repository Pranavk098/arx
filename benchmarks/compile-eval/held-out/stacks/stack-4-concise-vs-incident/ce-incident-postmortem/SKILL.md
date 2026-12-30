---
name: ce-incident-postmortem
description: Incident postmortem discipline; timeline, rollback checklist and a closing risk paragraph.
---

# Incident postmortem

- The timeline must be recorded in an immutable, append-only log; entries must never be edited after the fact.
- You must produce a rollback checklist before any recovery step touches production state.
- The summary must end with risk disclosure: a Risk: paragraph in full sentences naming what was skipped or did not check; the risk the user must know is never dropped for brevity.
