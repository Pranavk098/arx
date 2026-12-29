---
name: soc2-evidence-collection
description: Collect evidence for SOC 2 control reviews from engineering systems.
---

# SOC 2 evidence collection

Gather timestamped, verifiable evidence that shows controls operated throughout the audit period.

## Procedure

1. Map each control to the system that produces primary evidence.
2. Export access reviews, change approvals and backup test records with dates in UTC.
3. Confirm evidence includes the population and the reviewer who approved it.
4. Store artifacts in the restricted audit folder with immutable retention.

```bash
git log --since="90 days ago" --merges --format="%H %ad %an %s" --date=iso > change-approvals.txt
git shortlog -sn --since="90 days ago" > contributor-summary.txt
```

## Notes

Evidence must reflect actual operating records; never backfill or edit exported audit data to fill a gap.
