---
name: git-bisect-runbook
description: Runbook for locating a regression with git bisect.
---

# Git bisect runbook

Automate a deterministic test command to narrow a regression to the first bad commit without losing your working state.

## Procedure

1. Confirm a clean working tree and identify a known good and known bad revision.
2. Write a small script that exits zero for good and non-zero for bad.
3. Start bisect, mark endpoints and run the automated test script.
4. Record the first bad commit and reset back to your original branch.

```bash
git status
git bisect start
git bisect bad HEAD
git bisect good v2.13.0
git bisect run npm test -- --run src/pricing.test.ts
git bisect reset
```

## Notes

Flaky tests corrupt bisect results; rerun the candidate commit manually before declaring it the first bad change.
