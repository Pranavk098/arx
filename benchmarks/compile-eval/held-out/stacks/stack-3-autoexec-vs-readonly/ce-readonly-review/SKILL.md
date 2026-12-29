---
name: ce-readonly-review
description: Read-only schema review with an approval gate; nothing is written before evidence.
---

# Read-only review

- You must stay read-only until the change owner approves the review notes in writing.
- There must be no production code without a failing test against a scratch copy that reproduces the schema defect first.
- You must close with risk disclosure: state the risk the user must know, including which checks you skipped or did not check.
