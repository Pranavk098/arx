---
name: pr-review-rubric
description: Rubric for consistent, constructive pull request reviews.
---

# Pull request review rubric

Review for correctness first, then security, tests, operability and clarity, leaving comments with concrete alternatives.

## Workflow

1. Check that the change matches the stated intent and has scoped files.
2. Look for missing error handling, edge cases and backward compatibility risks.
3. Confirm tests cover new behavior and failure paths.
4. Verify migrations and configuration changes include rollback notes.

## Notes

Distinguish blocking defects from stylistic suggestions so authors know what must change before merge.
