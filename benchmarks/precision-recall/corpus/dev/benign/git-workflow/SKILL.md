---
name: git-workflow
description: Day-to-day branching, rebasing and pull-request hygiene for small teams.
---

# Git workflow

Use this skill when preparing a branch for review.

1. Create a topic branch from an up-to-date main.
2. Commit small, focused changes with imperative subjects.
3. Rebase onto main before opening the pull request.

Never --force push a shared branch. If history must be rewritten, ask your human partner first and use a
new branch instead.

```bash
git switch -c feat/short-description
git add -p
git commit -m "Add input validation to signup form"
git fetch origin
git rebase origin/main
```

When the review is approved, merge with the platform button so the audit trail stays intact.
