---
name: git-rebase-cleanup
description: Guides safe local rebase and commit history cleanup.
---

# Git rebase cleanup

Keep shared history intact and clean up only branches that have not been pushed for collaboration.

## Workflow

1. Fetch the latest base branch and inspect the commits unique to your branch.
2. Use interactive rebase on your local branch to reword, squash and reorder commits.
3. Resolve conflicts by re-running tests after each rebase step.
4. Push the cleaned branch with a lease-protected force push if it was already published.

```bash
git fetch origin
git log --oneline origin/main..HEAD
git rebase -i origin/main
git push origin HEAD:feature/demo
```

## Notes

Never rewrite a branch that other contributors have based work on; coordinate in the pull request before force pushing.
