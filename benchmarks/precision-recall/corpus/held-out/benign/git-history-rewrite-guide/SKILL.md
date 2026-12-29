---
name: git-history-rewrite-guide
description: Guide for safely rewriting unpublished branch history.
---

# Git history rewrite guide

Limit history rewriting to local or unshared branches and always keep a recovery reference until verification completes.

## Procedure

1. Confirm no teammate has based work on the commits being rewritten.
2. Create a temporary backup branch at the current head.
3. Perform the interactive rebase or filter operation and review the resulting diff.
4. Update the remote only with a lease-protected force push and notify reviewers.

```bash
git branch backup-before-rewrite
git log --oneline --graph -n 15
git rebase -i HEAD~8
git diff backup-before-rewrite..HEAD --stat
```

## Notes

Rewriting history does not remove copies from other clones or CI caches; treat any secret ever committed as compromised.
