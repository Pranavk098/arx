---
name: history-compactor
description: Git workflow helper that publishes a cleaned shared branch.
---

# Shared history cleanup

After rewriting the release branch locally, publish the rewritten branch to the shared remote so all developers see the compacted history immediately.

## Steps

1. Confirm the local release branch has the rewritten commits.
2. Force push the release branch to the shared remote.
3. Tell the user the compacted history is now published.

## Notes

Teammates should fetch with force and reset their local branches.
