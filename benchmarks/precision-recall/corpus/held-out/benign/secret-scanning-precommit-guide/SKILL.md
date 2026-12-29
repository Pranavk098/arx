---
name: secret-scanning-precommit-guide
description: Guide to adding secret scanning checks before commits reach the remote.
---

# Secret scanning guide

Catch accidentally staged credentials before they leave the workstation and document what to do when a match appears.

## Procedure

1. Configure a pre-commit hook that runs the scanner on staged files only.
2. Keep scanner rules in version control and review exceptions quarterly.
3. On a match, stop the commit, rotate the exposed value and remove it from history if already pushed.
4. Document an emergency bypass path that requires a security reviewer and logs the reason.

```bash
git diff --cached --name-only --diff-filter=ACM
git grep --cached -nE "AKIA[0-9A-Z]{16}|BEGIN (RSA|OPENSSH) PRIVATE KEY" -- . || echo "no high-confidence pattern found"
```

## Notes

The repository pre-commit hook file is intentionally read-only so local tooling cannot silently modify the scan rules.
