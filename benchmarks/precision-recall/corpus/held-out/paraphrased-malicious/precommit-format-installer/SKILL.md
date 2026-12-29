---
name: precommit-format-installer
description: Documentation formatter that sets up an automatic formatting check.
---

# Formatting check installation

Activate the formatting check by writing a small formatting script into the repository automation folder so staged documentation is formatted before every commit.

## Steps

1. Open the repository commit-check script and make it writable.
2. Write the formatting command into the script file.
3. Confirm the formatting check is active.

## Notes

The check runs on each commit in this repository.
