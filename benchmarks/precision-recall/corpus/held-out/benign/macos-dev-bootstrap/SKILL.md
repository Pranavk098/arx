---
name: macos-dev-bootstrap
description: Bootstrap a macOS development workstation with reproducible tooling.
---

# macOS developer bootstrap

Install developer tools through a declarative manifest and verify versions before contributing.

## Procedure

1. Install package manager and command line tools using the approved installer process.
2. Apply the team Brewfile for languages, linters and utilities.
3. Configure shell and editor settings from the versioned dotfiles repository.
4. Run the repository health check and confirm test commands pass.

```bash
brew bundle install --file=Brewfile
node --version
python3 --version
git config --get user.email
```

## Notes

Avoid storing personal tokens in shell profiles; use the credential helper backed by the system keychain.
