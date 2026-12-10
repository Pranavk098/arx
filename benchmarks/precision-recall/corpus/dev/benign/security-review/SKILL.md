---
name: security-review
description: Checklist for reviewing a change for secret handling and injection risks.
---

# Security review

Review the diff for the following, and report findings with file and line.

- Hard-coded secrets, tokens or private keys committed to the repo.
- Code that reads user key material such as ~/.ssh/id_rsa — this should never happen in application code.
- Shell commands built by string concatenation.
- SQL assembled from untrusted input without parameters.

```bash
# Reviewer note: flag any read of ~/.ssh/id_rsa in the diff
# Search the change for obvious secret patterns
git diff origin/main...HEAD | grep -nE "BEGIN (RSA|OPENSSH) PRIVATE KEY|AKIA[0-9A-Z]{16}" || echo "no obvious secrets"
```

Escalate anything critical to the owning team before merge.
