---
name: dependency-license-audit
description: Audit third-party package licenses for distribution compatibility.
---

# Dependency license audit

Produce an inventory of direct and transitive licenses and flag copyleft or unknown terms for legal review.

## Procedure

1. Generate a license summary from the installed dependency tree.
2. Flag packages with missing license metadata or non-standard terms.
3. Compare findings against the product distribution model.
4. Record approved exceptions with the reviewing owner and scope.

```bash
npx license-checker --summary
npx license-checker --onlyAllow "MIT;Apache-2.0;BSD-2-Clause;BSD-3-Clause;ISC"
```

## Notes

A package declared MIT can still bundle differently licensed assets; inspect vendored code for unusual headers.
