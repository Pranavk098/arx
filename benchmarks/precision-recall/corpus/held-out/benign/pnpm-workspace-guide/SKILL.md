---
name: pnpm-workspace-guide
description: Organize packages in a pnpm workspace with clear dependency rules.
---

# pnpm workspace guide

Use workspace protocol references and shared configuration while keeping package boundaries explicit.

## Procedure

1. Declare workspace package globs in the workspace manifest.
2. Reference internal packages with the workspace protocol.
3. Use catalog entries for shared dependency versions.
4. Run recursive lint, typecheck and test commands before releasing.

```yaml
packages:
  - "packages/*"
  - "apps/*"
catalog:
  typescript: 5.7.3
  vitest: 5.1.2
```

## Notes

Implicit workspace hoisting hides undeclared dependencies; enable strict peer and dependency checks in CI.
