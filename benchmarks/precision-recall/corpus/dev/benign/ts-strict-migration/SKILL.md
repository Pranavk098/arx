---
name: ts-strict-migration
description: Plan for enabling TypeScript strict mode incrementally.
---

# TypeScript strict migration

Enable strict compiler checks one flag at a time and track the remaining error count per package.

## Workflow

1. Turn on noImplicitAny first and annotate function boundaries.
2. Enable strictNullChecks and fix unsafe property access at API boundaries.
3. Add noUncheckedIndexedAccess for collection-heavy modules.
4. Keep allowJs disabled for new packages and document exceptions.

```json
{
  "compilerOptions": {
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "noImplicitOverride": true,
    "exactOptionalPropertyTypes": true
  }
}
```

## Notes

Avoid blanket any casts to silence new errors; narrow with type guards so the compiler keeps providing value.
