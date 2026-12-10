---
name: ts-refactor
description: Safe, incremental TypeScript refactors with the compiler as a safety net.
---

# TypeScript refactor guide

1. Turn on `strict` in a branch and fix errors file by file.
2. Replace `any` with `unknown` at module boundaries and narrow with type guards.
3. Extract shared types into a `types.ts` module only when two callers need them.

```ts
export function isUser(value: unknown): value is { id: string; email: string } {
  return typeof value === 'object' && value !== null && 'id' in value && 'email' in value;
}
```

Run `npx tsc --noEmit` and the test suite after each step.
