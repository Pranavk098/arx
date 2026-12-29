---
name: typescript-generics-guide
description: Guidance on designing readable TypeScript generic APIs.
---

# TypeScript generics guide

Constrain generic parameters to the operations used inside the function and prefer inference over explicit type arguments.

## Procedure

1. Start with a concrete type and introduce a generic parameter only when multiple types share the behavior.
2. Use extends constraints that describe required properties precisely.
3. Keep conditional return types simple enough to display clearly in editor hovers.
4. Add type tests for inference edge cases.

```ts
export function pluck<T, K extends keyof T>(items: readonly T[], key: K): T[K][] {
  return items.map((item) => item[key]);
}
```

## Notes

Complex utility types can slow editor performance; measure type-check time before adding deep recursive transforms.
