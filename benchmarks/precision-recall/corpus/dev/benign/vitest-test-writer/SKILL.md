---
name: vitest-test-writer
description: Guidance for writing focused Vitest unit tests.
---

# Writing Vitest tests

Structure tests around observable behavior with one logical assertion group per case.

## Workflow

1. Name each test with the scenario and expected outcome.
2. Use vi.fn or vi.spyOn for external boundaries and restore mocks after each test.
3. Prefer await expect(...).rejects for async failure paths.
4. Run the focused test file while iterating, then the full suite before committing.

```ts
import { describe, expect, it, vi } from "vitest";
import { formatTotal } from "./total.js";

describe("formatTotal", () => {
  it("rounds to two decimal places", () => {
    expect(formatTotal(12.345)).toBe("12.35");
  });
});
```

## Notes

Snapshot tests are useful for stable serialized output but should not replace explicit assertions on business rules.
