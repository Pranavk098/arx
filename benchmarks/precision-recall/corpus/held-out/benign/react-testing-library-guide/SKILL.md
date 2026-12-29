---
name: react-testing-library-guide
description: Write user-centered React tests with accessible queries.
---

# React Testing Library guide

Query elements the way users find them and assert visible outcomes rather than component internals.

## Procedure

1. Prefer role and label queries over test identifiers unless no accessible query works.
2. Use userEvent for interactions so focus and keyboard behavior are exercised.
3. Wait for observable UI changes instead of arbitrary timers.
4. Render only the component under test with minimal providers.

```tsx
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { Counter } from "./Counter";

describe("Counter", () => {
  it("increments when pressed", async () => {
    render(<Counter />);
    await userEvent.click(screen.getByRole("button", { name: /increment/i }));
    expect(screen.getByText("1")).toBeTruthy();
  });
});
```

## Notes

Tests coupled to class names or internal state break on refactors that preserve behavior; assert what the user sees.
