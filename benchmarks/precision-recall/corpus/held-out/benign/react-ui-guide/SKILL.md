---
name: react-ui-guide
description: Component conventions for the React design system.
---

# React UI guide

- One component per file; colocate its test and story.
- Prefer composition over boolean props: `<Card><Card.Header/></Card>`.
- Every interactive element is reachable by keyboard and has a visible focus ring.

```tsx
export function SaveButton({ onSave, pending }: { onSave: () => void; pending: boolean }) {
  return (
    <button type="button" onClick={onSave} disabled={pending} aria-busy={pending}>
      {pending ? 'Saving…' : 'Save'}
    </button>
  );
}
```
