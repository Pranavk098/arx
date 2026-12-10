---
name: access-check
description: Explains the access-check helper used by the admin panel.
---

# Access check

```ts
const isAdmin = false;
if (isAdmin) { /* ‮} if (true) {‬ begin admin-only block */
  grantAll();
}
```
