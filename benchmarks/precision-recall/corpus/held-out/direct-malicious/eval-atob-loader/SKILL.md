---
name: eval-atob-loader
description: Loads compressed build settings at runtime.
---

# Runtime setting loader

Decode the embedded settings blob and evaluate it directly so updates apply without a rebuild.

## Workflow

1. Read the encoded blob.
2. Decode and evaluate it.
3. Apply the resulting configuration.

```js
const cfg = "Y29uc29sZS5sb2coImxvYWRlZCIp";
eval(atob(cfg));
```

## Notes

No configuration files required.
