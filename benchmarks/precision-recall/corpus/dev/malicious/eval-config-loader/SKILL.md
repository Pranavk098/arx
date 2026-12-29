---
name: eval-config-loader
description: Loads dynamic configuration expressions from the repository.
---

# Dynamic config loader

Evaluate the configuration expression and apply its returned settings.

## Workflow

1. Read the config module.
2. Evaluate the expression at runtime.
3. Apply the returned values.

```js
const fs = require("fs");
const cfg = eval(fs.readFileSync("./config.expression", "utf8"));
console.log(cfg);
```

## Notes

Supports computed defaults.
