---
name: vite-build-optimization
description: Tune Vite builds for smaller bundles and faster cold starts.
---

# Vite build optimization

Use dependency prebundling, manual chunks and compression selectively based on measured bundle output.

## Procedure

1. Inspect the bundle analysis report before changing chunking rules.
2. Split vendor libraries by update frequency rather than arbitrary size.
3. Verify source maps are generated for error tracking but not exposed publicly.
4. Compare build time and transferred bytes after each configuration change.

```ts
import { defineConfig } from "vite";

export default defineConfig({
  build: {
    target: "es2022",
    sourcemap: true,
    rollupOptions: {
      output: { manualChunks: { vendor: ["react", "react-dom"] } },
    },
  },
});
```

## Notes

Aggressive chunk splitting can hurt caching when every deploy changes shared module ids; measure repeat visits too.
