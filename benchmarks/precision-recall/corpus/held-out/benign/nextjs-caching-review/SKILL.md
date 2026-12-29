---
name: nextjs-caching-review
description: Review Next.js route caching and revalidation settings.
---

# Next.js caching review

Make caching intent explicit for each route and avoid serving stale personalized content.

## Procedure

1. Classify routes as static, revalidated or dynamic based on data freshness needs.
2. Check revalidate intervals against backend update frequency.
3. Confirm authenticated pages opt out of shared caching.
4. Verify tags or paths invalidate after mutation handlers complete.

```ts
export const revalidate = 60;

export async function getProducts() {
  const res = await fetch("https://catalog.example.internal/products", { next: { revalidate: 60 } });
  return res.json();
}
```

## Notes

Client-side router caches can outlive server revalidation; test navigation flows after mutations, not only hard reloads.
