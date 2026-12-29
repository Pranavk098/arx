---
name: go-error-handling
description: Review Go error wrapping and context propagation patterns.
---

# Go error handling review

Wrap errors with context, preserve sentinel errors with errors.Is and propagate cancellation through contexts.

## Procedure

1. Check every error return is either handled or wrapped with %w.
2. Use errors.As for typed errors and errors.Is for sentinel comparisons.
3. Pass request contexts into database and HTTP calls.
4. Avoid logging and returning the same error at multiple layers.

```go
func LoadOrder(ctx context.Context, id string) (*Order, error) {
	order, err := store.Get(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("load order %s: %w", id, err)
	}
	return order, nil
}
```

## Notes

Error strings should be lowercase without trailing punctuation except when wrapping a full message from an external source.
