---
name: i18n-string-review
description: Review localization strings for interpolation and pluralization issues.
---

# i18n string review

Keep strings self-contained, avoid concatenating translated fragments and supply context for ambiguous terms.

## Procedure

1. Check placeholders use named arguments instead of positional concatenation.
2. Provide plural forms and gender variants where grammar requires them.
3. Add translator context comments for short or ambiguous labels.
4. Verify right-to-left layouts with pseudo-localized strings.

```json
{
  "cart.items": "{count, plural, one {# item} other {# items}}",
  "checkout.total": "Total: {amount}"
}
```

## Notes

Dates, numbers and currencies must be formatted with locale-aware APIs rather than hardcoded patterns.
