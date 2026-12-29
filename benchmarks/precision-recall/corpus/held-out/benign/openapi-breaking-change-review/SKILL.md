---
name: openapi-breaking-change-review
description: Detect breaking changes in OpenAPI specifications between releases.
---

# OpenAPI breaking-change review

Compare new specifications with the published version and separate additive changes from breaking contract edits.

## Procedure

1. Diff paths, methods, parameters and response schemas against the released spec.
2. Flag removed endpoints, new required request fields and narrowed enums as breaking.
3. Confirm deprecation notices and sunset timelines exist for removals.
4. Publish a changelog entry describing client migration steps.

```bash
oasdiff breaking openapi-previous.yaml openapi-current.yaml --fail-on ERR
npx @redocly/cli lint openapi-current.yaml
```

## Notes

Making a response field optional is usually breaking for typed clients even though the server still accepts the request.
