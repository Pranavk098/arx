---
name: release-tagging-workflow
description: Define consistent version tagging and release notes generation.
---

# Release tagging workflow

Tag releases from protected main commits with signed annotated tags and generated notes grouped by change type.

## Procedure

1. Confirm CI is green on the release commit and version files are updated.
2. Create a signed annotated tag matching semantic versioning.
3. Push the tag through the protected workflow that builds and publishes.
4. Publish generated release notes linking merged pull requests.

```bash
git tag -s v2.14.0 -m "Release 2.14.0"
git push origin v2.14.0
git describe --tags --exact-match HEAD
```

## Notes

Avoid moving or reusing published tags; consumers and provenance checks treat a tag as an immutable reference.
