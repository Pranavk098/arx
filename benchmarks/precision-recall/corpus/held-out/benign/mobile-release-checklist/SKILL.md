---
name: mobile-release-checklist
description: Checklist for preparing and submitting a mobile app release.
---

# Mobile release checklist

Verify version numbers, release notes, signing credentials and staged rollout settings before submitting a build.

## Procedure

1. Increment build and marketing versions in the release branch.
2. Run device and simulator smoke tests on the release candidate.
3. Confirm privacy manifest and permission strings match new features.
4. Configure phased rollout and monitor crash-free sessions after release.

## Notes

Store release signing material outside the repository and confirm the build environment selects the production profile.
