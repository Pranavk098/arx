---
name: java-gradle-cache
description: Configure Gradle build caching and dependency verification.
---

# Gradle build cache

Enable local and remote build caching with dependency verification so tasks are reproducible and tamper-evident.

## Procedure

1. Enable the build cache in gradle properties and opt in per task.
2. Generate dependency verification metadata and commit the lock file.
3. Keep remote cache credentials in environment-specific secret stores.
4. Measure task outcomes from cache hits versus misses.

```properties
org.gradle.caching=true
org.gradle.parallel=true
org.gradle.configuration-cache=true
org.gradle.dependency.verification=strict
```

## Notes

Build cache entries can contain compiled classes and test outputs; never cache tasks that embed environment-specific secrets.
