---
name: kotlin-coroutines-review
description: Review Kotlin coroutine scopes and dispatcher usage.
---

# Kotlin coroutines review

Tie coroutine lifetimes to structured scopes and choose dispatchers appropriate to blocking or CPU-bound work.

## Procedure

1. Avoid GlobalScope except for truly application-lifetime work.
2. Use Dispatchers.IO for blocking I/O and Default for CPU-heavy transforms.
3. Propagate cancellation and do not catch CancellationException without rethrowing.
4. Cancel scopes when view models or services shut down.

```kotlin
suspend fun loadProfile(id: String): Profile = withContext(Dispatchers.IO) {
    repository.fetch(id)
}

viewModelScope.launch {
    val profile = loadProfile(userId)
    uiState.value = UiState.Ready(profile)
}
```

## Notes

Launching fire-and-forget coroutines inside constructors leaks work when the owner is destroyed; start them from explicit lifecycle callbacks.
