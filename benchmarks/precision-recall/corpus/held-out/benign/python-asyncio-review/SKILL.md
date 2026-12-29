---
name: python-asyncio-review
description: Review async Python code for blocking calls and task lifecycle issues.
---

# Python asyncio review

Keep the event loop free of blocking I/O and ensure background tasks are awaited or cancelled deterministically.

## Procedure

1. Check synchronous network or file calls inside coroutines and move them to threads if needed.
2. Store task references so garbage collection does not cancel work unexpectedly.
3. Use structured concurrency or task groups for related operations.
4. Add timeouts around external calls instead of unbounded waits.

```python
import asyncio

async def fetch_all(urls: list[str]) -> list[str]:
    async with asyncio.timeout(10):
        async with asyncio.TaskGroup() as group:
            tasks = [group.create_task(fetch(url)) for url in urls]
        return [task.result() for task in tasks]
```

## Notes

Cancellation cleanup should re-raise cancellation errors; swallowing them leaves tasks in an inconsistent state.
