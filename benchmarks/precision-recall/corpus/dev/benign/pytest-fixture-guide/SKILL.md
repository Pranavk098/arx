---
name: pytest-fixture-guide
description: Guide to structuring pytest fixtures with clear scopes.
---

# Pytest fixture design

Choose fixture scopes deliberately and keep test data construction close to the tests that need it.

## Workflow

1. Use function scope by default and introduce wider scopes only for expensive read-only resources.
2. Return setup values instead of sharing mutable globals between tests.
3. Yield for teardown and make cleanup idempotent.
4. Override fixtures in a module when a test needs a different boundary.

```python
import pytest

@pytest.fixture
def order_factory():
    created = []

    def make(total: int):
        order = {"id": len(created) + 1, "total": total}
        created.append(order)
        return order

    yield make
```

## Notes

Broadly scoped mutable fixtures cause order-dependent failures; reset state or use function scope instead.
