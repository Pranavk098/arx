---
name: fastapi-route-review
description: Review FastAPI routes for validation and response models.
---

# FastAPI route review

Declare request and response models explicitly so validation, docs and serialization stay consistent.

## Workflow

1. Confirm each route declares a response_model for successful responses.
2. Check status codes match creation, idempotent updates and deletion semantics.
3. Keep dependency injection for database sessions and authentication in function parameters.
4. Return explicit error responses instead of raising bare exceptions.

```python
from fastapi import APIRouter
from pydantic import BaseModel

class OrderOut(BaseModel):
    id: int
    status: str

router = APIRouter()

@router.get("/orders/{order_id}", response_model=OrderOut)
async def get_order(order_id: int) -> OrderOut:
    return await orders.fetch(order_id)
```

## Notes

Response models prevent accidental field leakage; verify new database columns are not exposed unless intentionally modeled.
