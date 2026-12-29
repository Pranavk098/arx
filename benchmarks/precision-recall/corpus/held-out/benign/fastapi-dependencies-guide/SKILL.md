---
name: fastapi-dependencies-guide
description: Organize reusable FastAPI dependencies and overrides for tests.
---

# FastAPI dependencies guide

Group shared request logic into dependencies and use dependency overrides for isolated tests.

## Procedure

1. Define dependencies for database sessions, pagination and authentication.
2. Yield resources from dependencies so cleanup runs after the response finishes.
3. Override providers in tests through the application dependency map.
4. Keep dependencies side-effect free until the route handler runs.

```python
from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session

app = FastAPI()

def get_session():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()

@app.get("/health")
def health(session: Session = Depends(get_session)):
    session.execute(text("SELECT 1"))
    return {"status": "ok"}
```

## Notes

Dependencies that open connections can exhaust the pool under load; verify timeouts and session closure under errors.
