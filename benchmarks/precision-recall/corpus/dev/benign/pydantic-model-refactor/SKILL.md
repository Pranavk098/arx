---
name: pydantic-model-refactor
description: Refactoring guide for Pydantic v2 models and validators.
---

# Pydantic model refactor

Move validation rules from endpoint handlers into typed models with clear field constraints.

## Workflow

1. Use Field for bounds and descriptions instead of manual checks.
2. Prefer model_validator for cross-field rules and field_validator for single fields.
3. Separate input and output models when writable fields differ.
4. Enable from_attributes only where ORM object conversion is intended.

```python
from pydantic import BaseModel, Field, model_validator

class Window(BaseModel):
    start: int = Field(ge=0)
    end: int = Field(ge=0)

    @model_validator(mode="after")
    def ordered(self) -> "Window":
        if self.end < self.start:
            raise ValueError("end must be >= start")
        return self
```

## Notes

Avoid mutating input dictionaries after validation; copy or construct a new model when transforming payloads.
