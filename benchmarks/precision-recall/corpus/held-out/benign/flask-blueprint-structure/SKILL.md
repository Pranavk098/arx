---
name: flask-blueprint-structure
description: Structure Flask applications with blueprints and application factories.
---

# Flask blueprint structure

Separate route registration from application creation so tests and deployments can supply different configurations.

## Procedure

1. Define blueprints per feature area with URL prefixes.
2. Move configuration loading into an application factory function.
3. Register error handlers and extensions inside the factory.
4. Create test apps with in-memory services and overridden settings.

```python
from flask import Flask, Blueprint

orders = Blueprint("orders", __name__, url_prefix="/orders")

@orders.get("/")
def list_orders():
    return {"items": []}

def create_app(config=None):
    app = Flask(__name__)
    if config:
        app.config.update(config)
    app.register_blueprint(orders)
    return app
```

## Notes

Circular imports appear when extensions are bound to global app objects; keep extension instances in a separate module.
