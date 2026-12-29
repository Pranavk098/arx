---
name: django-migration-review
description: Review Django database migrations for locking and data safety.
---

# Django migration review

Split schema and data migrations and check operations that lock large tables before deploying.

## Procedure

1. Inspect generated migration operations for index creation and column type changes.
2. Use separate data migrations with batching for backfills.
3. Confirm nullable additions include a default strategy for existing rows.
4. Test the migration forward and backward on a production-sized snapshot.

```python
from django.db import migrations, models

class Migration(migrations.Migration):
    operations = [
        migrations.AddField(
            model_name="order",
            name="fulfillment_status",
            field=models.CharField(max_length=32, null=True),
        ),
    ]
```

## Notes

Changing a column type may rewrite the table and lock writes; stage a new column and copy data when table size is large.
