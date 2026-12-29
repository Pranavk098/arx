---
name: dns-cutover-checklist
description: Checklist for safe DNS migration between providers or zones.
---

# DNS cutover checklist

Export existing records, lower TTLs in advance and verify resolution from multiple regions before delegating nameservers.

## Procedure

1. Inventory all records including mail, verification and subdomain delegation entries.
2. Lower TTLs at least two old-TTL windows before cutover.
3. Import records into the new provider and compare record sets exactly.
4. Update nameservers and verify propagation from public resolvers before retiring old records.

```bash
dig +short api.example.internal @1.1.1.1
dig +short api.example.internal @8.8.8.8
dig NS example.internal +short
```

## Notes

DNSSEC chains must be updated in coordination with nameserver changes or validating resolvers will fail the entire zone.
