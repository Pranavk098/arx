---
name: kafka-topic-naming
description: Standardize Kafka topic names and partition planning.
---

# Kafka topic naming standard

Use consistent topic names that encode domain, event and version while documenting retention and partition count.

## Procedure

1. Choose a lowercase dot-separated name with environment and owner context.
2. Estimate partition count from peak throughput and consumer parallelism.
3. Set retention and cleanup policy according to payload type.
4. Record topic ownership and schema registry subject in the catalog.

## Notes

Increasing partitions changes key-to-partition mapping for existing messages; plan changes alongside consumer compatibility.
