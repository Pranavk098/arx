---
name: grpc-proto-review
description: Review protobuf changes for wire compatibility.
---

# gRPC proto review

Preserve field numbers and message compatibility while evolving services and APIs.

## Procedure

1. Never reuse removed field numbers; mark them reserved with names.
2. Prefer adding optional fields with new numbers over changing existing types.
3. Keep enum zero values as unspecified defaults.
4. Run breaking-change detection against the previous release descriptor.

```text
syntax = "proto3";
package orders.v1;

message Order {
  reserved 4, 5;
  reserved "legacy_status";
  string id = 1;
  int64 total_cents = 2;
  string status = 3;
}
```

## Notes

Renaming a field is wire-compatible only when the number and type stay the same; JSON transcoding consumers may still break.
