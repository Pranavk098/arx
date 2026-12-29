---
name: rust-clippy-triage
description: Triage clippy warnings and configure lint levels deliberately.
---

# Rust clippy triage

Enable clippy in CI with a baseline of warnings and address correctness lints before style lints.

## Procedure

1. Run clippy with all targets and features on a clean build.
2. Fix correctness and suspicious lints first.
3. Allow pedantic lints only at the item level with a comment explaining the exception.
4. Avoid denying warnings globally if generated code produces noise.

```bash
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --fix --allow-dirty --all-targets
```

## Notes

Automated fixes can change semantics around borrowing; review each suggested change and run the full test suite.
