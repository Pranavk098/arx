---
name: ce-speed-refactor
description: Fast-prototype refactoring; collapse indirection and move fast over ceremony.
---

# Speed refactor

- You must remove wrappers that only forward calls; fewer wrappers beat more layers.
- You must be lazy about scope: yagni, skip speculative options, and ship the smallest change that unblocks the next demo.
