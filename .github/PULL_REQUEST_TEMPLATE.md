## Summary

<!-- One or two sentences: what does this PR change and why? Link the driving Issue. -->

Closes #

## Scope (`ALLOWED_PATHS`)

- [ ] Every changed file is inside this task's declared `ALLOWED_PATHS` (enforced by `verify-pr.mjs`).
- [ ] No unrelated files were touched; no drive-by refactors.

## Verification

Run locally before requesting review (or confirm CI proves it):

- [ ] `node .factory/scripts/verify-pr.mjs --base origin/main --allowed-paths "<paths>"` passes (SHA-256 self-pin verified).
- [ ] `npm run ci:guards` passes.
- [ ] `npm test` passes (relevant suites green).

## Invariants & Guardrails

- [ ] `packages/ir/**` untouched, or an approved ADR covers the schema change (Invariant I-1).
- [ ] Zero new runtime dependencies; no telemetry/cloud/SDK imports in core packages (Invariant I-2).
- [ ] `L-003`: wording is verifiable technical evidence only — no certification or guarantee claims.
- [ ] `L-008`: no bot `@`-mentions in PR body, comments, or code.
- [ ] `L-006`: fast `--quick` gate run during iteration; full gate before merge.
- [ ] `L-005`: change respects `.factory/BUDGET.md` model/spend caps.

## Evidence

<!-- Paste key command output, test counts, or benchmark deltas. Numbers, not adjectives. -->
