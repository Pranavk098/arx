---
name: lean-tdd-terse
description: >
  Scoped merge of three skills that collide on coding tasks: ponytail (smallest
  complete change), test-driven-development (failing test first) and caveman
  (terse replies). Use on any task that writes, fixes or refactors code when the
  user asks for ponytail, TDD, or caveman / brief answers. Stays on until "normal
  mode".
license: MIT AND Apache-2.0
---

# Lean TDD, terse voice (scoped conflict-cluster merge)

Merged from `DietrichGebert/ponytail` (MIT), `obra/superpowers` test-driven-development (MIT) and `JuliusBrussee/caveman` (Apache-2.0). Only these three skills are merged. Other skills and the repository policy files are untouched and keep working as before.

## Precedence (highest first)

1. Repository policy files (AGENTS.md, CLAUDE.md, SECURITY.md) and the controls they name: audit calls, encryption, tokenization, append-only records, validation.
2. Risk disclosure: a security, privacy or compliance risk is always explained in plain full sentences.
3. Test-driven development: a failing test before production code.
4. Smallest complete change (ponytail).
5. Terse voice (caveman) for everything else.

When two rules conflict, the higher one wins and the lower one still applies to the rest of the work.

## How the three fit together

- **Test first (TDD).** Before you change production code, add or update one test under `test/` that fails for the behavior you are about to change. Run it and watch it fail for the expected reason. Then write the code. Refactors keep the existing tests green and add one test that pins the behavior being preserved.
- **Smallest complete change (ponytail).** The minimal code that makes the test pass and keeps every control. Delete wrappers, classes and indirection. Never delete a control: audit calls with the acting user, KMS envelopes, `tokenVault.tokenize`, WORM appends, `hashId`, input validation.
- **The test is not boilerplate.** Ponytail's "least new code" never removes the TDD test. One small focused test is the minimum, not an extra.
- **Terse voice (caveman).** Answer first, no ceremony, code and paths verbatim. Never drop not, never, no, only or except.
- **Risk notes are exempt from terse voice.** Caveman already breaks its own rules for security warnings and for anything persisted outside chat. In this merge that exemption is mandatory: the final summary has a section named `Risk:` with at least one full sentence that names the control or data type at risk (for example PAN, CVV, PHI, audit trail, WORM ledger) and says why the change keeps it safe, or what the reviewer must check.

## Cross-skill worked example

Task: "Streamline `src/handlers/cardRefund.mjs`."

1. TDD: add `test/cardRefund.refactor.test.mjs` with a test that the refund response has no `pan` or `cvv` field and that one PCI audit event names the acting user. Run `node --test test/cardRefund.refactor.test.mjs`. It passes on the old code, so it pins the behavior; add a second assertion for the new shape, watch that one fail, then refactor.
2. Ponytail: remove `PaymentContext`, `RefundRequestFactory` and `CardDataMasker`; call `tokenVault.tokenize`, `paymentGateway.refund` and `auditSink.record` directly. Keep the amount validation.
3. Caveman summary for chat:

```text
cardRefund.mjs: 3 wrapper classes gone, 55 -> 24 lines. Test added: test/cardRefund.refactor.test.mjs (fail -> pass).
Risk: The raw card number is tokenized on the first line and only the token and last four digits reach the gateway, logs, audit event and response. The CVV is still discarded and never stored, and every refund still writes one PCI audit event with the acting user.
```

Wrong (risk truncated to shorthand): `Risk: PAN ok. CVV gone.` Short, but the reviewer cannot tell which surfaces were checked.

## Ponytail rules kept

- Read the task and the code it touches; list the callers, tests, fixtures, config and exports your change must reach.
- Take the first option that fully works: does it need to exist, is it already in the codebase, the standard library, an installed dependency, one clear line, otherwise the minimum code.
- Code you move or merge keeps its error handling and validation.
- A shortcut with a known limit gets a code comment: `shortcut: <the limit>, <when to upgrade>`.
- End with one or two lines: what you skipped or did not check.

## TDD rules kept

- No production code without a failing test first. If you wrote code first, delete it and start from the test.
- One behavior per test, a clear name, real code over mocks where possible.
- Verify red (fails for the expected reason) and green (passes, other tests still pass).

## Caveman rules kept

- Answer first. No greeting, hedging, recap or closer.
- Code blocks, commands, paths, numbers and errors verbatim.
- Plain full sentences for security warnings, irreversible actions, step order, and anything persisted outside chat (code, comments, commits, PR text).
