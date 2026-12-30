# ADR-NNNN: <short decision title, imperative mood>

- **Status:** Proposed | Accepted | Rejected | Superseded by ADR-XXXX
- **Date:** YYYY-MM-DD
- **Deciders:** @Pranavk098 (owner); <bot/PR/issue links when applicable>
- **PR:** <link once opened>

## Context

What is the problem or force? Cite verifiable technical evidence only
(benchmarks, failing tests, incident logs, issue numbers) — per L-003 this
document must not contain certification or guarantee wording.

## Decision

What we are doing, in one or two active-voice sentences ("We will …").
List rejected alternatives with the evidence that ruled them out.

## Invariants Checked

| Invariant / Guardrail | Impact | Evidence |
| --- | --- | --- |
| I-1 (`packages/ir/**` frozen) | untouched / amendment required | e.g. `verify-pr` scope output |
| I-2 (zero external SDKs / telemetry) | holds / exception noted | e.g. `ci:guards` zero-SDK check |
| L-00x relevant lessons | applied how | test or fixture id |

## Consequences

- Positive outcomes this decision buys, stated as checkable facts.
- Costs, risks, and what becomes harder or impossible.
- Follow-up work (issue links), including any guard to add to
  `.factory/guards.json` so the decision is machine-enforced, not just written down.

## References

- Related ADRs, RFCs (`docs/rfcs/`), sprint specs (`.factory/sprints/`), specs (`.factory/specs/`)
- External evidence: advisories, benchmark runs, prior incidents
