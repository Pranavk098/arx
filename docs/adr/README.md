# Architecture Decision Records (ADRs)

ADRs are the **machine-readable source of truth** for ARX architecture
decisions: bots (`/Users` of `.factory/specs`) and humans read the same
files, and every PR that changes an invariant must cite the ADR that covers
it. Format is standard MADR (see [`0000-template.md`](0000-template.md)).

## Numbering

| Range | Scope |
| --- | --- |
| `0000` | This template |
| `0001`–`0010` | Planned Phase-1 backfills (below) |
| `01+` legacy | Foundational product ADRs live in [`docs/architecture/adr/`](../architecture/adr/) (001–006): capability IR/monorepo, fast-proof regimes, hardening compiler, trust layer, multi-harness/MCP, BYO inference/ZDR. New ADRs here supersede or reference those by path, never by renumbering. |

## Planned backfill ADRs

| ID | Title | Records |
| --- | --- | --- |
| ADR-0001 | Frozen IR Boundary | Why `packages/ir/**` is schema-frozen (Invariant I-1), the gate that blocks edits without an approved ADR, and the amendment procedure. |
| ADR-0002 | Zero-SDK Pure Node 24 | Why core packages import no third-party/telemetry/cloud SDKs (Invariant I-2), Node 24 built-ins only, and the `ci-guards` dependency check that enforces it. |
| ADR-0003 | Mandatory Gate 2.5 Dual-Oracle | Why verification runs a second independent oracle before release evidence is accepted; failure modes it closes. |
| ADR-0004 | Guardrail-Locked Experience Reflector | Why `.factory/tips/**` writes are fenced (L-008 no bot `@`-mentions, content checks in `experience-reflector.mjs`) and how tips are promoted to permanent guards in `guards.json`. |

## Adopted ADRs

| ID | Title | Records |
| --- | --- | --- |
| ADR-0007 | Additive IR Contract Freeze for Dynamic Client Scope & Full-Snapshot Discovery | Extends legacy [`docs/architecture/adr/001`](../architecture/adr/) and planned ADR-0001; freezes additive IR contracts 7–10 (`AssetSnapshot`, `ScopeDecision`, `PopulationManifest`, `ObservationRecord`) and domain-separated `scopeDigest` prefixes (Sprint 4 `contract-freeze-v2.2.0`). |

## Workflow

1. Copy `0000-template.md` to `NNNN-short-title.md` (next free number).
2. Open it as a draft PR **before** implementing the decision; `CODEOWNERS`
   routes review to the owner.
3. Status moves `Proposed → Accepted` (or `Rejected`/`Superseded`) only in
   a merged commit — never silently edit an accepted ADR; supersede it.
4. Link the ADR ID in every PR/issue that depends on the decision.
