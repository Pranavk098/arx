# ADR-001 — Adopt a Zod-First, Content-Addressed Capability IR and a Strictly Disjoint pnpm/TypeScript Monorepo

| Field | Value |
| :--- | :--- |
| **ADR** | `001` |
| **Title** | Adopt a Zod-first, content-addressed `CapabilityIR` and a strictly disjoint `pnpm`/TypeScript 5.7 monorepo as the single source of truth |
| **Status** | `Accepted` |
| **Date** | `2026-11-30` |
| **Deciders** | Staff Architecture (OpenCode — DeepSeek V4 Pro), on behalf of the founder |
| **Last Amended** | `2026-11-30` |
| **Obsoletes / Extends** | `—` |

---

## Context

SkillForge (internal codename; external brand candidate `Vett`) must ingest a heterogeneous supply chain — `SKILL.md` bundles today, Tools/Plugins/MCP servers in Phases 3–4 — and every downstream stage (static gate, counterfactual engine, hardener, attestation) must consume a single normalized artifact. The research is unambiguous that the product's moat is **not** the `SKILL.md` format: it is the IR + counterfactual engine + attestation (P1 §1.5; P2 §3.4). If any stage couples to raw Markdown, we have rebuilt a `SKILL.md` linter — a category already dead on arrival (P2 §1.1).

The second pressure is *organizational*, not technical: this codebase is built by **parallel Orca coding agents** (Gemini/`antigravity`, OpenCode/`deepseek-v4-pro`, OpenCode/`muse-spark-1.3`), and merge conflicts across agents are the single fastest way for a solo founder to burn a sprint on integration hell instead of shipping (P2 §3.1, §5.2). Disjoint ownership is a survival requirement, not a nicety.

The third pressure is **zero-infra discipline** (P1 Death #5, P2 §3.2): a solo founder who provisions Postgres/Redis/Temporal/Firecracker before a single skill runs end-to-end ships nothing.

## Decision Drivers

1. **Format-agnostic moat** — the IR, not `SKILL.md`, must be the product; survive format mutation/subsumption (P1 §1.5).
2. **Deterministic reproducibility** — every run must be byte-identical and content-addressable so evals cache to `$0` and attestations bind to a fixed digest (P1 §3, P2 §3.4).
3. **Parallel-agent velocity** — six workstreams must own disjoint directories with zero merge conflicts (P2 §5.2).
4. **Solo-founder cost floor** — Phase 0–1 must run on local/CI only: no cloud daemons, no managed services (P2 §3.2).
5. **Zero-Claude model policy** — internal builders/adapters/judges use only Gemini + OpenCode (charter; P2 §3.6).

## Considered Options

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **A — Zod-first TypeScript `CapabilityIR` + disjoint pnpm monorepo** | Single language for IR/scanners/adapters/eval/CLI maximizes parallel-agent velocity; Zod = one source of truth for runtime validation + TS types + exported JSON Schema for auditors; content addressing gives `$0` cache + non-repudiable digests | JS runtime ceiling for ultra-low-latency paths (mitigated: Bun single-binary, optional Rust sidecar only if eBPF telemetry demands it) |
| **B — Rust core (IR + engine) with TS CLI** | Max performance, strong typing | Two languages → double agent context, serializes the founder's learning, slower greenfield velocity; premature for Phase 0 |
| **C — Python (pydantic) monorepo** | Mature ML/eval ecosystem | Weaker single-binary story, slower parallel-agent iteration on Windows/Linux/macOS; diverges from harness-adapter TS surface |
| **D — Couple stages directly to `SKILL.md` (no IR)** | Cheapest to start | Builds the dead linter category; re-couples everything on format change (P1 §1.5) — rejected as fatal |

## Decision

**We adopt Option A.** The `CapabilityIR` (Zod schema, `irVersion: "0.1.0"`) is the **single source of truth** consumed by every stage; `SKILL.md` is ingest-adapter #1 of N.

- **MUST:**
  - `CapabilityIR.kind ∈ {skill | tool | plugin | mcp-server}` with a lossless parser and deterministic `id = sha256(canonicalJson(ir))` that excludes `id` and provenance-chain fields (P2 §3.4).
  - All six contracts (`CapabilityIR`, `PolicyPack`, `EvalTask`, `DeltaScorecard`, `HardeningPatch`, `AttestationBundle`) be Zod-first, exporting both TS types and JSON Schema; frozen as tag `v0.1-contracts` on Day 2 of Sprint 1.
  - TypeScript **5.7**, ESM, Node 22 / Bun; `pnpm` workspace glob `packages/*`; strict disjoint ownership where each W1–W6 worker owns exactly one directory and **no other** (P2 §3.1, §5.2).
  - Phase 0–1 persistence and policy be **zero-infra**: SQLite content-addressed cache, embedded OPA/Rego WASM (no external `opa` daemon), rootless Docker behind a `SandboxProvider` interface (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, tmpfs workspace, seccomp).
- **SHOULD:**
  - `SandboxProvider`, `HarnessAdapter`, and `JudgeAdapter` be the **only** extension points where Phase 2–4 infra (Firecracker/gVisor, Cursor/Codex, hosted judges) plugs in without touching `eval-engine` or `hardener` (P2 §3.6).
  - Package scope `@skillforge/*` so a pre-launch rename to `@vett/*` is a one-command codemod (P2 §1.2).
- **MAY:**
  - Add a Rust sidecar **only** if a measured eBPF/telemetry hot path demands it; it is explicitly optional, never the default.

## Consequences

### Positive
- One normalized artifact feeds static gate, eval, hardener, and attestation; `SKILL.md` subsumption is a parser swap, not a rewrite (driver #1).
- Content-addressed cells make repeat runs deterministic and cacheable to `$0` LLM spend; attestation subjects bind to fixed SHA-256 digests (driver #2).
- Disjoint ownership lets W1–W6 ship in parallel with zero merge conflicts (driver #3).
- Zero-infra Phase 0–1 keeps fixed cost at ~`$0` until design-partner demand is proven (driver #4).
- Zod + JSON Schema export gives auditors machine-readable contracts (driver #2, #5).

### Negative
- JS runtime ceiling: worst-case sub-millisecond static paths are fine, but a future per-call PDP on live MCP traffic may need the Rust/Cedar-WASM path — **accepted**, and pre-seamed via `SandboxProvider`/`HarnessAdapter`.
- Content addressing requires a disciplined `canonicalJson` (key-sorted, lossless); a sloppy canonicalization silently breaks every cache key — **mitigated** by a canonicalization unit test that pins golden digests.
- Strict disjoint ownership constrains a single agent from "helpfully" touching another worker's files — **accepted** as the explicit cost of parallel-agent velocity.

## Epistemic Impact
- **Regime(s) affected:** `Deterministic` (parsing, canonicalization, caching) — no model in the loop.
- **Evidence strength:** P2 §3.4 (full Zod contract blueprint), P1 §1.5 (format-risk analysis), P2 §3.2 (tech-stack table).
- **Residual uncertainty:** none material to this decision; the IR's `extensions.mcp` surface is a stub until Phase 4 and is deliberately not yet normative.
- **Claim discipline:** we claim *deterministic normalization and addressing*, never "the IR captures all semantic intent" — semantic extraction is a `Calibrated` concern deferred to ADR-002/003.

## Cost / Latency Impact
- **COGS effect:** `$0.00–0.02`/skill for L1 (pure CPU); parse/canonicalize `<1s`. Deterministic, no model creep permitted inside L1 (P1 §3.1).
- **Latency effect:** ingest `<1s`, scan `<5s` (P2 §3.3). No T2/T3 inference is introduced by this ADR.
- **Cache interaction:** `sha256(canonicalJson(ir))` is the **root** cache key; Arm A sharing keys on the *absence* of a skill, not the skill IR (ADR-002).
- **Budget owner:** infra spend owner is the founder; guardrail = "one skill end-to-end by Week 2" (P1 Death #5).

## Security / Compliance Impact
- **Trust boundary affected:** Yes — the IR is the object every attestation digests; its integrity is the trust root (ADR-004).
- **Data classes touched:** none directly (IR carries no PHI/PAN at rest beyond what a skill's files reference).
- **Frameworks implicated:** SOC 2 `CC8.1`/`CC9.2` (provenance completeness), OWASP `ASI04` (pinned digests) — foundation only.
- **Threat model delta:** narrows supply-chain risk by pinning content digests; introduces no new attack surface beyond a new parser (fuzzed in W1 acceptance tests).
- **Distribution/IP posture:** none — the IR is a derived analytical artifact, not a redistributed skill (ADR-004 governs distribution).

## Falsifiable Revisit Triggers

| Trigger | Measurement | Threshold | If tripped |
| :--- | :--- | :--- | :--- |
| `SKILL.md` is subsumed by a dominant harness-native format | format share of installed skills | >70% on one non-`SKILL.md` format | Add an ingest adapter; IR and all downstream stages unchanged — validates the bet |
| Canonicalization is non-deterministic | repeat-parse digest agreement | <100% across 1,000 parses | Freeze and fix `canonicalJson`; block all W2–W6 on it |
| Node/Bun ceiling blocks a hot path | measured L1/eval wall-clock | >2× budget on a stable workload | Open a Rust sidecar ADR for that one path only |
| Parallel agents still collide | merge-conflict rate per sprint | >0 across disjoint dirs | Re-draw ownership boundaries in a superseding ADR |

## Traceability
| Decision element | Source of truth |
| :--- | :--- |
| IR-not-format moat | P1 §1.5, §4.2; P2 §1.1, §3.4 |
| Zod-first content-addressed IR + `kind` enum | P2 §3.4 (`CapabilityIR` contract) |
| TS 5.7 / pnpm / Node 22 / Bun | P2 §3.2 |
| Zero-infra SQLite + OPA/Rego WASM + `SandboxProvider` | P2 §3.2, §3.1; P1 Death #5 |
| Disjoint W1–W6 ownership | P2 §3.1, §5.2 |
| Zero-Claude adapters/judges | P2 §3.6, §5.3; 00-EXECUTIVE-SUMMARY §1 |
