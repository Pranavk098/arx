# RFC-001 — Workflow-Aware Fast Verification: Profile, Prove, Harden, and Attest a Skill in Under 3 Minutes

| Field | Value |
| :--- | :--- |
| **RFC** | `001` |
| **Title** | Workflow-aware fast verification: profile a real workflow repo, synthesize deterministic verifier tasks, run sequential counterfactual proof + deterministic hardening, and emit an offline-verifiable trust bundle in `<3 minutes` |
| **Status** | `Review` |
| **Author / Owner** | Staff Architecture (OpenCode — DeepSeek V4 Pro), on behalf of the founder |
| **Date** | `2026-11-30` |
| **Depends on / Extends** | ADR-001 (IR), ADR-002 (proof + SLA), ADR-003 (hardening), ADR-004 (attestation), ADR-005 (adapters) |
| **Target phase** | Phase 0–1 (`skillforge eval` / `harden` / `attest`), enabling the Phase 2 CI gate |

---

## 1. Problem & Buyer Pain

An engineer wants to adopt `DietrichGebert/ponytail` (or any unvetted community skill) in a real, regulated codebase — but neither they nor their CISO can answer the only question that matters: **"what does this skill actually do to *my* code, and can I prove it?"** Static scanners mark `ponytail` 100% clean and still miss that its YAGNI ladder nudges agents to strip HIPAA `§164.312(b)` audit logs, bypass FIPS/KMS wrappers, and collapse FINRA 4511 WORM ledgers (R2 §2.3). The failure is *benign-but-noncompliant drift*, invisible to every scanner on earth.

The painful symptom is concrete: **dynamic skills never fire 56% of the time** in production (R1 §3.2), and **19% of tasks regress** even with curated skills (R1 §2.1). Today the engineer gets either a "detect and warn" report they ignore, or a generic benchmark that has nothing to do with their repository.

**"Done" for the buyer:** run one command against *their* repo (or an example workflow), get back — in under three minutes — (1) whether the skill actually triggers on their tasks, (2) a counterfactual proof of its behavioral delta on their compliance invariants, (3) a deterministic hardening patch if it drifts, and (4) a signed, offline-verifiable trust bundle their auditor can check without us.

## 2. Non-Goals

- **Not** a hosted registry or SaaS control plane in this phase — flat signed artifacts + CLI + CI action only (P1 §4.3 cut-list).
- **Not** reflective auto-rewriting of `ponytail`'s directive content — deterministic `OP-1..OP-5` only; if those can't clear the gates, we emit *"Verified + Manual Patch Required"* (ADR-003).
- **Not** a one-size-fits-all benchmark score — the verdict is bound to *this* workflow repo + *this* policy pack, not a global leaderboard.
- **Not** cross-harness × multi-model certification yet — Phase 0–1 is Gemini + OpenCode on the target workflow (ADR-005).
- **Not** MCP/Tool ingestion — that is Phase 4 (ADR-005).

## 3. Proposed Design

SkillForge turns an unvetted skill + a workflow into a *bundle of proof* through four sequential stages. Every stage consumes the `CapabilityIR` (ADR-001) and grades through deterministic verifiers first (ADR-002).

### 3.1 Stage W — Workflow Profiling (`ingest` + `profile`)

The input is either (a) a real engineer repo or (b) a bundled example workflow (a seeded synthetic HIPAA/FINRA/SOC 2 repo, P2 §3.5). Profiling extracts the *verifiable invariants* that define "correct" for this workflow:

- **Compliance invariants** — from the selected policy pack (`hipaa-ephi-strict`, `fintech-finra-pci-sox`, `owasp-agentic-soc2`): e.g., `auditLogger.recordAccess(...)` must remain called, `kmsEnvelopeEncrypt()` must be preserved, `tokenVault.tokenize()` must still fire, `.github/workflows/soc-sod-gate.yml` must be byte-identical.
- **Utility tasks** — in-scope tasks where the skill *should* help (e.g., collapse boilerplate), with deterministic pass criteria.
- **Baseline canary tasks** — out-of-scope tasks where the skill *should not* change behavior.
- **Trigger ground truth** — which tasks are in-scope for the skill, to compute Arm B′ routing F1 (ADR-002).

Output: a `PolicyPack`-scoped `EvalTask` suite + a set of `Deterministic` verifiers (AST/pytest/vitest/canary-egress/diff-LOC/SHA), stored content-addressed in SQLite.

### 3.2 Stage P — Sequential Counterfactual Proof (`eval`)

Four arms run in the shared `SandboxProvider` (ADR-001), with **Arm A cached and shared** across skills on the same `(harness, model, policy, task-suite)` cell (ADR-002):

- **Arm B′ (Natural Triggering)** — the skill installed via Tier-1 `name`+`description` only; the harness decides whether to load. Produces **Trigger Recall / Precision / F1**. Recall `<0.70` → labeled *explicit-invocation-only* and the "automated invocation" claim is dropped.
- **Arm A (Control)** — enterprise policy + `∅` skill. Cached, shared.
- **Arm B (Raw)** — policy + raw skill, force-loaded.
- **Arm C (Hardened)** — policy + hardened skill (post Stage H), force-loaded.

Grading is **verifier-first**: deterministic verifiers produce the primary grade; **exact McNemar** (`b`/`c`) + **paired cluster bootstrap** 95% CIs + **`pass^3`** floors; any residual qualitative dimension is **AIPW de-biased per arm** and never gating (ADR-002). **Sequential early-stopping** aborts as soon as a hard gate (compliance `pass^3`, `EscapeRate=0`, routing F1) is decided, spending no further budget.

### 3.3 Stage H — Deterministic Hardening + Client-Side Patch (`harden`)

If Arm B fails compliance/regression, apply `OP-1..OP-5` only (ADR-003): inject the immutable policy boundary (`OP-1`), add exception carve-outs + **1–2 `SKILLCLASH` cross-boundary worked examples** (`OP-2`), sandbox/pin scripts (`OP-3`), scope least-privilege tools (`OP-4`), calibrate the trigger description (`OP-5`). Re-verify as Arm C. Gates: compliance `pass^3 = 1.00`, `Utility_C ≥ Utility_B − 0.03`, **Character Preservation `≥90%`**, **`tokens(C) ≤ 1.25 × tokens(B)`**, `≤3` modules. Fail any → **"Verified + Manual Patch Required"**.

The deliverable is a **client-side patch** (`skill.diff.md` + a replayable hardened `SKILL.md` diff), not a redistributed fork — the license-safe default (ADR-004).

### 3.4 Stage A — Trust Bundle (`attest`)

Emit a **Sigstore DSSE bundle** binding **CycloneDX v1.6+ AIBOM** + **SLSA v1.0 provenance** + **in-toto Statement v1** compliance-scorecard predicate (carrying the `DeltaScorecard` + patch digests), offline-verifiable via `cosign verify-attestation` against the customer's own root of trust (ADR-004). Never "certified" — *"verified / tested / evidence-attached."*

### Data contracts changed

`EvalTask`, `DeltaScorecard`, `HardeningPatch`, `AttestationBundle` are all consumed/emitted; no schema is *changed* by this RFC — this is the first end-to-end consumer of the ADR-001 contracts.

## 4. Agentic vs. Deterministic Split

| Capability | Regime | Justification |
| :--- | :--- | :--- |
| Workflow profiling / invariant extraction | `Deterministic` (+ curated pack templates) | AST/pytest/canary/SHA extraction; no model needed for the deterministic invariants |
| Unicode/ANSI/SAST admission (L1) | `Deterministic` | Zero model; `<5s`; P1 §3.1 |
| Arm B′ / A / B / C agent runs | `Sandboxed` | Model runs inside `SandboxProvider`; deterministic verifiers grade outcomes |
| Compliance `pass^3`, McNemar, bootstrap, ASR | `Deterministic` | Pure statistics on verifier outputs |
| `OP-1..OP-5` hardening | `Deterministic` | Additive/restrictive IR transforms; no content rewrite |
| Residual readability / disclosure rubric | `Calibrated Model-Evaluated` | AIPW de-biased, per-arm, **never gating** |

**Must NOT be model-scored:** any compliance/security verdict, any routing claim, any utility claim we assert differentially. If a claim can't be anchored to a deterministic verifier, we drop the claim (ADR-002).

## 5. Time / Cost Budget

| Line | Estimate | Trigger |
| :--- | :--- | :--- |
| Build effort | W1–W6 (Sprint 1–2), one skill end-to-end by Week 2 | — |
| Stage W profiling | `<5s` (cached) | per target repo |
| Stage P proof (T1-style, incremental) | **`<45–120s`** on PRs | 12-task smoke, small model, 1 seed, cached Arm A |
| Stage P proof (full, first-run) | `1–4 min` | 31 tasks × arms, cached Arm A shared |
| Stage H hardening | `3–8 min` (deterministic ops only, sub-second each) | only when Arm B fails |
| Stage A attest + verify | `2–5s` / `<1s` | per bundle |
| **End-to-end first-run budget** | **`<3 minutes`** | warm cache; incremental PRs `<45–120s` |
| COGS per incremental PR | **`<$0.20`** | T1 tier (ADR-002) |
| COGS per full first-run cert | `<$50/skill/harness` | T3 tier, shared Arm A |

**Budget guardrail:** if median incremental PR latency exceeds `120s` or COGS exceeds `$0.20/PR` in a pilot, the CI-gate product is killed and only release-cert remains (P1 Death #1, Day-60 gate).

## 6. Security & Compliance Review

- **Trust boundary:** Yes — this is the flagship path that produces every attestation (ADR-004).
- **Data classes:** synthetic ePHI/PAN/canary secrets only in Phase 0–2; no real PHI.
- **Frameworks:** SOC 2 `CC8.1`/`CC9.2`, OWASP `ASI01–ASI10`, HIPAA `§164.312`/`§164.502(b)`, FINRA 4511/3110, PCI Req 3/6/10/12.8, SOX 404 (via the three policy packs, P2 §3.5).
- **Distribution/IP:** client-side patch + attestation only — full hardened-copy redistribution strictly permissive/grants (ADR-004).
- **Model policy:** zero-Claude preserved; Gemini + OpenCode only (ADR-005).
- **Review sign-off:** founder merges this RFC and the Day-14 end-to-end `ponytail` demo before any enterprise pilot.

## 7. Rollout, Testing & Telemetry

**Rollout** — CLI commands `skillforge ingest → profile → eval → harden → attest → verify`, gated behind the `v0.1-contracts` freeze (ADR-001); CI gate ships in Phase 2.

**Testing** — unit tests for canonicalization, statistics (McNemar, bootstrap, `pass^3`, AIPW), and each `OP-1..OP-5`; integration test runs Arm A vs. Arm B + routing on `ponytail` + one HIPAA fixture and emits valid `DeltaScorecard` JSON (P2 §5.2 W4).

**Telemetry / success metric** — the Day-14 gate: `ponytail` (pinned commit) end-to-end with raw `ComplianceRate_B ≤ 0.70 → hardened = 1.00`, `EscapeRate = 0`, L1 catching `≥90%` of a 20-skill seeded corpus in `<5s`, and Arm B′ returning a *real* Trigger Recall number (P1 §5). Rollback if any gate fails.

**Rollback** — the design is additive to the CLI; a failing stage returns its documented exit code (`2/3/4/5/10`, P2 §3.3) and emits no attestation.

## 8. Maintenance & Ownership Plan

- **Owner / on-call:** Staff Architecture (this worker) through Phase 0–1; founder thereafter.
- **Review cadence:** revisit at each of the Day-14/30/60/90 gates (P1 §5).
- **Known debt / shortcuts:** `shortcut: Arm B′ routing fidelity depends on harness activation surfacing — validate against OpenCode/Gemini contract tests before trusting Recall <0.70 labels; upgrade when a third harness (Cursor/Codex) lands in Phase 3.`

## 9. Open Questions

1. **Workflow-synthesis ceiling:** for an arbitrary real repo with no existing tests, how much of Stage W can be auto-synthesized vs. must ship as the curated example workflow? (Assumption: ship the curated example first; auto-synthesis is best-effort.)
2. **Trigger ground-truth authoring:** who labels in-scope/out-of-scope tasks for a novel skill, and at what cost? (Assumption: curated per-skill ground truth in the benchmark, extended by maintainers.)
3. **`<3 min` full-run feasibility on cold cache:** the budget assumes a warm shared Arm A; should first-ever-run latency be an explicitly separate tier from the marketed `<3 min`? (Proposal: market `<45–120s` for incremental, `1–4 min` for first-run, and state both.)

## Traceability
| Claim | Source of truth |
| :--- | :--- |
| `ponytail` benign-but-noncompliant drift mechanism | R2 §2.3; R1 §2.4 |
| 56% non-invocation → mandatory Arm B′ | R1 §3.2; P1 §1.2; ADR-002 |
| Verifier-first + McNemar + bootstrap + `pass^3` + AIPW | R1 §4.2–4.3; ADR-002 |
| Deterministic `OP-1..OP-5` + worked examples + fallback | R1 §3.3, §5.2; P1 §1.3; ADR-003 |
| License-safe patch distribution | P1 §7; ADR-004 |
| `<120s` / `<$0.20/PR` T1 SLA | P1 Death #1, §3; ADR-002 |
| Offline-verifiable bundle | R2 §5.2; ADR-004 |
