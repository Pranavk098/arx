# RFC-000 — Startup RFC / Feature Proposal Template

> **How to use this file.** Copy as `RFC-NNN-<short-slug>.md`. Delete this callout and every `<!-- ... -->` instruction before merging. An RFC proposes **new engineering work** that is bigger than a single ADR and smaller than a company. If the change is a reversible decision, write an ADR (ADR-000 template). If it needs a *proposal with a budget, a rollout, and an owner*, use this. Reference ADRs instead of re-deciding locked architecture (ADR-001..005).

---

## Metadata

| Field | Value |
| :--- | :--- |
| **RFC** | `NNN` |
| **Title** | <one-line imperative summary> |
| **Status** | `Draft` \| `Review` \| `Approved` \| `Implemented` \| `Rejected` |
| **Author / Owner** | <name / role / agent+model> |
| **Date** | `YYYY-MM-DD` |
| **Depends on / Extends** | <ADR-NNN, RFC-MMM, or `—`> |
| **Target phase** | <Phase 0–4, per P2 roadmap> |

---

## 1. Problem & Buyer Pain

<!-- One paragraph: what breaks for the *buyer* (engineer, CISO, auditor) today, quantified. Name the evidence (research §, benchmark, customer quote). State what a solved state looks like. -->

**Who is in pain, and why does it hurt right now?**

**What is the measurable symptom?** <!-- e.g., "dynamic skills never fire 56% of the time" -->

**What does "done" look like for the buyer?** <!-- concrete, verifiable -->

---

## 2. Non-Goals

<!-- What we explicitly will NOT do, so scope stays honest. Each line names a tempting thing we're refusing, and why. -->

- **Not** <!-- e.g., "a hosted registry in this phase" --> — <!-- reason -->
- **Not** <!-- e.g., "reflective auto-rewriting of directive content" --> — <!-- reason -->

---

## 3. Proposed Design

<!-- The architecture, in terms a reviewer can falsify. Use the IR/verifier/hardener/attestation vocabulary from ADR-001..005. Diagram if it helps. State the key data contracts touched. -->

**Overview** — <!-- 3–6 sentences -->

**Components** — <!-- bullets, each mapping to an existing seam -->

**Data contracts changed** — <!-- CapabilityIR / PolicyPack / EvalTask / DeltaScorecard / HardeningPatch / AttestationBundle, or "none" -->

---

## 4. Agentic vs. Deterministic Split

<!-- REQUIRED. Every claim must be classed per ADR-002. The product's credibility depends on keeping models out of the deterministic path. -->

| Capability | Regime | Justification |
| :--- | :--- | :--- |
| <!-- e.g., "Unicode/SAST admission" --> | `Deterministic` | <!-- zero model; <5s; P1 §3.1 --> |
| <!-- e.g., "counterfactual Arm B′" --> | `Sandboxed` | <!-- model runs, deterministic verifiers grade --> |
| <!-- e.g., "readability rubric" --> | `Calibrated Model-Evaluated` | <!-- AIPW de-biased, never gating --> |

**Anything that must NOT be model-scored here:** <!-- list, with the fallback -->

---

## 5. Time / Cost Budget

<!-- Real numbers, not aspirations. Tie to the T1/T2/T3 tiers (ADR-002) and the P1 §3 unit-economics assumptions. -->

| Line | Estimate | Trigger |
| :--- | :--- | :--- |
| Build effort | <weeks, workstream> | — |
| COGS per unit | <$/skill, $/PR, $/month> | <calendar vs. version-change> |
| Latency | <seconds/minutes> | <which tier> |
| Cache interaction | <Arm A / content-addressed reuse> | <invalidation> |

**Budget guardrail** — <!-- the number that, if exceeded, halts the work and triggers a re-scope -->

---

## 6. Security & Compliance Review

<!-- REQUIRED. Trace to ADR-004/005 and the policy packs. If "none", say so explicitly. -->

- **Trust boundary:** <touched or not, and how>
- **Data classes:** <PHI / PII / PAN / credentials / none>
- **Frameworks:** <SOC 2 CC#, OWASP ASI#, HIPAA §, FINRA/PCI/SOX, none>
- **Distribution/IP:** <does this touch the license-aware model (ADR-004)?>
- **Model policy:** <zero-Claude preserved? (ADR-005)>
- **Review sign-off:** <who approves before merge>

---

## 7. Rollout, Testing & Telemetry

<!-- How we ship it safely and prove it worked. -->

**Rollout** — <feature-flag / CLI command / phase gate>

**Testing** — <unit + integration + the one end-to-end demo that must pass>

**Telemetry / success metric** — <what we measure, where it's read, and the threshold that proves success vs. forces a rollback>

**Rollback** — <how we revert if the metric fails>

---

## 8. Maintenance & Ownership Plan

<!-- Every feature needs an owner after the author moves on. -->

- **Owner / on-call:** <name or role>
- **Review cadence:** <when this gets revisited>
- **Known debt / shortcuts:** <`shortcut:` comments, with upgrade triggers>

---

## 9. Open Questions

<!-- Unresolved items that must be answered before Approval. Number them so reviewers can answer inline. -->

1. <!-- question -->
2.

---

## Traceability

| Claim | Source of truth |
| :--- | :--- |
| <!-- key claim --> | <!-- ADR-NNN / research § --> |
