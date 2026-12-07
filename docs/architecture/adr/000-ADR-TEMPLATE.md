# ADR-000 — Architecture Decision Record Template

> **How to use this file.** Copy it as `NNN-<short-slug>.md` (zero-padded, 3 digits, kebab-case slug). Delete this callout and every `<!-- ... -->` instruction before merging. An ADR is **one reversible decision** — not a feature spec, not a status report. Keep it under ~800 words of body; the tables carry the weight. Every decision that is hard to reverse (data model, security boundary, dependency, cost/trust posture) deserves an ADR. Decisions already locked by ADR-001..005 do not need re-litigating; cite them.

---

## Metadata

| Field | Value |
| :--- | :--- |
| **ADR** | `NNN` |
| **Title** | <one-line, imperative, opinionated — "Adopt X because Y"> |
| **Status** | `Proposed` \| `Accepted` \| `Superseded by ADR-MMM` \| `Deprecated` |
| **Date** | `YYYY-MM-DD` |
| **Deciders** | <names / roles / agent+model> |
| **Last Amended** | `YYYY-MM-DD` |
| **Obsoletes / Extends** | <ADR refs or `—`> |

<!-- Status is a state machine, not a badge. "Accepted" means merged and binding. A decision only flips via a new ADR that names this one in "Obsoletes". -->

---

## Context

<!-- Why this decision is being made *now*, and what happens if we don't decide. Reference the evidence (research file §, measurement, incident). State the problem as a falsifiable tension, not a vibe. 3–8 sentences. -->

**What is the problem?**

**Why does it matter now?**

**What breaks if we defer it?**

---

## Decision Drivers

<!-- Ranked. Each driver must be something a reasonable person could disagree about; otherwise it's context, not a driver. -->

1. <!-- e.g., "Unit economics: every dollar of COGS must be attributable to a cacheable, change-triggered cell" -->
2.
3.

---

## Considered Options

<!-- List the real alternatives we actually weighed, including "do nothing / status quo". Every option that is a genuine contender gets a pros/cons row. Do not include strawmen. -->

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **Option A — <name>** | | |
| **Option B — <name>** | | |
| **Option C — Status quo / do nothing** | | |

---

## Decision

<!-- The chosen option, stated as a hard rule with concrete, verifiable terms. Use MUST/SHOULD/MAY exactly once each where they apply, and define the boundary in numbers wherever possible. No ambiguity a future Orca coding agent could misread. -->

**We will <option>. Concretely:**

- **MUST:** <!-- non-negotiable invariant -->
- **SHOULD:** <!-- strong default, deviation requires an ADR -->
- **MAY:** <!-- explicitly optional, so no one over-builds it -->

---

## Consequences

### Positive

<!-- What this decision buys us. Trace each to a Decision Driver. -->

- <!-- benefit → driver #N -->

### Negative

<!-- Honest costs. Every real decision has some. If you can't name one, the decision isn't decided. -->

- <!-- cost / accepted risk, and how we mitigate or monitor it -->

---

## Epistemic Impact

<!-- REQUIRED SECTION. How does this decision change what we can *claim to know*, and with what confidence? Classify the claim regime(s) it touches: `Deterministic` / `Sandboxed` / `Calibrated Model-Evaluated` (ADR-002). -->

- **Regime(s) affected:** <Deterministic / Sandboxed / Calibrated Model-Evaluated>
- **Evidence strength:** <what measurement, benchmark, or verified source backs this — name it, don't gesture at it>
- **Residual uncertainty:** <what we still cannot claim, and why>
- **Claim discipline:** <what language is *forbidden* in any customer-facing artifact because this decision does not support it (e.g., "guaranteed", "certified")>

---

## Cost / Latency Impact

<!-- REQUIRED SECTION. Quantify, even roughly. A decision with no cost number has not been decided. -->

- **COGS effect:** <$ per unit, and the trigger that changes it (calendar vs. version-change)>
- **Latency effect:** <wall-clock, and which tier/SLA it lands in (ADR-002 T1/T2/T3)>
- **Cache interaction:** <does this change the Arm A / content-addressed cache key (ADR-002)?>
- **Budget owner:** <who absorbs the cost and the guardrail that fires if it's exceeded>

---

## Security / Compliance Impact

<!-- REQUIRED SECTION. If the answer is "none", write "None — no trust boundary, data class, or control surface is affected." Do not leave blank. -->

- **Trust boundary affected:** <yes/no, and which one>
- **Data classes touched:** <PHI / PII / PAN / credentials / none>
- **Frameworks implicated:** <SOC 2 CC#, OWASP ASI#, HIPAA §, FINRA/PCI/SOX, none>
- **Threat model delta:** <does this widen or narrow the attack surface from ADR-004/005's baseline?>
- **Distribution/IP posture:** <does this affect the license-aware distribution model (ADR-004)?>

---

## Falsifiable Revisit Triggers

<!-- REQUIRED SECTION. A decision without a number that would invalidate it is a preference, not a decision. Each trigger names a measurement, a threshold, and the pre-agreed action. -->

| Trigger | Measurement | Threshold | If tripped |
| :--- | :--- | :--- | :--- |
| <!-- "The <X> assumption fails" --> | <!-- metric + where it's read --> | <!-- number + direction --> | <!-- open a superseding ADR / pivot action --> |

---

## Traceability

<!-- REQUIRED SECTION. Every claim links to evidence, not vibes. -->

| Decision element | Source of truth |
| :--- | :--- |
| <!-- driver #1 --> | <!-- `docs/research/R1...md` § / P1 § / P2 § / ADR-NNN --> |
| <!-- the MUST invariant --> | <!-- same --> |
| <!-- the revisit threshold --> | <!-- same --> |
