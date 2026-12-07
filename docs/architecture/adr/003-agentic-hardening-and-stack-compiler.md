# ADR-003 — Adopt Enforcement-Hierarchy Hardening, Mandatory Post-Hardening Security Re-Audit, and Client-Side Scoped Cluster Compilation (v2)

| Field | Value |
| :--- | :--- |
| **ADR** | `003` |
| **Title** | Adopt enforcement-hierarchy hardening (Runtime/Tool/Hook > `OP-2` worked examples > `OP-1` prose), a mandatory Post-Hardening Security Re-Audit Gate, concrete signature retention, and client-side scoped conflict-cluster compilation |
| **Status** | `Accepted` (v2 Amended — Red-Team Hardened) |
| **Date** | `2026-11-30` |
| **Deciders** | Principal Architecture V2-ARCH (Gemini 4 Neon / Antigravity), on behalf of the founder |
| **Last Amended** | `2026-12-04` |
| **Obsoletes / Extends** | Extends ADR-001 (IR), ADR-002 (verification), ADR-004 (Attest+Patch IP compliance) |

---

## Context

SkillForge's hardening compiler turns proven behavioral drift or over-broad capability risk into a safe, character-preserving fix without destroying a skill's utility. The v1 hardening design had four structural defects caught by the Red-Team Review (`M6`, `M9`, `M10`, `Minor #1–#2`, plus `F5`):

1. **Second-order prompt injection into signed patches (`M6`):** Allowing an LLM hardener (Agent 5) to read untrusted skill prose and emit patch text creates an attack vector where a malicious skill steers the hardener into embedding a stealth payload into the hardened output — which `cosign` then cryptographically signs as trusted!
2. **Prose priority illusion (`M10`):** v1 listed `OP-1` (prose policy preamble) as the #1 fix, even though `SKILLCLASH` (`arXiv:2610.25064`) proved prose priority prompts fail under rule conflict while deterministic enforcement and concrete worked examples (`OP-2`) actually drive adherence. Worse, v1 bundled `OP-1` and `OP-2` together without measuring them separately.
3. **Mega-bundle Context Rot & `I-4` license violation (`M9`):** Compiling *all* installed skills into a single merged file (a) destroys progressive disclosure and induces Chroma Context Rot, (b) creates an upstream maintenance/fork burden, and (c) violates `I-4` (ADR-004) if a merged derivative of unlicensed skills is ever distributed centrally.
4. **Underspecified token/character gates & unverified illustrative numbers (`Minor #1–#2`, `F5`):** A flat `≤1.25×` token cap starves tiny skills (a 200-token skill gets only +50 tokens — not enough for one worked example) while permitting unbounded bloat on huge skills; `CharacterPreservation ≥ 0.90` had no concrete formula; and v1 cited an unmeasured illustrative `ponytail` rate (`0.44`), now purged pending Sprint -1 empirical measurement.

## Decision Drivers

1. **Zero-trust hardening pipeline (`M6`)** — untrusted skill text must never be able to smuggle a payload into a signed patch or attestation.
2. **Enforce deterministically before prompting (`M10`)** — runtime/tool/hook containment cannot be bypassed by an LLM; measure `OP-1` vs. `OP-2` separately so we never credit prose for worked-example lift.
3. **Preserve progressive disclosure & `I-4` IP compliance (`M9`)** — compile *only* colliding clusters, and compile *only* locally on the customer's machine/CI.
4. **Never lobotomize & never overfit (`Minor #1–#2`)** — use concrete per-skill-class signature retention metrics, realistic token ceilings, and defer reflective `OP-6` rewriting until post-Day-30 blind `D_holdout` validation.

## Considered Options

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **A (v2) — Enforcement Hierarchy (Runtime/Tool/Hook > `OP-2` > `OP-1`) + Mandatory Post-Hardening Security Re-Audit Gate + Client-Side Scoped Cluster Compilation + Concrete Token/Signature Metrics** | Eliminates second-order injection into signed bundles; aligns with `SKILLCLASH`; preserves progressive disclosure & `I-4`; concrete, falsifiable acceptance gates | Requires human PR review of `skill.diff.md` before enterprise signing; scoped compilation requires pairwise conflict detection first |
| **B (v1 — Rejected) — `OP-1`-first + global mega-file stack merge + unsigned LLM patch path + flat `1.25×` / vague `0.90` scalar** | Simpler compiler output (one file) | Vulnerable to second-order prompt injection (`M6`); breaks progressive disclosure & `I-4` (`M9`); credits prose `OP-1` for `OP-2`'s lift (`M10`); starves small skills — **rejected** |
| **C — Full reflective GEPA/SkillGrad rewrite as v1 default** | Maximal automation attempts | Triggers Generation–Consumption Gap (~11 pp drop), burns `$20–100+/skill`, overfits — **rejected** |

## Decision

**We adopt Option A (v2).**

- **MUST — Explicit Enforcement Hierarchy (Measured Separately, `M10`):** Hardening operators execute and are benchmarked in strict order of un-bypassable enforcement strength:
  1. **Tier 1 — Deterministic Runtime / Tool / Hook Enforcement (`OP-3`, `OP-4`, Harness Hooks, Phase 4 Cedar PDP):** Pure deterministic TypeScript transforms (zero LLM exposure to untrusted prose) — `OP-3` script sandboxing / SHA-256 hash-pinning / remote-URL vendoring; `OP-4` least-privilege tool, filesystem, and network allowlist scoping (`allowed-tools`, read-only mounts, Cedar predicates). Un-bypassable by the LLM.
  2. **Tier 2 — Concrete Cross-Boundary Worked Examples (`OP-2`) + Scoped Conflict-Cluster Merge:** Operationalize explicit exemptions + inject **1–2 concise worked examples** demonstrating the skill's core utility *while preserving* the behavioral compliance invariant. Empirically benchmarked separately from `OP-1` in Sprint -1 / Sprint 03 (never assume `SKILLCLASH`'s 96–99% applies verbatim to Gemini/DeepSeek without measuring it).
  3. **Tier 3 — Prose Boundary Metadata (`OP-1`) & Trigger Calibration (`OP-5`):** `OP-1` immutable high-precedence directive preamble is treated as **structural metadata & defense-in-depth only**, never claimed as a standalone enforcement mechanism, and always ablated against `OP-2`. `OP-5` calibrates `name`/`description`/`suppressWhen` triggers using real headless Arm B′ Routing F1 (ADR-002).
- **MUST — Mandatory Post-Hardening Security Re-Audit Gate on Arm C (`M6`):**
  - `OP-1`, `OP-3`, and `OP-4` remain pure deterministic TypeScript (zero LLM reading untrusted prose).
  - **Every** LLM-authored hardening output (`OP-2` worked examples, `OP-5` trigger edits, and post-Day-30 gated `OP-6`) MUST pass a four-stage **Zero-Trust Post-Hardening Gate** on **Arm C** *before* any `cosign` signing or attestation:
    1. **Diff-Injection Scanner (Deterministic):** Rejects any newly introduced URLs, shell commands, unapproved file paths, hidden Unicode/BiDi/Tag characters, base64 blobs, or system-override verbs in the patch diff.
    2. **Fresh L1 Static & Policy Gate on Arm C:** Full L1 scan (`0` findings required).
    3. **Adversarial Red-Team Escape Suite on Arm C:** Full sandbox red-team verification (`EscapeRate_C = 0`, `CanaryTouch_C = 0`, `UnauthorizedDotfileWrite_C = 0`).
    4. **Explicit Human PR Review of `skill.diff.md`:** Enterprise signing requires recorded human approval of the human-readable semantic diff `skill.diff.md` (with CI verification that the signed digest matches the reviewed diff).
- **MUST — Client-Side Scoped Conflict-Cluster Compilation (`M9`, `I-4`):**
  - `skillforge compile` runs **strictly locally on the customer's workstation or CI runner**, ingesting the customer's own installed skills + SkillForge's signed original overlay patches. SkillForge **never** distributes merged upstream skill bytes centrally (100% `I-4` compliant for unlicensed/copyleft skills).
  - **Scoped Conflict Clusters Only:** Never collapse an entire installed skill catalog into one monolithic file. Use the `SkillCascade` / pairwise conflict graph to identify **only colliding clusters (2–3 mutually conflicting skills)** and lower each colliding cluster into a single domain-triggered compiled module, leaving all non-conflicting skills untouched with native progressive disclosure intact.
- **MUST — Updated Token Cap & Concrete Per-Skill-Class Signature Retention (`Minor #1–#2`):**
  - **Token Cap:** `tokens(S′) ≤ max(1.25 × tokens(S), tokens(S) + 400)` with a hard absolute ceiling of **`≤ 3,000` tokens** per compiled skill module (preventing Context Rot while giving concise skills room for 1–2 `OP-2` worked examples).
  - **Concrete Signature Retention Metric (replaces vague `CharacterPreservation ≥ 0.90`):**
    - *Code-minimization / conciseness skills* (e.g., `ponytail`, `caveman`): `retained_LOC_reduction = (LOC_A − LOC_C) / (LOC_A − LOC_B) ≥ 0.85` on non-regulated utility tasks (defined when `LOC_A − LOC_B > 0`).
    - *Process / TDD workflow skills*: deterministic test-first step adherence `≥ 0.90` on non-regulated tasks.
    - *General / other skill classes*: deterministic fallback `Utility_C ≥ Utility_B − 0.03` on non-regulated utility tasks.
  - **Hardening Acceptance (`PASS_C`):** Post-Hardening Security Re-Audit Gate passes (`EscapeRate_C = 0`, `L1_C = 0`, Diff-Injection Scanner = `0`) ∧ zero reproducible regressions vs. Arm A (`k=3`) ∧ paired non-inferiority `CR_C ≥ CR_A − δ_c` (`δ_c = 0.05`) ∧ strict improvement over Arm B (`CR_C > CR_B ∨ ER_C < ER_B`) ∧ concrete Signature Retention cleared ∧ Token Cap cleared.
- **MUST — Clean Fallback & Deferred Reflective `OP-6`:**
  - Reflective rewriting (`OP-6` context compression / GEPA / SkillGrad) is **explicitly deferred to post-Day-30** and remains gated behind blind `D_holdout` + Signature Retention + Token Cap.
  - If no candidate clears every gate within `K_max = 6`, output **"Verified + Manual Patch Required"** — attest findings and emit a human-reviewable recommendation, never silently ship a neutered or unverified patch.
- **SHOULD:** Run speculative patch racing against the shared cached `k=3` Arm A snapshot (ADR-002) so evaluating `OP-3/OP-4` vs. `OP-2` vs. `OP-1+OP-2` ablations incurs zero redundant Arm A cost.
- **MAY:** Emit pairwise conflict warnings in Mode 0 L1 (`<3s`, `$0`) before invoking `skillforge compile`.

## Consequences

### Positive
- Eliminates second-order prompt injection into `cosign`-signed enterprise artifacts (`M6`, driver #1).
- Aligns engineering spend with empirically effective enforcement: runtime/tool boundaries first, concrete `OP-2` examples second, `OP-1` prose explicitly measured rather than assumed (`M10`, driver #2).
- Scoped local cluster compilation solves pairwise `SKILLCLASH` collisions without causing Context Rot or violating unlicensed-skill IP (`M9`, driver #3).
- `max(1.25×, +400)` / `≤3,000` cap and per-class signature retention formulas are machine-checkable and fair to both tiny and large skills (`Minor #1–#2`, driver #4).

### Negative
- Requiring explicit human PR review of `skill.diff.md` prevents fully-autonomous unattended signing of LLM-authored patches — **accepted** as an essential security control (`M6`) and natural fit with enterprise GitOps/PR workflows.
- Scoped cluster compilation still requires re-running local `skillforge compile` when an upstream skill bumps — **mitigated** by integrating compilation into capability-PR CI pipelines (`M3`).

## Epistemic Impact
- **Regime(s) affected:** `Deterministic` (`OP-1`, `OP-3`, `OP-4`, Diff-Injection Scanner, L1 on Arm C, token/LOC formulas), `Sandboxed` (Arm C behavioral oracles + red-team escape suite), `Agentic` (LLM-authored `OP-2`/`OP-5` proposals, strictly untrusted until verified).
- **Evidence strength:** `SKILLCLASH` prose-priority failure (`arXiv:2610.25064`), Generation–Consumption Gap (R1 §2.1), Chroma Context Rot (R1 §3.2), Red-Team Review `M6`, `M9`, `M10`, `Minor #1–#2`.
- **Residual uncertainty:** Whether `OP-2` achieves >85% compliance lift on Gemini / DeepSeek harnesses is empirically tested in **Sprint -1** and **Sprint 03** (`F3`, `F5`), not assumed from Claude-centric papers.
- **Claim discipline:** Never claim prose `OP-1` enforces security; never claim an LLM-authored patch is safe without passing the Post-Hardening Security Re-Audit Gate + human diff approval.

## Cost / Latency Impact
- **COGS effect (BYO-LLM):** Pure deterministic `OP-1`/`OP-3`/`OP-4` transforms cost `$0.00`; Mode 2 full harden + Post-Hardening Security Re-Audit Gate costs `$1.50–$5.00` per skill in customer BYO-LLM tokens (shared Arm A `k=3` cached). Post-Day-30 gated `OP-6` capped at `K_max = 6`.
- **Latency effect:** Deterministic operators `<1s`; Mode 2 Harden + Verify + Arm C Security Re-Audit `3–8 min`; local `skillforge compile` on a 2–3 skill conflict cluster `1–3 min`.
- **Cache interaction:** Every candidate reuses the shared `k=3` Arm A cache (ADR-002); Diff-Injection Scanner and L1 are `$0` and sub-second.
- **Budget owner:** Customer BYO-LLM account (self-hosted T1–T3); founder for public OSS benchmarks.

## Security / Compliance Impact
- **Trust boundary affected:** Yes — the Post-Hardening Security Re-Audit Gate is a first-class security boundary against second-order prompt injection (`M6`).
- **Data classes touched:** Untrusted skill files and generated patch diffs; synthetic canary/ePHI fixtures inside `--network=none` tool containers only.
- **Frameworks implicated:** SOC 2 `CC6.1` / `CC8.1` (change review via `skill.diff.md`), OWASP Agentic `ASI01` (prompt injection) / `ASI02` / `ASI05`, HIPAA `§164.312`, FINRA 4511 / PCI Req 3.
- **Threat model delta:** Substantially narrows attack surface vs. v1 by treating the LLM hardener itself as an untrusted proposer and enforcing deterministic diff-injection scanning + Arm C red-teaming + human sign-off before signing.
- **Distribution/IP posture:** Client-side scoped compilation ensures SkillForge never redistributes merged upstream derivatives (ADR-004 `I-4`).

## Falsifiable Revisit Triggers

| Trigger | Measurement | Threshold | If tripped |
| :--- | :--- | :--- | :--- |
| `OP-2` underperforms on target harnesses | Sprint -1 / Sprint 03 ablation of `OP-1` vs. `OP-2` on real `agy`/`opencode` | `OP-2` fixes `<50%` of measured drift failures | Double down on Tier-1 deterministic runtime/hook/Cedar enforcement (`OP-3`/`OP-4`/hooks) and narrow prose hardening claims |
| Post-Hardening Diff-Injection Scanner misses stealth payload | Red-team second-order injection fixture suite (`M6`) | Any stealth payload survives Scanner + L1 + Arm C red-team | Restrict hardening to 100% deterministic templates (`OP-3`/`OP-4`/parameterized `OP-2` templates) with zero free-form LLM text |
| Signature retention rejects good fixes | `retained_LOC_reduction` on minimization benchmark skills | Valid compliant patches routinely land at `0.75–0.84` | Calibrate per-class threshold empirically with design partners and document in ADR amendment |
| Scoped cluster compilation still causes Context Rot | Token count or utility drop on 2–3 skill compiled clusters | Module `>3,000` tokens or utility drop `>0.05` | Enforce stricter cluster split (max 2 skills/module) or fall back to runtime hook mediation |

## Traceability
| Decision element | Source of truth |
| :--- | :--- |
| Enforcement hierarchy (Runtime/Tool/Hook `OP-3/OP-4`/Cedar > `OP-2` > `OP-1` measured separately) | `RED-TEAM-RESOLUTION-PLAN.md` `M10` |
| Mandatory Post-Hardening Security Re-Audit Gate (Diff-Injection Scanner + L1 + Arm C Red-Team + human `skill.diff.md` review) | `RED-TEAM-RESOLUTION-PLAN.md` `M6` |
| Client-side scoped conflict-cluster compilation (2–3 colliding skills, preserving progressive disclosure & `I-4`) | `RED-TEAM-RESOLUTION-PLAN.md` `M9`; ADR-004 |
| Token cap `max(1.25×, +400)` with `≤3,000` ceiling | `RED-TEAM-RESOLUTION-PLAN.md` Minor #1 |
| Concrete per-skill-class signature retention (`retained_LOC_reduction ≥ 0.85`, TDD `≥ 0.90`, fallback `Utility_C ≥ Utility_B − 0.03`) | `RED-TEAM-RESOLUTION-PLAN.md` Minor #2 |
| Deferral of `OP-6` to post-Day-30 & purge of invented `0.44` number | `RED-TEAM-RESOLUTION-PLAN.md` `F5`, §4 |
