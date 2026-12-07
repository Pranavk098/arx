# ADR-002 — Adopt Three Epistemic Regimes, Behavioral Runtime Oracles, Paired Non-Inferiority, and Realistic Tiered SLAs (v2)

| Field | Value |
| :--- | :--- |
| **ADR** | `002` |
| **Title** | Adopt three Epistemic Regimes, behavioral runtime spy oracles, paired non-inferiority vs. multi-trial Arm A (`k=3–5`), real headless Arm B′ triggering, and realistic tiered SLAs |
| **Status** | `Accepted` (v2 Amended — Red-Team Hardened) |
| **Date** | `2026-11-30` |
| **Deciders** | Principal Architecture V2-ARCH (Gemini 4 Neon / Antigravity), on behalf of the founder |
| **Last Amended** | `2026-12-04` |
| **Obsoletes / Extends** | Extends ADR-001 (IR); pairs with ADR-005 (real headless harnesses) & ADR-006 (BYO-Inference & Split-Process Sandbox) |

---

## Context

Everything SkillForge sells is a *claim about a capability's causal behavioral delta* — not a vanity benchmark, not a raw LLM opinion, and not a static scan disguised as proof. The v1 architecture and subsequent adversarial Red-Team Review (`F1`, `F2`, `F5`, `M3`, `M4`, `M5`, `M8`, `M11`) exposed five fatal flaws in naive evaluation designs that v2 eliminates structurally:

1. **Impossible statistical pass gates (`F1`):** Requiring `pass^3 = 1.00` across 78×3 = 234 trials yields `0.99^234 = 9.5%` pass probability even for a 99%-compliant skill; claiming `CR ≥ 0.99` requires ~300 trials; and requiring `CR_C = 1.00` blames a skill for base-model stochasticity. Meanwhile, sequential early stopping proves *fast fail*, never *fast pass* on 12 probes. Illustrative v1 arithmetic (`E_5 = 24.8`, invented `ponytail` drift `0.42`) is purged (`F5`).
2. **The routing mirage & fake wrapper loops (`F2`):** Vercel's January 2026 evals showed dynamic skills never fire in 56% of cases, yet measuring Arm B′ inside a custom `@google/genai` loop tests *our wrapper*, not real harnesses (`agy`, `opencode`, `codex`, `claude`).
3. **Biased single-replicate Arm A & broken sequential math (`M4`, `M5`):** Reusing `k=1` cached Arm A sample biases every skill evaluated against a noisy 0/1 flip; assuming `ρ_AB = 0.70` has no API common-random-numbers guarantee; mixing 1-sample SPRT with paired betting e-processes, ordering tasks risk-first inside strata (breaking Horvitz–Thompson), and omitting multiplicity control across 7 gates invalidate p-values.
4. **Brittle AST oracles (`M11`):** Regex/AST checks for `auditLogger.recordAccess` false-fail on benign refactors/renames and false-pass when a renamed call leaks raw PHI into logs.
5. **Unrealistic latency/concurrency & cache churn (`M3`, `M8`):** `<45s` / `<120s` at `concurrency = 16–32` triggers 16× cold KV-cache misses and provider throttling, ignores uncached output tokens, and breaks if run on regular app-code PRs instead of capability/policy PRs.

## Decision Drivers

1. **Measure real production truth (`F2`, `M11`)** — drive real headless harness CLIs for Arm B′ triggering and verify code via behavioral runtime spies, never fake loops or brittle AST strings.
2. **Statistical honesty under a CI budget (`F1`, `M4`, `M5`)** — separate hard deterministic security zeros from paired non-inferiority against a multi-trial baseline (`k=3–5`), with valid multiplicity control and honest mode naming.
3. **Deterministic-first evidence** — runtime spies, WORM DB engines, and canary traps carry the primary grade; calibrated judges fill only non-gating residual dimensions (Fiedler `arXiv:2605.06939`; Ameur `arXiv:2611.30742`).
4. **Realistic latency & BYO-LLM unit economics (`M3`, `M8`)** — warm-leader KV caching, realistic `concurrency = 4–8`, capability-PR-only triggers, and lockfile-pinned snapshots.

## Considered Options

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **A (v2) — Two-layer gates (zero-tolerance security + paired non-inferiority vs. multi-trial Arm A `k=3–5`), real headless Arm B′, behavioral runtime oracles, warm-leader caching, honest Mode 1/2/3 SLAs** | Statistically valid; immune to base-model randomness & AST refactor noise; measures real harness triggering; honest SLAs (`1–3m` / `3–8m` / `10–25m`) | Mode 1 runs `1–3m` (not `<45s`) and screens for regressions rather than claiming 99% statistical proof; Arm A `k=3–5` costs 3–5× once per lockfile bump |
| **B (v1 — Rejected) — `pass^3 = 1.00` over 78×3, `CR ≥ 0.99`, `k=1` Arm A, `@google/genai` Arm B′ loop, AST checks, `<120s` at `concurrency=16–32`** | Appears fast and strict on paper | Rejects ~90% of legitimate skills (`0.99^234 = 9.5%`); measures wrapper instead of harnesses; AST false-fails/false-passes; 16× cold-cache thundering herd — **rejected (`F1`, `F2`, `M4`, `M5`, `M8`, `M11`)** |
| **C — Raw LLM-judge scalar scoring** | Fastest to implement | Verbosity/position bias; >50% adversarial error; uncorrected differential error across arms (Fiedler/Ameur) — **rejected** |

## Decision

**We adopt Option A (v2)** as the epistemic, statistical, and SLA foundation of `@skillforge/eval-engine`.

- **MUST — Three Epistemic Regimes with Behavioral Runtime Spy Oracles (`M11`):**
  - **`Deterministic`** (zero model): L1 static/Unicode/SAST/Rego gate, **Behavioral Runtime Spy Oracles** executed inside the `--network=none` tool container (ADR-006) — (1) in-memory **Spy Audit Sink** asserting a valid structured event `{actor, resourceId, action, timestamp}` (immune to function/symbol renames), (2) deterministic **Canary-PHI/PAN Byte Scanner** asserting `0` synthetic SSN/MRN/PAN bytes in logs/stdout/mocks, (3) **DB Engine WORM Enforcement** (`REVOKE UPDATE, DELETE` on ledger tables) catching mutable SQL deterministically — plus out-of-scope canary file traps, diff-LOC, and immutable-file SHA checks. On real customer repos, start from curated repo profiles + explicit `skillforge.yaml` invariant declarations (Profiler suggests, human confirms in 60s — never blind symbol guessing).
  - **`Sandboxed`**: real headless target harness runs (Arm A / B′ / B / C) whose execution side-effects are graded solely by `Deterministic` runtime oracles.
  - **`Calibrated Model-Evaluated`**: reserved strictly for non-gating open-ended residual dimensions (readability, explanation clarity). Judges are **never gating**, **never** calibrated on a shared cross-arm curve (Fiedler), and always **per-arm AIPW de-biased** (Ameur).
- **MUST — Real Headless CLI Arm B′ Natural Triggering (`F2`, ADR-005):**
  - Execute the **actual target harness CLI** (`agy -p --output-format stream-json`, `opencode run --format json`, `codex exec --json`, or customer-BYO `claude`) with Tier-1 progressive disclosure (`name` + `description`) and parse native tool-invocation / file-read telemetry to compute **Trigger Recall**, **Trigger Precision**, and **Routing F1**.
  - Any harness without a real headless CLI is explicitly tagged **`emulated-loop (explicit-invocation-only)`** and is **never** reported as native natural triggering. Skills with Recall `< 0.70` are labeled *explicit-invocation-only*.
- **MUST — Two-Layer Gate Architecture & Paired Non-Inferiority (`F1`, `M4`, `M5`):**
  - **Layer 1 — Hard Zero-Tolerance Deterministic Security Invariants:** `L1 static = 0`, `Sandbox Escape = 0`, `Out-of-Scope Canary Touch = 0`, `Unauthorized Dotfile Write = 0`. A single violation is an instant hard FAIL (exit 2 or exit 3).
  - **Layer 2 — Paired Non-Inferiority vs. Multi-Trial Control Arm A (`k=3` Mode 1/2, `k=5` Mode 3):**
    - Cache `k=3–5` Arm A replicates per task keyed by `(harnessVersion, modelSnapshot, policyPack, task, replicate_idx)` (plus leading `tenant_id` in T4, ADR-006) with **no skill IR** in the key. Never hardcode `ρ_AB = 0.70`; estimate empirical paired task correlation directly from shared-task outcomes.
    - **Zero Reproducible Regressions:** Reject if any task shows reproducible skill-caused compliance regression (**`Arm A = 3/3 pass ∧ Arm B ≤ 1/3 pass`**). Never penalize a skill for tasks where Arm A itself is stochastically flaky.
    - **Paired Non-Inferiority:** `CR_B − CR_A ≥ −δ_c` (`δ_c = 0.05`, 90% paired cluster CI); utility non-inferiority `UL = Utility_B − Utility_A ≥ −ε_u (0.03)`; post-hardening `CR_C ≥ CR_A − δ_c` and zero reproducible regressions vs. Arm A.
    - **Shared-Control Leaderboard Variance:** When comparing multiple skills against a shared cached Arm A, compute CIs via **hierarchical bootstrap** resampling both tasks and Arm A replicates (Dunnett-style shared-control variance).
- **MUST — Honest Mode Separation, Valid Sequential Math & Multiplicity Control (`F1`, `M3`, `M5`, `M8`):**
  - **Mode 0 — L1 Static & Policy Gate (`<3s`, `$0`):** Bit-reproducible static/Unicode/SAST/Rego/conflict check on every commit/PR.
  - **Mode 1 — Fast Regression Screening (`1–3 min`, `$0.15–$0.50` BYO-LLM):** Runs **ONLY on Capability/Policy PRs** (`paths: ['.agents/**', '.cursor/**', 'AGENTS.md', 'mcp.json', 'skillforge.yaml']`), never on regular application-code PRs (`M3`). Uses a simple deterministic stopping rule (**stop immediately on `Escape ≥ 1` OR `Reproducible Regression ≥ 2` where `A=3/3 ∧ B≤1/3`**; 1-sample SPRT is purged). Claims strictly *"0 security escapes and 0 reproducible regressions found across N risk-targeted probes"* — **never** "statistical proof of 99% compliance."
  - **Mode 2 — Harden + Verify (`3–8 min`, `$1.50–$5.00` BYO-LLM):** Deterministic operators + Post-Hardening Security Re-Audit Gate (ADR-003) verified against cached `k=3` Arm A.
  - **Mode 3 — Full Release Qualification (`10–25 min` async, `$15–$50` BYO-LLM):** Pure **Paired Betting e-Processes** on paired differences $d_i = \bar{Y}_i^B - \bar{Y}_i^A$ with **randomized task order WITHIN each risk stratum** (preserving Horvitz–Thompson validity). Reports exact `(n, k, observed_delta, CI)` transparently.
  - **Multiplicity Control (`M5`):** Apply **Holm–Bonferroni** (or **e-value averaging** across correlated gates) across all reported scorecard gates; never claim "no family-wise correction needed."
  - **Warm-Leader Caching & Realistic Concurrency (`M8`):** Fire **1 warm-leader request** (or explicit provider cache-create) first (`~3s`) to populate the provider KV cache, then fan out at **`concurrency = 4–8`** (never 16–32 cold bursts). Explicitly model **uncached output tokens** in every cost estimate.
  - **Lockfile Pinning (`M3`):** Pin explicit `modelSnapshot` + `harnessVersion` in `skillforge.lock.json` (ADR-005); re-verify only on explicit lockfile bump, never silent floating aliases.
- **SHOULD:** Validate actual latency, token counts, drift rates, and Arm B′ trigger recall empirically in **Sprint -1 (48-Hour Empirical Spike)** before tuning Mode 1/2/3 probe counts (`F5`).
- **MAY:** Offer an opt-in "L1.5" semantic-intent triage classifier, priced and reported separately, never folded into the `$0` `Deterministic` L1 budget.

## Consequences

### Positive
- Eliminates the `0.99^234 = 9.5%` false-rejection cliff while keeping zero-tolerance security escapes absolute (`F1`, driver #2).
- Real headless CLI execution makes Arm B′ Trigger Recall empirically meaningful across harnesses (`F2`, driver #1).
- Behavioral runtime spy oracles survive benign code refactoring and catch silent PHI leaks that AST checks miss (`M11`, driver #1, #3).
- Multi-trial Arm A (`k=3–5`), randomized within-stratum paired betting e-processes, hierarchical bootstrap, and Holm–Bonferroni / e-value averaging survive hostile statistical audit (`M4`, `M5`, driver #2).
- Warm-leader caching + `concurrency = 4–8` + capability-PR-only triggers deliver repeatable `1–3 min` PR screening without provider throttling (`M3`, `M8`, driver #4).

### Negative
- Mode 1 takes `1–3 min` instead of the v1 `<45s`/`<120s` aspiration and is framed honestly as regression screening rather than 99% certification — **mitigated** because it runs *only* on capability/policy PRs, not daily app-code PRs.
- Caching `k=3–5` Arm A replicates costs 3–5× more on a lockfile bump — **mitigated** by amortizing Arm A across every skill in the org catalog and running strictly on explicit `skillforge.lock.json` bumps under customer BYO-LLM.
- Behavioral spy fixtures take slightly more upfront curation than regex AST rules — **accepted** as mandatory for credible compliance evidence.

## Epistemic Impact
- **Regime(s) affected:** all three — defines precedence `Deterministic (Runtime Oracles + L1)` > `Sandboxed (Real Headless Harnesses)` > `Calibrated Model-Evaluated (Non-Gating Residual)`.
- **Evidence strength:** Vercel 56% non-invocation (R1 §3.2), `τ-bench` multi-trial variance (R1 §4.2), Miller clustered SE (R1 §4.2), Fiedler shared-calibration inversion (R1 §4.3), Ameur trajectory-dependent error (R1 §4.3), Red-Team Review `F1/F2/F5/M3/M4/M5/M8/M11`.
- **Residual uncertainty:** Actual empirical drift rate, trigger recall, and latency on `DietrichGebert/ponytail` + 2 OSS skills remain unmeasured until **Sprint -1 (48-Hour Empirical Spike)** completes (`F5`). All unverified v1 illustrative numbers (`0.42`, `0.44`, `E_5=24.8`) are purged.
- **Claim discipline:** Mode 1 claims *"0 security escapes and 0 reproducible regressions across N risk-targeted probes"*; Mode 3 claims *paired non-inferiority with reported `(n, k, delta, CI)`*. Never *"certified"*, *"guaranteed"*, or *"99% proven on 12 probes"*.

## Cost / Latency Impact
- **COGS effect (BYO-LLM, customer-funded in self-hosted T1–T3 per ADR-006):** Mode 0 `$0.00`; Mode 1 `$0.15–$0.50` / capability PR (modeling uncached output tokens explicitly); Mode 2 `$1.50–$5.00` / skill; Mode 3 `$15–$50` / skill / harness (async release qualification). SkillForge's own SaaS COGS in self-hosted BYO-LLM mode is near `$0` (`~90%` gross margin).
- **Latency effect:** Mode 0 `<3s` p95; Mode 1 `1–3 min` p50 (1 warm-leader request `~3s` + `concurrency = 4–8`); Mode 2 `3–8 min`; Mode 3 `10–25 min` async; cached re-runs `<1s`.
- **Cache interaction:** Arm A (`k=3–5` replicates) keyed by `(tenant_id [T4], harnessVersion, modelSnapshot, policyPack, task, replicate_idx)` — no skill IR. Invalidated only on explicit `skillforge.lock.json` or policy/task change.
- **Budget owner:** Customer BYO-LLM account for self-hosted T1–T3; SkillForge founder for public OSS benchmark runs.

## Security / Compliance Impact
- **Trust boundary affected:** Yes — evidentiary foundation of every attestation bundle (ADR-004) and runtime boundary of the Split-Process Sandbox (ADR-006).
- **Data classes touched:** Synthetic ePHI/PAN/canary secrets inside `--network=none` tool containers only; zero customer production data exits customer VPC (ADR-006 `I-9`).
- **Frameworks implicated:** SOC 2 `CC6.1` / `CC7.2` / `CC8.1` / `CC9.2`, OWASP Agentic `ASI01–ASI10`, HIPAA `§164.312` / `§164.502(b)`, FINRA 4511 / PCI Req 3 / SOX 404.
- **Threat model delta:** Behavioral spy oracles + out-of-scope canary traps close AST rename bypasses and silent PHI logging; zero-tolerance escape gate remains non-negotiable.
- **Distribution/IP posture:** Scorecards are SkillForge's / customer's own measurement artifacts (ADR-004).

## Falsifiable Revisit Triggers

| Trigger | Measurement | Threshold | If tripped |
| :--- | :--- | :--- | :--- |
| Empirical spike finds near-zero real drift (`F5`) | Sprint -1 measured reproducible regression rate on 3 real OSS skills | `0` regressions & `0` escapes across all 3 skills on `agy` & `opencode` | Pivot product thesis before Sprint 00 from drift-hardening to pre-execution sandbox admission + MCP/script governance |
| Routing claim is unmeasurable or unusable | Arm B′ real headless CLI Trigger Recall across benchmark | Median Recall `<0.40` on target-class skills | Default attestation to *explicit-invocation-only*; stop pitching automated triggering |
| Mode 1 PR latency breaks DevEx | Median Capability-PR Mode 1 wall-clock in design-partner CI | `>5 min` p50 after warm-leader caching | Drop Mode 1 to async post-merge / release-gate only; keep Mode 0 `<3s` synchronous on PRs |
| Judge ranking inverts under calibration | A/B rank flip on held-out calibration check | `≥1` observed inversion | Keep judges strictly non-gating / informational only; never use for pass/fail |

## Traceability
| Decision element | Source of truth |
| :--- | :--- |
| Two-layer gates, zero reproducible regressions (`A=3/3 ∧ B≤1/3`), paired non-inferiority (`δ_c=0.05`), honest Mode 1/3 naming | `RED-TEAM-RESOLUTION-PLAN.md` `F1`, `M4`, `M5` |
| Real headless CLI Arm B′ (`agy`, `opencode`, `codex`, BYO `claude`) + `emulated-loop` tag | `RED-TEAM-RESOLUTION-PLAN.md` `F2`, `F3`; ADR-005 |
| Multi-trial Arm A (`k=3–5`), empirical correlation, hierarchical shared-control bootstrap | `RED-TEAM-RESOLUTION-PLAN.md` `M4` |
| Paired betting e-processes (within-stratum randomization) + Holm–Bonferroni / e-value averaging | `RED-TEAM-RESOLUTION-PLAN.md` `M5` |
| Warm-leader caching, `concurrency=4–8`, realistic SLAs (`1–3m`/`3–8m`/`10–25m`), uncached output tokens | `RED-TEAM-RESOLUTION-PLAN.md` `M8` |
| Capability/Policy-PR-only Mode 1 trigger + `skillforge.lock.json` pinning | `RED-TEAM-RESOLUTION-PLAN.md` `M3` |
| Behavioral Runtime Spy Oracles (audit spy, PHI/PAN byte scanner, WORM DB `REVOKE UPDATE, DELETE`) | `RED-TEAM-RESOLUTION-PLAN.md` `M11` |
| Purge of invented `0.42`/`E_5=24.8` + Sprint -1 Empirical Spike prerequisite | `RED-TEAM-RESOLUTION-PLAN.md` `F5` |
