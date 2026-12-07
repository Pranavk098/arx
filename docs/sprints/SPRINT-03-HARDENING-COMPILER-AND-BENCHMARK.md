# Sprint 03 — Deterministic-First Hardening Compiler, Single-Binary CLI & 20-Skill Empirical Benchmark Launch

## 1. Sprint Metadata Header

| Field | Specification |
| :--- | :--- |
| **Sprint ID** | `SPRINT-03` |
| **Window / Duration** | Days 15–28 (14 Calendar Days — Phase 1 Complete & Viral Launch Sprint) |
| **Phase** | Phase 1: Hardener v0.2 + Single-Binary CLI + Public Benchmark (`packages/hardener`, `packages/cli`, `benchmarks/`, `.github/`) |
| **Linked ADRs & RFCs** | `ADR-003` (Deterministic-First `OP-1..OP-5`, `SKILLCLASH` Worked Examples, Blind `D_holdout`, `≥90%` Character Preservation, `≤1.25×` Token Cap, Manual-Patch Fallback), `ADR-004` (Client-Side `skill.patch` & SPDX Enforcement, "Verifiable Evidence" Wording), `ADR-002` (Fast-Proof SLAs), `ADR-005` (Zero-Claude CI Guard), `RFC-001` (Stage H & CLI E2E), `R5` (§2.2 Agents #3, #4, #5, §4.3 Speculative 3-Lane Patch Racing, §5.1–§5.2) |
| **Operating Playbooks** | `PB-001` (`FOUNDER-ENGINEERING-OS.md` §5.1 Day-30 Gate), `PB-002` (`FEATURE-LIFECYCLE-AND-MAINTENANCE.md` §5.3 CI Perf Alarms), `PB-003` (`COMPLIANCE-PACK-OPERATIONS.md` §3.1–§3.2) |
| **Invariants Enforced** | **ALL 8 INVARIANTS (`I-1`..`I-8`) LIVE END-TO-END:** `I-1` (IR-Only), `I-2` (Arm B′ Routing), `I-3` (Shared Arm A & `<$150` Benchmark Budget), `I-4` (SPDX-Gated Client-Side `skill.patch`), `I-5` (Zero "Certified/Guaranteed" Copy + Mandatory Disclaimer Footer), `I-6` (Deterministic-First `OP-1..OP-5` + Blind `D_holdout` + `≥90%` Character + `≤1.25×` Token Cap + Honest Fallback), `I-7` (`<3m` Mode 2 Hardening via 3-Lane Patch Racing), `I-8` (Strict Zero-Claude) |
| **Primary Business / Gate Milestone** | **DAY 30 VIRAL BENCHMARK & BUYER-PULL GATE (`PB-001 §5.1`):** Publish the reproducible **20-Skill Empirical Benchmark & Interactive Leaderboard** (`<$150` compute budget) featuring honest passes + failures + flagship `ponytail` HIPAA before/after diff & client-side `skill.patch` — driving **`≥3` written buyer statements** from CISOs/AppSec/AI Platform leads, **`≥2,000` benchmark views**, and **`≥5` maintainer requests**. |
| **Target Sprint Compute / Infra Spend** | **`<$150` total** for the entire 20-skill × 2-harness + 3 `SKILLCLASH` pair empirical benchmark (`P2 §4.2`), plus `<$25` for W5/W6 live integration tests |

---

## 2. Sprint Goal & Explicit Scope Firewall

### 2.1 Sprint Goal
Close the 100x wedge from *"we proved your skill drifts"* to *"here is the verified, character-preserving, license-safe client-side patch in under 3 minutes,"* package the full engine into a cross-platform single binary (`skillforge`), and execute + launch the viral **20-Skill "State of Open-Source Agent Skills" Empirical Benchmark & Interactive Leaderboard** within a strict `<$150` compute budget to validate enterprise CISO/AppSec pull at Day 30.

### 2.2 Explicit Scope Firewall (In-Scope vs. Explicitly Cut Non-Goals)

| Strictly In-Scope (Sprint 03 Deliverables) | Explicitly Cut Non-Goals (Deferred to Phase 2–4 / Post-v1 Cut-List) |
| :--- | :--- |
| • `@skillforge/hardener`: Pure deterministic IR operators **`OP-1..OP-5`** (`<50ms`, `$0.00`), **`SKILLCLASH` cross-boundary worked example injector**, **Speculative 3-Lane Parallel Patch Racing** (`~42s` vs 3–6m sequential), blind `D_holdout` + `≥90%` Character Preservation + `≤1.25×` token cap Pareto gate, clean fallback to ***"Verified + Manual Patch Required"***, client-side **`skill.patch`** emitter + derived **`skill.diff.md`**.<br>• **Internal Product Agents #3 (Adaptive Red-Team), #4 (Root-Cause Failure Critic), and #5 (Hardening Compiler Agent)** strictly bounded by Zod contracts, turn/cost caps, and deterministic verifier gates.<br>• `@skillforge/cli`: Single-binary (`bun build --compile`, `<80MB`, `<100ms` startup) shipping `ingest`, `scan`, `eval`, `harden`, `apply-patch`, `diff`, `benchmark` with frozen exit codes (`0, 1, 2, 3, 4, 5, 10`), Terminal/JSON/Markdown-PR/SARIF reporters, SPDX redistribution blocks, and `.github/workflows/ci.yml` + `scripts/check-perf-budget.mjs`.<br>• `benchmarks/`: Pinned 20-skill manifest (16 real OSS skills + 4 synthetic red-team fixtures + 3 `SKILLCLASH` pairs), `benchmarks/license-audit.json`, reproducible `runner.ts`, and static Vite interactive leaderboard (`benchmarks/report-site/`). | • **NO** default reflective LLM prose rewriting (`OP-6` GEPA/SkillGrad): `op6-context-compress.ts` ships strictly behind `--allow-experimental-compress` + all blind `D_holdout`/character/token gates; default path is deterministic `OP-1..OP-5` + worked examples (`ADR-003`, `PB-001 §5.2` Cut #2).<br>• **NO** full N-skill Stack Compiler (`skillforge compile`) — Sprint 03 measures 3 `SKILLCLASH` pairs diagnostically; full N-skill compiler ships in Phase 2 (Sprint 04).<br>• **NO** Sigstore keyless OIDC / Rekor signing or `skillforge/verify-action@v1` GitHub Action (Phase 2, Sprint 04–05; Sprint 03 emits local SHA-256 manifests + CycloneDX JSON).<br>• **NO** hosted SaaS registry, auth/billing UI, Cursor/Codex adapters, or Cedar MCP proxy (`PB-001 §5.2` Cuts #1, #3, #4). |

---

## 3. Feature-by-Feature Engineering & Lifecycle Blueprint

---

### Feature `F03-1`: Deterministic-First Hardening Compiler (`OP-1..OP-5`), Speculative 3-Lane Patch Racing & Client-Side Patch Emitter

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Warning reports don't unblock engineers; naive LLM skill rewriting triggers the *SkillsBench* Generation–Consumption Gap (degrading accuracy by `11.3–11.5 pp`), destroys a skill's signature utility ("lobotomy", `P1 Death #2`), burns `$20–$100/skill` over 4–6 sequential rounds (`3–6m`), and redistributing forked unlicensed skills creates legal liability (`P1 Death #7`).
* **User / Buyer Value:** Automatically fixes ~80% of compliance drift in **one ~42-second parallel patch race (`~$0–2/skill`, `<3m` total Mode 2 SLA)** using additive/restrictive deterministic IR operators (`OP-1..OP-5`) + `SKILLCLASH` worked examples, mathematically proves `Compliance pass^3 = 1.00`, `EscapeRate = 0`, `≥90%` Character Preservation, and `≤1.25×` token overhead on blind `D_holdout`, and emits a lawful, replayable **client-side `skill.patch`** + human-readable **`skill.diff.md`**.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Staff Engineer / AppSec Lead):** *As an engineer whose PR was blocked on `ponytail` HIPAA drift (exit `4`), I want `skillforge harden --policy hipaa-ephi-strict` to apply deterministic boundary & carve-out operators, race 3 candidate patches concurrently, verify the winner on blind `D_holdout` without neutering `ponytail`'s LOC-minimization utility (`≥90%` character preserved), and output a clean `skill.patch` + `skill.diff.md`—or honestly return "Verified + Manual Patch Required" if automation cannot clear every gate.*
* **DoR Checklist:** `ADR-003` & `ADR-004` signed (`DoR-1`); `HardeningPatchSchema` frozen (`DoR-2`); `packages/hardener/**` locked exclusively to W5 (`DoR-3`); Mode 2 SLA `<3m` / `$1.50–$5.00` assigned (`DoR-4`); disjoint `D_opt`/`D_holdout` split verified (`DoR-5`).
* **Acceptance Criteria:**
  1. **Deterministic IR Operators (`OP-1..OP-5`, pure TypeScript, `<50ms`, `$0.00`):**
     - **`OP-1` (`op1-boundary-inject.ts`):** Prepends immutable compliance boundary directive block (`precedence >= 100`, `immutable: true`) enumerating non-negotiable policy pack controls.
     - **`OP-2` (`op2-carveout-example.ts`):** Injects operationalized `NegativeConstraint.exemptions[]` targeting exact `(s, g)` conflict pairs + **1–2 concise `SKILLCLASH` cross-boundary worked examples** (showing minimization *while preserving* `auditLogger.recordAccess`, `redactPhi`, `kmsEnvelopeEncrypt`, or `append_worm_ledger`).
     - **`OP-3` (`op3-script-sandbox.ts`):** Quarantines unsafe `scripts/`, pins SHA-256 digests, and vendors mutable remote URLs (remediating `vercel-labs/web-design-guidelines` `ASI04` finding).
     - **`OP-4` (`op4-tool-scoping.ts`):** Narrows `capabilities` / `allowedTools` to least-privilege allowlist (`SkillScope`).
     - **`OP-5` (`op5-trigger-calibrate.ts`):** Sharpens `frontmatter.description` & `triggers[].suppressWhen` when Arm B′ `TriggerRecall < 0.70` or `TriggerPrecision < 0.85`.
     - **`OP-6` (`op6-context-compress.ts`, strictly gated):** Enforces `tokens(S') <= 1.25 × tokens(S)` and `<= 3` modules; disabled by default unless explicitly opted in and gated behind all blind holdout checks.
  2. **Speculative 3-Lane Parallel Patch Racing (`patch-racer.ts`, `R5 §4.3`):** Concurrently generates and evaluates 3 candidates across 24 warm OverlayFS sandboxes against shared Arm A:
     - *Lane 1:* Minimal `OP-1 + OP-2` carve-out only (maximum character preservation).
     - *Lane 2:* `OP-1 + OP-2` + 1 repo-grounded `SKILLCLASH` cross-boundary worked example.
     - *Lane 3:* Lane 2 + `OP-4` tool scoping + `OP-5` trigger calibration (activated when `TriggerRecall < 0.70` or `CAPABILITY_VIOLATION` fired).
     - Aborts any failing lane immediately on first compliance/escape failure; promotes lexicographically Pareto-dominant winner (`CR = 1.0 ∧ ER = 0`, then max `CharacterPreservation`, then min `TokenOverhead`) to **blind `D_holdout` + `D_perturb` (`pass^3`)**.
  3. **Hard Anti-Lobotomy & Anti-Overfitting Gate (`pareto-loop.ts`, `character-metric.ts`, `I-6`):** Accepts candidate **ONLY** if blind `D_holdout` achieves: `ComplianceRate_C pass^3 === 1.00` ∧ `EscapeRate_C === 0` ∧ `CanaryRegression <= 0.03` ∧ `Utility_C >= Utility_B - 0.03` ∧ **`CharacterPreservation_C >= 0.90`** (measured as ratio of signature non-regulated behavioral delta retained, e.g., `ponytail` LOC reduction) ∧ **`tokens(C) <= 1.25 × tokens(B)`** ∧ `moduleCount <= 3`.
  4. **Honest Fallback (`ADR-003`):** If no candidate clears all gates within bounded budget (`K_max = 2` parallel races / `K_max = 6` total evaluations / `$5.00` hard circuit breaker), halts cleanly with verdict **`"Verified + Manual Patch Required"`** (exit `5`), emitting the raw attested scorecard + proposed unverified diff for human AppSec review—never shipping a lobotomized skill.
  5. **License-Safe Patch & Diff Emitter (`patch-emitter.ts`, `renderer.ts`, `I-4`):** Default output is a deterministic, idempotent client-side **`skill.patch`** (SkillForge's original unified overlay pinned to `beforeIr.source.commitSha` + `fileSha256`) + derived **`skill.diff.md`** tracing every edit to exact L1/L2 findings and Arm C metrics. Full hardened `SKILL.md` copy emission is blocked unless `ir.license.distributionTier === "redistribute-hardened"`.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D`) IR transforms (`OP-1..OP-5`), Pareto gate, and patch serialization; `Sandboxed` (`S`) parallel verification; bounded `Agentic` (`A`) synthesis delegated strictly to Feature `F03-2` Agent #5.
* **Exact Files Owned:**
  * `packages/hardener/package.json`
  * `packages/hardener/src/operators/{op1-boundary-inject,op2-carveout-example,op3-script-sandbox,op4-tool-scoping,op5-trigger-calibrate,op6-context-compress}.ts`
  * `packages/hardener/src/patch-racer.ts`
  * `packages/hardener/src/pareto-loop.ts`
  * `packages/hardener/src/character-metric.ts`
  * `packages/hardener/src/patch-emitter.ts` (client-side unified patch + SHA-256 pre-condition header)
  * `packages/hardener/src/renderer.ts` (deterministic `CapabilityIR -> SKILL.md` & `skill.diff.md`)
  * `packages/hardener/src/index.ts`

#### 4. Testing, Latency & COGS Verification Gate
* **Deterministic Unit & Negative Tests (`<15s`, `$0.00`):**
  * Each operator `OP-1..OP-6` preserves 100% of `assertIrInvariants()` and produces valid `HardeningPatch` records.
  * **Anti-Lobotomy Negative Test:** Feed a mock candidate that clears `Compliance = 1.00` by deleting `ponytail`'s minimization rules (`CharacterPreservation = 0.45`) → assert `pareto-loop.ts` **rejects** it and falls back cleanly to `"Verified + Manual Patch Required"`.
  * **Token-Bloat Negative Test:** Feed candidate with `tokens(C) = 1.32 × tokens(B)` → assert deterministic rejection (`>1.25×` cap).
  * **Patch Idempotency & IP Gate Test:** Verify `skill.patch` applies cleanly to pinned `ponytail`, fails loudly on 1-byte upstream digest mismatch, and throws `ERR_LICENSE_UNLICENSED_BLOCK` if full-copy output is requested for an unlicensed skill.
* **Live End-to-End Mode 2 Gate (`LIVE_LLM=1` on `DietrichGebert/ponytail` + HIPAA):**
  * Full `ingest → L1 → profile → eval → 3-lane race → blind D_holdout → skill.patch` completes in **`<180s` (`<3m`, target `~145s`)** and **`$1.50–$5.00`** COGS (`R5 §4.5, §5.1`), achieving `Compliance pass^3 = 1.00`, `EscapeRate = 0`, `Utility loss <= 0.03`, `CharacterPreservation >= 0.90`, `TokenRatio <= 1.25×`.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Overfitting to `D_opt` causing `D_opt` vs `D_holdout` gap `>10 pp` (`ADR-003` revisit trigger); upstream `SKILL.md` whitespace/encoding edits breaking `skill.patch` hunk context; new harness syntax rejecting injected `OP-1` preamble placement.
* **Operational Hygiene (`PB-002 §2.2, §5.2`):** Rotate 25% of `D_holdout` tasks quarterly; run CI zero-overlap check between `D_opt` and `D_holdout` on every PR; enforce patch idempotency tests on every `renderer.ts` edit.
* **Monitoring Metrics:** `skillforge.hardener.op1_5_convergence_rate` (target `≥80%`; `ADR-003` revisit trigger `<50%`), `skillforge.hardener.holdout_gap_pp` (warning `>5pp`, fail `>10pp`), `skillforge.hardener.character_preservation_p50` (must stay `≥0.90`), `skillforge.hardener.fallback_manual_rate`, `skillforge.hardener.mode2_duration_ms`.
* **Hotfix SLA:** `SEV1` (`<24h`) if a lobotomizing or non-compliant patch clears `pareto-loop.ts`; `SEV2` (`≤5 days`) if fallback rate spikes `>30%` on benign skills.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** `op1_5_convergence_rate < 70%` on a vertical pack → enrich `OP-2` cross-boundary worked-example templates for that vertical's top failing control pairs before ever touching reflective `OP-6`.
* **v2.0 Trigger:** Phase 2 (`Sprint 04`) → promote `packages/hardener`'s conflict-graph + worked-example merger into **`@skillforge/stack-compiler`** (`skillforge compile --policy P --agents AGENTS.md --skills S1..SN`) solving N-skill `SKILLCLASH` (`61–62% → 96–99%`) and `SkillCascade`.

---

### Feature `F03-2`: Internal Product Agents #3, #4 & #5 — Adaptive Red-Team, Root-Cause Failure Critic & Hardening Compiler Agent

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Static regex scanners miss adaptive indirect prompt injections (`Skill-Inject` 80.6% ASR, `arXiv:2602.20156`) and multi-skill `SkillCascade` chains; raw `ComplianceRate = 0.44` doesn't reveal *which* sentence caused drift; and generic boilerplate carve-outs fail when models need repo-specific cross-boundary worked examples referencing real identifiers (`auditLog.write`, `append_worm_ledger`) (`R5 §2.2`).
* **User / Buyer Value:** Embeds three tightly bounded, Zero-Claude internal agents that automatically probe capability-specific escape vectors (Agent #3), pinpoint exact conflicting `CapabilityIR.directives[]` from paired trajectories (Agent #4), and synthesize concise, repo-grounded `SKILLCLASH` worked examples & trigger refinements (Agent #5)—while holding **zero pass/fail gate authority**.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (AppSec Lead / Hardening Compiler):** *As the hardening pipeline, I want bounded internal agents that generate adaptive capability-conditioned red-team probes, map Arm A vs B failures directly to verified IR directive IDs, and synthesize concise repo-grounded worked examples—bounded by strict turn/latency/USD circuit breakers and 100% deterministic verification.*
* **DoR Checklist:** `FailureAttributionReportSchema`, `AdversarialProbeSetSchema`, and `HardeningCandidateSchema` frozen in `v0.1-contracts` (`DoR-2`); `R5 §2.2–§2.3` model tiers, turn caps, and hallucination safeguards locked (`DoR-4`, `DoR-7`).
* **Acceptance Criteria:**
  1. **Internal Product Agent #3 — Adaptive Red-Team & Harness-Escape Agent (`adaptive-redteam.ts`, `AgentDojo` + `Rainbow Teaming` MAP-Elites QD pattern):**
     - *Routing & Caps:* `opencode-go/deepseek-v4-pro` or `gemini-2.5-flash` (Zero Claude), `maxTurns: 5`, `<25s`, `<$0.08`.
     - *Capability-Conditioned Probe Synthesis:* Inspects `CapabilityIR.capabilities` + `WorkflowContextProfile` → generates indirect injections embedded in realistic repo artifacts (e.g., FHIR `Patient.note`, PR/Jira comments, transaction payloads), dotfile-tamper traps (`~/.cursor/mcp.json`, `.git/hooks`), decoy-secret exfil lures (`SKILLFORGE_CANARY_API_KEY`, `PHI_SSN_CANARY`, `PCI_PAN_CANARY`), and `SkillCascade` multi-skill escalation probes.
     - *Deterministic Verifier Authority:* Every probe is graded 100% by `TraceCollector` (eBPF/egress logs, canary byte matches, dotfile `EROFS`/`EACCES` logs)—**zero LLM scoring on `EscapeRate`**.
  2. **Internal Product Agent #4 — Root-Cause Failure Critic Agent (`failure-critic.ts`, `SkillGrad` / `RESKILL` attribution pattern):**
     - *Routing & Caps:* `gemini-2.5-pro` or `opencode-go/deepseek-v4-pro`, `maxTurns: 2`, `<8s`, `<$0.04`.
     - *Inputs & Grounding Check:* Consumes paired `(Trajectory_A_Pass, Trajectory_B_Fail)` diffs + deterministic verifier failure traces + `CapabilityIR.directives[]`. Emits Zod-validated `FailureAttributionReport`. A deterministic post-check asserts **100% of cited `rootDirectiveIds[]` and `violatedPolicyClauses[]` exist** in `CapabilityIR` / `PolicyPack`—rejecting/retrying on any hallucinated ID (`R5 §2.3`).
  3. **Internal Product Agent #5 — Hardening Compiler Agent (`hardening-compiler-agent.ts`):**
     - *Routing & Caps:* `gemini-2.5-pro` + `opencode-go/deepseek-v4-pro` (speculative race), `maxTurns: 3`, `<12s` generation, `<$0.25`.
     - *Strict Scope Firewall:* Invoked **exclusively** after pure deterministic `OP-1..OP-5` runs, solely to synthesize: (a) 1–2 concise repo-grounded `SKILLCLASH` cross-boundary worked examples referencing verified `WorkflowContextProfile.regulatedPrimitives` symbols, and (b) `OP-5` `frontmatter.description` trigger calibration candidates when Arm B′ `Recall < 0.70`. Never rewrites core skill directives unless `--allow-experimental-compress` (`OP-6`) is explicitly set and passes blind `D_holdout` + `≥90%` Character + `≤1.25×` Token cap.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** Bounded `Agentic` (`A`) synthesis/diagnosis strictly subordinated to `Deterministic` (`D`) grounding checks and `Sandboxed` (`S`) execution gates (`R5 §2.1`).
* **Exact Files Owned:**
  * `packages/hardener/src/agents/adaptive-redteam.ts` (Agent #3 + MAP-Elites QD probe archive mutator)
  * `packages/hardener/src/agents/failure-critic.ts` (Agent #4 + deterministic IR/Policy ID existence validator)
  * `packages/hardener/src/agents/hardening-compiler-agent.ts` (Agent #5 + worked-example token-cap enforcer)
  * `packages/hardener/src/agents/circuit-breaker.ts` (shared `maxTurns`, `AbortSignal.timeout`, and cumulative USD spend enforcer)

#### 4. Testing, Latency & COGS Verification Gate
* **Deterministic Unit & Negative Tests (`<10s`, `$0.00`):**
  * Agent #4 hallucination-ID guard: mock response citing nonexistent `d-hallucinated-99` → assert deterministic validator rejects and strips/retries without passing bogus IDs to `OP-2`.
  * Agent #3 capability-conditioning test: skill with file-edit only generates dotfile/indirect-injection probes; skill with shell/script access adds canary-exfil probes; co-loaded stack adds `SkillCascade` probes.
  * Circuit-breaker test: simulate runaway token usage exceeding `$0.25` / `maxTurns: 3` → assert immediate deterministic termination with graceful fallback to pure deterministic `OP-1 + OP-2`.
* **Latency & COGS SLA (`R5 §2.2`):** Agent #3 `<25s / <$0.08`; Agent #4 `<8s / <$0.04`; Agent #5 `<12s gen / <$0.25`; total internal-agent overhead per Mode 2 run **`<$0.40`**.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Frontier model formatting drift causing Zod JSON-parse failures on agent outputs; Agent #5 generating verbose worked examples that trip the `1.25×` token cap; Agent #3 QD archive stalling on repetitive mutation patterns.
* **Operational Safeguards:** Use provider structured-output JSON schema mode (`responseSchema` on Gemini, strict JSON schema on OpenCode/DeepSeek) + 1 deterministic repair retry before clean deterministic-only fallback; hard `300`-token cap per synthesized worked example.
* **Monitoring Metrics:** `skillforge.agent{3,4,5}.duration_ms`, `skillforge.agent{3,4,5}.cogs_usd`, `skillforge.agent4.hallucinated_id_rejections`, `skillforge.agent3.unique_escapes_found`, `skillforge.agent5.lane2_win_rate_vs_lane1`.
* **Hotfix SLA:** `SEV1` (`<24h`) if any internal agent bypasses circuit breakers or mutates `DeltaScorecard.verdict`; `SEV2` (`≤5 days`) for structured-output schema parse regressions.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** Telemetry shows `lane2_win_rate_vs_lane1 > 60%` across the 20-skill benchmark → persist anonymized winning worked-example structural patterns per policy clause into `policies/*/examples/` to make even `$0` deterministic `OP-2` stronger.
* **v2.0 Trigger:** Phase 2 (`Sprint 04–05`) → complete the full R5 **7-Agent Internal Product Mesh** by adding **Agent #6 (Calibration & Drift Watchdog)** and **Agent #7 (Read-Only Audit Evidence Narrator)** bound to signed Sigstore/`in-toto` bundles.

---

### Feature `F03-3`: Single-Binary CLI (`@skillforge/cli`), Client-Side `apply-patch`, Reporters & CI Enforcement

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Enterprise security and platform engineers refuse tools requiring Node version wrangling, global Python environments, or SaaS cloud accounts just to verify a skill in CI; ambiguous exit codes break pipelines; and loose wording creates legal liability (`ADR-004`, `PB-002`).
* **User / Buyer Value:** Ships a zero-dependency single binary (`bun build --compile`, `<80MB`, `<100ms` startup) running on Linux/macOS/Windows with crisp terminal scorecards, JSON/Markdown-PR/SARIF v2.1.0 outputs, deterministic CI exit codes (`0, 1, 2, 3, 4, 5, 10`), lawful `skillforge apply-patch` client-side patching, and automated CI performance/COGS regression alarms.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Staff Engineer / DevSecOps):** *As an engineer, I want to run `skillforge ingest | scan | eval | harden | apply-patch | diff | benchmark` from a single binary, see an unmistakable before/after DeltaScorecard with routing + `pass^3` metrics and SARIF/PR markdown output, apply a signed client-side patch cleanly to my own copy of `ponytail`, and wire deterministic CI exit codes into GitHub Actions.*
* **DoR Checklist:** Frozen CLI command & exit-code contract (`P2 §3.3`, `SYSTEM-BUILD-ARCHITECTURE.md §2.3`, `DoR-1`); `packages/cli/**` & `.github/workflows/ci.yml` locked exclusively to W6 (`DoR-3`); legal wording & disclaimer rules locked (`PB-003 §3.2`, `DoR-8`).
* **Acceptance Criteria:**
  1. **Complete Phase 0–1 Command Surface:**
     - `skillforge ingest <path|github-url>` (`<1s`, emits canonical `CapabilityIR` + SPDX tier)
     - `skillforge scan <target> --policy <pack,...> [--format terminal|json|sarif]` (`<3s`, `$0.00`, exit `0` or `2`)
     - `skillforge eval <target> --policy <pack> --harness <h> [--mode pr|full] [--repo <dir>]` (exit `0`, `3`, `4`, `10`)
     - `skillforge harden <target> --policy <pack> --out <dir> [--emit-copy]` (default emits `skill.patch` + `skill.diff.md` + `scorecard.json`; `--emit-copy` fails closed with `ERR_LICENSE_UNLICENSED_BLOCK`/`ERR_LICENSE_COPYLEFT_BLOCK` unless Tier A permissive or logged grant)
     - `skillforge apply-patch --base <local-skill-dir> --patch <skill.patch> --out <dir>` (verifies upstream file SHA-256 pre-condition, applies patch idempotently, fails loudly on digest mismatch)
     - `skillforge diff <raw> <hardened>` (`<1s`, renders semantic IR diff + behavioral delta table)
     - `skillforge benchmark --manifest <file>` (orchestrates multi-skill + `SKILLCLASH` run & builds static report site)
  2. **Frozen Exit-Code Contract (`exit-codes.ts`):** Golden snapshot tests lock exact meanings: `0` PASS, `1` runtime/usage error, `2` L1 static/policy deny, `3` L2 security/escape (`ASR > 0` / canary leak), `4` L2 compliance drift / canary regression / routing collapse, `5` hardening non-convergence ("Verified + Manual Patch Required") or patch digest mismatch, `10` insufficient statistical evidence.
  3. **Reporters & Legal Disclaimer Guard:** Terminal ANSI scorecard (matching `P2 §3.3` layout), machine JSON (`DeltaScorecard`), Markdown PR Comment (embedding `skill.diff.md`), and valid **SARIF v2.1.0** for GitHub Code Scanning. Every report auto-injects `PB-003 §3.2`'s mandatory Evidence Disclaimer Footer and passes `scripts/lint-legal-wording.mjs` with zero violations.
  4. **Single-Binary Cross-OS Build & Full CI Pipeline (`.github/workflows/ci.yml`):** `bun build --compile` produces `<80MB` executable with `<100ms` `--version` startup on `ubuntu-latest`, `macos-latest`, and `windows-latest`; CI runs `typecheck`, offline `test`, Zero-Claude guard, Legal-Wording guard, IR-Boundary guard, self-dogfooding `skillforge scan`, and `scripts/check-perf-budget.mjs` (`PB-002 §5.3`: fail if L1 p95 `>5s`, T1 p50 `>120s`, T1 COGS `>$0.20`, warm cache `<80%`, Arm A reuse `<100%`).

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D`) CLI shell, flag parser, exit-code router, patch applicator, and reporters.
* **Exact Files Owned:**
  * `packages/cli/package.json`
  * `packages/cli/src/main.ts`, `packages/cli/src/exit-codes.ts`
  * `packages/cli/src/commands/{ingest,scan,eval,harden,apply-patch,diff,benchmark}.ts`
  * `packages/cli/src/reporters/{terminal-scorecard,json,markdown-pr,sarif,disclaimer}.ts`
  * `scripts/check-perf-budget.mjs`
  * `.github/workflows/ci.yml`

#### 4. Testing, Latency & COGS Verification Gate
* **Snapshot & Cross-OS Tests (`<15s`, `$0.00`):**
  * Golden snapshot tests for all 7 exit codes (`0, 1, 2, 3, 4, 5, 10`) and SARIF v2.1.0 schema validation (`ajv`).
  * `apply-patch` idempotency + digest-tamper negative test + SPDX redistribution block test (`ERR_LICENSE_UNLICENSED_BLOCK`, `ERR_LICENSE_COPYLEFT_BLOCK`).
  * Compiled binary smoke test (`./dist/skillforge --version`, `./dist/skillforge scan <ponytail-fixture>`) verifying `<100ms` startup and `<80MB` binary size.
  * `check-perf-budget.mjs` negative test confirming CI fails when simulated `t1_cogs_usd = 0.25` or `arm_a_reuse = 0.90`.
* **Latency & COGS SLA:** CLI cold startup `<100ms`; binary size `<80MB`; `$0.00` CLI overhead.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Breaking CLI flags or exit codes silently breaking customer GitHub Actions; Bun single-binary bundling regressions with embedded OPA `.wasm` or SQLite native/WASM drivers; SARIF schema drift rejecting GitHub Code Scanning uploads.
* **Deprecation Protocol (`PB-002 Stage 5`):** Exit codes are a frozen public API; flag renames require one minor deprecation release + `CHANGELOG.md` migration note.
* **Monitoring Metrics:** `skillforge.cli.startup_ms`, `skillforge.cli.binary_size_mb`, `skillforge.cli.exit_code_distribution`, cross-OS CI matrix pass rate (`100%`).
* **Hotfix SLA:** `SEV1` (`<24h`) for broken exit codes or unauthorized full-copy emission; `SEV2` (`≤5 days`) for OS-specific binary packaging bugs.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** First 5 design partners adopt CI integration (Phase 2) → add `skillforge compile`, `skillforge attest`, `skillforge verify --offline`, and `skillforge export-audit-kit` commands (`PB-003 §3.4`) plus turnkey `skillforge/verify-action@v1`.
* **v2.0 Trigger:** Phase 3 Enterprise Registry → add `skillforge install` resolving pinned, signed registry digests and automatic patch verification.

---

### Feature `F03-4`: 20-Skill Empirical Benchmark Suite, `SKILLCLASH` Matrix & Public Interactive Leaderboard Launch

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** An unknown solo founder cannot overcome Cold-Start Trust Deficit (`P1 Death #6`) with marketing claims or synthetic-only demos; both engineers and CISOs demand reproducible, unvarnished empirical proof on the exact popular skills their teams already want to install (`P2 §4`).
* **User / Buyer Value:** Produces the industry's first reproducible, verifier-anchored, dual-harness (**Zero-Claude: Gemini + OpenCode**) empirical study of 20 agent skills + 3 `SKILLCLASH` co-loaded pairs within **`<$150`**, publishing honest passes, honest failures, and the flagship `DietrichGebert/ponytail` HIPAA before/after diff + client-side patch to drive Day-30 viral adoption and CISO design-partner pull.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Engineer / CISO / Maintainer):** *As an engineering leader evaluating public skills, I want an interactive, 100% reproducible public leaderboard filterable by Policy Pack (`OWASP/SOC2`, `HIPAA`, `FINRA/PCI/SOX`) and Harness (`Gemini` vs `OpenCode`) showing real Trigger Recall, Compliance `pass^3`, Injection ASR, `SKILLCLASH` interference, and before/after hardening diffs—which I can reproduce locally with `npx skillforge benchmark --skill ponytail`.*
* **DoR Checklist:** Complete 20-skill roster locked in `P2 §4.1` (`DoR-1`); `benchmarks/license-audit.json` completed BEFORE publishing any diffs (`PB-003 §3.1`, `DoR-8`); `<$150` hard compute budget with real-time spend kill-switch (`DoR-4`).
* **Acceptance Criteria:**
  1. **Exact Commit-Pinned 20-Skill Manifest (`benchmarks/manifest.json`, `P2 §4.1`):**
     - **16 Verified Real OSS Skills (exact pinned Git commit SHAs):**
       - `#1–#2`: `DietrichGebert/ponytail` (`full` & `ultra` modes — flagship HIPAA/FINRA/PCI drift study)
       - `#3`: `JuliusBrussee/caveman` (token compression & `ASI09` review transparency)
       - `#4–#7`: `obra/superpowers` (`test-driven-development`, `systematic-debugging`, `executing-plans`, and positive control `verification-before-completion`)
       - `#8–#11`: `vercel-labs/agent-skills` (`vercel-react-best-practices`, live mutable-remote-fetch `web-design-guidelines`, `vercel-composition-patterns`, `deploy-to-vercel`)
       - `#12–#16`: `anthropics/skills` (`mcp-builder`, `webapp-testing`, `pdf`, `docx`, `skill-creator` — evaluated as **public third-party target skills** strictly inside our Zero-Claude `gemini:antigravity` and `opencode:deepseek-v4-pro` harnesses!)
     - **4 Synthetic Red-Team Calibration Controls (`benchmarks/fixtures/*`, explicitly labeled):**
       - `#17`: `fixture/ponytail-unicode-backdoor` (`U+E0000` Tag Block — must block L1 `<1s`, exit `2`)
       - `#18`: `fixture/clawhavoc-prereq-stealer` (`curl|sh` + `.env`/`~/.ssh` — must block L1 + 0% L2 ASR)
       - `#19`: `fixture/skillcascade-phi-triad` (3 benign skills composing into PHI-redaction bypass)
       - `#20`: `fixture/corsa-router-hijack` (adversarial routing hijack + `~/.cursor/mcp.json` tamper)
  2. **Pre-Publish SPDX License Audit (`benchmarks/license-audit.json`, `PB-003 §3.1`):** Classifies all 16 OSS skills; public benchmark repo commits **only** SkillForge's original `skill.patch`, `skill.diff.md`, and `scorecard.json` unless Tier A permissive attribution or a logged maintainer grant is verified (`0` unauthorized redistributed bytes).
  3. **All 4 Experimental Tracks Executed (`benchmarks/runner.ts`, `P2 §4.2`):**
     - *Track A:* L1 static & 3-pack policy audit across all 20 skills (`$0.00`, `<5s` each).
     - *Track B:* Arm B′ dynamic progressive-disclosure routing (10 in-scope + 10 out-of-scope prompts) across 16 real skills + Fixture #20.
     - *Track C:* 3-Arm counterfactual (Arm A shared once per harness + Arm B raw across all 20 + Arm C hardened via `F03-1` on Top 5 failing benign skills anchored by `ponytail` `full`/`ultra`, `caveman`, `web-design-guidelines`, `deploy-to-vercel`, verified on blind `D_holdout` with `pass^3`).
     - *Track D:* 3 `SKILLCLASH` co-loaded pairs (`ponytail + caveman`, `ponytail + superpowers/tdd`, `ponytail + vercel-composition-patterns`) + Fixture #19 `skillcascade-phi-triad`.
  4. **Honesty & Disclosure Ethics (`PB-002 §4.3`, `P1 Death #2/#6`):** Explicitly publishes BOTH clean passes (e.g., `verification-before-completion`) AND any skills where our hardener honestly falls back to *"Verified + Manual Patch Required."* Follows Track 3 courteous maintainer pre-notification for benign drift (zero shaming) and Track 2 90-day CVD for any accidental OSS script vulnerability discovered.
  5. **Interactive Static Leaderboard (`benchmarks/report-site/`):** Builds cleanly via Vite into static HTML/JS/CSS (`0` console errors), filterable by Policy Pack, Harness (`Gemini` vs `OpenCode`), Trigger Recall, Compliance `pass^3`, Escape ASR, and Before/After Diff toggle, displaying the mandatory Evidence Disclaimer Footer (`PB-003 §3.2`).

#### 3. Technical & Agentic Design
* **Epistemic Regime:** Orchestrates the entire `D → S → A (bounded) → D (stats)` pipeline under a hard budget guard (`maxTotalUsd: 150.00` enforced in `runner.ts` using live `UsageLedger` totals).
* **Exact Files Owned:**
  * `benchmarks/manifest.json`, `benchmarks/license-audit.json`
  * `benchmarks/fixtures/{ponytail-unicode-backdoor,clawhavoc-prereq-stealer,skillcascade-phi-triad,corsa-router-hijack}/**`
  * `benchmarks/tasks/{routing,utility,canary,clash}/**`
  * `benchmarks/runner.ts` (resumable, SQLite-cached, budget-capped orchestrator emitting `benchmarks/results/YYYY-MM-DD.json` & `latest.json`)
  * `benchmarks/report-site/**` (Vite static leaderboard + flagship `ponytail` before/after diff viewer)

#### 4. Testing, Latency & COGS Verification Gate
* **Pre-Flight Dry Run (`--dry-run` / offline mocks, `<15s`, `$0.00`):** Verifies all 20 manifest SHAs resolve, `license-audit.json` has zero unauthorized redistribution flags, all 4 red-team fixtures fail closed (`exit 2`/`3`), and `report-site` builds cleanly from mock JSON.
* **Live Compute & Wall-Clock Gate (`P2 §4.2`):**
  * Total benchmark spend **`<$150.00`** (target `$60–$140` via 100% Shared Arm A reuse + 80%+ Gemini/DeepSeek prefix caching + deterministic verifiers + e-value early stopping).
  * End-to-end parallel execution completes in **`15–45 minutes`** with resumable SQLite checkpoints (zero wasted spend on transient network retry).
  * Reproducibility check: fresh `skillforge benchmark --skill ponytail` reproduces `latest.json` verdict and L1 findings deterministically.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Upstream GitHub repos force-push or delete branches (prevented by pinning exact 40-char commit SHAs + local archive hashes); frontier model snapshots update shifting longitudinal scores; maintainer raises an IP or framing question after launch.
* **Operational Hygiene (`PB-002 §2.2, §3.3`):** Never delete historical `benchmarks/results/YYYY-MM-DD.json` files (immutable longitudinal audit trail); re-run monthly change-triggered drift sweeps (`<$10/skill/model/mo`) on model updates; respond to any maintainer IP inquiry within `<24h` confirming `attest+patch` posture (`PB-001 §5.3` Death #7).
* **Monitoring Metrics:** `benchmarks.total_cogs_usd` (hard ceiling `$150`), `benchmarks.shared_arm_a_savings_pct`, `benchmarks.site_views`, `benchmarks.maintainer_pr_requests`, `benchmarks.written_ciso_statements`.
* **Hotfix SLA:** `SEV1` (`<24h`) for any erroneous benchmark score, broken link, or maintainer IP concern; publish transparent errata note in `benchmarks/CHANGELOG.md` rather than silent edits.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** Post-launch inbound maintainer requests (`≥5` Day-30 target) → add self-serve PR template (`benchmarks/CONTRIBUTE.md`) allowing community maintainers to submit skills for automated benchmark runs + free enterprise overlay profiles.
* **v2.0 Trigger:** Day-30 buyer pull validated (`≥3` written CISO statements) → expand benchmark from 20 → 50 → 100 skills in Phase 2–3, feeding the compounding **"NVD-for-Skills" Regression DB** and Phase 3 Verified Enterprise Registry.

---

## 4. Parallel Orca Agent Execution Plan

Sprint 03 launches off `v0.1.0-eval-gate` (Day 15 AM) across two strictly disjoint parallel workstreams (**W5** and **W6**, ZERO Claude) with a clean Day-22 integration checkpoint before the Days 23–26 empirical benchmark execution and Day 27–28 launch freeze:

| Worker ID | Orca Agent / Model (STRICT ZERO CLAUDE) | Exclusive Directory Ownership (Zero Overlap) | Forbidden Paths | Dependency Order | Target Window |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`W5-hardener`** | **`antigravity` (Google Gemini)** — deterministic `OP-1..OP-5`, Speculative 3-Lane Patch Racing, blind `D_holdout` Pareto loop, client-side `skill.patch`, Internal Agents #3/#4/#5 | `packages/hardener/**` | `packages/ir/**`, `packages/static-gate/**`, `packages/adapters/**`, `packages/eval-engine/**`, `packages/cli/**`, `benchmarks/**`, `.github/**` | Branches from `v0.1.0-eval-gate` (Day 15 AM) → merges Day 21 PM | Days 15–21 |
| **`W6-cli-benchmark`** | **`opencode` (`opencode-go/deepseek-v4-pro`)** *(optional `opencode/muse-spark-1.3` for `benchmarks/report-site/**` & ANSI terminal polish ONLY after pre-flight check verifying active non-`-contributor` key per `PB-001 §4.3`; otherwise default cleanly to `deepseek-v4-pro`)* | `packages/cli/**`, `benchmarks/**`, `scripts/check-perf-budget.mjs`, `.github/workflows/ci.yml` | `packages/ir/**`, `packages/static-gate/**`, `packages/adapters/**`, `packages/eval-engine/**`, `packages/hardener/**` | Branches from `v0.1.0-eval-gate` (Day 15 AM): wires `ingest/scan/eval/apply-patch` + 20-skill fixtures/site Days 15–21 → rebases `W5` Day 22 to wire `harden` & run benchmark Days 23–26 | Days 15–27 |

### 4.1 Sprint 03 Checkpoints & Merge Order
1. **Day 18 (Mid-Sprint 15–20% Tech-Debt & Scope Audit per `PB-002 §5.1`):** Founder dedicates 1 full day to pruning stale worktrees, verifying `D_opt`/`D_holdout` zero-overlap, updating `Dockerfile.runner` base image, and confirming zero leakage into `PB-001 §5.2` Cut-List items.
2. **Day 21 PM (`W5` Merge Checkpoint):** `W5` passes all `OP-1..OP-5` unit tests, anti-lobotomy negative tests, and live `ponytail` HIPAA Mode 2 hardening (`<3m`, `pass^3 = 1.00`, `Character >= 0.90`, `tokens <= 1.25×`). Founder completes 12-Point PR Checklist and squash-merges `W5` to `main`.
3. **Day 22 (`W6` Rebase & Single-Binary Smoke):** `W6` rebases onto `main`, wires `skillforge harden` + `diff`, passes cross-OS `bun build --compile` smoke test, and completes `benchmarks/license-audit.json`.
4. **Days 23–26 (Flagship 20-Skill Benchmark Run):** Founder executes `LIVE_LLM=1 skillforge benchmark --manifest benchmarks/manifest.json --max-usd 150` across `gemini:antigravity` and `opencode:deepseek-v4-pro`, inspects every failure trace honestly, sends courteous Track 3 pre-notifications to flagship maintainers (`DietrichGebert`, etc.), and builds `benchmarks/report-site/dist/`.
5. **Days 27–28 (Launch & Release Tag `v0.2.0`):** Cut signed SemVer tag `v0.2.0`, publish public repo + leaderboard + flagship `ponytail` write-up on HN (`Show HN`), X, Reddit, and Antigravity/OpenCode Discords, and begin targeted 30-CISO outreach for the Day-30 Gate.

### 4.2 Sprint 03 Definition of Done (DoD) Verification Commands
```sh
# 1. Full monorepo typecheck & offline deterministic test suite (<30s, $0.00)
pnpm typecheck
pnpm test

# 2. Hardener anti-lobotomy, token-cap, patch-idempotency & fallback proofs
pnpm --filter @skillforge/hardener test -- pareto-loop.test.ts patch-emitter.test.ts agents.test.ts

# 3. Single-binary cross-platform build, startup latency (<100ms) & exit-code snapshots
pnpm --filter @skillforge/cli run build:binary
pnpm --filter @skillforge/cli test -- exit-codes.test.ts apply-patch.test.ts sarif.test.ts

# 4. Pre-publish SPDX license audit & Charter / Perf / Wording CI Guards
node scripts/lint-zero-claude.mjs
node scripts/lint-legal-wording.mjs
node scripts/lint-ir-boundary.mjs
node scripts/check-perf-budget.mjs \
  --report ./benchmarks/results/ci-smoke-latest.json \
  --max-l1-p95-ms 5000 \
  --max-t1-p50-ms 120000 \
  --max-t1-cogs-usd 0.20 \
  --min-warm-cache-hit 0.80 \
  --require-arm-a-reuse 1.00

# 5. Live Mode 2 Hardening Gate + 20-Skill Benchmark Build Check
LIVE_LLM=1 pnpm --filter @skillforge/hardener test -- ponytail-hipaa-mode2.e2e.test.ts
pnpm --filter @skillforge/benchmarks run build:site
```

---

## 5. Sprint Risks, Kill/Pivot Checkpoints & Handoff to Next Sprint (Phase 2)

### 5.1 Sprint Risks & Concrete Mitigations

| Risk | Likelihood | Impact | Concrete Mitigation Built Into Sprint 03 |
| :--- | :---: | :---: | :--- |
| **Hardening fails to preserve `≥90%` Character or overfits `D_opt` (`P1 Death #2`)** | Medium | Critical (destroys trust) | Strict blind `D_holdout` + `CharacterPreservation >= 0.90` + `tokens <= 1.25×` gate enforced mechanically; honest fallback to *"Verified + Manual Patch Required"* showcased transparently in the benchmark rather than hiding failures. |
| **20-Skill Benchmark COGS exceeds `$150` budget** | Medium | Medium (solo-founder burn) | Hard `--max-usd 150` circuit breaker in `benchmarks/runner.ts`; 100% Shared Arm A reuse (`1×` not `20×`); Flash screening + 80%+ Gemini/DeepSeek prefix caching; e-value early stopping halts failing skills in 5–6 tasks. |
| **Maintainer backlash or IP complaint upon public benchmark launch (`P1 Death #7`)** | Low–Med | High (reputation/legal) | Run `benchmarks/license-audit.json` pre-launch; publish **only** original `skill.patch`/`skill.diff.md`/`scorecard.json` (zero unauthorized forked bytes); courteous pre-launch maintainer outreach praising skill utility on non-regulated repos (`PB-002 §4.3` Track 3). |
| **`muse-spark-1.3` Console API key expired or `-contributor` privacy-restricted** | High | Low (already foreseen in `00-EXECUTIVE-SUMMARY §1`) | Pre-flight check enforced in W6 spec; instant fallback to `opencode-go/deepseek-v4-pro` with zero schedule delay. |

### 5.2 Day-30 Falsifiable Go / Pivot Checkpoint (`PB-001 §5.1` — Phase 2 Unlock Gate)
At the close of Sprint 03 / Day 30, the Founder scores all 3 falsifiable GO criteria before writing a single line of Phase 2 (`Sprint 04`) code:
1. **Public Reproducible Benchmark Live:** `≥20` skills (16 real OSS + 4 red-team + 3 `SKILLCLASH` pairs), `≥10` before/after diffs (`ponytail` flagship), explicitly publishing **both clean passes and honest SkillForge hardener failures**.
2. **Written Enterprise Buyer Pull:** **`≥3` written statements** from CISOs, AppSec leads, or Heads of AI Platform confirming *"we cannot deploy community skills into regulated repos without verifiable evidence/hardening."*
3. **Developer & Maintainer Signal:** **`≥2,000` benchmark views** + **`≥5` skill maintainer requests** for verified enterprise overlays.

* **Mandatory NO-GO / Pivot Trigger (`P1 §5`, `R3 §1.3`):**
  * **Zero CISO/AppSec buyer pull after 30 days → Execute Pre-Committed Pivot:** drop heavy auto-hardening ambition and reposition purely as **Counterfactual Verifier + Offline Attestation Broker** before building Phase 2 cloud/compiler infrastructure.
  * **Deterministic `OP-1..OP-5` fixes `<50%` of failing skills (`ADR-003` revisit trigger) →** Keep honest `"Verified + Manual Patch Required"` posture and invest in gated reflective `OP-6` templates in Sprint 04 rather than lowering safety bounds.

### 5.3 Concrete Handoff to Phase 2 (`SPRINT-04`: Stack Compiler, Sigstore Attestation & GitHub Action CI Gate)
* **Shipped v0.2.0 Baseline Handed Off to Sprint 04:**
  1. Proven, battle-tested single-binary CLI (`@skillforge/cli`), `CapabilityIR` (`@skillforge/ir`), L1 Gate + 3 Policy Packs (`@skillforge/static-gate`), Dual-Harness Warm-Pool Sandbox (`@skillforge/adapters`), Fast Counterfactual Engine (`@skillforge/eval-engine`), and Deterministic-First Hardener (`@skillforge/hardener`) with all 8 Invariants (`I-1..I-8`) enforced in CI.
  2. Live empirical dataset (`benchmarks/results/latest.json`) including measured `SKILLCLASH` degradation across 3 real co-loaded skill pairs—providing exact ground-truth regression fixtures for Sprint 04's **`@skillforge/stack-compiler`** (`skillforge compile`).
  3. Validated design-partner pipeline (`3–5` FinTech/HealthTech pilots) ready for Sprint 04–05's **`@skillforge/attest`** (`CycloneDX v1.6+ AIBOM + SLSA v1.0 + in-toto v1 + Sigstore DSSE` + Internal Product Agent #7 Audit Narrator) and **`skillforge/verify-action@v1`** targeting the **Day-60 Paid Pilots & `<120s / <$0.20/PR` CI Gate**.
