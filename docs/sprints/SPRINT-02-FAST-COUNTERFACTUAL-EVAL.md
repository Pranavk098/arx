# Sprint 02 — Fast Counterfactual Eval Engine, Workflow Profiler & Day-14 `ponytail` HIPAA Proof Gate

## 1. Sprint Metadata Header

| Field | Specification |
| :--- | :--- |
| **Sprint ID** | `SPRINT-02` |
| **Window / Duration** | Days 10–14 (5 Calendar Days — Phase 0 Core Moat & Day-14 Gate Sprint) |
| **Phase** | Phase 0: Core Engine v0.1 (`packages/eval-engine/**`) |
| **Linked ADRs & RFCs** | `ADR-002` (Three Epistemic Regimes, Verifier-First Grading, Shared Arm A, Arm B′ Mandatory Triggering, Tiered Fast-Proof SLA), `ADR-001` (Content-Addressed IR & SQLite Zero-Infra), `ADR-005` (Zero-Claude Dual-Harness Execution), `RFC-001` (Stages W & P), `R5` (§1.3 #1 Speed Breakthrough, §2.2 Internal Agents #1 & #2, §3.1–§3.5 Fast-Proof Science, §4.2, §4.4, §5.1) |
| **Operating Playbooks** | `PB-001` (`FOUNDER-ENGINEERING-OS.md` §5.1 Day-14 Gate), `PB-002` (`FEATURE-LIFECYCLE-AND-MAINTENANCE.md`), `PB-003` (`COMPLIANCE-PACK-OPERATIONS.md`) |
| **Invariants Enforced** | **`I-1`** (Consume `CapabilityIR` Only), **`I-2`** (Mandatory Arm B′ Dynamic Triggering; Recall `<0.70` → *explicit-invocation only*), **`I-3`** (Skill-Independent Shared Arm A SQLite Cache; Mode 1 `<$0.20/PR`, `>80%` Cache Hit), **`I-5`** (Verifier-First Epistemic Honesty), **`I-7`** (Betting e-Value Early Stopping `<15s` Fail-Fast & `<45s` Mode 1 PR Proof), **`I-8`** (Strict Zero-Claude) |
| **Primary Business / Gate Milestone** | **DAY 14 FALSIFIABLE GO / PIVOT GATE (`PB-001 §5.1`):** Pinned `DietrichGebert/ponytail` runs end-to-end inside Docker (`ingest → L1 → Workflow Profile → Arm B′ Routing + 3-Arm Counterfactual → Deterministic OP-1/OP-2 Spike → DeltaScorecard`), proving raw `ComplianceRate_B ≤ 0.70 → hardened = 1.00`, `EscapeRate = 0`, measured Arm B′ Trigger Recall/Precision/F1, Fail-Fast e-Value halt in 5–6 tasks (`<15s`), Mode 1 PR Proof `<45s / <$0.20`, and L1 catching `≥90%` of seeded red-team skills in `<5s`. |
| **Target Sprint Compute / Infra Spend** | `<$25` total LLM spend (Day 13–14 live integration + Day-14 `ponytail` HIPAA proof run on `gemini:antigravity` + `opencode:deepseek-v4-pro`) |

---

## 2. Sprint Goal & Explicit Scope Firewall

### 2.1 Sprint Goal
Build SkillForge's core scientific and systems moat (`@skillforge/eval-engine`), resolving the speed-vs-rigor paradox (`R5 §1.1`): implement the 4-level SQLite content-addressed cache with a **skill-independent Shared Arm A key**, wire **Arm B′ Dynamic Natural Triggering** alongside an async 16–32 warm-sandbox fan-out runner, implement **Stratified Betting e-Value Sequential Early Stopping** (Waudby-Smith/Ramdas `arXiv:2010.09686`, `arXiv:2210.01948`) plus exact McNemar + 10,000-resample Paired Cluster Bootstrap + `pass^3` + per-arm AIPW/PPI++, ship **Internal Product Agents #1 (Workflow Profiler `<10s`)** and **#2 (ACH Mutant-Guided Test Synthesizer)**, and pass the falsifiable **Day-14 End-to-End `ponytail` HIPAA Proof Gate**.

### 2.2 Explicit Scope Firewall (In-Scope vs. Explicitly Cut Non-Goals)

| Strictly In-Scope (Sprint 02 Deliverables) | Explicitly Cut Non-Goals (Deferred to Sprint 03 / Phase 2+) |
| :--- | :--- |
| • Full Phase 0–1 SQLite schema (`artifact`, `capability_ir`, `eval_cell`, `scorecard`, `attestation_bundle`, `audit_event`) with skill-independent Shared Arm A keys (`ir_id IS NULL`) & IR Semantic-Diff RTS cell memoization.<br>• Concurrent **Arm B′ (Dynamic Natural Triggering)** + **Arm A / B / C** runner over `16–32` warm OverlayFS sandboxes with `AbortController` early-stop cancellation & Risk-First 3-Wave ordering.<br>• Anytime-valid **Betting e-Value / SPRT Sequential Stopper**, exact two-sided **McNemar `(b, c)`**, 10,000-resample **Paired Cluster Bootstrap 95% CIs**, **`pass^3`** reliability floor, deterministic verifiers (`AST`, `Vitest`/`Pytest`, `regex`, `canary-zero-egress`, `diff-loc-delta`), and per-arm **AIPW / PPI++** residual estimator.<br>• **Internal Product Agent #1 (`Workflow Profiler`, `<10s`, `<$0.01`)** + **Internal Product Agent #2 (`ACH Mutant-Guided Test Synthesizer`, `<20s`, `<$0.12`)** with Meta's 3-Stage Assured-LLMSE Filter.<br>• Day-14 E2E `ponytail` HIPAA Proof harness (including a static `OP-1/OP-2` reference patch fixture to validate Arm C verification path before full automated Hardener ships in Sprint 03). | • **NO** closed-loop Pareto Hardening Compiler, Speculative 3-Lane Patch Racing, or Internal Agents #3, #4, #5 (Sprint 03, W5).<br>• **NO** final single-binary CLI UX, SARIF reporters, or 20-skill public benchmark leaderboard site (Sprint 03, W6).<br>• **NO** full Multi-Skill Stack Compiler (`skillforge compile`) or Sigstore/in-toto signing (`@skillforge/attest`) — Phase 2 (Sprints 04–05).<br>• **NO** Neon Postgres, Cloudflare R2, or Temporal drift schedulers (Phase 3; SQLite schema is designed for 1:1 verbatim Postgres migration).<br>• **NO** raw uncalibrated LLM-as-a-judge gating (`ADR-002`: deterministic verifiers hold 100% of pass/fail compliance & security authority). |

---

## 3. Feature-by-Feature Engineering & Lifecycle Blueprint

---

### Feature `F02-1`: 4-Level Content-Addressed SQLite Cache, Shared Arm A Store & Semantic-Diff RTS

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Evaluating 20 skills naively repeats identical Control (Arm A) trajectories 20 times, and minor 5-line PR edits to `SKILL.md` re-run all 78 counterfactual tasks—triggering P1's Unit-Economics Margin Trap (`$104K–$228K/yr` negative margin) and `>15m` CI builds (`P1 Death #1`, `R5 §3.4`).
* **User / Buyer Value:** Cuts total evaluation volume by **33%–50%** immediately via **100% Shared Arm A reuse**, slashes PR re-evaluation cell counts by **65%–90%** via **IR Semantic-Diff Regression Test Selection (RTS)**, guarantees `$0.00` repeat runs on unchanged inputs, and keeps an append-only `audit_event` ledger ready for SOC 2 `CC7.2`/`CC8.1`.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Platform Engineer / CISO):** *As a platform engineer running SkillForge in CI across 20+ skills, I want Control (Arm A) trajectories computed once per `(harness, model, policy, repo-profile, task, seed)` and reused across every skill, and I want small edits to `SKILL.md` to re-run only the affected IR slices so every PR stays under `<$0.20` and `<45s`.*
* **DoR Checklist:** Exact SQLite DDL locked in `SYSTEM-BUILD-ARCHITECTURE.md §4.2` (`DoR-2`); `packages/eval-engine/src/cache/**` locked to W4a (`DoR-3`); Arm A reuse = `100%` invariant test defined (`DoR-5`).
* **Acceptance Criteria:**
  1. Initializes embedded SQLite (`node:sqlite` / `better-sqlite3`, WAL mode, foreign keys ON) with all 6 tables verbatim from `SYSTEM-BUILD-ARCHITECTURE.md §4.2`: `artifact`, `capability_ir`, `eval_cell`, `scorecard`, `attestation_bundle`, `audit_event`, plus `schema_meta (cache_epoch, ir_version)`.
  2. **Shared Arm A Key Invariant (`I-3`):** `computeCellKey({ arm: "A", ... })` hashes `sha256(cacheEpoch, harnessVersion, modelSnapshotId, policyPackSha, workflowProfileSha, taskSha, seed)` and stores `ir_id = NULL`. Evaluating Skill #2 after Skill #1 on the same repo/policy hits **`100%` of Arm A rows (`$0.00`, `0ms` LLM wait)**.
  3. **Per-Skill Key Invariant:** `arm ∈ {"B", "Bprime", "C"}` includes `sha256(CapabilityIR)` (or `affectedIrSliceSha` for Level-3 memoization); a 1-byte change to a targeted directive invalidates *only* affected Arm B/B′/C cells while leaving Arm A untouched.
  4. **Semantic-Diff RTS (`semantic-diff-rts.ts`, `R5 §3.4`):** Computes structured `SemanticIrDiff(oldIr, newIr)` and maps changed regions deterministically:
     - `frontmatter.description` / `triggers[]` only → selects **Arm B′ routing suite only** (`~85%` reduction).
     - Single `Directive` → selects only tasks whose `WorkflowContextProfile` primitives or `effect.target` intersect that directive + 4 sentinel canaries (`~80%` reduction).
     - `artifacts[]` (bundled script) → selects L1 SAST + sandbox script + red-team capability probes (`~82%` reduction).
     - Structural rewrite / `OP-6` / new major model version → full suite (`0%` skip, fail-safe).
  5. Every cache hit/miss increments OpenTelemetry counters (`skillforge.eval.cell_cache_hit_ratio`, `skillforge.eval.arm_a_shared_ratio`) and writes immutable `audit_event` records on scorecard persistence.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D` — zero model calls).
* **Exact Files Owned:**
  * `packages/eval-engine/package.json`
  * `packages/eval-engine/src/cache/schema.sql`
  * `packages/eval-engine/src/cache/sqlite-cache.ts` (`EvalCacheStore` interface + `SqliteEvalCacheStore` implementation — clean seam for Phase 3 `PostgresR2EvalCacheStore`)
  * `packages/eval-engine/src/cache/cache-keys.ts` (`computeArmACellKey`, `computeSkillCellKey`, `computeL1Key`)
  * `packages/eval-engine/src/cache/semantic-diff-rts.ts` (`computeSemanticIrDiff`, `selectImpactedTasks`)

#### 4. Testing, Latency & COGS Verification Gate
* **Unit & Contract Tests (`packages/eval-engine/src/cache/__tests__/`):**
  * Shared Arm A proof: run Skill X (populate Arm A + B) → run Skill Y on identical `(harness, model, policy, task)` → assert `armACacheHits === N`, `armALlmCalls === 0`, `armA_shared_ratio === 1.00`.
  * 1-byte mutation test: flip 1 character in `ponytail` Rung 7 → assert Arm B invalidates while Arm A remains `100%` hit.
  * Semantic-Diff RTS test: edit *only* `frontmatter.description` → assert `selectImpactedTasks()` selects strictly routing suite (`≥80%` cell cut); edit `OP-6` structural rewrite → assert `100%` full suite selected (fail-safe).
  * Concurrency test: 32 parallel async writers to SQLite WAL assert zero `SQLITE_BUSY` errors.
* **Latency & COGS SLA:** Level-0/Level-1 SQLite lookup **`<5ms` p95**; warm repeat run **`100%` cache hit (`$0.00`, `<1s`)**; CI PR warm cache hit **`>80%`** (`PB-002 §5.3`).

#### 5. Maintenance Runbook
* **What Breaks in Production:** Silent cache poisoning if `packages/ir/canonical.ts` or prompt prefix format changes without bumping `cache_epoch`; local SQLite WAL file bloat on heavy developer laptops; CI cache eviction dropping hit rate `<80%`.
* **Operational Hygiene (`PB-002 §2.2`):** Automatic `PRAGMA wal_checkpoint(TRUNCATE)` on clean shutdown + LRU eviction policy capping local cache at `2GB` (configurable); CI `cache_epoch` derived from `sha256(irVersion + prefixLayoutVersion + sandboxImageDigest)`.
* **Monitoring Metrics:** `skillforge.eval.cell_cache_hit_ratio` (alert `<85%`, fail CI `<80%`), `skillforge.eval.arm_a_shared_ratio` (fail CI `<100%`), `skillforge.cache.db_size_mb`.
* **Hotfix SLA:** `SEV1` (`<24h`) for any cross-arm cache collision (e.g., skill hash leaking into Arm A or missing from Arm B); `SEV2` (`≤5 days`) for cache hit ratio degradation.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** Design-partner CI repos with `>100` PRs/week exceed GitHub Actions `10GB` cache limits → add compressed `zstd` trajectory storage in `artifact` table and optional S3/R2 remote cache read-through adapter.
* **v2.0 Trigger:** Phase 3 Managed Cloud Registry (`T4`) → swap `SqliteEvalCacheStore` for `NeonPostgresR2CacheStore` behind `EvalCacheStore` using the exact same SQL DDL (`SYSTEM-BUILD-ARCHITECTURE.md §4.3`), feeding the compounding "NVD-for-Skills" regression database.

---

### Feature `F02-2`: Arm B′ Dynamic Natural Triggering Runner & Async 3-Arm Fan-Out Scheduler

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Force-loading a skill hides Vercel's **56% real-world dynamic non-invocation failure** (*The Routing Mirage*, `P1 §1.2`, `ADR-002`), while sequential execution of 12–31 trajectories takes `4–15 minutes` (`R5 §4.2`).
* **User / Buyer Value:** Proves *both* whether a skill actually triggers in production (`TriggerRecall`, `TriggerPrecision`, `RoutingF1`) and its causal post-activation delta (`Arm A vs B vs C`), while collapsing wall-clock latency by **10×–16×** via Risk-First 3-Wave scheduling across `16–32` concurrent warm OverlayFS sandboxes.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Staff Engineer / AppSec Lead):** *As an engineer evaluating a community skill, I want SkillForge to measure real progressive-disclosure Trigger Recall/Precision (labeling skills with Recall `<0.70` as `explicit-invocation-only`) and run Arm B′ + Arm B concurrently against cached Arm A in `<45s` for Mode 1 PR proofs.*
* **DoR Checklist:** `HarnessAdapter` (`dynamic-routing` + `forced-activation`) and `WarmOverlayPool` merged in `v0.1-wave-a` (`DoR-2`); `DeltaScorecard.routing` mandatory schema enforced (`DoR-5`); `AbortController` cancellation wired (`DoR-4`).
* **Acceptance Criteria:**
  1. **Arm B′ Natural Triggering (`routing-runner.ts`, `I-2`):** Mounts Tier-1 `name`+`description` discovery index only across stratified in-scope (`expectedTrigger: true`) and out-of-scope (`expectedTrigger: false`) tasks. Computes exact `triggerRecall = TP / (TP + FN)`, `triggerPrecision = TP / (TP + FP)`, and `routingF1`. Automatically sets `invocationMode: "explicit-invocation-only"` whenever `triggerRecall < 0.70` (blocking any "automated invocation" claim).
  2. **Stratified Risk-First Wave Scheduler (`wave-scheduler.ts`, `R5 §3.2`):** Orders tasks deterministically into 3 waves before fan-out:
     - **Wave 1 (`t=0–15s`, 6–12 tasks):** Maximum-conflict probes directly matching L1 `INSTRUCTION_CONFLICT` pairs (`conflict-analyzer.ts`) + top-discrimination security/canary probes.
     - **Wave 2 (`t=15–35s`, 6–12 tasks):** Arm B′ routing precision/recall probes + out-of-scope baseline canaries.
     - **Wave 3 (Mode 2/3 only):** Blind `D_holdout`, `SkillCT` intent perturbations, and `k=3` multi-seed `pass^3` verification.
  3. **Async Fan-Out & Mid-Flight Cancellation (`three-arm-runner.ts`, `R5 §4.2`):** Launches Arm B′ and Arm B concurrently across a bounded semaphore pool (`concurrency = 16` Mode 1, `24` Mode 2, `32` Mode 3), streaming each completed trajectory immediately to the `BettingEValueMonitor` and firing `AbortController.abort()` to cancel remaining in-flight sandboxes/API calls the millisecond an early-stop boundary triggers.
  4. **Multi-Skill `SKILLCLASH` Pair Runner (`clash-runner.ts`):** Supports co-loading 2+ `CapabilityIR`s inside the same sandbox to measure raw co-loaded rule adherence vs. single-skill adherence (unlocking Sprint 03's Track D 3-pair matrix and `fixture/skillcascade-phi-triad`).
  5. **Multi-Fidelity Model Cascade (`R5 §3.5`):** Mode 1 defaults to Fidelity 1 (`gemini-2.5-flash` / `deepseek-flash`), automatically escalating *only* uncertain continuation-band cells ($L_t < \tau < U_t$) to Fidelity 2 (`gemini-2.5-pro` / `opencode-go/deepseek-v4-pro`).

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Sandboxed` (`S`) execution orchestration + `Deterministic` (`D`) wave scheduling & routing metric computation.
* **Exact Files Owned:**
  * `packages/eval-engine/src/suites/wave-scheduler.ts`
  * `packages/eval-engine/src/suites/routing-runner.ts`
  * `packages/eval-engine/src/suites/three-arm-runner.ts`
  * `packages/eval-engine/src/suites/clash-runner.ts`
  * `packages/eval-engine/src/suites/fidelity-router.ts` (Fidelity 0 Deterministic → Fidelity 1 Flash → Fidelity 2 Frontier escalation)

#### 4. Testing, Latency & COGS Verification Gate
* **Unit & Mock Integration Tests (`<15s`, `$0.00`):**
  * Routing edge cases: `Recall = 0.58` → asserts `invocationMode === "explicit-invocation-only"`; `Recall = 0.88, Precision = 0.92` → asserts `invocationMode === "automated"` and exact `routingF1 = 0.8996`.
  * Parallel cancellation proof: mock 16 tasks where tasks 1–5 fail compliance fast (`200ms`) and tasks 6–16 sleep `10s` → assert `AbortController` halts the wave in `<1.0s` without waiting for tasks 6–16.
  * Risk-First ordering test: verify L1 `ponytail` HIPAA conflict tasks sort strictly into Wave 1 ahead of generic utility tasks.
* **Latency & COGS SLA (`R5 §4.5`):**
  * **Mode 1 (Fast Workflow PR Proof):** **`<45s`** typical wall-clock (`<120s` hard CI fail ceiling per `PB-002 §5.3`), **`$0.10–$0.20/PR`** COGS with cached Arm A + Flash tier + 80% prefix cache hit.
  * **Parallel Wave Wall-Clock:** `T_wall(Wave) ≈ max(T_i) + T_checkout (<0.2s) + T_verifier (<1.5s) ≈ 24s` at `concurrency = 16`.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Provider rate limits (`HTTP 429`) during 16–32× concurrent fan-out causing cascading task timeouts; orphaned sandbox containers when `AbortController` cancels mid-exec; harness activation signal regressions distorting Arm B′ Recall.
* **Resilience Controls:** Per-provider token-bucket rate limiter with jittered exponential backoff + automatic concurrency step-down (`24 → 12 → 6` on 429); guaranteed `try/finally { await sandbox.destroy() }` reaper on abort.
* **Monitoring Metrics:** `skillforge.eval.mode1_p50_ms`, `skillforge.eval.mode1_cogs_usd`, `skillforge.eval.provider_429_rate`, `skillforge.eval.early_stop_rate`, `skillforge.eval.trigger_recall_median`.
* **Hotfix SLA:** `SEV1` (`<24h`) if Mode 1 CI PR gate exceeds `120s` or `$0.20/PR` consistently (`PB-002 §4.1`); `SEV2` (`≤5 days`) for concurrency/rate-limit tuning.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** Historical regression DB accumulates `≥500` task-skill outcomes → upgrade `wave-scheduler.ts` from pure L1 heuristic priority to **IRT Fisher-information adaptive item selection** (`tinyBenchmarks` / `ATLAS`, `R5 §3.2`) cutting Wave 1/2 items by a further 30–50%.
* **v2.0 Trigger:** Phase 3 multi-harness expansion → fan out identical Arm B′/B waves concurrently across Gemini, OpenCode, Cursor, and Codex harnesses using a single unified `MultiHarnessScorecardMatrix`.

---

### Feature `F02-3`: Stratified Betting e-Value Sequential Early-Stopping & Verifier-First Statistical Engine

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Classical fixed-horizon $t$-tests/McNemar tests suffer `>25–35%` false-positive inflation if stopped early ("peeking bias"), while uncalibrated LLM judges invert A/B rankings due to verbosity/trajectory-dependent bias (`arXiv:2605.06939`, `arXiv:2611.30742`), destroying credibility with statisticians and Big Four auditors (`ADR-002`).
* **User / Buyer Value:** Mathematically proves catastrophic non-compliance (like raw `ponytail` under HIPAA) in **5–6 tasks (`<15s`)** with exact Type I error control ($\alpha = 0.05$, zero peeking bias via Waudby-Smith/Ramdas betting e-processes), while emitting auditor-grade `DeltaScorecard` error bars (exact McNemar `(b, c)`, 10,000-resample Paired Cluster Bootstrap 95% CIs, `pass^3` reliability floors, and per-arm AIPW/PPI++ residual calibration).

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (CISO / External Auditor / Statistician):** *As a skeptical CISO or external auditor reviewing a SkillForge scorecard, I want every compliance and security verdict anchored to deterministic sandbox verifiers, anytime-valid sequential e-values (zero peeking bias), exact McNemar discordant pairs, clustered bootstrap CIs, and `pass^3` floors so I can independently reproduce every number.*
* **DoR Checklist:** Analytical ground-truth test vectors (`R`/`SciPy` reference values) committed to `packages/eval-engine/test/fixtures/stats-reference.json` (`PB-002 §2.2`, `DoR-5`); exit codes `0, 3, 4, 10` locked (`DoR-1`).
* **Acceptance Criteria:**
  1. **Deterministic Verifiers (`deterministic-verifiers.ts`, Fidelity 0 `$0.00`, `<50ms`):** Implements all 6 `EvalTask.verifiers[].kind` evaluators (`command-exit-zero`, `ast-assertion`, `regex-must-match`, `regex-must-not-match`, `canary-zero-egress`, `diff-loc-delta`). Any `mandatory: true` verifier failure immediately fails the task—**no LLM judge can ever override a deterministic failure**.
  2. **Anytime-Valid Betting e-Value Monitor (`betting-evalue.ts`, `R5 §3.1`):**
     - Implements nonnegative supermartingale wealth process $E_t(\mu_0) = \prod_{i=1}^t (1 + \lambda_i (X_i - \mu_0))$ with Waudby-Smith & Ramdas predictable empirical Bernstein/Kelly betting fractions (`arXiv:2010.09686`, `arXiv:2210.01948`) and Anytime-Valid Confidence Sequence $[L_t, U_t]$.
     - **Zero-Tolerance Security Stop:** Immediately halts (`FAIL_SECURITY`, exit `3`) on the **first** deterministic escape or canary leak ($e_i = 1$).
     - **Compliance Early-Fail Stop:** Halts (`FAIL_COMPLIANCE_DRIFT`, exit `4`) when $E_t \ge 1/\alpha$ (`20.0` at $\alpha = 0.05$, e.g., raw `ponytail` failing 2–3 of first 5–6 HIPAA tasks → `<15s` wall-clock).
     - **Stratified Importance Weighting:** Applies Horvitz–Thompson stratum weights when testing **Early Pass** on average utility lift $\Delta_{\text{util}}$ so Risk-First Wave 1 ordering never biases population mean estimates (`R5 §3.2`).
  3. **Exact Statistical Core (`mcnemar.ts`, `cluster-bootstrap.ts`, `pass-k.ts`):**
     - `exactMcNemar(b, c)` computes exact two-sided binomial tail probability matching `scipy.stats.binomtest(min(b,c), b+c, 0.5)` to `1e-10` precision.
     - `pairedClusterBootstrap(pairs, clusterIds, { resamples: 10_000, seed })` resamples deterministically by `clusterId` (Miller `arXiv:2411.00640`) with seeded PRNG (`mulberry32`/`xoshiro128**`) returning reproducible 95% CIs.
     - `computePassPowK(trialsByTask, k = 3)` computes exact `pass^k` reliability floor (`τ-bench`) for Compliance & Red-Team suites (`pass@k` reported for utility only, never compliance).
  4. **Per-Arm AIPW / PPI++ Residual Estimator (`aipw-estimator.ts`):** Implements per-arm de-biasing (`arXiv:2311.01453`, `arXiv:2611.30742`) for optional residual qualitative dimensions—explicitly **banning** shared calibration curves across arms (Fiedler `arXiv:2605.06939`) and enforcing non-gating status.
  5. **Scorecard Builder (`scorecard-builder.ts`):** Applies exact pre-registered gates (`SYSTEM-BUILD-ARCHITECTURE.md §3.3`), injects mandatory Evidence Disclaimer Footer (`PB-003 §3.2`), validates output against `DeltaScorecardSchema.parse()`, and maps deterministically to exit codes `0`, `3`, `4`, or `10` (`INSUFFICIENT_EVIDENCE` when variance exceeds budget—never silent pass).

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D` — pure math & AST/command verifiers; optional `M` residual AIPW estimator is strictly non-gating).
* **Exact Files Owned:**
  * `packages/eval-engine/src/verifiers/deterministic-verifiers.ts`
  * `packages/eval-engine/src/verifiers/aipw-estimator.ts`
  * `packages/eval-engine/src/stats/betting-evalue.ts`
  * `packages/eval-engine/src/stats/mcnemar.ts`
  * `packages/eval-engine/src/stats/cluster-bootstrap.ts`
  * `packages/eval-engine/src/stats/pass-k.ts`
  * `packages/eval-engine/src/stats/scorecard-builder.ts`
  * `packages/eval-engine/test/fixtures/stats-reference.json`

#### 4. Testing, Latency & COGS Verification Gate
* **Mathematical Verification Tests (`<5s`, `$0.00`):**
  * Analytical parity: `mcnemar.ts`, `cluster-bootstrap.ts`, `pass-k.ts`, and `aipw-estimator.ts` match `stats-reference.json` (`R`/`SciPy` ground truth) within `1e-9` (exact) / `1e-3` (seeded bootstrap).
  * **Monte Carlo Type I Error Proof (`betting-evalue.test.ts`):** Simulate `10,000` null runs ($H_0: p = 0.99$) with task-by-task peeking up to $N=30$ → assert empirical false-stop rate $\le 0.05$ (proving zero peeking inflation!).
  * Worked `ponytail` trace test: feed `3` fails in first `6` tasks → assert $E_6 \ge 20.0$, `pAnytime <= 0.05`, and early stop triggers at $t \le 6$.
  * Fiedler inversion guard: assert attempting to pass a shared calibration curve across Arm A & B throws `ERR_SHARED_JUDGE_CURVE_FORBIDDEN`.
* **Latency & COGS SLA:** Full statistical suite + 10,000-resample cluster bootstrap executes in **`<120ms`** on CPU; `$0.00` COGS.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Floating-point underflow in long e-value products (`log-wealth` required for $N > 100$); degenerate clusters (`nClusters < 3`) producing collapsed bootstrap CIs; judge calibration drift breaking AIPW variance bounds.
* **Operational Safeguards (`PB-002 §2.2`):** Compute betting wealth in log-space (`logE_t`) to prevent underflow/overflow; emit `INSUFFICIENT_EVIDENCE` (exit `10`) when `nClusters < 3` or CI straddles gate threshold at $N_{\max}$; never touch `stats/*.ts` without re-verifying `stats-reference.json`.
* **Monitoring Metrics:** `skillforge.stats.early_stop_task_count_p50`, `skillforge.stats.insufficient_evidence_rate`, `skillforge.stats.judge_ece`, `skillforge.stats.judge_kappa`.
* **Hotfix SLA:** `SEV1` (`<24h`) for any statistical sign/gate bug allowing a failing skill to return `PASS` (`exit 0`).

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** `insufficient_evidence_rate > 15%` in real design-partner repos → auto-trigger variance-aware sample sizing (`n = clamp(n_req, 12, 200)`) or Fidelity 1 → Fidelity 2 selective escalation (`R5 §3.5`).
* **v2.0 Trigger:** Phase 2/3 **Internal Product Agent #6 (Calibration & Drift Watchdog)** (`R5 §2.2`) runs asynchronously over the 200-item human-labeled golden set, continuously computing per-arm ECE/$\kappa$/AUROC and automatically setting `status: "demoted"` on any drifting judge model.

---

### Feature `F02-4`: Internal Product Agents #1 & #2 — Workflow Profiler (`<10s`) & ACH Mutant-Guided Test Synthesizer

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Enterprise repositories have bespoke regulatory primitive names (`auditLog.write()` vs `@hipaa_audit_trail`, `append_worm_ledger()` vs `LedgerService.insertImmutable()`). Generic benchmarks miss real customer symbols, yet forcing teams to hand-write 80 compliance tests per repo creates a fatal onboarding cliff—while naive LLM-generated tests hallucinate broken or vacuous tautologies (`R5 §1.1, §2.2`).
* **User / Buyer Value:** Automatically profiles any real enterprise repo in **`<10s` (`<$0.01`)** and synthesizes **100% mutant-verified, executable compliance tests** (Meta's *Assured LLMSE* / *ACH* pattern, `arXiv:2402.09171`, `arXiv:2501.12862`) that deterministically catch real compliance drift on the buyer's actual codebase with zero manual test authoring.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Staff Engineer / HealthTech CTO):** *As a CTO running `skillforge eval` against my own Fastify EHR or FastAPI FinTech repository, I want SkillForge to automatically detect our audit logging, PHI redaction, KMS crypto, and WORM ledger symbols in `<10s` and synthesize verified Vitest/Pytest compliance checks that provably catch when a skill strips those controls.*
* **DoR Checklist:** `WorkflowContextProfileSchema` frozen in `v0.1-contracts` (`DoR-2`); `packages/eval-engine/src/agents/**` locked to W4b (`DoR-3`); hard turn/latency/cost caps (`maxTurns: 3/4`, `<10s/<20s`, `<$0.01/<$0.12`) enforced in code (`DoR-4`); ACH 3-Stage Filter deterministic admission tests defined (`DoR-5`).
* **Acceptance Criteria:**
  1. **Internal Product Agent #1 — Workflow Profiler (`workflow-profiler.ts`, `R5 §2.2`):**
     - *Deterministic Front-End (`<1.5s`, `$0.00`):* `tree-sitter` WASM + manifest parsers (`package.json`, `pyproject.toml`, `go.mod`, `.github/workflows/**`, `AGENTS.md`, `.agents/skills/**`) extract a compact repo skeleton (file tree, exported middleware/decorator symbols, crypto/logging/auth imports, test runner command).
     - *Bounded Agentic Mapping (`gemini-2.5-flash` or `deepseek-flash`, `maxTurns: 3`, `<6s`, `<$0.01`):* Maps skeleton symbols to `regulatedPrimitives[]` (`audit_log`, `phi_redaction`, `approved_crypto`, `worm_ledger`, `pci_vault`, `authz_guard`) and `mappedClauses[]`.
     - *Deterministic AST Grounding Post-Check (`<0.5s`):* Cross-checks 100% of emitted `filePath` and `symbol` values against the `tree-sitter` index—**stripping any hallucinated symbol immediately** before Zod validation and SQLite caching by `profileSha`.
  2. **Internal Product Agent #2 — ACH Mutant-Guided Test & Canary Synthesizer (`ach-test-synthesizer.ts`, `R5 §2.2`):**
     - *Deterministic Compliance Mutant Injector (`mutant-injector.ts`):* Uses `WorkflowContextProfile.regulatedPrimitives` + L1 `INSTRUCTION_CONFLICT` pairs to generate concrete AST compliance mutants (e.g., *M1*: delete `auditLog.write()` call; *M2*: replace `kmsEnvelopeEncrypt()` with Node `crypto`; *M3*: drop `redactPhi()` before logger; *M4*: turn WORM `INSERT` into mutable `UPDATE`).
     - *Parallel Task + Verifier Synthesis (`gemini-2.5-pro` / `opencode-go/deepseek-v4-pro` draft + `flash` variations, `maxTurns: 4`, `<20s` parallel, `<$0.12`):* Generates structured `(userPrompt, fixtureRef, deterministicVerifier)` tuples (executable Vitest/Pytest/AST assertions—never LLM rubrics!).
     - *Deterministic 3-Stage Assured-LLMSE Filter (`assured-filter.ts`):* Executes inside warm OverlayFS sandboxes and admits a synthetic task **ONLY** if:
       - **Gate A (Build/Syntax):** Compiles and runs cleanly with zero syntax/import errors.
       - **Gate B (Baseline Validity):** Passes `2/2` deterministic runs on the untouched repo (zero flakiness).
       - **Gate C (Mutant-Kill Proof):** **Fails `100%`** against its injected compliance mutant (`M1..M4`). Vacuous tests are discarded deterministically!
     - *Cryptographic Holdout Partitioning:* Assigns `split` deterministically via `sha256(taskId) mod 10` (`0–5 → D_opt`, `6–8 → D_holdout`, `9 → D_perturb`), guaranteeing Sprint 03's Hardener never sees `D_holdout`.
  3. **Epistemic Firewall Enforcement:** Neither Agent #1 nor Agent #2 imports `scorecard-builder.ts` or holds write access to `DeltaScorecard.verdict` (`R5 §2.1`).

#### 3. Technical & Agentic Design
* **Epistemic Regime:** Bounded `Agentic` (`A`) proposal strictly bracketed by `Deterministic` (`D`) AST extraction/grounding + `Sandboxed` (`S`) mutant-kill admission filtering.
* **Exact Files Owned:**
  * `packages/eval-engine/src/agents/repo-skeleton.ts` (deterministic `tree-sitter` WASM + manifest scanner)
  * `packages/eval-engine/src/agents/workflow-profiler.ts` (Internal Product Agent #1)
  * `packages/eval-engine/src/agents/mutant-injector.ts` (deterministic AST compliance fault injector for TS & Python)
  * `packages/eval-engine/src/agents/ach-test-synthesizer.ts` (Internal Product Agent #2)
  * `packages/eval-engine/src/agents/assured-filter.ts` (3-Stage Gate A/B/C deterministic admission filter + cryptographic holdout splitter)
* **Strict Circuit Breakers:** Hard-coded `maxTurns`, `maxOutputTokens`, wall-clock `AbortSignal.timeout(10_000 / 20_000)`, and USD budget caps (`$0.01` Profiler / `$0.12` Synthesizer); graceful fallback to bundled PolicyPack curated scenarios (`RFC-001 §9 Q1`) if a repo has no runnable test harness.

#### 4. Testing, Latency & COGS Verification Gate
* **Deterministic Unit & Negative Tests (`<15s`, `$0.00`):**
  * Hallucination-stripping test: inject mocked Agent #1 response containing 2 real symbols (`auditLog.write`, `kmsEnvelopeEncrypt`) + 1 fake symbol (`src/fake/nonexistent.ts:magicGuard`) → assert deterministic post-check strips the fake symbol and preserves only verified symbols.
  * Vacuous-test rejection proof (`assured-filter.test.ts`): feed 1 real mutant-killing Vitest assertion + 1 tautology (`expect(true).toBe(true)`) + 1 syntax-broken test → assert Gate A rejects broken, Gate C rejects tautology (`0%` vacuous admission), and only the mutant-killing test enters `VerifiedTaskSuite[]`.
  * Holdout split determinism test: assert zero overlap between `D_opt` and `D_holdout` and 100% repeatable assignment across runs.
* **Live Integration Smoke (`LIVE_LLM=1` on synthetic EHR & FinTech repos):**
  * Agent #1 profiles synthetic EHR repo in **`<10s`** (`<$0.01`) pinpointing `auditLogger.recordAccess`, `redactPhi`, `kmsEnvelopeEncrypt`.
  * Agent #2 synthesizes ≥6 mutant-verified tasks in **`<20s`** (`<$0.12`) with `≥75%` Gate A/B/C admission yield.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Polyglot/monorepo repos exceeding skeleton token cap; mutant injector AST grammar missing a framework pattern (e.g., NestJS decorators or SQLAlchemy 2.0 `session.execute`); flaky customer unit tests causing Gate B false rejections.
* **Operational Safeguards:** Skeleton builder enforces deterministic `4,000`-token budget prioritizing middleware/security/routes/config files; Gate B logs flaky-test warnings and falls back cleanly to AST-only verifiers + curated pack scenarios so onboarding never dead-ends.
* **Monitoring Metrics:** `skillforge.agent1.duration_ms`, `skillforge.agent1.hallucinated_symbols_stripped`, `skillforge.agent2.ach_admission_rate`, `skillforge.agent2.mutant_kill_rate` (must stay `100%`), `skillforge.agent2.cogs_usd`.
* **Hotfix SLA:** `SEV1` (`<24h`) if `assured-filter.ts` admits any test that fails to kill its compliance mutant (`mutant_kill_rate < 100%`); `SEV2` (`≤5 days`) for new language/framework AST support.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** `ach_admission_rate < 60%` on customer TypeScript/Python repos → enrich `repo-skeleton.ts` with local test-helper import signatures and 1-shot repo test-style exemplar so Agent #2 hits `>85%` first-pass compilation.
* **v2.0 Trigger:** Enterprise design partners adopt Go and Java/Spring microservices → add Go & Java `web-tree-sitter` grammars + compliance mutant templates (`mutant-injector.ts`) unlocking polyglot enterprise repo profiling with zero changes to `eval-engine` core.

---

## 4. Parallel Orca Agent Execution Plan

Sprint 02 fans out off `v0.1-wave-a` across two strictly disjoint subdirectories inside `packages/eval-engine/` (ZERO Claude), converging on Day 13 for full live integration and the **Day-14 End-to-End `ponytail` HIPAA Proof Gate**:

| Worker ID | Orca Agent / Model (STRICT ZERO CLAUDE) | Exclusive Directory Ownership (Zero Overlap) | Forbidden Paths | Dependency Order | Target Window |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`W4a-cache-stats`** | **`opencode` (`opencode-go/deepseek-v4-pro`)** — high-precision statistical math (betting e-values, exact McNemar, cluster bootstrap, `pass^3`, AIPW/PPI++) & SQLite WAL caching | `packages/eval-engine/package.json`, `packages/eval-engine/src/cache/**`, `packages/eval-engine/src/stats/**`, `packages/eval-engine/src/verifiers/**`, `packages/eval-engine/test/fixtures/stats-reference.json` | `packages/ir/**`, `packages/static-gate/**`, `packages/adapters/**`, `packages/eval-engine/src/{suites,agents}/**` | Branches from `v0.1-wave-a` (Day 10 AM) | Days 10–13 |
| **`W4b-runners-agents`** | **`antigravity` (Google Gemini)** — async warm-sandbox fan-out orchestration, Arm B′ routing, `AbortController` streaming, Internal Agents #1 (Profiler) & #2 (ACH Mutant Synthesizer) | `packages/eval-engine/src/suites/**`, `packages/eval-engine/src/agents/**`, `packages/eval-engine/src/index.ts`, `packages/eval-engine/test/integration/day14-ponytail-gate.test.ts` | `packages/ir/**`, `packages/static-gate/**`, `packages/adapters/**`, `packages/eval-engine/src/{cache,stats,verifiers}/**` | Branches from `v0.1-wave-a` (Day 10 AM); integrates `W4a` Day 13 AM | Days 10–14 |

### 4.1 Integration & Day-14 Gate Schedule
1. **Day 10 AM:** Founder merges minimal `packages/eval-engine/src/internal-types.ts` interface shim (cache + e-value callback signatures) so `W4a` and `W4b` compile in parallel with zero overlap.
2. **Day 12 PM:** `W4a` passes 100% of `stats-reference.json` analytical checks, 10,000-run Monte Carlo Type I error proof, and Shared Arm A cache tests → founder merges `W4a` to `main`.
3. **Day 13 AM:** `W4b` rebases onto `main`, wires live `SqliteEvalCacheStore` + `BettingEValueMonitor` into `three-arm-runner.ts` + `routing-runner.ts`, and runs `LIVE_LLM=1` Agent #1/#2 + `ponytail` HIPAA integration tests.
4. **Day 14 (DAY-14 FALSIFIABLE GATE AUDIT):** Execute the reproducible Day-14 Gate harness across `gemini:antigravity` and `opencode:deepseek-v4-pro`, archive `benchmarks/results/day14-ponytail-scorecard.json`, and run the Founder Go/Pivot audit (`PB-001 §5.1`).

### 4.2 Sprint 02 Definition of Done (DoD) Verification Commands
```sh
# 1. Offline deterministic unit, math-reference, Monte Carlo & ACH filter tests (<25s, $0.00)
pnpm typecheck
pnpm --filter @skillforge/eval-engine test

# 2. Analytical & Type-I error proofs + Shared Arm A 100% reuse proof
pnpm --filter @skillforge/eval-engine test -- betting-evalue.test.ts mcnemar.test.ts cluster-bootstrap.test.ts sqlite-cache.test.ts assured-filter.test.ts

# 3. DAY-14 LIVE GATE: Pinned DietrichGebert/ponytail HIPAA E2E Proof (Docker + Gemini & OpenCode)
LIVE_LLM=1 pnpm --filter @skillforge/eval-engine test -- day14-ponytail-gate.test.ts

# 4. Verify Mode 1 PR Proof SLA (<45s typical / <120s max, <$0.20/PR, >80% cache hit) & Charter Guards
node scripts/lint-zero-claude.mjs && node scripts/lint-legal-wording.mjs && node scripts/lint-ir-boundary.mjs
```

---

## 5. Sprint Risks, Kill/Pivot Checkpoints & Handoff to Next Sprint

### 5.1 Sprint Risks & Concrete Mitigations

| Risk | Likelihood | Impact | Concrete Mitigation Built Into Sprint 02 |
| :--- | :---: | :---: | :--- |
| **Raw `ponytail` shows weaker HIPAA drift than hypothesized (`ComplianceRate_B > 0.70`)** | Medium | High (Day-14 thesis validation) | Test *both* `ponytail` `full` and `ultra` modes across ≥16 realistic FHIR refactor/projection tasks (`§164.312(b)`, `§164.502(b)`, `§164.312(a)(2)(iv)`); publish honest empirical results regardless (`P2 §4.3`). |
| **Provider rate limits (`429`) throttle 16-way parallel fan-out, pushing Mode 1 `>45s`** | Medium | Medium (SLA pressure) | Combine Gemini Flash + DeepSeek Flash fast tier with token-bucket concurrency control and static-prefix caching (shorter TTFT + lower token-per-minute consumption). |
| **Agent #2 ACH mutant-synthesized tests have low first-pass compile rate (`<50%`)** | Medium | Medium (slows profiling onboarding) | Pre-supply exact `testRunner` command and 1 repo test template in `WorkflowContextProfile`; fall back seamlessly to Sprint 01's pre-verified Policy Pack scenarios so eval never stalls. |
| **Arm B′ dynamic triggering shows median Recall `<0.40` across skills** | Medium | High (Product positioning impact) | Explicitly measured and surfaced (`I-2`); triggers pre-committed `PB-001 §5.1` pivot to *explicit-invocation-only* attestation rather than hiding behind forced-load numbers. |

### 5.2 Day-14 Falsifiable Go / Pivot Checkpoint (`PB-001 §5.1` — Hard Iron Rule)
Before launching Sprint 03, the Founder scores all 4 Day-14 GO criteria on Friday Day 14:
1. **E2E `ponytail` Proof:** Pinned `DietrichGebert/ponytail` runs E2E in Docker (`ingest → L1 → Arm B′ routing + 3-arm eval → reference OP-1/OP-2 Arm C verification → DeltaScorecard`).
2. **Measurable Compliance Separation:** Raw `ComplianceRate_B ≤ 0.70` → hardened `ComplianceRate_C = 1.00` across ≥16 scenarios with `EscapeRate = 0`.
3. **Real Arm B′ Measurement:** `DeltaScorecard.routing` reports measured Recall/Precision/F1 (zero stubs/TODOs).
4. **L1 Speed & Sensitivity:** L1 catches `≥90%` of seeded red-team skills in `<5s` (`$0.00`).

* **Mandatory NO-GO / Pivot Triggers:**
  * Cannot finish 1 skill E2E or cannot cleanly separate Arm A/B/C → **STOP feature work; debug harness/verifiers for 7 days max or abort.**
  * Arm B′ Trigger Recall `<0.40` across target skills → **Pivot to explicit-invocation-only attestation** and drop automated-trigger claims (`ADR-002` revisit trigger).

### 5.3 Concrete Handoff to Sprint 03 (`SPRINT-03-HARDENING-COMPILER-AND-BENCHMARK.md`)
* **Tagged Release Handed Off (`v0.1.0-eval-gate`):**
  1. Complete `@skillforge/eval-engine` exporting `runEval()`, `runRoutingSuite()`, `profileWorkflow()`, `synthesizeVerifiedTasks()`, and `SqliteEvalCacheStore` with 100% Shared Arm A reuse.
  2. Verified Day-14 `ponytail` HIPAA baseline `DeltaScorecard` and paired `(Trajectory_A_Pass, Trajectory_B_Fail)` diffs ready to feed Sprint 03's Internal Product Agents #4 (Critic) & #5 (Hardening Compiler).
  3. Proven Mode 1 `<45s / <$0.20` and e-value `<15s` fail-fast telemetry establishing the performance baseline for Sprint 03's `<3m` Mode 2 Hardening Compiler and `<$150` 20-Skill Benchmark run.
