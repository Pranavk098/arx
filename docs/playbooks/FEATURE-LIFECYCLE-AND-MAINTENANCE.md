# Feature Lifecycle, Maintenance & Incident Response Playbook

**Document ID:** `PB-002`  
**Owner:** Founder / Engineering Lead  
**Applies To:** All SkillForge subsystems (`ir`, `static-gate`, `adapters`, `eval-engine`, `hardener`, `stack-compiler`, `attest`, `cli`, `benchmarks`)  
**Status:** Active Operating Standard  
**Companion Playbooks:** `FOUNDER-ENGINEERING-OS.md` (`PB-001`), `COMPLIANCE-PACK-OPERATIONS.md` (`PB-003`)

---

## 1. End-to-End Feature Lifecycle (6 Stages)

Every SkillForge capability—whether a new L1 scanner rule, a new harness adapter, a stack-compiler pass, or a CLI reporter—progresses through **six deterministic stages** separated by fail-closed gates (`DoR`, `CI`, `DoD`, and `Production Telemetry`).

```mermaid
flowchart LR
    S0["Stage 0<br/>Discovery &<br/>Proposal"]
    S1["Stage 1<br/>Spec &<br/>DoR Gate"]
    S2["Stage 2<br/>Parallel Build<br/>& Test (Orca)"]
    S3["Stage 3<br/>DoD &<br/>Release Gate"]
    S4["Stage 4<br/>Telemetry &<br/>Maintenance"]
    S5["Stage 5<br/>Continuous Improvement<br/>& v2 Iteration"]

    S0 --> S1
    S1 -- "10-Point DoR Pass" --> S2
    S2 -- "CI + Sandbox Green" --> S3
    S3 -- "12-Point DoD Pass" --> S4
    S4 --> S5
    S5 -- "Regression-to-Fixture /<br/>v2 Mini-RFC" --> S0
```

### Stage 0: Discovery & Proposal
* **Inputs:** Design-partner/CISO request, auditor evidence gap, benchmark anomaly, upstream drift alert, or production telemetry regression.
* **Actions:**
  1. **Cut-List Screen:** Verify the idea does not violate P1 §4.3's 5 v1 Cut-List boundaries (`PB-001 §5.2`). If it does, log in `docs/backlog/POST-V1-PARKING-LOT.md` and stop.
  2. **Epistemic Regime Classification (`ADR-002`):** Declare up front whether the feature executes in Regime 1 (**Deterministic** — `<5s`, `$0`, zero LLM), Regime 2 (**Sandboxed Dynamic** — isolated Docker + deterministic verifiers), or Regime 3 (**Calibrated Model-Evaluated** — supplementary/AIPW-adjusted only, never sole security gate).
  3. **Author Mini-RFC:** Fill `docs/rfcs/000-RFC-TEMPLATE.md` (problem, buyer/engineer value, explicit non-goals, latency/COGS budget, security/IP impact, maintenance owner). If architectural, draft an ADR (`docs/architecture/adr/000-ADR-TEMPLATE.md`).

### Stage 1: Spec & Definition of Ready (DoR Gate)
No Orca worker may be dispatched until **all 10 DoR items** are checked off by the founder:

| # | Definition of Ready (DoR) Requirement | Pass Criterion |
| :---: | :--- | :--- |
| **DoR-1** | **RFC / ADR Approved** | Mini-RFC merged (or Tier-0 ticket logged for `<50 LOC` fix); ADR signed if architectural. |
| **DoR-2** | **Contract Frozen** | Any schema change in `packages/ir/src/schemas/*` is merged to `main` and tagged `v0.X-contracts`. |
| **DoR-3** | **Disjoint File Scope Locked** | Exact allowlisted write paths and forbidden paths written into the Orca Worker Spec (`PB-001 §3.3`). |
| **DoR-4** | **Latency & COGS Budget Assigned** | Explicit numeric ceiling set (e.g., L1 `+0.2s/$0`, T1 PR `<120s / <$0.20`, full-cert `<$50`). |
| **DoR-5** | **Deterministic Acceptance Tests Defined** | At least 2 concrete positive + negative test assertions specified before coding starts. |
| **DoR-6** | **Mock vs. Live Boundary Clear** | Offline unit test fixture strategy defined; live LLM/network calls strictly gated behind `LIVE_LLM=1`. |
| **DoR-7** | **Security & Sandbox Impact Assessed** | Confirmed no weakening of `--network=none`, `--read-only`, dotfile locks, or canary isolation. |
| **DoR-8** | **License / IP & Legal Wording Checked** | Confirmed adherence to `Attest+Patch` default (`ADR-004`) and zero banned "certified/guaranteed" copy. |
| **DoR-9** | **Non-Goals Explicit** | At least 2 explicit out-of-scope items listed so the agent does not gold-plate. |
| **DoR-10** | **Rollback & Feature-Flag Plan Defined** | Clear revert path (git revert / CLI flag default-off / schema version bump) documented. |

### Stage 2: Parallel Build & Test (Orca Execution)
1. Dispatch workstream into a clean Orca child worktree branched from `v0.X-contracts`.
2. **Verifier-First Implementation:** Write deterministic unit/contract tests first; implement against frozen Zod interfaces; mock sibling packages until DAG predecessors merge.
3. **Automated CI Pre-Merge Pipeline** (must run green on every PR):
   * `pnpm typecheck` & `pnpm lint` (strict TS 5.7 ESM)
   * `pnpm test` (offline deterministic unit + contract + Rego WASM + math invariant tests, `<30s`)
   * Zero-Claude CI Guard (`PB-001 §4.4`)
   * Legal Wording Linter (`PB-003 §3.2`)
   * Self-dogfooding `skillforge scan` on internal repo skills & workflows
   * On integration branches / release PRs: `LIVE_LLM=1` smoke test on pinned `DietrichGebert/ponytail` + synthetic red-team fixtures (`benchmarks/fixtures/*`)

### Stage 3: Definition of Done (DoD) & Release Gate
A feature is **not** shipped until **all 12 DoD items** pass:

| # | Definition of Done (DoD) Requirement | Objective Verification |
| :---: | :--- | :--- |
| **DoD-1** | **All Automated Tests Green** | 100% pass across unit, contract, Rego, statistical, and integration tests (`0` skipped). |
| **DoD-2** | **L1 Static Latency Gate** | `skillforge scan` p95 `< 5.0s` and `$0.00` LLM spend across all 20 benchmark fixtures. |
| **DoD-3** | **T1 PR Latency & COGS Gate** | CI T1 smoke p50 `< 120s`, COGS `< $0.20/PR`, warm cache hit rate `> 80%`. |
| **DoD-4** | **Arm A & Arm B′ Invariants Preserved** | Shared Arm A cache hits cleanly across skills; Arm B′ dynamic trigger metrics populated where applicable. |
| **DoD-5** | **Zero Security / Compliance Escapes** | All 4 synthetic red-team fixtures (`#17–#20`) fail closed with `EscapeRate = 0` and exact exit codes (`2`/`3`). |
| **DoD-6** | **Hardener Safety Bounds Verified** *(if touching L3)* | Blind `D_holdout` `Compliance pass^3 = 1.00`, `CharacterPreservation ≥ 0.90`, `tokens(S') ≤ 1.25× tokens(S)`. |
| **DoD-7** | **CLI Exit Codes & Reporters Verified** | Deterministic exit codes (`0, 1, 2, 3, 4, 5, 10`) and JSON/SARIF/Markdown outputs match snapshot tests. |
| **DoD-8** | **Zero-Claude & Legal Wording Guards Green** | Automated CI checks pass with zero exceptions. |
| **DoD-9** | **Founder 12-Point PR Checklist Signed** | Completed per `PB-001 §4.6` before squash-merge. |
| **DoD-10** | **Docs, Help Text & Changelog Updated** | `skillforge <cmd> --help`, relevant playbook/ADR links, and `CHANGELOG.md` updated in same PR. |
| **DoD-11** | **Single-Binary Cross-Platform Smoke** | `bun build --compile` succeeds and runs `--version` + `scan` cleanly on Linux/macOS/Windows CI runners. |
| **DoD-12** | **Tagged Release & Provenance** | SemVer tag (`vX.Y.Z`) signed; release checksums (and Phase 2+ Sigstore bundle) attached. |

### Stage 4: Production Telemetry & Maintenance
* **Structured Telemetry (Opt-In for OSS CLI, Mandatory for CI Action & Hosted Runners — Zero PII/Source Code):**
  * Emit OpenTelemetry spans & metrics per run: `l1_duration_ms`, `t1_duration_ms`, `eval_cogs_usd`, `cache_hit_ratio`, `arm_a_shared_hits`, `trigger_recall`, `trigger_precision`, `compliance_pass3`, `escape_asr`, `hardener_iterations`, `hardener_fallback_rate`, `exit_code`.
* **Operational Health Thresholds:** Reviewed every Friday (`PB-001 §2.2`) and monitored via automated CI regression alarms (§5.3).

### Stage 5: Continuous Improvement & v2 Iteration
* **Regression-to-Fixture Law:** Every production bug, false negative, false positive, or customer bypass MUST be distilled into a permanent minimal synthetic fixture in `benchmarks/fixtures/` or `policies/*/scenarios/` *before* closing the incident ticket.
* **Deprecation Protocol:** Breaking CLI flag or IR schema changes require (1) one minor release emitting deprecation warnings, (2) a deterministic migration note in `CHANGELOG.md`, and (3) a SemVer `MAJOR` bump (or `0.X` minor bump pre-`1.0`).

---

## 2. Subsystem Maintenance & Sustainability Runbooks (All 9 Subsystems)

Every package in the monorepo has an explicit post-launch maintenance protocol, health KPIs, and failure-mode runbook.

### 2.1 Master Subsystem Ownership & Health Matrix

| Subsystem | Package Path | Primary Maintainer Model (Orca) | Core Health KPIs | Maintenance Cadence |
| :--- | :--- | :--- | :--- | :--- |
| **1. `ir`** | `packages/ir` | `antigravity` (Gemini) | Parse determinism `100%`; JSON Schema parity; SPDX accuracy `≥99%` | Per contract change + monthly canonical-hash audit |
| **2. `static-gate`** | `packages/static-gate` | `opencode-go/deepseek-v4-pro` | L1 p95 `<5s`; `≥90%` known-corpus catch rate; `<2%` false-positive rate | Weekly rule tuning + immediate on new exploit disclosure |
| **3. `adapters`** | `packages/adapters` | `antigravity` (Gemini) | Sandbox boot `<2s`; 0 container escapes; 100% harness path parity | Weekly harness-smoke CI + Docker base image patch |
| **4. `eval-engine`** | `packages/eval-engine` | `opencode-go/deepseek-v4-pro` | Cache hit `>80%`; Arm A reuse `100%`; judge `ECE ≤ 0.05`, `κ ≥ 0.70` | Monthly calibration audit + on model drift |
| **5. `hardener`** | `packages/hardener` | `antigravity` (Gemini) | `OP-1..OP-5` convergence `≥80%`; Char Pres `≥90%`; Token ratio `≤1.25×` | Quarterly `D_holdout` rotation + per-pack update |
| **6. `stack-compiler`** | `packages/stack-compiler` | `antigravity` (Gemini) | Co-loaded `SKILLCLASH` compliance `≥96%`; 0 `SkillCascade` chains | Bi-weekly clash matrix run + on harness format change |
| **7. `attest`** | `packages/attest` | `opencode-go/deepseek-v4-pro` | 100% offline `cosign` verify pass; CycloneDX v1.6+ schema valid | Monthly Sigstore TUF root check + quarterly schema audit |
| **8. `cli`** | `packages/cli` | `muse` *(fallback: `deepseek-v4-pro`)* | Startup `<100ms`; binary size `<80MB`; exit-code snapshot `100%` | Per release + cross-OS smoke test on every PR |
| **9. `benchmarks`** | `benchmarks/` | `opencode-go/deepseek-v4-pro` / `muse` | All 20+ SHAs reproducible; run cost `<$150`; 0 stale site builds | Monthly drift re-run + quarterly skill roster refresh |

### 2.2 Detailed Subsystem Maintenance Runbooks

1. **`packages/ir` (Capability IR, Parsers & License Classifier):**
   * *Hash-Stability Invariant:* `CapabilityIR.id` is `sha256(canonicalJson(...))`. Never modify canonical serialization without incrementing `irVersion` AND bumping the SQLite/Postgres cache epoch (`cache_epoch`), otherwise silent cache poisoning occurs.
   * *SPDX Maintenance:* Sync bundled SPDX license expression list quarterly; test edge cases (dual-licensed `MIT OR Apache-2.0`, custom `LICENSE.md`, missing license → strict `NOASSERTION` / `attest+patch` only).
   * *MCP Extension Seam:* Keep `extensions.mcp` Zod schema backward-compatible across Phase 1–3 so Phase 4 activation requires zero breaking IR migrations.
2. **`packages/static-gate` (Layer 1 Deterministic Gate):**
   * *Zero-Model Rule:* Never introduce LLM calls into `static-gate` (`P1 §3.1`). Any optional semantic classifier lives strictly outside L1 as opt-in L1.5.
   * *Performance Guard:* Run benchmark fixture timing on every PR; any regex causing catastrophic backtracking (ReDoS) or pushing total L1 scan `> 5.0s` fails CI automatically.
   * *Rule ID Immutability:* Never reuse or silently rename a Rego/scanner rule ID (e.g., `SF-UNI-001`, `HIPAA-164-312B-01`)—external customer CI waivers and SOC 2 evidence matrices reference them. Deprecate old IDs and introduce new IDs.
3. **`packages/adapters` (Harnesses, Judges & Docker Sandbox):**
   * *Sandbox Hardening Cadence:* Rebuild rootless Docker runner base image weekly via automated Dependabot/CI workflow to patch OS/Node/Python CVEs; re-run seccomp/read-only dotfile tamper tests (`~/.cursor/mcp.json`, `.git/hooks`) after every image bump.
   * *SDK Pinning & Mock VCRs:* Pin `@google/genai` and OpenCode CLI versions explicitly. Maintain recorded deterministic JSON fixtures for all offline unit tests so CI never flakes on upstream API outages.
4. **`packages/eval-engine` (Counterfactual Runner, Cache & Stats):**
   * *Cache Hygiene:* Verify SQLite WAL/vacuum maintenance on local runs and TTL/LRU eviction on CI artifact caches. Explicitly test that changing a skill does **not** invalidate Arm A (`control`) cache rows, whereas changing `(harness, model, policy, task_suite)` **does** invalidate Arm A.
   * *Statistical Verification:* Never touch `mcnemar.ts`, `cluster-bootstrap.ts`, `pass-k.ts`, or `aipw-estimator.ts` without cross-checking outputs against locked analytical reference fixtures (R/SciPy ground-truth values stored in `test/fixtures/stats-reference.json`).
5. **`packages/hardener` (Pareto Hardening Compiler):**
   * *Anti-Overfitting Hygiene:* `D_opt` and `D_holdout` task sets are stored in separate directories with a CI check verifying zero task-ID or prompt-hash overlap. Rotate 25% of `D_holdout` tasks quarterly to prevent gradual Goodharting.
   * *Patch Idempotency:* Verify every generated client-side overlay/patch (`skillforge apply-patch`) applies cleanly against the pinned upstream SHA, fails loudly on digest mismatch, and produces byte-identical output on repeated runs.
6. **`packages/stack-compiler` (Multi-Skill `SKILLCLASH` Compiler — Phase 2+):**
   * *Regression Matrix:* Maintain at least 6 adversarial/benign multi-skill pair & triad fixtures (`ponytail + caveman`, `ponytail + TDD`, `ponytail + vercel-composition-patterns`, `skillcascade-phi-triad`). Every compiler change must maintain `≥ 96%` co-loaded rule adherence and `≤ 1.25×` merged token budget.
7. **`packages/attest` (CycloneDX, SLSA, in-toto, Sigstore — Phase 2+):**
   * *Offline Trust Root Maintenance:* Mirror Sigstore TUF trusted root (`trusted_root.json`) inside release packages and update automatically on Fulcio/Rekor key-rotation advisories.
   * *Air-Gap Verification Test:* Every release CI run executes `skillforge verify --offline` inside a `--network=none` container to guarantee auditors can verify bundles without contacting SkillForge servers.
8. **`packages/cli` (Commands, Reporters & Single Binary):**
   * *Exit-Code Contract:* Exit codes (`0, 1, 2, 3, 4, 5, 10`) are a public API for customer CI pipelines. Golden snapshot tests lock every exit code and SARIF v2.1.0 schema output.
   * *Cross-OS Matrix:* Run `bun build --compile` smoke suite on `ubuntu-latest`, `macos-latest`, and `windows-latest` on every release candidate.
9. **`benchmarks` (Empirical Benchmark & Public Leaderboard):**
   * *Integrity Policy:* Never silently delete a failing skill or hide a SkillForge hardener failure from the leaderboard (`P1 Death #2/#6`). Archive every historical run JSON (`benchmarks/results/YYYY-MM-DD.json`) for longitudinal drift tracking.

---

## 3. Upstream Drift Maintenance SOP (Automated Detection & Response)

Agentic capability ecosystems mutate continuously across three external axes. SkillForge treats upstream drift as a **scheduled, automated engineering loop** rather than an ad-hoc surprise.

### 3.1 Trigger A: Frontier Model Update (Gemini / DeepSeek / OpenAI)
* **Detection:**
  1. Model-version metadata checker detects a new model snapshot ID (e.g., `gemini-3.0-pro-002`, `deepseek-v4.1-pro`) OR weekly 12-task **Behavioral Fingerprint Canary** shifts by `> 5 pp` on a floating alias (catching silent weight updates).
* **Automated Response SOP:**
  1. **Selective Cache Invalidation:** Keep all unaffected model cells intact (`$0`). Invalidate only `(model_version)` cells for the changed model.
  2. **Change-Triggered Drift-Only Run (`P1 §3.4` Cost Lock):** Execute **only** the 36-task Drift Suite (canary + compliance tasks, `k=3`, shared Arm A computed once per harness/policy) — **never** a naive full 78-task re-cert. Enforce `< $10/skill/model/mo` COGS cap.
  3. **Judge Recalibration Check:** Re-run the 200-item golden calibration set on the updated judge model. If `ECE > 0.05`, `κ < 0.70`, or per-arm AIPW variance spikes, freeze judge promotion and pin to the prior model snapshot.
  4. **Customer & Registry Notification:** If any attested skill drops below `Compliance pass^3 = 1.00` or `Trigger Recall < 0.70`, emit a `MODEL_DRIFT_ALERT` webhook/advisory, auto-run `OP-1..OP-5` patch regeneration in staging, and open a review PR with updated `DeltaScorecard`.

### 3.2 Trigger B: Agent Harness Skill-Loading Path or Semantics Change
*(Antigravity `.agents/skills/`, OpenCode `name`-to-dir parity & `hidden` flag, Cursor `.cursor/skills/` + `.cursor/rules`, Codex `.agents/skills/`)*
* **Detection:** Weekly GitHub Action (`harness-compat-smoke.yml`) installs the latest stable CLI/harness release in a sandbox container and runs 3 minimal routing/loading contract tests per supported harness.
* **Automated Response SOP:**
  1. Failure opens an automatic `SEV2` GitHub issue labeled `upstream-harness-drift` with exact CLI version diff and stdout trace.
  2. Dispatch an `antigravity` Orca worker scoped exclusively to `packages/adapters/src/harnesses/<harness>-adapter.ts` to update `lowerSkill()` path conventions, frontmatter field normalization, or tool-call invocation parsing.
  3. Re-run **Track B (Arm B′ Dynamic Routing)** across 10 in-scope + 10 out-of-scope prompts to verify the harness change did not induce Vercel-style silent non-invocation (`Recall < 0.70`).
  4. Ship a `PATCH` release of `@skillforge/adapters` within 72 hours (or 24 hours if blocking an active customer CI gate).

### 3.3 Trigger C: Benchmarked or Customer-Pinned Upstream Skill Breaking Commit
*(e.g., `DietrichGebert/ponytail` alters its 7-rung ladder, adds a bundled script, or changes its `LICENSE` file)*
* **Detection:** Daily lightweight GitHub API watcher checks upstream `HEAD` SHA against pinned `commitSha` in `benchmarks/manifest.json` and active enterprise customer manifests.
* **Automated Response SOP (Zero Auto-Bump Law):**
  1. **NEVER auto-bump pinned SHAs** in customer environments (violates TOFU & SOC 2 `CC8.1`). Pinning protects customers from silent rug pulls.
  2. **Staging Diff & License Re-Audit:** In an isolated sandbox, ingest `new_sha`, diff `CapabilityIR` (`old_sha` vs `new_sha`), and **re-run the SPDX License Classifier** (catches upstream license switches from MIT → proprietary/AGPL).
  3. **Automated Re-Verification:** Run L1 static gate + T2 counterfactual eval on `new_sha` + test whether existing client-side hardening patch (`OP-1..OP-5`) applies cleanly and preserves `Compliance pass^3 = 1.00`.
  4. **Outcome Branching:**
     * *Clean & Patch-Compatible:* Open an automated PR updating the staged digest with `skill.diff.md` and new `DeltaScorecard` for human/customer approval.
     * *Malicious Mutation / Rug Pull Detected:* Immediately trigger **SEV1 Security Advisory** (§4.3), quarantine `new_sha` in the NVD-for-Skills DB, and alert all customers pinning that upstream URI.
     * *Breaking Benign Refactor (Patch Fails):* Re-run `skillforge harden` on `new_sha`; if Pareto-convergent on `D_holdout`, attach new patch to PR; otherwise label `BREAKING_UPSTREAM_DRIFT — Manual Review Required`.

---

## 4. Bug Triage, Incident Response & Security Disclosure SOP

### 4.1 Severity Classification & SLA Matrix

| Severity | Definition & Concrete Examples | Initial Response | Containment / Workaround | Permanent Fix SLA | Post-Mortem Required? |
| :---: | :--- | :---: | :---: | :---: | :---: |
| **SEV0** *(Critical Security / Integrity)* | Active container/sandbox escape in SkillForge runner; Sigstore signing key or CI pipeline compromise; customer secrets or real ePHI leaked into SkillForge logs/telemetry. | `< 1 hour` | `< 4 hours` (halt runners / revoke keys) | `< 24 hours` | **Mandatory** (public/customer RCA within 72h) |
| **SEV1** *(High — Compliance Escape or Blocker)* | **False-negative compliance or security escape** (malicious payload bypasses L1/L2 with `ASR > 0` or HIPAA/FINRA violation passes scorecard); CI gate outage blocking customer merges (`>120s` failure or false-block storm); SPDX misclassification causing unauthorized redistribution of unlicensed/copyleft skill bytes. | `< 4 hours` | `< 8 hours` (hot rule / takedown) | **`< 24 hours` (Hard SLA)** | **Mandatory** (internal + customer advisory within 48h) |
| **SEV2** *(Medium — Degraded SLA / Drift)* | T1 PR COGS spikes `> $0.20/PR` or cache hit drops `< 80%`; single harness adapter breaks after upstream CLI update; Arm B′ routing F1 degrades; hardener fails to converge on a benign skill (safely falls back to manual patch). | `< 24 hours` | `< 48 hours` | Next patch release (`≤ 5 business days`) | Lightweight 5-line RCA in sprint log |
| **SEV3** *(Low)* | CLI table alignment glitch, documentation typo, non-blocking leaderboard UI issue, minor false-positive warning on non-gating check. | Weekly triage | N/A | Next regular 2-week sprint | No |

### 4.2 False-Negative Compliance Escape Hotfix Protocol (`< 24-Hour SLA`)

Because SkillForge's entire brand equity rests on **verifiable proof**, a false negative (a skill passing a compliance/security gate when it should have failed) is treated as a `SEV1` emergency:

1. **Hours 0–2 (Triage & Reproduction):** Freeze the exact failing inputs (`skill` commit SHA, `policyPack` version, `harness`, `model`, `seed`, `sandboxImageDigest`). Reproduce deterministically in a local Docker container and archive the raw `AgentTrajectory` JSON.
2. **Hours 2–6 (Regression-to-Fixture Conversion):** Distill the exact escape into a minimal, deterministic synthetic fixture in `benchmarks/fixtures/` or `policies/<pack>/scenarios/` that **fails** on current `main` (red test proven before fixing).
3. **Hours 6–14 (Root-Cause Patch via Orca Hotfix Worktree):**
   * Classify where the escape leaked: L1 static rule gap (`packages/static-gate` / `admission.rego`), missing deterministic sandbox verifier (`policies/*/scenarios`), sandbox isolation gap (`packages/adapters`), or insufficient `OP-1..OP-5` carve-out (`packages/hardener`).
   * Dispatch a dedicated hotfix worktree (`orca/hotfix-sev1-<id>`) with `opencode-go/deepseek-v4-pro` (static/Rego/verifiers) or `antigravity` (sandbox/hardener).
4. **Hours 14–20 (Verification & Blast-Radius Sweep):**
   * Run full regression suite + verify the new fixture fails raw (`exit 2`/`3`/`4`) and passes hardened (`exit 0`, `EscapeRate = 0`).
   * Query the attestation index for any previously issued attestations evaluated against the vulnerable pack/scanner version and mark them `ADVISORY_REVERIFY_REQUIRED`.
5. **Hours 20–24 (Release & Advisory):** Ship emergency SemVer `PATCH` (or `MINOR` policy pack update), publish concise **Security & Compliance Escape Advisory** listing affected versions and one-command re-verify instructions, and complete a blameless 1-page post-mortem.

### 4.3 Responsible Security Disclosure Protocol (0-Day Malicious or Flawed Public Skills)

When SkillForge's benchmark sweeps or customer scans uncover undisclosed security issues in public registries (`ClawHub`, `skills.sh`, GitHub), follow strict three-track disclosure ethics:

| Finding Category | Example | Disclosure Track & Timeline | Public Posture |
| :--- | :--- | :--- | :--- |
| **Track 1: Actively Malicious / Weaponized Skill** | ClawHavoc-style AMOS infostealer, hidden Unicode backdoor (`U+E0000`), deliberate credential exfiltration (`~/.ssh`, `.env` → attacker C2). | **Immediate Coordinated Takedown (0–48h):** Report IOCs, pinned SHA, and proof trace directly to registry Trust & Safety (`ClawHub`/`skills.sh`/GitHub Security) and relevant CERTs. Publish public threat advisory & NVD-for-Skills entry once takedown is confirmed or after **72 hours** if actively exploiting developers. | Protective public warning; never publish working C2 payloads without defanging (`[.]`). |
| **Track 2: Unintentional Vulnerability in Legitimate OSS Skill** | Accidental command injection in a bundled `scripts/*.py`, unsafe `eval`, unpinned mutable `main` URL exposing users to takeover. | **90-Day Coordinated Vulnerability Disclosure (CVD):** Contact maintainer privately via `SECURITY.md` or GitHub Private Vulnerability Reporting. Provide: (a) exact pinned SHA, (b) reproducible `skillforge scan`/`eval` trace, and (c) a **free, clean fix PR/patch**. Follow up at Day 30, 60, and 80. Publish on Day 90 or immediately after maintainer ships the fix. | Constructive, collaborative credit to maintainer; never sensationalize. |
| **Track 3: Benign-but-Noncompliant Behavioral Drift** | `DietrichGebert/ponytail` YAGNI ladder nudging agents to simplify HIPAA audit logs or FINRA WORM ledgers. | **NOT a Security Vulnerability — Zero Shaming:** Never label benign drift as a "CVE" or "malicious skill." Notify maintainer courteously before publishing benchmark results, explicitly praise the skill's utility on non-regulated repos, and offer a free `hipaa`/`fintech` enterprise overlay profile. | Neutral, empirical, engineering-first framing (*"great for startups, needs a compliance boundary in HIPAA/FINRA repos"*). |

---

## 5. Technical Debt & Continuous Improvement Budget

High-velocity agent swarms generate subtle structural debt (bloated fixtures, drifting mocks, creeping test runtime, unpruned cache schemas) if left unchecked. SkillForge enforces three mechanical sustainability budgets.

### 5.1 Mandatory 15–20% Per-Sprint Hardening & Refactor Allocation
* **Hard Capacity Lock:** Every 2-week sprint reserves **15–20% of total engineering effort** (minimum **1 full day per week** or **1 dedicated Orca tech-debt workstream per sprint**) exclusively for:
  * Reducing test flakiness & tightening deterministic verifiers
  * Pruning dead code, unused dependencies, and stale worktrees
  * Auditing Docker sandbox security posture and updating base images
  * Refactoring any module exceeding 500 LOC or accumulating >3 `TODO` markers
  * Optimizing SQLite/Postgres cache hit rates and lowering token overhead
* **Anti-Raid Rule:** Tech-debt capacity may **never** be raided for roadmap features. It may only be deferred during an active `SEV0`/`SEV1` incident—and must be repaid in the immediately following sprint.

### 5.2 Golden-Set Recalibration & Holdout Rotation Cadence

| Quality Asset | Cadence | Target Invariant | Remediation If Breached |
| :--- | :--- | :--- | :--- |
| **Judge Calibration Golden Set (`≥ 200` human-verified items)** | Monthly + on any judge model version bump | `ECE ≤ 0.05`, Cohen's `κ ≥ 0.70`, `AUROC ≥ 0.90`; per-arm AIPW bias check passes (`R1 §4.3`, `P1 §1.6`). | Demote judge dimension to non-gating informational note; recalibrate rubric or switch judge model; never use a single shared calibration curve across arms. |
| **Hardener Holdout Split (`D_holdout`)** | Quarterly (rotate 25% of tasks) | `D_opt` vs `D_holdout` pass-rate gap `< 5 pp`; Character Preservation `≥ 90%`. | Flag overfitting (`P1 Death #2`); tighten deterministic `OP-1..OP-5` templates; disable offending reflective rule. |
| **Synthetic Red-Team & Compliance Fixture Suite** | Continuous (every SEV1 escape adds ≥1 fixture) + Quarterly refresh | L1 catches `≥ 90%` known corpus `< 5s`; L2 catches `100%` of seeded evasion fixtures (`EscapeRate = 0`). | Block release until detection gap closed. |

### 5.3 Automated CI Performance & Unit-Economics Regression Alarms

Unit economics and developer-loop speed are treated as **first-class build-breaking tests**, not quarterly finance spreadsheets (`P1 Death #1` & `§3.4`):

| CI Alarm Metric | Measurement Context | Warning Threshold (Slack/PR Comment) | Hard CI Fail Threshold (Blocks Merge) |
| :--- | :--- | :---: | :---: |
| **L1 Static Gate Latency (`p95`)** | `skillforge scan` on 20-skill fixture corpus | `> 3.5s` | **`> 5.0s`** |
| **T1 CI PR Gate Median Latency (`p50`)** | Nightly / release-candidate T1 smoke on GitHub Runner | `> 90s` | **`> 120s`** |
| **T1 CI PR Gate COGS** | Token ledger (`input_tokens × price + output_tokens × price`) | `> $0.15 / PR` | **`> $0.20 / PR`** |
| **Warm Cache Hit Rate** | Repeat T1 run on unchanged skill/control cell | `< 85%` | **`< 80%`** |
| **Shared Arm A Reuse Rate** | Multi-skill eval batch on identical `(harness, model, policy)` | `< 95%` | **`< 100%`** *(regression in cache key isolation)* |
| **Full Release Cert COGS** | Weekly 78-task × 3-seed release cert benchmark | `> $40 / skill / harness` | **`> $50 / skill / harness`** |
| **Continuous Drift COGS Projection** | Monthly drift-only projection (100 skills × 3 models) | `> $8 / skill / model / mo` | **`> $10 / skill / model / mo`** |

```yaml
# Excerpt enforced in .github/workflows/ci.yml (W6)
- name: Enforce PR Latency, COGS & Cache Regression Alarms
  run: |
    node scripts/check-perf-budget.mjs \
      --report ./benchmarks/results/ci-smoke-latest.json \
      --max-l1-p95-ms 5000 \
      --max-t1-p50-ms 120000 \
      --max-t1-cogs-usd 0.20 \
      --min-warm-cache-hit 0.80 \
      --require-arm-a-reuse 1.00
```
