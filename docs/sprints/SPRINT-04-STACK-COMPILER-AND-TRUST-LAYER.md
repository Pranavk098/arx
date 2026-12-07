# SPRINT-04 — Multi-Skill Stack Compiler & Cryptographic Trust Layer

## 1. Sprint Metadata Header

| Field | Value |
| :--- | :--- |
| **Sprint ID** | `SPRINT-04` |
| **Window / Duration** | Weeks 5–8 (Days 29–56) |
| **Phase** | Phase 2 — Multi-Skill Stack Compiler + Cryptographic Trust Layer + GitHub Action CI Gate |
| **Primary Maintainer Model** | Engineering Program Lead & Enterprise Architecture Planner (OpenCode — DeepSeek V4 Pro) |
| **Linked ADRs** | `ADR-003` (deterministic-first hardening + gated stack compilation), `ADR-004` (license-aware Attest+Patch + offline-verifiable evidence), `ADR-005` (pluggable HarnessAdapter + zero-Claude guard + deferred MCP contract), `ADR-002` (fast-proof & epistemic regimes), `ADR-001` (Capability IR) |
| **Linked Playbooks** | `PB-002` (Feature Lifecycle & Maintenance), `PB-003` (Compliance Pack Operations), `PB-001` (Founder Engineering OS) |
| **Invariants Enforced** | `I-1` (format-agnostic IR), `I-2` (Arm B′ routing on every scorecard), `I-3` (shared Arm A + change-triggered + `<120s/<$0.20`), `I-4` (Attest+Patch IP model), `I-5` (Verifiable Evidence, never "certified"), `I-6` (deterministic-first, OP-6 gated), `I-7` (fast-proof time-efficiency), `I-8` (Zero-Claude Phase 0–2) |
| **Primary Business / Gate Milestone** | **Day 60 Paid Pilots Gate**: ≥3 paid pilots / signed LOIs (≥$5K each) in FinTech/Healthcare; live GitHub Action CI gate hitting `<120s` median, `<$0.20/PR` COGS, `>80%` cache hit |

---

## 2. Sprint Goal & Explicit Scope Firewall

### 2.1 Sprint Goal

Turn the Phase 0–1 verifier + deterministic hardener into a **sellable trust product**. The enterprise unit of analysis is the *stack* (`Enterprise Policy + AGENTS.md + N skills`), not the single skill. Sprint 04 ships the four pillars that make a CISO sign: (1) **`skillforge compile`** — the multi-skill stack compiler that restores `SKILLCLASH` rule adherence from `61–62%` to `96–99%`; (2) **`skillforge attest` / `verify`** — the offline-verifiable cryptographic evidence bundle; (3) **`skillforge/verify-action@v1`** — the turnkey CI admission gate; and (4) the **AIPW judge de-biasing + 200-item golden calibration suite** with the Calibration Watchdog that keeps every measured number auditor-defensible.

### 2.2 In-Scope

- **F4.1** Multi-Skill Stack Compiler (`@skillforge/stack-compiler`, `skillforge compile`) solving `SKILLCLASH` & `SkillCascade`.
- **F4.2** Cryptographic Trust & Evidence Layer (`@skillforge/attest`, `skillforge attest` / `verify`) + Internal Agent #7 (Audit Evidence Narrator).
- **F4.3** Turnkey GitHub Action CI Admission Gate (`skillforge/verify-action@v1`).
- **F4.4** AIPW Judge De-Biasing + 200-Item Golden Calibration Suite + Internal Agent #6 (Calibration Watchdog).

### 2.3 Explicitly Cut Non-Goals (Scope Firewall)

- **No public marketplace/registry** — the Phase 3 registry is flat signed artifacts + a git repo first (`P1 §4.3`). Building the multi-tenant registry UI, billing, and search belongs to Sprint 05.
- **No Cursor/Codex/HTTP adapters** — still only `gemini:antigravity` + `opencode:deepseek-v4-pro` internally; cross-harness matrix is Sprint 05 (`ADR-005`).
- **No reflective `OP-6`/GEPA as default** — reflective rewriting stays gated behind blind `D_holdout` + `≥90%` Character Preservation + `≤1.25×` token cap (`I-6`, `ADR-003`). Sprint 04 does not un-gate it.
- **No Cedar runtime proxy, no MCP ingestion** — Phase 4 (`ADR-005`). The `extensions.mcp` seam stays dormant.
- **No hosted cloud control plane (T4)** — Sprint 05. Sprint 04 remains T1 (CLI) + T2 (CI action) only.

---

## 3. Feature-by-Feature Engineering & Lifecycle Blueprint

### F4.1 — Multi-Skill Stack Compiler (`skillforge compile`)

**Feature ID & Summary.** `@skillforge/stack-compiler` lowers `Enterprise Policy + Repo AGENTS.md + N Skills` into a single conflict-free, token-budgeted harness bundle. **Buyer value:** the CISO's real unit is the co-loaded stack, and co-loading is exactly what collapses rule adherence (`SKILLCLASH` 93–99% → 61–62%) and opens transitive permission escalation (`SkillCascade`). **Pain solved:** enterprises don't deploy one skill; they deploy a policy + a repo constitution + a skill shelf, and today nothing resolves their mutual conflicts except slow, fragile human prose-priority editing.

**User Stories & DoR / Acceptance Criteria.**
- *As a platform engineer*, I run `skillforge compile --policy hipaa-ephi-strict --out dist/` against my repo's `AGENTS.md` + 3 installed skills and receive one `compiled-stack.md` + `stack.lock.json` so the compiled bundle restores `≥96%` co-loaded adherence (DoR: contract frozen for `compileStack()`; disjoint write paths locked to `packages/stack-compiler/**`).
- *As a CISO*, I get a machine-readable `stack-conflict-report.json` enumerating every `(skill directive, governing directive)` override and every `SkillCascade` chain before compile.
- **DoR:** `compileStack()` interface + `StackCapabilityIR` Zod schema merged to `v0.2-contracts`; ≥6 adversarial/benign pair & triad fixtures seeded (`ponytail+tdd`, `ponytail+caveman`, `skillcascade-phi-triad`).
- **Acceptance (DoD):** co-loaded `SKILLCLASH` compliance `≥96%`; `0` residual `SkillCascade` escalation chains; merged bundle tokens `≤1.25×` sum of inputs; `skillforge compile` runs `1–3 min`.

**Technical & Agentic Design.** `packages/stack-compiler/` owns: `compileStack.ts`, `conflict-graph.ts` (the shared L1 front-end), `cascade-analyzer.ts`, `precedence-merger.ts`, `worked-example-synthesizer.ts`, `token-budget.ts`. **Deterministic split (pure TS, `$0`, `<50ms` each):** global directive graph build, transitive permission graph, precedence total-ordering, and single-file lowering. **Agentic split (Agent #5 only):** synthesizing 1–2 repo-grounded `SKILLCLASH` cross-boundary worked examples and domain/phase-partition strategies (FinTech walkthrough: domain-partitioned vs. phase-partitioned lanes, `R5 §5.2`). Interface: `compileStack(irs: CapabilityIR[], policy: PolicyPack, profile: WorkflowContextProfile, harness: HarnessFamily) → { bundle, conflictReport, lockfile }`. The bundle is emitted **per harness** — one IR, N lowerings (`I-1`, `ENTERPRISE §2`).

**Testing, Latency & COGS Verification Gate.** Unit: conflict-graph invariants (strictly total-ordered `precedence`, no dangling `directiveId`). Regression matrix: ≥6 pair/triad fixtures must hold `≥96%` adherence and `≤1.25×` tokens on every compiler change (`PB-002 §2.2 #6`). Latency/COGS: `compile` `1–3 min`, `<$0.25` (Agent #5 call is the only spend; deterministic lowering is `$0`). Gate assertion in CI: co-loaded vs. compiled adherence `compiled ≥90%` (ADR-003 revisit trigger).

**Maintenance Runbook.** *Failure modes:* cross-boundary worked example hallucinates a repo symbol (blocked by AST grounding check against `WorkflowContextProfile`); precedence collision reintroduces takeover; bundle exceeds token cap. *Upstream/regulatory/model drift triggers:* harness format change → re-lower bundle; new policy `MAJOR` pack → recompile; new skill added to shelf → re-run conflict graph (change-triggered, never calendar — `I-3`). *Monitoring:* `skillforge.compile.conflict_count`, `skillforge.compile.token_ratio`, `skillforge.compile.adherence_post`. *Hotfix SLA:* compiler regression = `SEV2` (next patch release `≤5 business days`); a compiled bundle that reintroduces a security override = `SEV1` (`<24h`).

**Continuous Improvement & 100x Evolution Loop.** Telemetry feeds `conflict-type → resolution` pairs into a compounding conflict dictionary so `worked-example-synthesizer.ts` templates improve (next-tier: retrieve past winning partitions by `(policy pack, skill cluster)` hash). Next upgrades: `SkillCascade` chain length → severity scoring for the NVD-for-skills DB (Sprint 05), and per-harness bundle regression suites (Sprint 05 cross-harness matrix).

---

### F4.2 — Cryptographic Trust & Evidence Layer (`skillforge attest` / `verify`)

**Feature ID & Summary.** `@skillforge/attest` emits an **offline-verifiable** bundle binding every result to cryptographic evidence (`I-5`). **Buyer value:** an external auditor re-verifies the product independently — the answer CISO/AppSec already expects (SOC 2 `CC8.1`/`CC9.2`, HIPAA `§164.312(c)(1)`, FINRA 4511). **Pain solved:** "our LLM said it's fine" is worthless to a Big Four auditor; only a signed standards bundle survives hostile review.

**User Stories & DoR / Acceptance Criteria.**
- *As a customer auditor*, I run `cosign verify-blob-attestation` + `skillforge verify --offline` in a `--network=none` environment and re-derive every number in `<5s` (DoR: `trusted_root.json` pinned; air-gap verify test in CI).
- *As a founder*, the CLI **refuses** to emit `redistribute-hardened` for a non-permissive SPDX tier, and never prints the words "certified"/"guaranteed" in any emitted artifact.
- **DoR:** attestation bundle Zod schema frozen; SPDX classifier wired to distribution tier; CI wording linter (`lint-legal-wording.mjs`) green.
- **Acceptance (DoD):** `attest` 2–5s, `verify` `<1s`, `~$0.00–0.02/skill`; 100% offline `cosign verify` pass; `CycloneDX v1.6+` schema-valid.

**Technical & Agentic Design.** `packages/attest/` owns: `aibom.ts` (CycloneDX v1.6+ AIBOM), `slsa.ts` (SLSA v1.0 provenance, compiler-as-builder), `intoto.ts` (in-toto Statement v1 with `predicateType: https://skillforge.dev/attestation/compliance-scorecard/v1`), `sign.ts` (Sigstore DSSE keyless OIDC + Rekor; air-gap offline cosign key), `verify.ts`, `narrator.ts`. **Deterministic:** all bundle construction, digest binding, and signature verification. **Agentic split — Agent #7 (Audit Evidence Narrator):** strictly read-only, invoked only *after* the bundle is finalized + signed; emits control-mapped briefs (SOC 2 `CC6.1/CC8.1/CC9.2`, HIPAA `§164.312(b)/(a)(2)(iv)`/`§164.502(b)`, FINRA 4511/17a-4, OWASP `ASI01–ASI10`) with a deterministic post-verifier asserting **exact numeric parity** with signed JSON; zero gate-write privileges (`R5 §2.2`). **SPDX tier enforcement** (`I-4`): `MIT/Apache/BSD/ISC/0BSD → redistribute-hardened`; `GPL/AGPL/LGPL → attest+patch`; `none/NOASSERTION → attest-only`; explicit grant → recorded.

**Testing, Latency & COGS Verification Gate.** Unit: digest binding (any byte change fails closed), SPDX classifier edge cases (dual-licensed `MIT OR Apache-2.0`, custom `LICENSE.md`, missing → `NOASSERTION`). Integration: air-gap verify inside `--network=none` container on every release (`PB-002 §2.2 #7`). Latency/COGS: `attest` 2–5s, `verify` `<1s`, `~$0.02`. Guardrail: CI fails any "certified"/"guaranteed" string in attestation output (`I-5`).

**Maintenance Runbook.** *Failure modes:* Rekor/Fulcio key rotation → `cosign` verify fails (mitigated by mirroring `trusted_root.json` + auto-update on TUF advisories); SPDX misclassification causing unauthorized redistribution (`SEV1`, `<24h` hotfix per `PB-002 §4.1`); air-gap verify breakage. *Drift triggers:* Sigstore TUF root rotation (monthly check), CycloneDX AIBOM v1.7+ spec updates, new upstream `LICENSE` switch. *Monitoring:* `skillforge.attest.sign_failures`, `skillforge.attest.verify_offline_pass`. *Hotfix SLA:* signature-path failure = `SEV0` (`<1h` respond, `<24h` fix); wording/SPDX = `SEV1`.

**Continuous Improvement & 100x Evolution Loop.** Every signed bundle carries the `evaluatedAt` + policy-pack digest, so the attestation index (Sprint 05) can later flag `ADVISORY_REVERIFY_REQUIRED` on vulnerable pack versions. Next upgrades: EU AI Act Art. 12/15 + NIST AI RMF metadata predicates (Sprint 05 F5.4), and Rekor-inclusion proof export into the auditor handoff kit.

---

### F4.3 — Turnkey GitHub Action CI Admission Gate (`skillforge/verify-action@v1`)

**Feature ID & Summary.** `skillforge/verify-action@v1` drops the two-tier fast-proof split (`P1 Death #1`) into an existing CI pipeline: **T1 fast proof on every PR**, **T3 deep proof + attestation at release**. **Buyer value:** AppSec gets an enforceable admission rule for agent skills without operating a new system. **Pain solved:** platform teams can't distinguish malicious from benign-but-noncompliant, and have no SOC 2 `CC8.1` change-control evidence.

**User Stories & DoR / Acceptance Criteria.**
- *As a platform engineer*, a PR touching `**/SKILL.md` triggers L1 (`<5s`, `$0`) + T1 fast proof, posts an inline `DeltaScorecard` + `skill.diff.md` comment, uploads SARIF, and blocks merge on exit `2/3/4/5`.
- *As a release owner*, a `v*` tag runs T3 (78-task × 3-seed) and signs via keyless OIDC; release proceeds only if attestation verifies.
- **DoR:** action YAML contract + exit-code contract (`0/1/2/3/4/5/10`) frozen; `id-token: write` + `security-events: write` permissions documented.
- **Acceptance (DoD):** T1 `p50 <45s` (action fails a run only at the `<120s`/`<$0.20` ceiling); `>80%` cache hit; deterministic exit codes; SARIF v2.1.0 schema valid.

**Technical & Agentic Design.** `.github/actions/verify-action/` + `packages/cli` reporters own: `action.yml`, `main.ts` (mode selection), `sarif-exporter.ts`, `pr-comment.ts` (inline `DeltaScorecard` + `skill.diff.md`), `oidc-sign.ts`. **Deterministic:** mode selection (`T1` on PR, `T3` on tag), exit-code propagation, SARIF serialization. **Agentic:** none on the gate boundary — the action only *orchestrates* the engine's deterministic exit codes and the existing internal agents inside the eval pipeline. SLA asserted in the action, not aspirational: T1 `p50 <120s`, `<$0.20/PR`, `>80%` cache hit (`I-3`, `I-7`).

**Testing, Latency & COGS Verification Gate.** Contract tests mock a PR with each exit code and assert the action's block/comment/SARIF behavior. CI regression alarms (`PB-002 §5.3`): L1 p95 `>5.0s` = hard fail; T1 p50 `>120s` = hard fail; T1 COGS `>$0.20` = hard fail; cache hit `<80%` = hard fail. Release gate: T3 full matrix `<15min` async, `<$50/skill/harness`.

**Maintenance Runbook.** *Failure modes:* false-block storm (`SEV1`, `<24h`), CI runner sandbox base-image CVE (`SEV2`), OIDC identity mismatch on fork PRs (blocked: `id-token` not granted to forks). *Drift triggers:* GitHub Actions runner image updates, harness CLI releases, model version bumps (each triggers change-scoped re-verify). *Monitoring:* `skillforge.ci.cache_hit_ratio`, `skillforge.ci.cost_per_pr`, `skillforge.ci.latency_p50`. *Hotfix SLA:* CI gate outage blocking merges = `SEV1` (`<24h`).

**Continuous Improvement & 100x Evolution Loop.** SARIF findings + PR comments feed the `skill.diff.md` corpus; SOC 2 `CC8.1` evidence becomes *automatic* (auditor-ready with zero manual assembly). Next upgrades: GitLab runner parity, `slack_alert_on_security` channel routing, and release-block-on-attestation-failure hard gate.

---

### F4.4 — AIPW Judge De-Biasing & 200-Item Golden Calibration Suite

**Feature ID & Summary.** A `≥200`-item human-verified golden set + per-arm AIPW/PPI++ de-biasing that keeps every LLM-judged residual dimension honest. **Buyer value:** auditor-grade numbers that don't silently invert (`Fiedler` shared-calibration inversion, `Ameur` trajectory-dependent judge error). **Pain solved:** uncalibrated LLM-as-judge flips A/B rankings; the only defense is verifier-first authority + per-arm calibrated residual judges that never override a deterministic failure.

**User Stories & DoR / Acceptance Criteria.**
- *As the founder*, any judge whose `ECE >0.05` or `κ <0.70` or `AUROC <0.90` is **automatically demoted** to non-gating informational status until recalibrated.
- *As an evaluator*, AIPW de-biasing removes trajectory-dependent judge error between Arm A and Arm B.
- **DoR:** golden set ≥200 items labeled; `aipw-estimator.ts` + `ece.ts` + `cohen-kappa.ts` + `auroc.ts` locked against analytical reference fixtures (`test/fixtures/stats-reference.json`).
- **Acceptance (DoD):** `ECE ≤0.05`, `κ ≥0.70`, `AUROC ≥0.90`; per-arm AIPW bias check passes; judges never write `DeltaScorecard.verdict`.

**Technical & Agentic Design.** `packages/eval-engine/calibration/` owns: `golden-set.ts`, `aipw-estimator.ts`, `ppi-plus-plus.ts`, `ece.ts`, `cohen-kappa.ts`, `auroc.ts`, `watchdog.ts`. **Deterministic:** all statistical computation, the demotion flag, and the AIPW/PPI++ variance estimators. **Agentic split — Agent #6 (Calibration & Drift Watchdog):** async, off hot path; computes per-arm sensitivity/specificity against golden trajectories; emits `CalibrationHealthReport` + `DriftAlert` (`maxTurns` bounded, `<$0.05/run`, `R5 §2.2`). It also watches model version headers (`x-model-version`), upstream git SHAs, and policy-pack hashes to trigger change-driven re-verification.

**Testing, Latency & COGS Verification Gate.** Unit: statistical modules cross-checked against R/SciPy ground-truth values (`PB-002 §2.2 #4`); McNemar/cluster-bootstrap/pass^k never changed without reference-fixture parity. Calibration audit monthly + on any judge model bump (`PB-002 §5.2`). Latency/COGS: background, off hot path, `<$0.05/run`.

**Maintenance Runbook.** *Failure modes:* judge calibration decay between audits; a single shared calibration curve applied across arms (forbidden — per-arm only); golden-set label drift. *Drift triggers:* frontier model snapshot updates (weekly behavioral fingerprint canary shift `>5pp`). *Monitoring:* `skillforge.eval.judge_ece`, `judge_kappa`, `judge_auroc`, per-arm AIPW variance. *Hotfix SLA:* demotion is automatic + non-blocking; recalibration = next patch (`SEV2`).

**Continuous Improvement & 100x Evolution Loop.** PPI++ control-variate coupling lets cheap flash-tier proxy judges cover `N` trajectories while a small frontier-audited subset anchors the estimate (`40–65%` frontier-judge call reduction). Next upgrades: golden-set rotation governance (open ADR from `SYSTEM-BUILD §7`), and auto-pinning to the prior snapshot when a new judge model fails calibration.

---

## 4. Parallel Orca Agent Execution Plan

| Worker | Model | Disjoint Directory Ownership | Depends On | DoD Commands |
| :--- | :--- | :--- | :--- | :--- |
| **W4.1 — Stack Compiler** | `opencode-go/deepseek-v4-pro` | `packages/stack-compiler/**`, `policies/*/stack-fixtures/**` | Sprint 03 hardener contracts (`v0.2-contracts`) | `pnpm typecheck && pnpm test && skillforge compile --policy fintech-finra-pci-sox --out dist/` → co-loaded adherence `≥96%`, tokens `≤1.25×` |
| **W4.2 — Attestation Layer** | `antigravity` (Gemini) | `packages/attest/**`, `.github/actions/verify-action/**` | W4.1 `compileStack()` + Sprint 03 eval scorecard | `pnpm test && skillforge attest --sign && cosign verify-blob-attestation && skillforge verify --offline` → 100% offline pass |
| **W4.3 — CI Action + SARIF** | `opencode-go/deepseek-v4-pro` | `.github/workflows/**`, `packages/cli/src/reporters/**` | W4.2 attestation signer | T1 smoke on `ponytail` PR: `p50 <120s`, `<$0.20`, `>80%` cache, SARIF valid |
| **W4.4 — Calibration Suite** | `antigravity` (Gemini) | `packages/eval-engine/calibration/**` | Sprint 02 eval stats modules | `pnpm test` → `ECE ≤0.05`, `κ ≥0.70`, `AUROC ≥0.90` against golden set |

**Zero-Claude guard (`I-8`):** CI lint fails any `@anthropic-ai/sdk` import or Claude model ID in `packages/{adapters,eval-engine,hardener,stack-compiler}` during Phase 0–2. Customer external harness adapters remain behind `HarnessAdapter` only.

**Dependency order:** W4.1 (compiler contracts) → W4.2 (attest) → W4.3 (CI action) ; W4.4 runs in parallel with W4.1. Contract freeze checkpoint: `v0.2-contracts` tag on Day 31 before any worker merges.

---

## 5. Sprint Risks, Kill/Pivot Checkpoints & Handoff

| Risk | Probability / Impact | Mitigation | Kill / Pivot Signal |
| :--- | :--- | :--- | :--- |
| `SKILLCLASH` compiler fails to restore `≥90%` adherence | Med / High | Fall back to per-skill + pairwise conflict checks (`ADR-003` revisit) | Compiled adherence `<90%` on ≥2 benchmark pairs → re-scope compiler |
| Sigstore keyless OIDC rejected by a customer's CA | Med / High | Air-gap offline cosign key + customer CA root-of-trust (T3 seam) | 0 offline verifies by Day 56 → block release |
| CI gate false-block storm drives adopters away | Med / High | Report-only shadow mode (exit `0` always) for first 2 weeks | `>5%` false-block rate → revert to shadow mode |
| Judge calibration can't hold `ECE ≤0.05` | Low / Med | Demote judge dimension; verifier-first keeps hard gates safe | Persistent `ECE >0.05` → pin prior snapshot, remove residual judge |

**Day 60 Kill/Pivot Gate (primary):** ≥3 paid pilots/LOIs (≥$5K each); live CI gate `<120s`/`<$0.20`/`>80%` cache. **Miss → pivot to pure Verifier + Attestation broker, drop the heavy hardener** (`00-EXECUTIVE §4`).

**Handoff to Sprint 05:** frozen `compileStack()` + attestation bundle + verify-action become the substrate for the Enterprise Registry, Cross-Harness Matrix, and Continuous Drift Platform. All artifacts carry content addresses so Sprint 05's cloud store (Neon/R2) migrates verbatim.

---

*Sprint 04 closes the "we prove it" → "we compile it" → "we bind it cryptographically" loop. Sprint 05 scales it into an enterprise control plane.*
