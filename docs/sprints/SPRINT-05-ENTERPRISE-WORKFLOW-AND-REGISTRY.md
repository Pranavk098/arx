# SPRINT-05 — Enterprise Workflow Adoption, Attestation/Patch Registry & Continuous Drift Platform

## 1. Sprint Metadata Header

| Field | Value |
| :--- | :--- |
| **Sprint ID** | `SPRINT-05` |
| **Window / Duration** | Months 3–4 (Weeks 9–16) |
| **Phase** | Phase 3 — Enterprise Workflow Adoption + Attest/Patch Registry + Cross-Harness Matrix + Continuous Drift Platform |
| **Primary Maintainer Model** | Engineering Program Lead & Enterprise Architecture Planner (OpenCode — DeepSeek V4 Pro) |
| **Linked ADRs** | `ADR-004` (license-aware Attest+Patch + offline evidence), `ADR-005` (pluggable HarnessAdapter: Cursor/Codex/HTTP deferred to Phase 3; cross-harness matrix), `ADR-003` (stack compilation), `ADR-002` (fast-proof regimes), `ADR-001` (IR seam) |
| **Linked Playbooks** | `PB-002` (Feature Lifecycle & Maintenance), `PB-003` (Compliance Pack Operations + Legal Guardrails) |
| **Invariants Enforced** | `I-1` (IR sole source of truth), `I-2` (Arm B′ routing), `I-3` (shared Arm A + change-triggered + `≥70%` gross margin), `I-4` (Attest+Patch IP), `I-5` (Verifiable Evidence), `I-6` (deterministic-first), `I-7` (fast-proof), `I-8` (Zero-Claude Phase 0–2; customer adapters behind `HarnessAdapter`) |
| **Primary Business / Gate Milestone** | **Day 90 ACV & Auditor Gate**: ≥$30K committed ACV; ≥1 external auditor / vendor security review accepting the offline attestation bundle; production `≥70%` gross margin (`<$50` full-cert COGS, `<$10/skill/model/mo` drift COGS) |

---

## 2. Sprint Goal & Explicit Scope Firewall

### 2.1 Sprint Goal

Scale the Sprint 04 trust product from *single-engine evidence* to a **compounding enterprise control plane** ("Chainguard for agentic capabilities"). Sprint 05 ships: (1) the **Attestation/Patch Registry** (private + public, air-gapped mirror, digest-pinned `skillforge install`); (2) the **Cross-Harness Certification Matrix** (native Cursor, Codex, OpenAI-compatible HTTP adapters); and (3) the **Cloud Continuous Drift & Regression Platform** (Firecracker microVM fleet + Neon Postgres + Cloudflare R2 + change-triggered drift scheduler + the "NVD for Agentic Capabilities" DB + EU AI Act / NIST AI RMF metadata export).

### 2.2 In-Scope

- **F5.1** Enterprise Private & Public Attestation/Patch Registry + air-gapped mirror + `skillforge install`.
- **F5.2** Cross-Harness Certification Matrix (Cursor `.cursor/skills/` + `.cursor/rules`, Codex `.agents/skills/`, generic OpenAI-compatible HTTP).
- **F5.3** Cloud Continuous Drift & Regression Platform (T3/T4: Firecracker `<150ms`, Neon + R2, change-triggered scheduler).
- **F5.4** Compounding "NVD for Agentic Capabilities" Vulnerability & Regression DB + EU AI Act (Dec 2027) / NIST AI RMF metadata export views.

### 2.3 Explicitly Cut Non-Goals (Scope Firewall)

- **No MCP/tool ingestion or Cedar proxy** — Phase 4 (Sprint 06); the `extensions.mcp` seam stays dormant until then (`ADR-005`).
- **No reflective `OP-6` un-gating** — still behind blind `D_holdout` + `≥90%` character + `≤1.25×` tokens (`I-6`).
- **No Defense/Gov FedRAMP, no hosted SSO/billing UI** — named out-of-scope in `SYSTEM-BUILD §0.3`.
- **No full-copy redistribution beyond Tier A** — registry defaults to `attest+patch`; `redistribute-hardened` strictly license-gated (`I-4`).
- **No cross-harness × cross-model certification beyond what revenue justifies** — expand per-harness drift rows incrementally, not a naive 6×3 cost bomb (`ADR-005`).

---

## 3. Feature-by-Feature Engineering & Lifecycle Blueprint

### F5.1 — Enterprise Attestation/Patch Registry

**Feature ID & Summary.** A private + public registry that distributes **evidence + patch overlays**, not resold forks (`I-4`, `ADR-004`). **Buyer value:** the "Chainguard for agentic capabilities" wedge — enterprises get a vetted, signed, digest-pinned capability supply chain with an air-gapped mirror for regulated VPCs. **Pain solved:** CISO/AppSec cannot adopt community skills without verifiable evidence and hardening; the registry turns a "no" into a governed `skillforge install`.

**User Stories & DoR / Acceptance Criteria.**
- *As a platform engineer*, `skillforge install github:DietrichGebert/ponytail@<pinned-sha> --policy hipaa-ephi-strict` admits the skill **only** if digest-pinned and its attestation verifies, and applies the client-side `skill.patch` to my own licensed copy.
- *As a CISO*, I point an air-gapped mirror at `skillforge install` inside `--network=none`, receiving the same bundle from a customer-CA-signed root of trust.
- *As a maintainer*, MIT/Apache/BSD curated packs are redistributed with attribution; copyleft/unlicensed skills are served as `attest+patch` overlays only.
- **DoR:** registry manifest schema (`registry-manifest.json` + `skills.lock.json`) frozen; SPDX tier enforcement wired to `ERR_LICENSE_COPYLEFT_BLOCK` / `ERR_LICENSE_UNLICENSED_BLOCK`; `install` digest-pin admission contract.
- **Acceptance (DoD):** `skillforge install` fails closed on digest mismatch; air-gap mirror verifies offline; `redistribute-hardened` emitted only for Tier A / grants.

**Technical & Agentic Design.** `packages/registry/` owns: `manifest.ts`, `mirror.ts` (air-gap sync), `install.ts` (digest-pinned admission), `curated-packs.ts`. **Deterministic:** digest pinning, SPDX gating, bundle verification, overlay application. **Agentic:** none on the admission boundary; the internal 7-agent mesh produces the *contents* of each bundle, but admission is pure deterministic crypto + policy. Storage stays content-addressed (`sha256` key = object key), so the SQLite→Neon/R2 migration is verbatim (`SYSTEM-BUILD §4.3`). Registry holds **no customer secrets** — only decoys ever enter the sandbox (`SYSTEM-BUILD §5.3`).

**Testing, Latency & COGS Verification Gate.** Unit: SPDX tier matrix (Tier A/B/C/grant), digest-mismatch rejection, overlay idempotency (`apply-patch` byte-identical on repeat). Integration: air-gap mirror sync + offline install in `--network=none`. COGS guardrail: `attest+verify` `~$0.00–0.02/skill`; registry serving is static byte distribution (`$0` marginal).

**Maintenance Runbook.** *Failure modes:* upstream license switch (MIT → AGPL) after pinning (`SEV1`, re-run SPDX classifier on every HEAD bump); mirror drift; a malicious upstream mutation slipping past the pin. *Drift triggers:* upstream `HEAD` SHA change (daily watcher, zero auto-bump law — `PB-002 §3.3`), maintainer grant revocation. *Monitoring:* `skillforge.registry.install_count`, `admission_reject_reason`, `mirror_sync_lag`. *Hotfix SLA:* malicious/rug-pull mutation = `SEV1` Security Advisory (`<24h`, quarantine in NVD DB + alert all pinning customers).

**Continuous Improvement & 100x Evolution Loop.** Each install + drift alert feeds the compounding regression DB (F5.4), turning the registry into a live "NVD for skills." Next upgrades: maintainer grants workflow (`legal/grants/<slug>.md`), per-vertical curated packs (HIPAA/FINRA/PCI), and registry-to-Cedar policy sync (Sprint 06).

---

### F5.2 — Cross-Harness Certification Matrix

**Feature ID & Summary.** Native `HarnessAdapter` implementations for **Cursor**, **OpenAI Codex**, and generic **OpenAI-compatible HTTP** agents, alongside Antigravity & OpenCode — certifying once and reporting per-harness drift. **Buyer value:** cross-vendor neutrality is the permanent structural moat (no model lab can credibly self-certify its supply chain). **Pain solved:** the same `SKILL.md` behaves differently across harnesses (6× utility-lift spread); enterprises need per-harness behavioral evidence, never "harness-independent" claims.

**User Stories & DoR / Acceptance Criteria.**
- *As a platform engineer*, `skillforge eval --harness cursor,codex,http` lowers the same `CapabilityIR` into `.cursor/skills/` + `.cursor/rules` (precedence-aware), `.agents/skills/`, and an OpenAI-compatible HTTP endpoint with **zero** `eval-engine`/`hardener` changes.
- *As a CISO*, the cross-harness matrix reports per-harness `DeltaScorecard` rows including Arm B′ routing F1 per harness.
- **DoR:** `lowerSkill()`/`executeTask()` contract extended for `family ∈ {cursor, codex, http}`; contract tests in both `dynamic-routing` and `forced-activation` modes.
- **Acceptance (DoD):** 3 new adapters green on contract tests; Arm B′ Recall measured per harness (Recall `<0.70` → `explicit-invocation only` label per `I-2`); `eval-engine`/`hardener` byte-unchanged.

**Technical & Agentic Design.** `packages/adapters/src/harnesses/` owns: `cursor-adapter.ts` (`.cursor/skills/` + `.cursor/rules` precedence), `codex-adapter.ts` (`.agents/skills/`), `http-adapter.ts` (generic OpenAI-compatible). **Deterministic:** all lowering (path conventions, frontmatter normalization, tool-call parsing). **Agentic:** none — adapters are pure determinism behind `HarnessAdapter`. **Zero-Claude (`I-8`):** these are *customer external* harness adapters, permitted behind the pluggable seam; internal build/eval/judge still uses only Gemini + OpenCode. Cost discipline: cross-harness matrix is the known cost bomb (`~$800–1,350/skill` across 6×3); ship per-harness drift rows **incrementally** + cache aggressively (`ADR-005`).

**Testing, Latency & COGS Verification Gate.** Contract tests: 3 minimal routing/loading contracts per harness (`harness-compat-smoke.yml`, weekly). Latency/COGS: adapters are `$0` deterministic; the *matrix* cost is gated by shared Arm A (harness+model are first-class cache keys) + semantic-diff re-eval (`65–90%` fewer cells). Guardrail: full-cert `< $50/skill/harness`, drift `< $10/skill/model/mo`.

**Maintenance Runbook.** *Failure modes:* harness CLI release silently changes loading path → Vercel-style non-invocation (`SEV2`, `≤72h` or `24h` if blocking a customer gate). *Drift triggers:* weekly `harness-compat-smoke.yml` installs latest stable CLI + runs 3 contract tests. *Monitoring:* `skillforge.adapter.routing_recall` per harness, `harness_smoke_pass`. *Hotfix SLA:* `SEV2` patch release `≤5 business days` (or `24h` blocking).

**Continuous Improvement & 100x Evolution Loop.** Per-harness Recall/Precision/F1 feeds a harness-drift ledger; the `http-adapter` becomes the template for any future OpenAI-compatible agent. Next upgrades: cross-harness drift *thresholds* per vertical (open ADR from `SYSTEM-BUILD §7`), and per-harness bundle re-lowering in the drift scheduler (F5.3).

---

### F5.3 — Cloud Continuous Drift & Regression Platform (T3/T4)

**Feature ID & Summary.** The Phase 3 managed control plane: Firecracker warm microVM snapshots (`<150ms`), Neon Postgres + Cloudflare R2 content-addressed store, and a **change-triggered** drift scheduler (model/harness/upstream-commit/policy triggers). **Buyer value:** "we keep the proof" — the compounding loop that re-verifies skills on every relevant change without a calendar-budget burn. **Pain solved:** naive monthly re-verification of 100 skills × 3 models = negative margin; change-triggered + shared Arm A + semantic-diff re-eval turns it into `≥70%` gross margin.

**User Stories & DoR / Acceptance Criteria.**
- *As a CISO*, a frontier-model bump, harness release, or upstream skill commit triggers a drift-only re-verify (canary + compliance suites, `pass^3`), never a full re-cert, at `<$10/skill/model/mo`.
- *As an engineer*, warm Firecracker microVMs restore in `<150ms` so drift waves don't blow the SLO budget.
- **DoR:** `SandboxProvider` Firecracker backend + `cache` interface Neon/R2 migration spec frozen; drift scheduler trigger taxonomy locked (model/harness/upstream-commit/policy).
- **Acceptance (DoD):** microVM warm restore `<150ms`; Neon schema == SQLite schema verbatim (same `cell_key`/`sha256`); drift run `<$10/skill/model/mo`; `≥70%` gross margin asserted in CI.

**Technical & Agentic Design.** `packages/control-plane/` owns: `drift-scheduler.ts` (Temporal/BullMQ), `firecracker-provider.ts` (SandboxProvider backend), `store.ts` (Neon + R2 client), `webhooks.ts`. **Deterministic:** all scheduling, cache invalidation (only changed `(model_version)`/`(policy)`/`(skill sha)` cells), and drift-suite execution. **Agentic split — Agent #6 (Calibration & Drift Watchdog):** watches model version headers + upstream SHAs + pack hashes and emits `DriftAlert`s. Change-triggered, never calendar (`I-3`). Multi-tenant isolation: fresh microVM per skill, per-tenant sandbox image, append-only per-tenant audit ledger, control plane holds zero customer secrets (`SYSTEM-BUILD §5.3`).

**Testing, Latency & COGS Verification Gate.** Integration: Firecracker snapshot restore benchmark `<150ms`; cache-invalidation test proving skill change does **not** invalidate Arm A (`PB-002 §2.2 #4`). CI alarms (`PB-002 §5.3`): drift COGS projection `>$10/skill/model/mo` = hard fail; full-cert `>$50/skill/harness` = hard fail. SLOs: T3 `<15min` async; drift `< $10/skill/model/mo`; `>80%` cache hit.

**Maintenance Runbook.** *Failure modes:* cross-tenant cache collision (blocked by per-tenant keys); scheduler outage; microVM pool cold-start regression. *Drift triggers (the point of the feature):* frontier model snapshot, harness CLI release, upstream commit, policy pack `MAJOR` bump — each fanning out the correct change-scoped re-verify (`PB-002 §3.1–3.3`). *Monitoring:* `skillforge.drift.cell_cache_hit_ratio`, `drift_cogs_per_skill_model_mo`, `microvm_restore_ms`. *Hotfix SLA:* false-negative compliance escape = `SEV1` (`<24h`, `ADVISORY_REVERIFY_REQUIRED` on prior attestations).

**Continuous Improvement & 100x Evolution Loop.** Every drift event is a content-addressed telemetry record keyed by hash so auditors replay any number. Next upgrades: auto patch-regeneration on drift (deterministic `OP-1..OP-5` PRs), and extending the scheduler to MCP/tool capabilities in Sprint 06.

---

### F5.4 — "NVD for Agentic Capabilities" DB + Regulatory Metadata Export

**Feature ID & Summary.** A compounding vulnerability & regression database (the "NVD for Agentic Capabilities") plus EU AI Act (Dec 2027 runway) and NIST AI RMF metadata export views. **Buyer value:** enterprises get a living risk register for agentic capabilities, and pre-built compliance runways ahead of EU AI Act Annex III (Dec 2, 2027) and Annex I (Aug 2, 2028). **Pain solved:** no shared, queryable record of skill regressions/vulnerabilities or EU/NIST agent metadata exists today.

**User Stories & DoR / Acceptance Criteria.**
- *As an AppSec lead*, I query the DB for all capabilities pinned to a vulnerable upstream SHA or a known `SKILLCLASH`/`SkillCascade` chain and receive a remediation list.
- *As a GRC lead*, I export `nist-ai-rmf-aasi` (GOVERN 1.7, MAP 5.1, MEASURE 2.6, MANAGE 2.4) and `eu-ai-act-2027` (Art. 9/12/13/14/15) metadata views mapped to control IDs.
- **DoR:** DB schema + advisory record schema frozen; EU AI Act / NIST pack IDs registered in `policies/` catalog (`PB-003 §1.1`).
- **Acceptance (DoD):** advisory query + export views return control-mapped, citation-verified rows; zero fabricated clause numbers.

**Technical & Agentic Design.** `packages/control-plane/vulndb.ts` + `packages/registry/export-views.ts` own the DB and export surfaces. **Deterministic:** ingestion (from F5.1/F5.3 alerts + benchmark sweeps), query, and metadata mapping. **Agentic split — Agent #7 (Audit Evidence Narrator):** read-only narration of advisories into control-mapped summaries (never writes verdicts). New packs `nist-ai-rmf-aasi` + `eu-ai-act-2027` inherit `owasp-agentic-soc2` (`PB-003 §1.1`), shipped as metadata export views (no new hard gates until regulatory finalization). Disclosure ethics (`PB-002 §4.3`): Track 1 (malicious, 0–48h takedown), Track 2 (unintentional vuln, 90-day CVD), Track 3 (benign drift, zero-shaming).

**Testing, Latency & COGS Verification Gate.** Unit: advisory record integrity, control-mapping zero-dangling-rule IDs (`PB-003 §1.4 Layer 1`). Regulatory: every citation verified against primary statutory text (`PB-003 §1.5`). Latency/COGS: DB writes `$0` marginal (content-addressed); export views deterministic `$0`.

**Maintenance Runbook.** *Failure modes:* stale advisory (mitigated by change-triggered re-verify); a fabricated EU AI Act citation (blocked by citation verification). *Drift triggers:* OWASP ASI revision, EU AI Act delegated acts, NIST AASI SP 800-series profiles (`PB-003 §2.1` watch triggers). *Monitoring:* `skillforge.vulndb.advisory_count`, `remediation_open_age`. *Hotfix SLA:* malicious mutation quarantine = `SEV1` (`<24h`); metadata correction = `SEV3`.

**Continuous Improvement & 100x Evolution Loop.** The DB is the compounding moat — every skill regression, harness drift, and model change makes the next evaluation cheaper and the risk register more valuable. Next upgrades: automated advisory-to-patch-PR generation, and the DB feeding Cedar allow/deny lists in Sprint 06.

---

## 4. Parallel Orca Agent Execution Plan

| Worker | Model | Disjoint Directory Ownership | Depends On | DoD Commands |
| :--- | :--- | :--- | :--- | :--- |
| **W5.1 — Registry + Mirror** | `antigravity` (Gemini) | `packages/registry/**`, `legal/grants/**` | Sprint 04 `@skillforge/attest` bundle | `skillforge install github:DietrichGebert/ponytail@<sha>` digest-pin admission; air-gap mirror offline verify |
| **W5.2 — Cross-Harness Adapters** | `opencode-go/deepseek-v4-pro` | `packages/adapters/src/harnesses/{cursor,codex,http}-adapter.ts` | Sprint 04 `HarnessAdapter` contract | contract tests ×3 harnesses; `eval-engine`/`hardener` unchanged (git diff empty) |
| **W5.3 — Control Plane + Drift** | `antigravity` (Gemini) | `packages/control-plane/**` | W5.1 registry + Sprint 02 cache | Firecracker restore `<150ms`; drift run `<$10/skill/model/mo`; `≥70%` margin asserted |
| **W5.4 — NVD DB + Export Views** | `opencode-go/deepseek-v4-pro` | `packages/control-plane/vulndb.ts`, `packages/registry/export-views.ts` | W5.1 + W5.3 | advisory query + EU/NIST export views control-mapped, citation-verified |

**Zero-Claude guard (`I-8`):** unchanged — internal adapters/judges stay Gemini + OpenCode; Cursor/Codex/HTTP are customer-facing adapters behind the pluggable seam. **Dependency order:** W5.1 → (W5.3, W5.4); W5.2 parallel throughout. Contract freeze: `v0.3-contracts` (registry manifest + HarnessAdapter family) on Week 9.

---

## 5. Sprint Risks, Kill/Pivot Checkpoints & Handoff

| Risk | Probability / Impact | Mitigation | Kill / Pivot Signal |
| :--- | :--- | :--- | :--- |
| Registry lands the IP/redistribution landmine | Med / High | `attest+patch` default + SPDX hard gates (`I-4`, `ADR-004`) | Any unauthorized redistribution → immediate halt + legal review |
| Cross-harness matrix becomes a cost bomb | Med / High | Incremental per-harness drift rows + aggressive caching (`ADR-005`) | `>$1,350/skill` full-cert → ship rows incrementally only |
| Multi-tenant control plane compromises a customer | Low / High | Fresh microVM per skill, per-tenant keys, zero customer secrets held | Any cross-tenant leak → revert to self-hosted (T3) only |
| EU AI Act/NIST metadata mis-cited | Low / Med | Citation verification against primary text (`PB-003 §1.5`) | Any fabricated clause → block export view until corrected |

**Day 90 Kill/Pivot Gate (primary):** ≥$30K committed ACV; ≥1 external auditor accepts the offline bundle; `≥70%` gross margin proven. **Miss → re-scope the cloud control plane to self-hosted (T3) only and slow the cross-harness expansion.**

**Handoff to Sprint 06:** the registry, harness matrix, and drift platform are the exact substrate Sprint 06 extends to stateful MCPs/Tools — same IR (`kind: mcp-server`), same policy packs, same sandbox, same attestation bus, **zero core-engine rewrite** (`ADR-005`).

---

*Sprint 05 turns the trust engine into an enterprise control plane. Sprint 06 activates the Day-1 IR seam to govern the next capability surface: MCP servers and tools.*
