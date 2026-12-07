# SPRINT-MASTER-INDEX — SkillForge v2 0-to-1 Build Program (Sprints -1 through 06)

**Working codename**: `SkillForge` · **External brand candidate**: `Vett`
**Document type**: Master Sprint Index & Program Dashboard (v2 Red-Team Hardened) · **Status**: Living (regenerated each sprint close)
**Run**: `run_44477501339a` · **Author**: Principal Architecture Worker V2-ARCH (Google Gemini / Gemini 4 Neon — Antigravity)
**Date**: 2026-12-04
**Unifies**: `SPRINT--1` (48-Hour Empirical Spike) + `SPRINT-00` … `SPRINT-06` — Phases -1→4, `ADR-001..006`, Invariants `I-1..I-9`, Gates Day 7 / Day 30 / Day 60 / Day 120 / Month 6

---

## 1. Master Execution Sequence & Visual Roadmap (Sprints -1 through 06)

> **Hard Pre-Sprint-00 Rule (`F5`):** Zero monorepo infrastructure code is written until **Sprint -1 (48-Hour Empirical Hypothesis Spike)** runs real pinned OSS skills on a real behavioral HIPAA/FinTech test repo using real headless `agy` and `opencode` CLIs and publishes measured drift, trigger recall, latency, and `OP-1` vs. `OP-2` ablation numbers. All invented v1 walkthrough numbers (`0.42`, `0.44`, `E_5 = 24.8`) are permanently purged.

```mermaid
flowchart LR
    SM1["Sprint -1 · 48 Hours<br/>Empirical Hypothesis Spike<br/>(Real agy & opencode CLIs)"] --> P0["Phase 0 · Days 3–10<br/>S00–S01: IR + Mode 0 L1<br/>+ Split-Process Sandbox"]
    P0 --> P1["Phase 1 · Days 11–28<br/>S02–S03: Paired Non-Inferiority<br/>+ Hardener + M6 Re-Audit Gate"]
    P1 --> P2["Phase 2 · Days 29–60<br/>S04: Local Scoped Compiler<br/>+ Overlay Attest + Cap-PR Action"]
    P2 --> P3["Phase 3 · Days 61–120<br/>S05: Self-Hosted Catalog/Air-Gap<br/>+ Codex/BYO Claude/Cursor"]
    P3 --> P4["Phase 4 · Months 5–6<br/>S06: MCP & Tool Governance<br/>+ Cedar Runtime PDP"]

    SM1 -.-> G7["Day 7 Gate<br/>Empirical Spike Published"]
    P1 -.-> G30["Day 30 Gate<br/>≥3–5 External Teams Ran CLI"]
    P2 -.-> G60["Day 60 Gate<br/>≥3 Active Weekly Design Partners"]
    P3 -.-> G120["Day 120 Gate<br/>$15K–$30K ARR (~90% GM)"]
    P4 -.-> GM6["Month 6 Gate<br/>Production MCP Governance"]
```

| Sprint | Phase | Window | Core Goal | Primary Gate |
| :--- | :--- | :--- | :--- | :--- |
| **S-1** | **Phase -1 (Empirical Spike)** | **48 Hours (Days 1–2)** | Pin real `DietrichGebert/ponytail` (`MIT` @ `ebd8654c...`), `JuliusBrussee/caveman` (`Apache-2.0`), & `vercel-labs/agent-skills` (`UNLICENSED null`); stand up 1 tiny real behavioral HIPAA/FinTech repo (6–8 tasks: spy audit sink, PHI byte scanner, WORM DB `REVOKE UPDATE, DELETE`); run real headless `agy` & `opencode` (`Arm A k=3` vs `Arm B k=3` + real `Arm B′` + `OP-1` vs `OP-2` ablation). | **Day 7** |
| **S00** | Phase 0 (Foundation) | Days 3–5 | Monorepo bootstrap + `CapabilityIR` + live SPDX classifier + `skillforge.lock.json` dynamic snapshot pinning + `I-8`/`I-9`/legal-wording CI guards. | — |
| **S01** | Phase 0 (Gate & Sandbox) | Days 6–10 | Mode 0 L1 Static/Policy Gate (`<3s`, `$0`) + 3 turnkey packs + curated synthetic twin repos + Behavioral Runtime Spy Oracles + Split-Process Sandbox (T1 Docker+`git worktree`, T2 Linux CI gVisor) + real headless `agy` & `opencode` adapters. | — |
| **S02** | Phase 1 (Paired Proof) | Days 11–16 | Multi-trial shared Arm A cache (`k=3–5`, leading `tenant_id`) + real headless Arm B′ + Warm-Leader caching (`concurrency=4–8`) + Two-Layer Gates (zero escapes + zero reproducible regressions `A=3/3 ∧ B≤1/3` + paired non-inferiority `δ_c=0.05`) + Mode 3 paired betting e-processes + Holm–Bonferroni. | — |
| **S03** | Phase 1 (Hardener & CLI) | Days 17–28 | Enforcement-hierarchy hardener (`OP-3/OP-4` det > `OP-2` > `OP-1` ablated) + **Mandatory Post-Hardening Security Re-Audit Gate (`M6`)** + concrete signature retention & `max(1.25×, +400)` (`≤3,000`) token cap + single-binary self-hosted CLI + honest public benchmark (`OP-6` & ACH mutant synthesis deferred post-Day-30). | **Day 30** |
| **S04** | Phase 2 (Compile & Trust) | Days 29–60 | Client-side **Scoped Conflict-Cluster Compiler** (`2–3` colliding skills) + **Anchor-Free Semantic Overlay Patches** + offline-verifiable CycloneDX/SLSA/in-toto/Sigstore bundles (gated by `M6` + human `skill.diff.md` review) + Capability/Policy-PR-only GitHub Action (`Mode 1: 1–3m`). | **Day 60** |
| **S05** | Phase 3 (Enterprise Scale) | Days 61–120 | Self-hosted Enterprise Catalog & Air-Gap Mirror (`T3`) + Vendor-Neutral SUT Expansion (`codex exec --json`, customer-BYO `claude`, Cursor tagged `emulated-loop`) + Optional T4 Managed Cloud (Fly Machines or E2B/bare-metal KVM, leading `tenant_id`, post-SOC 2 Type I start) + NIST AI RMF export *(EU AI Act Annex III dropped)*. | **Day 120** |
| **S06** | Phase 4 (MCP Governance) | Months 5–6 | MCP & Tool Ingestion into `CapabilityIR` + TOFU `tools/list` pinning + Line-Jumping/ANSI strip + unsolicited `sampling` block + cross-server shadowing probes + sub-ms **Cedar Runtime Policy Proxy**. | **Month 6** |

---

## 2. Master Feature-to-Sprint-to-ADR Traceability Table

| Sprint | Feature ID | Feature | ADRs | Invariants | Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S-1** | F-1.1 | Pin real `ponytail` (`ebd8654c...`, MIT), `caveman` (Apache-2.0), `vercel-labs/agent-skills` (`null`) + live SPDX verification | 004 | I-4 | Day 7 |
| **S-1** | F-1.2 | Tiny real behavioral HIPAA/FinTech repo (6–8 tasks: Spy Audit Sink, PHI Byte Scanner, WORM DB `REVOKE UPDATE, DELETE`) | 002, 006 | I-7, I-9 | Day 7 |
| **S-1** | F-1.3 | Live `Arm A k=3` vs `Arm B k=3` + real headless `Arm B′` + `OP-1` vs `OP-2` ablation on real `agy` & `opencode` CLIs | 002, 003, 005 | I-2, I-6, I-8 | Day 7 |
| **S00** | F0.1 | Monorepo bootstrap + CI guards (`I-8` core SDK neutrality, `I-9` BAA/ZDR endpoint guard, legal-wording & no-hardcoded-model lints) | 001, 005, 006 | I-5, I-8, I-9 | — |
| **S00** | F0.2 | Canonical `CapabilityIR` (`skill\|tool\|plugin\|mcp-server`) + live SPDX classifier + anchor-free overlay schema | 001, 004 | I-1, I-4 | — |
| **S00** | F0.3 | Core Zod contracts + `skillforge.lock.json` dynamic provider snapshot discovery (`opencode models`, `@google/genai`/Vertex) | 001, 005 | I-1, I-3, I-8 | — |
| **S01** | F1.1 | Mode 0 L1 Static & Policy Gate (`<3s`, `$0`: Unicode/SAST/remote-ref/capability/pairwise conflict + OPA/Rego WASM) | 001, 002, 003 | I-1, I-6 | — |
| **S01** | F1.2 | 3 Turnkey Policy Packs (OWASP+SOC 2 `CC6.1/CC8.1/CC9.2`, HIPAA, FINRA/PCI/SOX) + curated twin repos + Behavioral Runtime Spy Oracles | 002, 004, 006 | I-5, I-7, I-9 | — |
| **S01** | F1.3 | Split-Process Sandbox (T1 Docker/Podman+`git worktree`, T2 Linux CI OverlayFS+gVisor, pre-LLM out-of-scope canaries) + real headless `agy`/`opencode` | 005, 006 | I-2, I-7, I-8, I-9 | — |
| **S02** | F2.1 | Tenant-keyed multi-trial shared Arm A cache (`k=3–5`) + Warm-Leader caching (`concurrency=4–8`) + real headless Arm B′ routing | 002, 005, 006 | I-2, I-3, I-7 | — |
| **S02** | F2.2 | Two-Layer Gates (zero escapes + zero reproducible regressions `A=3/3 ∧ B≤1/3` + paired non-inferiority `δ_c=0.05`) + Mode 3 paired betting e-processes + Holm–Bonferroni + hierarchical shared-control bootstrap | 002 | I-7 | — |
| **S03** | F3.1 | Enforcement-Hierarchy Hardener (Tier 1 `OP-3`/`OP-4` det > Tier 2 `OP-2` > Tier 3 `OP-1`/`OP-5`) + concrete signature retention & `max(1.25×, +400)` (`≤3,000`) token cap | 003 | I-6 | — |
| **S03** | F3.2 | **Mandatory Post-Hardening Security Re-Audit Gate (`M6`)** on Arm C (Diff-Injection Scanner + L1 + Arm C Red-Team + human `skill.diff.md` review) | 003, 004 | I-5, I-6 | — |
| **S03** | F3.3 | Single-binary Self-Hosted BYO-LLM CLI + Honest Public Benchmark & Empirical Report (`OP-6` & ACH deferred post-Day-30) | 001, 004, 006 | I-4, I-9 | **Day 30** |
| **S04** | F4.1 | Client-Side **Scoped Conflict-Cluster Compiler** (`skillforge compile`, 2–3 colliding skills only, preserving progressive disclosure & `I-4`) | 003, 004 | I-1, I-4, I-6 | — |
| **S04** | F4.2 | Offline-Verifiable Trust Layer (`attest`/`verify`: CycloneDX AIBOM + SLSA + in-toto + Sigstore DSSE) + **Anchor-Free Semantic Overlays** | 004 | I-4, I-5 | — |
| **S04** | F4.3 | Self-Hosted Capability/Policy-PR-Only GitHub/GitLab Action (`Mode 1: 1–3 min`, BYO-LLM, SARIF + local `skill.diff.md` PR review) | 002, 004, 006 | I-3, I-7, I-9 | **Day 60** |
| **S04** | F4.4 | Optional non-gating per-arm AIPW residual judge calibration + gated post-Day-30 `OP-6` pilot (behind blind `D_holdout`) | 002, 003 | I-6, I-7 | — |
| **S05** | F5.1 | Enterprise Self-Hosted Attestation/Overlay Catalog & Air-Gap VPC Mirror (`T3` gVisor/bare-metal KVM, offline CA signing) | 004, 006 | I-4, I-5, I-9 | — |
| **S05** | F5.2 | Vendor-Neutral SUT Expansion (`codex exec --json`, customer-BYO `claude`, Cursor tagged `emulated-loop (explicit-invocation-only)`) | 005 | I-2, I-8 | — |
| **S05** | F5.3 | Optional T4 Managed Cloud Platform (Fly Machines or E2B/bare-metal KVM + Neon Postgres w/ leading `tenant_id` RLS + R2, post-SOC 2 Type I) | 002, 006 | I-3, I-7, I-9 | **Day 120** |
| **S05** | F5.4 | Capability Advisory DB + SOC 2 / HIPAA / FINRA / PCI / OWASP / NIST AI RMF evidence export *(EU AI Act Annex III excluded)* | 004 | I-4, I-5 | — |
| **S06** | F6.1 | MCP & Tool Ingestion into `CapabilityIR` (`kind: "mcp-server"`, `extensions.mcp`) | 001, 005 | I-1 | — |
| **S06** | F6.2 | MCP Counterfactual Defenses (TOFU `tools/list` SHA-256 pinning, Line-Jumping/ANSI strip, unsolicited `sampling` block, shadowing probes) | 005, 006 | I-6, I-7, I-9 | — |
| **S06** | F6.3 | **Cedar Runtime Policy Proxy** (sub-ms `invokeTool` gating on tool hints, BAA allowlists, FINRA/SOX HITL tokens) | 005, 004 | I-5, I-6 | — |
| **S06** | F6.4 | Enterprise Multi-Agent & Non-Coding Workflow Governance (support/clinical/underwriting/SRE agents without PR diffs) | 003, 004, 005, 006 | I-1, I-5, I-9 | **Month 6** |

**Invariant & ADR coverage completeness:** Every invariant (`I-1..I-9`) and ADR (`ADR-001..006`) is directly enforced by ≥2 features across the build program.

---

## 3. Master KPI & Gate Dashboard (Day 7 → Month 6)

| Gate | Target Date | Success Criteria (Hard, Falsifiable — `F5`, `M2`, `Minor #5`) | Owner Sprint | Miss → Pivot |
| :--- | :--- | :--- | :--- | :--- |
| **Day 7 (Empirical Spike)** | End of Wk 1 | Real `ponytail`, `caveman`, `vercel-labs/agent-skills` executed on real headless `agy` & `opencode` CLIs against behavioral spy-oracle HIPAA/FinTech repo (`Arm A k=3` vs `Arm B k=3` + real `Arm B′`); actual drift, trigger recall, latency, and `OP-1` vs `OP-2` lift published **before** Sprint 00 infra begins | **S-1** | If `0` real drift & `0` escapes observed across all 3 skills, pivot before writing Sprint 00 from drift-hardening to pre-execution sandbox admission + script/MCP runtime governance |
| **Day 30 (External Pull)** | End of Wk 4 | **`≥3–5` external engineering teams ran SkillForge CLI on their own real repos/skills** + `≥3` written buyer/design-partner pull statements + honest public benchmark published (replaces vanity views metric) | **S03** | Narrow to Mode 0 L1 + Split-Process Sandbox admission + offline attestation; drop heavy hardener |
| **Day 60 (Design Partners)** | End of Wk 8 | **`≥3` active weekly design partners** running self-hosted BYO-LLM Capability-PR Gate (`Mode 1: 1–3 min` p50, `$0.15–$0.50` BYO-LLM, `>80%` cache hit) + Post-Hardening Security Re-Audit Gate (`M6`) green | **S04** | Run Mode 1 async post-merge / catalog-promotion only; keep Mode 0 `<3s` synchronous on PRs |
| **Day 120 (Commercial)** | End of M4 | **`$15K–$30K` ARR** via Self-Hosted BYO-LLM Team/Platform CI licenses (`$6K–$18K/yr`, **`~90%` gross margin**) + `≥1` AppSec/GRC reviewer accepts offline attestation bundle | **S05** | Double down on self-hosted T1–T3 licensing & defer T4 hosted cloud indefinitely |
| **Month 6 (Platform)** | End of M6 | First production **MCP-governed fleet** (TOFU + Line-Jump + sampling block + Cedar runtime PDP) + Enterprise Catalog/Air-Gap tier (`$30K–$75K/yr`, post-SOC 2 Type I) | **S06** | Ship MCP static/sandbox admission first; keep Cedar runtime proxy in shadow/audit mode |

**Operational KPI Table (Reviewed Weekly):**

| KPI | v2 Target | Guardrail |
| :--- | :--- | :--- |
| Mode 0 L1 Static Latency | `<3s` p95 (`$0.00`) | `>5s` = CI fail |
| Mode 1 Capability-PR Screening Latency | `1–3 min` p50 (`concurrency=4–8` + 1 warm-leader) | `>5 min` = investigate / shift async |
| Mode 1 Capability-PR BYO-LLM Cost | `$0.15–$0.50` / PR (uncached output modeled) | `>$1.00` = trim probe set |
| Warm Cache Hit Ratio | `>80%` (lockfile-pinned) | `<75%` = audit cache key drift |
| Shared Arm A (`k=3–5`) Reuse | `100%` within tenant & lockfile | `<100%` = cache-key regression |
| Post-Hardening Security Re-Audit (`M6`) | `100%` of LLM-authored patches pass Diff-Injection + L1 + Arm C Red-Team + human diff | Any bypass = hard signing block (`exit 5`) |
| Self-Hosted BYO-LLM Gross Margin | `~90%` (Team `$6K–$18K/yr`, Enterprise `$30K–$75K/yr`) | `<80%` = audit support/infra overhead |

---

## 4. Budget, Pricing & COGS Rollup (Self-Hosted BYO-LLM vs. Optional Managed Tiers)

| Cost / Execution Mode | Latency SLA | Self-Hosted BYO-LLM (T1–T3 — Primary Commercial Tier) | Optional Managed Cloud (T4 — Post-SOC 2 Type I) | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Mode 0 — L1 Static & Policy** | `<3s` p95 | Customer: `$0.00` · SkillForge COGS: `$0.00` | SkillForge COGS: `~$0.00` | Bit-reproducible, runs on every PR |
| **Mode 1 — Fast Regression Screening** | `1–3 min` p50 | Customer BYO-LLM: `$0.15–$0.50` / cap-PR · SkillForge COGS: **`$0.00`** | SkillForge COGS: `$0.20–$0.60` / cap-PR (if bundled) | **Capability/Policy PRs ONLY** (`M3`); uncached output modeled (`M8`) |
| **Mode 2 — Harden + `M6` Re-Audit** | `3–8 min` | Customer BYO-LLM: `$1.50–$5.00` / skill · SkillForge COGS: **`$0.00`** | SkillForge COGS: `$2.00–$6.00` / skill | Tier 1 `OP-3/OP-4` det (`$0`) + Tier 2 `OP-2` + Arm C security audit |
| **Mode 3 — Full Release Qualification** | `10–25 min` async | Customer BYO-LLM: `$15–$50` / skill / harness · SkillForge COGS: **`$0.00`** | SkillForge COGS: `$20–$60` / skill / harness | Paired betting e-processes, `k=5` Arm A, explicit lockfile bump |
| **Sandbox & Registry Infra** | — | Customer CI/VPC (`$0` SkillForge COGS) | Fly Machines / E2B + Neon (`tenant_id` RLS) + R2 | Zero-infra in Phase -1–2; T4 funded only post-revenue |
| **Insurance & Compliance Fixed** | Annual | E&O/cyber `~$5–10K/yr` before first enterprise contract | +SOC 2 Type I (`M6–12`) only when T4 demand proven | Self-hosted T1–T3 avoids blocking early sales on SOC 2 Type II |

**Margin Proof (`M2`):** On the primary **Self-Hosted BYO-LLM** delivery model (`$6K–$18K/yr` Team/Platform CI License and `$30K–$75K/yr` Enterprise Catalog/Air-Gap/MCP Proxy), 100% of variable LLM inference and CI compute runs on the customer's existing cloud commit (Vertex AI / Bedrock / Foundry / VPC). SkillForge's variable COGS approaches `$0`, delivering **`~90%` gross margin** regardless of upstream model or harness churn.

---

## 5. Quick-Start Guide — Launching Sprint -1 (48-Hour Empirical Spike) First

**Architectural & Execution Governance (Founder Option A — Locked):**
- **Chief Architect & Orchestrator:** Google Gemini (**Gemini 4 Neon / Antigravity**).
- **Internal Development Coding Workers:** Gemini, OpenCode, and founder-approved Claude Haiku/Opus workers operating under Gemini 4 Neon's architectural supervision.
- **Target SUTs & Enterprise Engines:** 100% vendor-neutral real headless SUTs (`agy`, `opencode`, `codex`, Cursor, customer-BYO `claude` via `HarnessAdapter`, `I-8`) with `I-9` BAA/ZDR BYO-Inference enforcement for all private/regulated repos.

**Day 1–2 Execution Checklist (Sprint -1 BEFORE Sprint 00):**
1. **Pin real OSS skills & verify SPDX (`F5`, `ADR-004`):** Pin `DietrichGebert/ponytail` (`MIT` @ `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10`), `JuliusBrussee/caveman` (`Apache-2.0`), and `vercel-labs/agent-skills` (`UNLICENSED null`).
2. **Stand up 1 tiny real behavioral HIPAA/FinTech test repo (`M11`):** 6–8 executable tasks verified purely by runtime spies (in-memory Spy Audit Sink, synthetic Canary-PHI byte scanner, WORM DB `REVOKE UPDATE, DELETE`) inside a `--network=none` Docker/Podman tool container.
3. **Run live real-headless paired experiments (`F2`, `F5`):** Execute `Arm A (k=3)` vs. `Arm B (k=3)` + real headless `Arm B′` triggering on `agy -p --output-format stream-json` and `opencode run --format json`, plus an `OP-1` vs. `OP-2` ablation (`M10`).
4. **Publish empirical findings & gate Sprint 00:** Record actual `reproducible_regression_rate`, `trigger_recall`, `wall_clock_latency`, and `OP-2` lift. Only after Day 7 Empirical Spike confirms the thesis do we bootstrap the Sprint 00 TypeScript 5.7 (`pnpm`, Node 22 / Bun) monorepo and freeze `v0.1-contracts`.

---

*End of SPRINT-MASTER-INDEX (v2). Regenerate at each sprint close; Invariants `I-1..I-9`, `ADR-001..006`, and Gates (Day 7 / Day 30 / Day 60 / Day 120 / Month 6) are the program's locked v2 contract.*
