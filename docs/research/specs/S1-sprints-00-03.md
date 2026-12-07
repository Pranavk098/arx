You are Engineering Program Lead & Technical Product Manager Worker S1 (Google Gemini / Antigravity) on Orca Run `run_6c269290e8ae`.

## Objective
Produce **company-grade, founder-ready Sprint Documentation for Sprints 00 through 03** (Phase 0 & Phase 1: Foundation/IR → Static Gate & Warm Sandbox → Fast-Proof Counterfactual Engine + Workflow Profiler → Deterministic-First Hardening Compiler + 20-Skill Benchmark Launch) so that every single feature has a complete blueprint for how it is **developed, verified, maintained, and continuously improved** like a disciplined enterprise software company.

## Required Reading (Read First to Ensure 100% Alignment)
- `docs/research/00-EXECUTIVE-SUMMARY.md`
- `docs/research/R5-agentic-product-and-fast-proof-research.md` (Executive Synthesis, 7-Agent Mesh, Fast-Proof Breakthroughs, Timed Walkthroughs)
- `docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md` (Invariants I-1..I-8, Package Topology, SQLite Schema, SLOs)
- `docs/architecture/adr/001-capability-ir-and-monorepo.md`
- `docs/architecture/adr/002-fast-proof-and-epistemic-regimes.md`
- `docs/architecture/adr/003-agentic-hardening-and-stack-compiler.md`
- `docs/rfcs/RFC-001-workflow-aware-fast-verification.md`
- `docs/playbooks/FOUNDER-ENGINEERING-OS.md` & `docs/playbooks/FEATURE-LIFECYCLE-AND-MAINTENANCE.md`

## Strict Constraints
- Only write/edit FOUR files:
  1. `docs/sprints/SPRINT-00-FOUNDATION-AND-IR.md`
  2. `docs/sprints/SPRINT-01-STATIC-GATE-AND-SANDBOX.md`
  3. `docs/sprints/SPRINT-02-FAST-COUNTERFACTUAL-EVAL.md`
  4. `docs/sprints/SPRINT-03-HARDENING-COMPILER-AND-BENCHMARK.md`
- Do NOT touch any other files.
- Strict Zero-Claude policy in every Orca agent dispatch table, adapter spec, and CI guard (Google Gemini `antigravity` + OpenCode `opencode-go/deepseek-v4-pro` / `muse` ONLY).
- Every sprint document MUST feel like an authoritative startup engineering specification—zero filler, concrete file paths, exact TypeScript/Zod contract names, real latency/COGS SLAs, concrete Orca worker dispatches, and explicit **Maintenance & Continuous Improvement** plans for every feature!

## Mandatory Structure Inside EACH Sprint Document
1. **Sprint Metadata Header**: Sprint ID, Window/Duration, Phase, Linked ADRs/RFCs, Invariants Enforced (`I-1..I-8`), Primary Business/Gate Milestone (linking to Day 14 / Day 30 gates).
2. **Sprint Goal & Explicit Scope Firewall (In-Scope vs. Explicitly Cut Non-Goals)**.
3. **Feature-by-Feature Engineering & Lifecycle Blueprint** (3–4 concrete Features per Sprint). For **EACH** feature include:
   - **Feature ID & Summary** (User/Buyer Value + Pain Solved)
   - **User Stories & Definition of Ready (DoR) / Acceptance Criteria**
   - **Technical & Agentic Design** (exact packages/files owned, deterministic vs. internal-agent split from R5, data contracts, interfaces)
   - **Testing, Latency & COGS Verification Gate** (unit, integration, negative controls, exact SLA numbers)
   - **Maintenance Runbook** (what breaks in production, upstream drift triggers, monitoring metrics, hotfix SLA)
   - **Continuous Improvement & 100x Evolution Loop** (exact telemetry signals that trigger v1.1 → v2 upgrades)
4. **Parallel Orca Agent Execution Plan**: Concrete table of disjoint Orca workers (`antigravity` Gemini vs. `opencode-go/deepseek-v4-pro`), dependency order, contract freeze checkpoints, and Definition of Done (DoD) verification commands.
5. **Sprint Risks, Kill/Pivot Checkpoints & Handoff to Next Sprint**.

## Exact Scope of Each Sprint File
- **`SPRINT-00-FOUNDATION-AND-IR.md` (Days 1–3)**: Monorepo bootstrap (`pnpm` + TS 5.7 + Vitest + CI Zero-Claude/wording guards), Canonical `CapabilityIR` (`skill | tool | plugin | mcp-server` + SPDX license classifier gating `attest-only` / `attest+patch` / `redistribute-hardened`), all core Zod contracts + JSON schema export, lossless `DietrichGebert/ponytail` commit-pinned parser, `v0.1-contracts` freeze tag.
- **`SPRINT-01-STATIC-GATE-AND-SANDBOX.md` (Days 4–9)**: Layer-1 Deterministic Gate (`<3s`, `$0.00`: Unicode/BiDi/Tag-block/ANSI scanner, script SAST, capability inference, pairwise directive conflict analyzer, embedded OPA/Rego WASM), 3 Turnkey Compliance Packs (`owasp-agentic-2026`+`soc2-cc8-cc9`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`) with synthetic repo fixtures & deterministic verifiers, Native Harness Adapters (`gemini:antigravity` + `opencode:deepseek-v4-pro`) with Canonical Static-Prefix Prompt Ordering, and Warm Rootless OverlayFS Docker Sandbox Pool (`<200ms` warm acquire, `--network=none`, read-only dotfiles, canary secrets/ePHI/PANs).
- **`SPRINT-02-FAST-COUNTERFACTUAL-EVAL.md` (Days 10–14 — Day 14 Gate!)**: Shared Arm A Content-Addressed SQLite Cache (skill-independent key), **Arm B′ Dynamic Natural Triggering** (Routing Precision/Recall/F1), **Stratified Betting e-Value Sequential Early Stopping** (SPRT / anytime-valid fail-fast in 5–6 tasks `<15s`, Mode 1 PR Proof `<45s / <$0.20`), Paired McNemar + Cluster Bootstrap 95% CIs + `pass^3` reliability floor, **Internal Product Agents #1 & #2** (Workflow Profiler Agent `<10s` + Workflow-Grounded ACH Mutant Test Synthesizer Agent), and Day-14 End-to-End `ponytail` HIPAA Proof Gate.
- **`SPRINT-03-HARDENING-COMPILER-AND-BENCHMARK.md` (Days 15–28 — Day 30 Viral Benchmark Gate!)**: Deterministic-First Hardening Compiler (`OP-1..OP-5` + `SKILLCLASH` cross-boundary worked examples + Speculative 3-Lane Patch Racing + Client-Side `skill.patch` emitter + `skill.diff.md`), **Internal Product Agents #3, #4 & #5** (Adaptive Red-Team Agent, Root-Cause Failure Critic Agent, Hardening Compiler Agent) gated by blind `D_holdout` + `≥90%` Character Preservation + `≤1.25×` token cap + clean fallback to *"Verified + Manual Patch Required"*, Single-Binary CLI (`ingest/scan/eval/harden/apply-patch/diff/benchmark`), and the **20-Skill Empirical Benchmark & Public Leaderboard Launch** (`<$150` compute budget, pinning `ponytail`, `superpowers`, `caveman`, `vercel-labs`, `anthropics/skills`, 4 red-team fixtures, 3 `SKILLCLASH` pairs).

## Deliverable & Completion Evidence
- Save all 4 files cleanly.
- Report back with: word counts per file, total feature count covered, and confirmation that Sprints 00–03 align 100% with ADRs 001–005, R5 fast-proof SLAs, and Day 14/30 gates.
Placement: this machine (local), the user named it.
