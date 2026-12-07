You are Engineering Program Lead & Enterprise Architecture Planner Worker S2 (OpenCode — DeepSeek V4 Pro) on Orca Run `run_6c269290e8ae`.

## Objective
Produce **company-grade, founder-ready Sprint Documentation for Sprints 04 through 06 PLUS the Master Sprint Index (`SPRINT-MASTER-INDEX.md`)** covering Phase 2 (Multi-Skill Stack Compiler + Cryptographic Trust Layer + GitHub Action CI Gate), Phase 3 (Enterprise Workflow Adoption + Attest/Patch Registry + Cross-Harness Matrix + Continuous Drift Platform), and Phase 4 (Safe-for-Enterprise MCP & Tool Governance)—detailing exactly how every enterprise feature is **developed, verified, maintained, and continuously improved**.

## Required Reading (Read First to Ensure 100% Alignment)
- `docs/research/00-EXECUTIVE-SUMMARY.md`
- `docs/research/R5-agentic-product-and-fast-proof-research.md` (7-Agent Mesh, Fast-Proof Modes 0–3, FinTech Stack Walkthrough)
- `docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md` (Invariants I-1..I-8, Topologies T1–T4, SQLite→Neon/R2, SLOs)
- `docs/architecture/ENTERPRISE-WORKFLOW-INTEGRATION.md`
- `docs/architecture/adr/003-agentic-hardening-and-stack-compiler.md`
- `docs/architecture/adr/004-trust-layer-attest-patch-and-ip.md`
- `docs/architecture/adr/005-multi-harness-and-mcp-extension.md`
- `docs/playbooks/FEATURE-LIFECYCLE-AND-MAINTENANCE.md` & `docs/playbooks/COMPLIANCE-PACK-OPERATIONS.md`

## Strict Constraints
- Only write/edit FOUR files:
  1. `docs/sprints/SPRINT-04-STACK-COMPILER-AND-TRUST-LAYER.md`
  2. `docs/sprints/SPRINT-05-ENTERPRISE-WORKFLOW-AND-REGISTRY.md`
  3. `docs/sprints/SPRINT-06-MCP-AND-TOOL-GOVERNANCE.md`
  4. `docs/sprints/SPRINT-MASTER-INDEX.md`
- Do NOT touch any other files.
- Strict Zero-Claude policy in Phase 0–2 internal builders/adapters/judges (Google Gemini `antigravity` + OpenCode `opencode-go/deepseek-v4-pro` / `muse` ONLY; customer external harness adapters live behind pluggable `HarnessAdapter`).
- Enforce all P1/ADR invariants (`I-1..I-8`): Attest+Patch IP model, "Verifiable Evidence" legal framing (never "certified"), Shared Arm A + change-triggered drift unit economics (`≥70%` gross margin), and `<120s / <$0.20` PR CI SLA.

## Mandatory Structure Inside EACH Sprint Document (Sprints 04–06)
1. **Sprint Metadata Header**: Sprint ID, Window/Duration, Phase, Linked ADRs/RFCs, Invariants Enforced (`I-1..I-8`), Primary Business/Gate Milestone (linking to Day 60 / Day 90 / Month 6 gates).
2. **Sprint Goal & Explicit Scope Firewall (In-Scope vs. Explicitly Cut Non-Goals)**.
3. **Feature-by-Feature Engineering & Lifecycle Blueprint** (3–4 concrete Features per Sprint). For **EACH** feature include:
   - **Feature ID & Summary** (User/Buyer Value + Pain Solved)
   - **User Stories & Definition of Ready (DoR) / Acceptance Criteria**
   - **Technical & Agentic Design** (exact packages/files owned, deterministic vs. internal-agent split from R5, schemas, interfaces)
   - **Testing, Latency & COGS Verification Gate** (exact SLA numbers & unit-economics guardrails)
   - **Maintenance Runbook** (production failure modes, upstream/regulatory/model drift triggers, monitoring, hotfix SLA)
   - **Continuous Improvement & 100x Evolution Loop** (telemetry feedback loops & next-tier upgrades)
4. **Parallel Orca Agent Execution Plan**: Concrete table of disjoint Orca workers (`antigravity` Gemini vs. `opencode-go/deepseek-v4-pro`), dependencies, and DoD commands.
5. **Sprint Risks, Kill/Pivot Checkpoints & Handoff**.

## Exact Scope of Each File
- **`SPRINT-04-STACK-COMPILER-AND-TRUST-LAYER.md` (Weeks 5–8 — Day 60 Paid Pilots Gate!)**:
  - Multi-Skill Stack Compiler (`@skillforge/stack-compiler`, `skillforge compile`): solving `SKILLCLASH` (`61–62% → 96–99%`) & `SkillCascade` transitive permission escalation by merging `Enterprise Policy + Repo AGENTS.md + N Skills` into a single conflict-free, token-budgeted harness bundle.
  - Cryptographic Trust & Evidence Layer (`@skillforge/attest`, `skillforge attest` / `verify`): CycloneDX v1.6+ AIBOM, SLSA v1.0 Provenance, in-toto Statement v1 Scorecard Predicate, Sigstore DSSE/cosign keyless OIDC + offline air-gapped enterprise verification, SPDX license enforcement (`attest-only` vs. `attest+patch` vs. `redistribute-hardened`), plus **Internal Agent #7 (Audit Evidence Narrator)** strictly read-only over immutable machine verifiers.
  - Turnkey GitHub Action CI Admission Gate (`skillforge/verify-action@v1`): Mode 1 fast PR proof (`<45–120s`, `<$0.20/PR`, `>80%` cache hit), inline PR `DeltaScorecard` + `skill.diff.md`, SARIF upload, Mode 2/3 release attestation, SOC 2 `CC8.1` automated evidence.
  - AIPW Judge De-Biasing & 200-Item Golden Calibration Suite (`ECE ≤ 0.05`, `κ ≥ 0.7`, `AUROC ≥ 0.9`) + **Internal Agent #6 (Calibration Watchdog)**.
- **`SPRINT-05-ENTERPRISE-WORKFLOW-AND-REGISTRY.md` (Months 3–4 — Day 90 ACV & Auditor Gate!)**:
  - Enterprise Private & Public Attestation/Patch Registry ("Chainguard for Agentic Capabilities" — Attest+Patch default + MIT/Apache curated packs, air-gapped mirror, `skillforge install` digest-pinned admission).
  - Cross-Harness Certification Matrix: Adding native `HarnessAdapter` implementations for **Cursor** (`.cursor/skills/` + `.cursor/rules` precedence), **OpenAI Codex** (`.agents/skills/`), and generic **OpenAI-compatible HTTP** agents alongside Antigravity & OpenCode.
  - Cloud Continuous Drift & Regression Platform (Topology T3/T4): Fly.io Machines / Firecracker warm microVM snapshots (`<150ms`), Neon Postgres + Cloudflare R2 content-addressed store, change-triggered drift scheduler (model/harness/upstream-commit triggers enforcing `<$10/skill/model/mo` & `≥70%` gross margin), Compounding "NVD for Agentic Capabilities" Vulnerability & Regression DB, and EU AI Act (Dec 2027 runway) / NIST AI RMF metadata export views.
- **`SPRINT-06-MCP-AND-TOOL-GOVERNANCE.md` (Months 5–6 — Phase-2 Capability Expansion!)**:
  - MCP & Tool Ingestion into `CapabilityIR` (`kind: "mcp-server" | "tool"`): parsing `tools/list`, `resources/list`, OAuth scopes, transport (`stdio`/`streamable-http`), and server code AST without rewriting core engine.
  - MCP Security & Counterfactual Defenses: Pre-invocation **Line Jumping** & ANSI sanitizer, **TOFU Cryptographic Schema Pinning & Rug-Pull Detector**, **MCP `sampling` Hijack Blocker**, and **Cross-Server Tool Shadowing / Toxic Agent Flow** sandbox probes.
  - Compiled **Cedar Runtime Policy Proxy**: Lowering the exact same YAML compliance packs (`owasp-agentic-2026`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`) into sub-millisecond Cedar policies gating live MCP `invokeTool` calls on `readOnlyHint`/`destructiveHint`/`openWorldHint`, BAA domain allowlists, and distinct-identity HITL approvals (FINRA 3110 / SOX 404 SoD).
  - Enterprise Multi-Agent Workflow Governance (extending Skill + MCP verification to full production agentic pipelines).
- **`SPRINT-MASTER-INDEX.md`**:
  - Master visual timeline (Mermaid Gantt/Flowchart across Sprints 00–06), Master Feature-to-Sprint-to-ADR Traceability Table, Master KPI & Gate Dashboard (Day 14 / Day 30 / Day 60 / Day 90 / Month 6), Total Budget & COGS Rollup, and Quick-Start Guide for launching Sprint 00 on Day 1.

## Deliverable & Completion Evidence
- Save all 4 files cleanly.
- Report back with: word counts per file, total feature count covered across Sprints 04–06, and confirmation that `SPRINT-MASTER-INDEX.md` unifies Sprints 00–06 cleanly with all Day 14/30/60/90/Month-6 gates.
Placement: this machine (local), the user named it.
