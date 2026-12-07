You are Principal Systems Architect Worker A2 (OpenCode — DeepSeek V4 Pro) on Orca Run `run_6c269290e8ae`.

## Objective
Produce the company-grade **Master System Build Architecture** AND **Enterprise Workflow Integration Blueprint** for **SkillForge** (external brand candidate: **Vett**), turning all research (`R1–R4`, `P1–P2`, `00-EXECUTIVE-SUMMARY`) into a cohesive, production-grade architectural specification that guides every sprint from Day-1 CLI through Enterprise Control Plane & MCP Governance.

## Required Reading (Read First)
- `docs/research/00-EXECUTIVE-SUMMARY.md`
- `docs/research/R4-technical-architecture-blueprint.md`
- `docs/research/P1-premortem-and-100x-stress-test.md`
- `docs/research/P2-zero-to-one-build-plan.md`

## Strict Constraints
- Only write/edit TWO files:
  1. `docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md`
  2. `docs/architecture/ENTERPRISE-WORKFLOW-INTEGRATION.md`
- Do NOT touch any other files.
- Incorporate EVERY P1 pre-mortem lock as a first-class architectural invariant:
  - Format-agnostic `CapabilityIR` (`skill | tool | plugin | mcp-server`) as sole source of truth.
  - Shared, skill-independent **Arm A (Control)** cache key + **Arm B′ (Dynamic Natural Triggering)** arm alongside Arm B/C.
  - **Attest + Client-Side Patch/Overlay** distribution model (legally safe across unlicensed/copyleft skills; full hardened copies only for MIT/Apache/BSD).
  - **Verifiable Evidence** framing (offline-verifiable `CycloneDX AIBOM + SLSA + in-toto + Sigstore`, never founder liability transfer).
  - **Deterministic-First Hardening (`OP-1..OP-5`)** before reflective rewriting + **Multi-Skill Stack Compiler (`SKILLCLASH`)**.
  - **Fast-Proof Time-Efficiency Architecture** (tiered execution, warm sandbox pools, sequential early stopping, incremental diff eval, speculative patch racing, shared Arm A cache, `<120s / <$0.20` PR SLA).
  - **Strict Zero-Claude policy** in Phase 0–2 internal adapters/judges/builders (Google Gemini + OpenCode DeepSeek/Muse + pluggable `HarnessAdapter` interface).

## Required Contents of `docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md`
1. **Architectural North Star & System Boundaries**: Evolution across 4 Deployment Topologies (Local Solo-Dev CLI → GitHub Action CI Runner → Enterprise Self-Hosted / Air-Gapped Control Plane → Managed Cloud Registry & Continuous Drift Platform) with zero core-engine rewrites.
2. **C4-Style Multi-Level Architecture Diagrams (Mermaid)**:
   - Level 1: System Context (Engineers, CISOs/Auditors, Agent Harnesses, Git/CI, Upstream Skill Registries, Enterprise Repos).
   - Level 2: Container & Package Topology (`@skillforge/ir`, `@skillforge/static-gate`, `@skillforge/adapters`, `@skillforge/sandbox`, `@skillforge/eval-engine`, `@skillforge/hardener`, `@skillforge/stack-compiler`, `@skillforge/attest`, `@skillforge/cli`, plus Phase 3–4 Control Plane & Cedar MCP Proxy).
   - Level 3: Internal Multi-Agent + Deterministic Execution Pipeline (showing exact deterministic vs. sandboxed vs. agentic boundaries and fail-closed gates).
3. **Core Subsystem Specifications**:
   - **Ingestion, License Classification & Capability IR** (automatic SPDX license detector gating `attest-only` vs. `attest+patch` vs. `redistribute-hardened`).
   - **Static Gate & Policy-as-Code Engine** (OPA/Rego WASM + Conflict Graph + Multi-Skill `SkillCascade` transitive permission analyzer).
   - **Workflow Profiler & Fast Counterfactual Engine** (Warm Sandbox Pool, Arm A Shared Cache, Arm B′ Natural Triggering, Sequential Early Stopping, Verifier-First Scoring, AIPW Judge Calibration).
   - **Hardening & Multi-Skill Stack Compiler** (`OP-1..OP-5`, `SKILLCLASH` cross-boundary worked examples, single-file stack compilation, client-side patch applier `skillforge apply-patch`).
   - **Trust, Attestation & Evidence Layer** (CycloneDX v1.6+ AIBOM, SLSA v1.0, in-toto v1, Sigstore DSSE/cosign, offline enterprise verification).
   - **Phase 4 MCP & Tool Governance Seam** (`tools/list` TOFU pinning, Line-Jumping/Sampling defense, Cedar runtime policy proxy).
4. **Data, Caching & Storage Architecture**:
   - Exact SQLite schema (Phase 0–1) and clean migration path to Neon Postgres + S3/R2 (Phase 3) with content-addressed `sha256` keys separating Arm A from Arm B/C.
5. **Security, Sandboxing & Multi-Tenant Isolation Model**:
   - Threat model of the verification engine itself (running untrusted malicious skills safely: `--network=none`, seccomp/AppArmor, read-only mounts, non-root UID, resource cgroups, canary secret isolation, ephemeral teardown).
6. **Observability, Telemetry & Performance SLOs**:
   - Exact latency, cost, cache-hit, and reliability SLOs per tier + structured OpenTelemetry tracing design.

## Required Contents of `docs/architecture/ENTERPRISE-WORKFLOW-INTEGRATION.md`
1. **How SkillForge Complements Real Enterprise Workflows (Zero Friction, High Trust)**:
   - Persona journeys: Staff Engineer, AppSec/Platform Engineer, CISO/GRC, External SOC 2/HIPAA Auditor.
2. **4 Concrete Integration Patterns (with Mermaid Sequence Diagrams & Config Examples)**:
   - Pattern 1: Developer Inner Loop (`skillforge scan / eval / harden / apply-patch` across Antigravity, OpenCode, Cursor, Codex).
   - Pattern 2: GitHub/GitLab CI Admission Gate (`skillforge/verify-action@v1` — PR T1 fast proof <45–120s + SARIF + Release T3 deep proof + Sigstore attestation).
   - Pattern 3: Regulated Workflow Onboarding (step-by-step walkthrough onboarding `ponytail` + internal skills into a **HIPAA EHR repo** and a **FINRA/PCI FinTech repo**).
   - Pattern 4: Enterprise Audit & Continuous Drift Loop (offline `cosign` auditor verification + model-upgrade drift webhooks + automated patch PRs).
3. **Enterprise Rollout Maturity Model (Day 1 → Month 6)**: Crawl (Shadow Audit) → Walk (PR Gate + Hardened Patches) → Run (Stack Compilation + Private Signed Mirror) → Fly (MCP/Tool Runtime Governance).

## Deliverable & Completion Evidence
- Save both files cleanly.
- Report back with: word counts for both files, key architectural invariants locked, and any open interface decisions for ADRs/Sprints.
Placement: this machine (local), the user named it.
