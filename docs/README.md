# SkillForge — Company Engineering, Architecture, Research & Sprint Hub

> **"We don't scan skills — we *prove*, *compile*, and *harden* agent capabilities into verifiable, regression-free enterprise artifacts."**

**Working Codename**: `SkillForge` (External Brand Candidate: `Vett`)  
**Branch**: `feat/skillforge-architecture-and-sprints` (cleanly branched from `master`)  
**Operating Model**: Solo founder backed by parallel Orca agent swarms (**Google Gemini `antigravity` + OpenCode `opencode-go/deepseek-v4-pro` / `muse` — strict Zero-Claude policy**).  
**Total Corpus**: 30 structured documents (~118,000+ words) across Research, System Architecture, ADRs, RFCs, Company Playbooks, and Sprints 00–06.

---

## 1. Recommended Reading Order (Founder & New Agent Onboarding)

1. **ACTIVE BUILD & DEVELOPMENT PLAN (Post-Gate-3 Outcome B)**: [`docs/BUILD-PLAN-POST-GATE-3.md`](./BUILD-PLAN-POST-GATE-3.md)
2. **Gate 1–3 Empirical Verdict**: [`docs/research/GATE-3-CLEAN-ROOM-VERDICT.md`](./research/GATE-3-CLEAN-ROOM-VERDICT.md)
3. **Executive Thesis & Prior Research Summary**: [`docs/research/00-EXECUTIVE-SUMMARY.md`](./research/00-EXECUTIVE-SUMMARY.md)
4. **Complete Self-Contained Red-Team Dossier**: [`docs/RED-TEAM-DOSSIER.md`](./RED-TEAM-DOSSIER.md)
5. **Master Build Architecture (v2)**: [`docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md`](./architecture/SYSTEM-BUILD-ARCHITECTURE.md)
3. **Agentic Product & Fast-Proof Research (`<45s` PR / `<3m` Hardening)**: [`docs/research/R5-agentic-product-and-fast-proof-research.md`](./research/R5-agentic-product-and-fast-proof-research.md)
4. **Master Sprint Roadmap & Day 14/30/60/90 Gates**: [`docs/sprints/SPRINT-MASTER-INDEX.md`](./sprints/SPRINT-MASTER-INDEX.md)
5. **Solo-Founder Operating Playbook**: [`docs/playbooks/FOUNDER-ENGINEERING-OS.md`](./playbooks/FOUNDER-ENGINEERING-OS.md)
6. **Start Building Day 1**: [`docs/sprints/SPRINT-00-FOUNDATION-AND-IR.md`](./sprints/SPRINT-00-FOUNDATION-AND-IR.md)

---

## 2. Complete Documentation Directory

### A. System Architecture & Enterprise Integration (`docs/architecture/`)
| Document | Purpose |
| :--- | :--- |
| [`SYSTEM-BUILD-ARCHITECTURE.md`](./architecture/SYSTEM-BUILD-ARCHITECTURE.md) | Master production architecture: Invariants `I-1..I-8`, C4 diagrams (L1–L3), 4 deployment topologies (Local CLI → CI → Self-Hosted/Air-Gap → Managed Cloud), SQLite→Neon/R2 schema, sandbox threat model, and per-tier SLOs |
| [`ENTERPRISE-WORKFLOW-INTEGRATION.md`](./architecture/ENTERPRISE-WORKFLOW-INTEGRATION.md) | Persona journeys (Engineer, AppSec, CISO, Auditor), 4 concrete integration patterns with sequence diagrams (Inner Loop, GitHub Action CI, HIPAA/FinTech onboarding, Audit/Drift loop), and Crawl→Walk→Run→Fly rollout |

### B. Architecture Decision Records (`docs/architecture/adr/`) & RFCs (`docs/rfcs/`)
| Document | Decision / Proposal Locked |
| :--- | :--- |
| [`adr/000-ADR-TEMPLATE.md`](./architecture/adr/000-ADR-TEMPLATE.md) | Standard company ADR template (with Epistemic, Cost/Latency, Compliance & Revisit Trigger gates) |
| [`adr/001-capability-ir-and-monorepo.md`](./architecture/adr/001-capability-ir-and-monorepo.md) | TypeScript 5.7 `pnpm` monorepo, format-agnostic content-addressed `CapabilityIR`, zero-infra Phase 0–1 (SQLite + OPA WASM + rootless Docker) |
| [`adr/002-fast-proof-and-epistemic-regimes.md`](./architecture/adr/002-fast-proof-and-epistemic-regimes.md) | 3 Epistemic Regimes, Verifier-First grading, Shared Arm A cache, Arm B′ Natural Triggering, McNemar/bootstrap/`pass^3`/AIPW, `<120s / <$0.20` PR SLA |
| [`adr/003-agentic-hardening-and-stack-compiler.md`](./architecture/adr/003-agentic-hardening-and-stack-compiler.md) | Deterministic-First IR operators (`OP-1..OP-5`), `SKILLCLASH` cross-boundary worked examples & stack compiler, blind `D_holdout` + `≥90%` Character Preservation |
| [`adr/004-trust-layer-attest-patch-and-ip.md`](./architecture/adr/004-trust-layer-attest-patch-and-ip.md) | License-aware `Attest + Client-Side Patch` default (full hardened redistribution only for MIT/Apache/BSD), "Verifiable Evidence" framing (never "certified"), CycloneDX + SLSA + in-toto + Sigstore |
| [`adr/005-multi-harness-and-mcp-extension.md`](./architecture/adr/005-multi-harness-and-mcp-extension.md) | Pluggable `HarnessAdapter` seam, strict Phase 0–2 Zero-Claude internal CI guard, Phase 4 MCP TOFU pinning / Line-Jumping / Cedar runtime proxy |
| [`rfcs/000-RFC-TEMPLATE.md`](./rfcs/000-RFC-TEMPLATE.md) | Standard company Feature Proposal / RFC template |
| [`rfcs/RFC-001-workflow-aware-fast-verification.md`](./rfcs/RFC-001-workflow-aware-fast-verification.md) | Flagship engineering proposal: profiling an enterprise repo/workflow, synthesizing deterministic verifiers, fast sequential proof + hardening + trust bundle in `<3m` (`<45s` on PRs) |

### C. Company-Grade Sprint Documentation (`docs/sprints/`) — 28 Features End-to-End
Every sprint specifies **Goals, Scope Firewall, Per-Feature Engineering & Agentic Design, DoR/DoD, Latency/COGS Gates, Post-Release Maintenance Runbooks, Continuous Improvement Loops, and Parallel Orca Agent Execution Plans**.

| Document | Window | Phase | Milestone / Gate |
| :--- | :--- | :--- | :--- |
| [`SPRINT-MASTER-INDEX.md`](./sprints/SPRINT-MASTER-INDEX.md) | All | Phases 0–4 | Master timeline, Feature↔ADR traceability, KPI dashboard & COGS rollup |
| [`SPRINT-00-FOUNDATION-AND-IR.md`](./sprints/SPRINT-00-FOUNDATION-AND-IR.md) | Days 1–3 | Phase 0 | Monorepo, `CapabilityIR` + SPDX classifier, Zod contracts, `v0.1-contracts` freeze |
| [`SPRINT-01-STATIC-GATE-AND-SANDBOX.md`](./sprints/SPRINT-01-STATIC-GATE-AND-SANDBOX.md) | Days 4–9 | Phase 0 | L1 `<3s` Static Gate, 3 Compliance Packs (OWASP/SOC2, HIPAA, FinTech), Gemini/OpenCode adapters, warm OverlayFS Docker sandbox |
| [`SPRINT-02-FAST-COUNTERFACTUAL-EVAL.md`](./sprints/SPRINT-02-FAST-COUNTERFACTUAL-EVAL.md) | Days 10–14 | Phase 0 | **Day 14 Gate**: Shared Arm A cache, Arm B′ Triggering, Betting e-Value early stop (`<45s` PR), Workflow Profiler & ACH Test Synthesizer |
| [`SPRINT-03-HARDENING-COMPILER-AND-BENCHMARK.md`](./sprints/SPRINT-03-HARDENING-COMPILER-AND-BENCHMARK.md) | Days 15–28 | Phase 1 | **Day 30 Gate**: `OP-1..OP-5` Hardener + Speculative 3-Lane Patch Racing + Red-Team/Critic/Compiler agents + Single-Binary CLI + 20-Skill Benchmark Launch |
| [`SPRINT-04-STACK-COMPILER-AND-TRUST-LAYER.md`](./sprints/SPRINT-04-STACK-COMPILER-AND-TRUST-LAYER.md) | Weeks 5–8 | Phase 2 | **Day 60 Gate**: `SKILLCLASH` Stack Compiler, CycloneDX/SLSA/in-toto/Sigstore Trust Layer + Audit Narrator, GitHub Action CI Gate, AIPW Calibration |
| [`SPRINT-05-ENTERPRISE-WORKFLOW-AND-REGISTRY.md`](./sprints/SPRINT-05-ENTERPRISE-WORKFLOW-AND-REGISTRY.md) | Months 3–4 | Phase 3 | **Day 90 Gate**: Enterprise Attest/Patch Registry, Cursor/Codex/HTTP Matrix, Firecracker/Neon/R2 Change-Triggered Drift Platform (`≥70%` GM), NVD-for-Skills DB |
| [`SPRINT-06-MCP-AND-TOOL-GOVERNANCE.md`](./sprints/SPRINT-06-MCP-AND-TOOL-GOVERNANCE.md) | Months 5–6 | Phase 4 | **Month 6 Gate**: MCP/Tool `CapabilityIR` ingestion, Line-Jumping/TOFU/Sampling defenses, sub-ms Cedar Runtime Policy Proxy, Multi-Agent Pipeline Governance |

### D. Company Operating Playbooks (`docs/playbooks/`)
| Document | Purpose |
| :--- | :--- |
| [`FOUNDER-ENGINEERING-OS.md`](./playbooks/FOUNDER-ENGINEERING-OS.md) | Weekly/sprint solo-founder cadence, proposal-first flow, Orca parallel swarm rules, 10-pt DoR / 12-pt DoD, Day 14/30/60/90 kill-criteria discipline |
| [`FEATURE-LIFECYCLE-AND-MAINTENANCE.md`](./playbooks/FEATURE-LIFECYCLE-AND-MAINTENANCE.md) | 6-stage feature lifecycle, per-subsystem maintenance runbooks, model/harness/skill upstream drift SOPs, SEV0–SEV3 incident/disclosure SLAs, continuous improvement budget |
| [`COMPLIANCE-PACK-OPERATIONS.md`](./playbooks/COMPLIANCE-PACK-OPERATIONS.md) | Compliance packs as SemVer software, regulatory monitoring (HIPAA/OWASP/FINRA/PCI/EU AI Act), SPDX IP enforcement, legal-wording audit, external auditor handoff kit |

### E. Foundational Prior Research (`docs/research/`)
| Document | Scope |
| :--- | :--- |
| [`00-CHARTER.md`](./research/00-CHARTER.md) | Original vision, solo-founder constraints & Wave 1–2 orchestration charter |
| [`00-EXECUTIVE-SUMMARY.md`](./research/00-EXECUTIVE-SUMMARY.md) | Reconciled executive synthesis of R1–R4 & P1–P2 |
| [`R1-literature-review-skill-evals.md`](./research/R1-literature-review-skill-evals.md) | 48 verified 2024–2026 academic/industry sources (`SKILLCLASH`, `SkillsBench`, `Skill-Inject`, Vercel 56% non-invocation, `GEPA`/`SkillGrad`, AIPW) |
| [`R2-security-compliance-landscape.md`](./research/R2-security-compliance-landscape.md) | 36 primary security disclosures, CVEs, benchmarks & SOC2/OWASP/HIPAA/FINRA/PCI/EU AI Act control mappings |
| [`R3-market-competitive-100x-strategy.md`](./research/R3-market-competitive-100x-strategy.md) | Competitive M&A map (Snyk/Invariant, OpenAI/Promptfoo, Check Point/Lakera), 2×2 whitespace, 100x wedge |
| [`R4-technical-architecture-blueprint.md`](./research/R4-technical-architecture-blueprint.md) | Deep IR TypeScript schemas, 3-arm counterfactual statistics & `DietrichGebert/ponytail` E2E walkthrough |
| [`R5-agentic-product-and-fast-proof-research.md`](./research/R5-agentic-product-and-fast-proof-research.md) | 34 verified sources: 7-Agent Internal Product Mesh, Betting e-Value sequential early stopping, warm OverlayFS pools, 3-lane speculative patch racing, timed HIPAA & FinTech walkthroughs |
| [`P1-premortem-and-100x-stress-test.md`](./research/P1-premortem-and-100x-stress-test.md) | 8 cross-report reconciliations, 7 death modes, unit economics, IP/licensing legal verdict, Day 14/30/60/90 gates |
| [`P2-zero-to-one-build-plan.md`](./research/P2-zero-to-one-build-plan.md) | Detailed monorepo layout, Zod contracts, CLI UX, 20-skill empirical benchmark & W1–W6 Orca coding DAG |

---

## 3. Non-Negotiable Architectural Invariants (`I-1..I-8`)

1. **`I-1` Format-Agnostic `CapabilityIR`**: Sole source of truth across `skill | tool | plugin | mcp-server`; downstream stages never re-parse raw markdown.
2. **`I-2` Natural Triggering Arm (`Arm B′`)**: Every scorecard includes unforced dynamic Trigger Recall/Precision/F1; skills below `<0.70` Recall are labeled *explicit-invocation only*.
3. **`I-3` Unit-Economics Margin Lock**: Shared, skill-independent Arm A Control cache + change-triggered re-verification + Mode 1 PR SLA `<45–120s` and `<$0.20/PR` (`>80%` cache hit, `≥70%` enterprise gross margin).
4. **`I-4` License-Aware Distribution**: Default distribution is **Attestation + Signed Client-Side Patch** (`skillforge apply-patch`); full hardened redistribution is permitted *only* for MIT/Apache/BSD or explicit maintainer grants.
5. **`I-5` Verifiable Evidence Framing**: Never emit *"certified"* or *"guaranteed"*; emit offline-verifiable `CycloneDX v1.6+ AIBOM + SLSA v1.0 + in-toto v1 + Sigstore DSSE` bundles verified by the customer's own auditor.
6. **`I-6` Deterministic-First Hardening & Stack Compilation**: `OP-1..OP-5` + `SKILLCLASH` worked examples ship before gated reflective rewriting (`OP-6`); strict blind `D_holdout` + `≥90%` Character Preservation + `≤1.25×` token cap.
7. **`I-7` Fast-Proof Systems Discipline**: Warm OverlayFS/Firecracker pools, canonical static-prefix KV caching (90–98% input discount), stratified betting e-value early stopping, and 3-lane speculative patch racing.
8. **`I-8` Strict Zero-Claude Internal Policy**: Phase 0–2 internal builders, adapters, and judges run exclusively on Google Gemini (`antigravity`) and OpenCode (`deepseek-v4-pro` / `muse`), enforced by CI lint.
