You are Startup Engineering Operations & Governance Architect Worker A4 (Google Gemini / Antigravity) on Orca Run `run_6c269290e8ae`.

## Objective
Create the company-grade **Operating Playbooks** showing how a **solo founder backed by parallel Orca agent swarms (Gemini + OpenCode DeepSeek/Muse, ZERO Claude)** runs SkillForge like a disciplined, high-velocity enterprise software company—covering how every feature is proposed, developed, verified, released, maintained, and continuously improved over time.

## Required Reading (Read First)
- `docs/research/00-EXECUTIVE-SUMMARY.md`
- `docs/research/R2-security-compliance-landscape.md` (§§4–5)
- `docs/research/P1-premortem-and-100x-stress-test.md` (§§2, 4, 5)
- `docs/research/P2-zero-to-one-build-plan.md` (§§2, 5)

## Strict Constraints
- Only write/edit THREE files:
  1. `docs/playbooks/FOUNDER-ENGINEERING-OS.md`
  2. `docs/playbooks/FEATURE-LIFECYCLE-AND-MAINTENANCE.md`
  3. `docs/playbooks/COMPLIANCE-PACK-OPERATIONS.md`
- Do NOT touch any other files.
- Keep everything concrete, actionable, and zero-fluff—real checklists, SOPs, templates, KPIs, and Orca agent-orchestration workflows a solo founder can execute every single day.

## Detailed Scope of Each File
1. `docs/playbooks/FOUNDER-ENGINEERING-OS.md`:
   - **Weekly & Sprint Cadence for a Solo Founder + Agent Swarm**: How 1 founder runs 2-week sprints (Monday spec/contract freeze → Tue–Thu parallel Orca coding waves → Friday integration, dogfooding & benchmark regression check → Weekly founder review against Day 14/30/60/90 Go/Pivot gates).
   - **Proposal-First Development Flow**: `Idea → Mini-RFC → ADR (if architectural) → Contract Freeze (Zod/TS types) → Disjoint Orca Worker Specs → Automated Verification → Merge`.
   - **Parallel Orca Agent Operating Protocol**: Strict worktree isolation, non-overlapping directory ownership, model routing matrix (when to assign `antigravity` Gemini vs. `opencode-go/deepseek-v4-pro` vs. `muse`, ZERO Claude CI guard), review & verification checklist before merging agent-authored PRs.
   - **Decision Hygiene & Kill-Criteria Governance**: How to enforce P1's Day 14/30/60/90 falsifiable gates without founder bias or scope creep.
2. `docs/playbooks/FEATURE-LIFECYCLE-AND-MAINTENANCE.md`:
   - **End-to-End Feature Lifecycle (6 Stages)**: `0. Discovery & Proposal` → `1. Spec & Definition of Ready (DoR)` → `2. Parallel Build & Test` → `3. Definition of Done (DoD) & Release Gate` → `4. Production Telemetry & Maintenance` → `5. Continuous Improvement & v2 Iteration`.
   - **Feature Maintenance & Sustainability Runbooks**:
     - How each subsystem (`ir`, `static-gate`, `adapters`, `eval-engine`, `hardener`, `stack-compiler`, `attest`, `cli`, `benchmarks`) is maintained post-launch.
     - **Upstream Drift Maintenance SOP**: Automated response when (a) a frontier model updates (Gemini/DeepSeek/OpenAI), (b) a harness changes skill loading paths (Antigravity/OpenCode/Cursor/Codex), or (c) a benchmarked upstream skill (e.g., `ponytail`) pushes a breaking commit.
     - **Bug Triage, Incident Response & Security Disclosure SOP**: Severity levels (SEV0–SEV3), false-negative compliance escape hotfix SLA (<24h), responsible disclosure protocol when our scanner discovers 0-day malicious/flawed skills in public registries.
     - **Technical Debt & Continuous Improvement Budget**: Mandatory 15–20% per-sprint hardening/refactor allocation, golden-set recalibration cadence, and PR latency/COGS regression alarms (`>120s` or `>$0.20/PR` fails CI).
3. `docs/playbooks/COMPLIANCE-PACK-OPERATIONS.md`:
   - **Compliance Pack Engineering Lifecycle**: How regulatory packs (`owasp-agentic-2026` + `soc2-cc8-cc9`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`, and future `eu-ai-act-2027` / `nist-ai-rmf`) are engineered as versioned, testable software packages (`SemVer`, Rego unit tests, synthetic repo verifier fixtures, negative & positive control tests).
   - **Regulatory Change Management**: Monitoring HHS OCR HIPAA updates, OWASP ASI revisions, FINRA notices, PCI-DSS updates, and EU AI Act delegated acts—with deterministic pack migration and customer deprecation notices.
   - **Legal, IP & Liability Guardrails Playbook**: Exact operational rules enforcing P1's legal/IP verdicts (SPDX license classification gate, Attest+Patch default vs. MIT/Apache redistribution, "Verifiable Evidence" wording audit across CLI/docs/sales collateral, E&O/cyber insurance checklist, external auditor handoff kit).

## Deliverable & Completion Evidence
- Save all 3 files cleanly.
- Report back with: word counts for all 3 files, summary of the DoR/DoD gates, and confirmation that the playbooks map directly to our Orca parallel development workflow.
Placement: this machine (local), the user named it.
