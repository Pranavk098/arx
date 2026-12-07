You are Research & Systems Architect Worker A1 (Google Gemini / Antigravity) on Orca Run `run_6c269290e8ae`.

## Objective
Conduct a deep, citation-backed technical research study on:
1. **Agentic Product Implementation**: How to embed specialized, high-leverage **multi-agent systems INSIDE the SkillForge product itself** (while preserving strict deterministic-first epistemic boundaries).
2. **Maximum Time-Efficiency & Fast Proof Engineering**: How to prove **verification, compilation, skill hardening, and cryptographic trust** in the **most time-efficient manner possible** when evaluating and making a skill compliant for a real enterprise workflow (or example workflow).

## Required Reading (Read First)
- `docs/research/00-EXECUTIVE-SUMMARY.md`
- `docs/research/R1-literature-review-skill-evals.md` (skim §§3–5)
- `docs/research/R4-technical-architecture-blueprint.md` (skim §§1, 5, 6)
- `docs/research/P1-premortem-and-100x-stress-test.md` (skim §§1–3)

## Strict Constraints
- Only write/edit ONE file: `docs/research/R5-agentic-product-and-fast-proof-research.md`. Do NOT touch any other files.
- Use `search_web` to verify real 2024–2026 academic & systems research (e.g., Sequential Probability Ratio Testing / Anytime-Valid Confidence Sequences / e-values in LLM evals, adaptive eval sampling, Firecracker/OverlayFS/Docker warm snapshot pools, prompt/KV prefix caching, multi-agent red-teaming & test synthesis, workflow-grounded benchmark generation, speculative patch racing).
- Never fabricate citations, papers, or benchmarks. Distinguish verified literature from our own systems calculations/estimates.
- Strict model policy: **ZERO Claude** anywhere in recommended agentic architectures (design for Google Gemini + OpenCode DeepSeek/Muse + local/open models via pluggable interfaces).

## Required Sections in `docs/research/R5-agentic-product-and-fast-proof-research.md`
1. **Executive Synthesis: Solving the Speed-vs-Rigor Paradox**:
   - Why naive counterfactual evals fail in production (15+ minutes, $45–$75/run) and how combining **statistical early stopping + systems-level snapshot/cache engineering + specialized internal product agents** collapses PR proof to **<45 seconds (<$0.20)** and full workflow hardening + signed trust bundle to **<3 minutes (<$3–$8)**.
2. **Agentic Solutions Embedded INSIDE the Product Architecture**:
   - Design a disciplined 7-Agent Internal Product Mesh (clearly marking which steps are deterministic code vs. bounded specialized agents):
     1. **Workflow Profiler Agent**: Inspects a target company repo / example workflow (framework, data models, PHI/PCI/audit primitives, CI config, existing `AGENTS.md` + skills) and extracts a typed `WorkflowContextProfile` in <10s.
     2. **Workflow-Grounded Test & Canary Synthesizer Agent**: Automatically generates realistic, repo-grounded compliance, functional utility, and regression canary tasks *with deterministic machine verifiers* (AST/pytest/vitest/log assertions) tailored to that exact workflow—so enterprises don't have to hand-write 80 evals!
     3. **Adversarial Red-Team & Harness-Escape Agent**: Runs targeted adaptive indirect-injection, dotfile-tamper, exfiltration, and `SkillCascade` probes conditioned on the skill's actual capability surface.
     4. **Root-Cause Failure Critic Agent**: Diagnoses *exact* trajectory divergence between Arm A (Control) and Arm B (Raw Skill) and maps failures to specific `CapabilityIR` directives and compliance clauses.
     5. **Closed-Loop Hardening & Stack Compiler Agent**: Applies deterministic IR operators (`OP-1..OP-5`) first, synthesizes `SKILLCLASH` cross-boundary worked examples, and runs speculative parallel candidate hardening when needed.
     6. **Calibration & Drift Watchdog Agent**: Maintains judge calibration (AIPW / golden-set drift alerts) and detects model/upstream-skill regressions automatically.
     7. **Audit Evidence Narrator Agent**: Translates raw machine verifiers + scorecards into auditor-friendly SOC 2 / HIPAA / FINRA evidence summaries bound to the immutable in-toto/Sigstore bundle (never altering pass/fail gates!).
   - Include failure-mode safeguards so internal agents NEVER become an unverified hallucination loop (schema-validated outputs, deterministic verifiers as final authority, strict turn/token budgets).
3. **Statistical & Algorithmic Time-Efficiency (Fast Proof Science)**:
   - Deep-dive with exact math & verified citations on:
     - **Anytime-Valid Sequential Testing (SPRT / e-values / Alpha-Spending Confidence Sequences)** for early stopping: how to stop after 4–8 tasks when a skill clearly passes or catastrophically fails, without inflating Type I error (peeking bias)!
     - **Stratified Risk-First Task Ordering**: Running highest-information / highest-failure-probability probes first (fail-fast in <15s).
     - **Shared Control Arm (Arm A) + Control Variates / Paired Variance Reduction**: Cutting sample variance and compute by 33–60%.
     - **Incremental Semantic-Diff Re-Evaluation**: When a skill or workflow changes by 5 lines, mapping the IR diff to only affected policy rules & workflow modules instead of re-running the entire suite.
     - **Adaptive Multi-Fidelity Model Cascading**: Fast cheap models (Gemini Flash / DeepSeek Flash) for screening & trigger checks → frontier models (Gemini Pro / DeepSeek V4 Pro) only on uncertain boundary cases or final release attestation.
4. **Systems-Level Latency Engineering (Sub-45s PR Proof & Sub-3m Full Hardening)**:
   - Exact systems blueprint:
     - **Warm Sandbox Pools & Copy-on-Write Snapshots** (OverlayFS / tmpfs / rootless Docker warm containers → Firecracker microVM snapshots in Phase 3; cutting sandbox startup from 3–8s to <200ms).
     - **Massive Fan-Out Parallelism** (running Arm B′ Trigger + Arm B Forced + 12 stratified tasks concurrently across async worker pool).
     - **Speculative Parallel Hardening ("Patch Racing")**: On L1/L2 compliance failure, speculatively generate 2–3 candidate deterministic patches (`OP-1+OP-2` minimal vs. strict) in parallel and verify simultaneously rather than sequentially!
     - **Multi-Level Content-Addressed & Prompt-Prefix Caching** (L1 IR cache, Shared Arm A trajectory cache, LLM API context/prefix caching across identical repo/system prompts).
   - Provide a **Concrete Wall-Clock & Cost Budget Table** across 4 modes:
     - Mode 0: Instant Pre-Commit / L1 Static Gate (`<3s`, `$0.00`)
     - Mode 1: Fast Workflow PR Proof (`<45s`, `$0.10–$0.20`)
     - Mode 2: Interactive Workflow Hardening + Proof + Signed Trust Bundle (`<3m`, `$1.50–$5.00`)
     - Mode 3: Full Release Multi-Harness Verification (`<8m`, `$15–$40`)
5. **Concrete End-to-End Timed Walkthrough on Two Real Example Workflows**:
   - **Workflow 1 (Healthcare HIPAA EHR Microservice)** + `DietrichGebert/ponytail`: Second-by-second timeline (`t=0s` to `t=145s`) showing Workflow Profiler → Auto-Synthesized FHIR/Audit Verifier → Shared Arm A Cache Hit → Arm B′ Trigger + Arm B Drift Caught → Speculative OP-1/OP-2 Hardening + `SKILLCLASH` Worked Example → Arm C Blind Re-Verification → Signed `in-toto` Attestation + Client-Side `skill.patch`.
   - **Workflow 2 (FinTech Payment & Trading Ledger)** + Co-Loaded Stack (`ponytail` + `obra/superpowers/tdd`): Second-by-second timeline showing stack conflict detection, unified compilation, PCI/FINRA WORM verification, and fast CI admission.
6. **Verified References & Systems Benchmarks Index**: Every verified paper, library, and engineering source with URLs.

## Deliverable & Completion Evidence
- Save the complete report to `docs/research/R5-agentic-product-and-fast-proof-research.md`.
- Report back with: word count, number of verified sources, exact target wall-clock times for Modes 0–3, and the #1 highest-leverage speed breakthrough for a solo founder to implement in Sprint 2.
Placement: this machine (local), the user named it.
