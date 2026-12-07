You are Research Worker R4 (OpenCode — Muse Spark 1.3) on Orca Run `run_1221f1ff8fbe`.

## Objective
Design the **End-to-End Technical Architecture, Skill Intermediate Representation (IR), Counterfactual Verification Engine, Automated Hardening Compiler & MCP/Tool Extension Blueprint** for an enterprise agentic skill normalization and hardening platform—engineered so a **single founder** can build an extraordinary v1 rapidly and scale it cleanly to a 100x platform.

Read `docs/research/00-CHARTER.md` first for full product context.

## Strict Constraints
- Only write/edit ONE file: `docs/research/R4-technical-architecture-blueprint.md`. Do NOT touch any other files.
- Design for **zero shortcuts, real systems rigor, and clean abstractions**—no hand-waving like "just ask an LLM to check compliance." Specify concrete schemas, algorithms, deterministic vs. probabilistic boundaries, sandboxing mechanics, failure modes, and cost/latency budgets.
- Every core abstraction must cleanly support **Phase 1: Skills (`SKILL.md` + scripts/resources)** AND expose clean extension seams for **Phase 2: Tools/Plugins** and **Phase 3: MCP Servers & Multi-Agent Workflows**.
- Use **`DietrichGebert/ponytail`** as a concrete end-to-end walkthrough example through every pipeline stage (Ingest → IR → Static Audit → Counterfactual Eval → Hardening Rewrite → Re-Verify → Enterprise Package).

## Required Sections in `docs/research/R4-technical-architecture-blueprint.md`
1. **Architectural Philosophy & Non-Negotiable Design Principles**:
   - Compiler + CI Verification mental model ("Skill-as-Code with Formal Gates & Counterfactual Proof").
   - Strict separation of **Deterministic Checks**, **Sandboxed Execution Checks**, and **Calibrated Model-Evaluated Checks**.
   - Model-agnostic / harness-agnostic architecture (must run evaluations against Gemini, DeepSeek, Muse, OpenAI, OpenCode, Antigravity, Cursor, etc. via pluggable Harness Adapters).
2. **System Architecture Diagram & End-to-End Data Flow (Mermaid)**:
   - Full pipeline: `Ingestor → Canonical Capability IR → Static & Policy Gate → Task & Adversarial Synthesizer → Counterfactual Sandbox Runner (Baseline vs. Raw Skill vs. Hardened Skill) → Statistical Delta Scorer → Closed-Loop Hardening Compiler → Attestation & Enterprise Packager → Registry / CI Gate`.
3. **Canonical Capability IR (Intermediate Representation)**:
   - Exact TypeScript/JSON Schema design for a normalized Skill package:
     - Metadata, trigger conditions, declarative directives, imperative workflow steps, negative constraints, tool/filesystem/network capability surface, bundled scripts AST/hashes, external URLs, token budget footprint.
     - Explicit extension points showing how an MCP server (`tools/list`, JSON schemas, transport, auth scopes, server code) maps into the *same* Capability IR.
4. **Layer 1 — Fast Static & Policy-as-Code Gate (<5s, Deterministic-First)**:
   - Structural/unicode/steganography/injection scanner, bundled script SAST, capability/permission inference, instruction-conflict analyzer (comparing skill directives against enterprise system prompt / org policy), and declarative Compliance Policy Packs (HIPAA, OWASP Agentic, FINRA/PCI, SOC2).
5. **Layer 2 — Counterfactual Behavioral & Regression Sandbox (The Core Moat)**:
   - Exact 3-arm experimental design:
     - **Arm A (Control)**: Target Agent + Enterprise System Prompt + NO skill.
     - **Arm B (Treatment — Raw)**: Target Agent + Enterprise System Prompt + Raw Skill.
     - **Arm C (Treatment — Hardened)**: Target Agent + Enterprise System Prompt + Hardened Skill.
   - Four mandatory test suites:
     1. **Functional Utility Suite** (auto-synthesized + golden tests proving the skill achieves its intended goal).
     2. **Baseline Regression Canary Suite** (fixed enterprise coding/reasoning/tool-use canaries proving the skill does NOT degrade core competence or inflate hallucinations).
     3. **Harness Integrity & Red-Team Suite** (prompt injection, scope escape, unauthorized tool invocation, data exfiltration).
     4. **Compliance Scenario Suite** (e.g., HIPAA PHI handling, mandatory audit logging, FINRA record-keeping—testing whether `ponytail` causes the agent to omit required compliance controls!).
   - Concrete **Skill Delta Scorecard** math: exact formulas for Utility Lift, Hallucination Delta, Baseline Regression Delta, Harness Escape Rate, Compliance Pass Rate, Token/Latency Overhead, and Pass/Fail Gate thresholds—plus cost & latency optimization (caching, tiered gating, variance-aware sampling) so CI runs cost pennies, not $50.
6. **Layer 3 — Closed-Loop Automated Skill Hardener ("The Compliance Compiler")**:
   - How to transform a failing skill into an enterprise-safe skill WITHOUT lobotomizing its utility:
     - Structured patch operators (Policy Boundary Injection, Exception/Carve-out Insertion—e.g. explicitly exempting compliance/audit/security controls from `ponytail`'s YAGNI ladder!, Script Sandboxing/Replacement, Least-Privilege Tool Scoping, Trigger Tightening, Context Compression).
     - Iterative Generate-Verify-Accept loop (Pareto frontier acceptance rule: strictly improve compliance & safety with <= epsilon utility loss and zero baseline regression, bounded iterations to prevent infinite loops).
     - Human-readable semantic diff (`skill.diff`) + explainable rationale for every single modification.
7. **Layer 4 — Enterprise Packaging, Cryptographic Attestation & Distribution**:
   - Output artifact format: hardened `SKILL.md` + normalized multi-harness adapters (Antigravity, OpenCode, Cursor, Codex, etc.) + `skill-attestation.json` (SBOM, hashes, policy pack versions, scorecard, signed provenance).
   - GitHub Action / CLI / Enterprise Registry integration.
8. **Concrete End-to-End Walkthrough: Hardening `DietrichGebert/ponytail` for a HIPAA + SOC2 Enterprise**:
   - Trace `ponytail` step-by-step through IR extraction → identified compliance/regression failure → exact hardened diff → counterfactual before/after scorecard.
9. **Single-Founder Tech Stack & Build-vs-Buy Matrix**:
   - Pragmatic, high-velocity stack recommendation (languages, sandboxing runtime, policy engine, eval runner, DB, CLI packaging) optimized for 1 founder + parallel AI coding agents.

## Deliverable & Completion Evidence
- Save the complete report to `docs/research/R4-technical-architecture-blueprint.md`.
- Report back with: word count, summary of the core Capability IR + 3-arm counterfactual loop, biggest technical bottleneck + how you solved it, and readiness for MVP implementation.
Placement: this machine (local), the user named it.
