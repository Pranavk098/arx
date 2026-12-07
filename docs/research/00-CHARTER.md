# Research & 0-to-1 Product Study Charter

**Run ID**: `run_1221f1ff8fbe`  
**Date**: 2026-11-30  
**Constraint**: Solo founder, zero shortcuts, 100x product ambition, fast parallel agent-driven execution.  
**Model Policy (STRICT)**: Google Gemini (`antigravity`) and OpenCode (`opencode/deepseek-v4-pro`, `opencode/muse-spark-1.3`) ONLY. Zero Claude usage anywhere in research, architecture, or planning.

---

## Core Product Thesis

Enterprises adopting agentic coding & workflow systems face an unaddressed supply-chain, behavioral-reliability, and compliance gap at the **Agent Capability Layer**: **Skills (`SKILL.md` bundles) → Tools & Plugins → MCP Servers → Production Agentic Workflows**.

Engineers regularly pull open-source skills from GitHub/registries (e.g., `DietrichGebert/ponytail` — a popular YAGNI/minimization decision-ladder skill) or author internal skills and drop them into agentic workflows. Today, there is no rigorous way to answer four existential enterprise questions before shipping a skill to production:

1. **Compliance**: Does this skill violate or undermine HIPAA, OWASP (LLM & Agentic Top 10), SOC 2, PCI-DSS/FINRA, GDPR, EU AI Act, NIST AI RMF, or internal enterprise policies? (E.g., does `ponytail`'s aggressive minimization cause an agent to strip mandatory audit logging, encryption, PHI boundaries, or approved cryptographic libraries?)
2. **Harness Integrity & Security ("Jumping the Harness")**: Does the skill contain indirect prompt injections, hidden instructions, unsafe bundled scripts, privilege escalations, or behavioral nudges that cause the agent to bypass its system prompt/guardrails or leak sensitive data?
3. **Behavioral Utility vs. Regression**: Does the skill *actually* make the agent better at its intended task—or does it increase hallucinations, degrade baseline task accuracy, break tool-calling reliability, pollute context, or reduce harness effectiveness?
4. **Automated Remediation & Enterprise Repackaging**: If a skill fails any check, can we automatically **harden, rewrite, sandbox, and repackage** it—preserving its core character and task utility while proving via counterfactual A/B evaluation that it is safe, compliant, and regression-free for enterprise deployment?

### Expansion Trajectory (Wedge → Platform)
- **Wedge 1 (Start Here)**: **Safe-for-Enterprise Skills** — Ingestion, static + dynamic counterfactual auditing, compliance policy verification, automated hardening/repackaging, signed compliance attestations.
- **Wedge 2**: **Safe-for-Enterprise Tools, Plugins & MCPs** — Tool schema poisoning defense, least-privilege capability wrapping, runtime sandboxing, behavioral diffing.
- **Wedge 3**: **Enterprise Agentic Supply-Chain Control Plane** — Cross-harness compilation, CI/CD gating, verified enterprise skill/MCP registry, continuous regression & drift telemetry.

---

## Orca Multi-Agent Research & Build-Planning DAG

### Wave 1 — Parallel Deep Research (4 Independent Workers)
| Task | Focus Area | Assigned Agent / Model | Deliverable |
|------|------------|------------------------|-------------|
| **R1** | Literature Review: Agent Skills, Prompt/Context Interference, Counterfactual Evaluation & Automated Repair | `antigravity` (Google Gemini) | `docs/research/R1-literature-review-skill-evals.md` |
| **R2** | Security Threat Modeling, Supply-Chain Attacks & Enterprise Compliance Mapping (HIPAA, OWASP, SOC2, FINRA, EU AI Act, NIST) | `antigravity` (Google Gemini) | `docs/research/R2-security-compliance-landscape.md` |
| **R3** | Competitive Landscape, Market Validation & 100x Product Wedge Strategy (Solo-Founder Lens) | `opencode` (`opencode/deepseek-v4-pro`) | `docs/research/R3-market-competitive-100x-strategy.md` |
| **R4** | Technical Architecture, Skill IR/Compiler, Counterfactual Sandbox & Hardening Pipeline Blueprint (with MCP/Tool Seams) | `opencode` (`opencode/muse-spark-1.3`) | `docs/research/R4-technical-architecture-blueprint.md` |

### Wave 2 — Critique, Stress-Test & 0-to-1 Build Plan (Starts after Wave 1 Review)
| Task | Focus Area | Assigned Agent / Model | Deliverable |
|------|------------|------------------------|-------------|
| **P1** | Adversarial Pre-Mortem, Blind-Spot Audit & 100x Differentiation Stress Test | `opencode` (`opencode/deepseek-v4-pro`) | `docs/research/P1-premortem-and-100x-stress-test.md` |
| **P2** | Zero-to-One Solo-Founder Build Plan, MVP Spec, Benchmark Harness & Parallel Build DAG | `antigravity` (Google Gemini) | `docs/research/P2-zero-to-one-build-plan.md` |

### Final Synthesis
- Coordinator (Gemini) cross-checks all deliverables, resolves contradictions, verifies claims, and writes `docs/research/00-EXECUTIVE-SUMMARY.md`.
