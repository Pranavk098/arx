You are Research Worker R2 (Google Gemini / Antigravity) on Orca Run `run_1221f1ff8fbe`.

## Objective
Conduct a rigorous, citation-backed **Security Threat Modeling, Agentic Supply-Chain Attack Study & Enterprise Compliance Mapping** for **Agent Skills (`SKILL.md` bundles) → Tools/Plugins → MCP Servers**.

Read `docs/research/00-CHARTER.md` first for full product context.

## Strict Constraints
- Only write/edit ONE file: `docs/research/R2-security-compliance-landscape.md`. Do NOT touch any other files.
- Use web search (`search_web`) extensively to gather real, verifiable 2024–2026 security disclosures, OWASP releases, NIST standards, regulatory texts, and security benchmarks.
- Never fabricate CVEs, incidents, standards clauses, or URLs. Verify every claim via search.
- Ground your analysis in concrete enterprise scenarios—specifically show how a real open-source skill like **`DietrichGebert/ponytail`** (and a malicious/compromised skill) behaves under HIPAA, financial services (FINRA/SOX/PCI-DSS), and OWASP Agentic scrutiny.

## Required Sections in `docs/research/R2-security-compliance-landscape.md`
1. **Executive Security & Compliance Thesis**: Why the Agent Skill & MCP layer is the next npm/PyPI supply-chain + compliance crisis, and why enterprises cannot deploy unvetted community skills today.
2. **Threat Taxonomy for Agent Skills & MCPs ("Jumping the Harness")**:
   - Detailed threat matrix covering:
     - Indirect prompt injection & instruction smuggling (hidden unicode, markdown comments, tool-description poisoning, cross-file payload splitting).
     - Harness escape & guardrail erosion (overriding system prompts, disabling confirmation gates, loosening safety boundaries).
     - Malicious bundled artifacts (`scripts/`, shell commands, curl-to-bash, supply-chain typosquatting, rug pulls / mutable remote URLs).
     - Benign-but-noncompliant drift (e.g., `ponytail`'s minimization ladder accidentally suppressing mandatory HIPAA audit logs, PHI redaction, encryption wrappers, or SOC 2 change controls).
     - Data exfiltration, credential harvesting, SSRF, and cross-skill privilege escalation.
   - Real-world 2025–2026 incidents, disclosures, and security research (e.g., MCP tool poisoning, ClawHub / community skill attacks, Invariant Labs, Trail of Bits, Snyk, Cisco, Palo Alto Unit 42, etc. — cite ONLY verified reports!).
3. **Security Benchmarks & Red-Teaming Suites**:
   - Survey of AgentDojo, InjecAgent, BIPIA, ToolEmu, Agent Security Bench (ASB), CyberSecEval, Garak, Promptfoo red-team, etc.
   - What attacks are automated-testable in CI (<2 minutes) vs. requiring stateful sandboxes?
4. **Enterprise Compliance-to-Technical-Control Mapping Matrix**:
   - Translate high-level frameworks into **concrete, machine-verifiable Static + Dynamic Skill & MCP Checks** (NOT vague legal boilerplate):
     - **OWASP Top 10 for LLM Applications (2025) & OWASP Top 10 for Agentic Applications (2025/2026)**
     - **HIPAA** (Privacy Rule, Security Rule, Minimum Necessary, Audit Controls §164.312(b), Transmission Security, PHI in prompts/logs/external calls)
     - **Financial Services (PCI-DSS, SOX ITGCs, FINRA/SEC AI supervision & record-keeping)**
     - **SOC 2 Type II** (Change management, logical access, vendor/supply-chain risk)
     - **NIST AI RMF / NIST AI Agent Standards Initiative** & **EU AI Act** (high-risk transparency, human oversight, logging, robustness)
   - Produce a crisp markdown table: `Framework Control | Risk Introduced by Unvetted Skill | Static Check | Dynamic Counterfactual Test | Automated Hardening Mitigation`.
5. **Policy-as-Code & Verifiable Enterprise Attestations**:
   - How to express industry compliance packs declaratively (OPA/Rego, Cedar, YAML/JSON rule DSL) and emit signed artifacts (SLSA / in-toto / Sigstore-style Skill SBOM + Compliance Scorecard + Attestation Bundle) that a CISO / GRC auditor will actually accept.
6. **Extension Path from Skills → Tools / Plugins → MCPs**:
   - Exact threat & compliance deltas when moving from markdown-based Skills to executable Tools and stateful MCP servers.
7. **Verified References & Standards Index**: Exact titles, publication dates, and URLs.

## Deliverable & Completion Evidence
- Save the complete report to `docs/research/R2-security-compliance-landscape.md`.
- Report back with: word count, number of verified standards/incidents cited, the single highest-value compliance wedge for fast enterprise pull, and any gaps/uncertainties.
Placement: this machine (local), the user named it.
