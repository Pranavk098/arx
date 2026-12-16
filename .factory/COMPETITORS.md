# ARX Competitive Battlecard

**Owner:** `compass` (updated weekly; keep concise and evidence-backed).
**Last Updated:** 2026-12-16

---

## Market Map (Agentic AI & MCP Security)

| Competitor | Category & Backing | Strength | Weakness / Blind Spot | How ARX Beats Them |
| :--- | :--- | :--- | :--- | :--- |
| **Palo Alto Networks (Prisma AIRS + Protect AI)** | Enterprise platform giant | Massive CISO distribution, inline cloud AI-SPM, MCP scanning | Heavy SaaS/enterprise lock-in, expensive, slow developer adoption, opaque proprietary checks | 60-second Apache-2.0 CLI (`npx @arx-sec/cli`), 100% self-hosted/air-gap, offline DSSE/OSCAL proof any auditor can verify |
| **Wiz (Google)** | Cloud AI-SPM leader | Multi-cloud posture & exposed AI/MCP endpoint discovery | Cloud-layer posture only; doesn't harden `SKILL.md`, run clean-room counterfactual evals, or emit proof-carrying code PRs | Deep dev-to-runtime lifecycle: `arx scan --code` + `arx eval` + `arx fix` + `arx proxy` Cedar gating |
| **HiddenLayer** | AI-SPM & model defense ($155M+) | Enterprise model security & threat research | Focused on ML models/SaaS telemetry; weak on developer-side Agent Skills (`SKILLCLASH`) & proof-carrying remediation | Deterministic verifier kernel (`Before=FAIL -> Patch -> After=PASS`) + zero-telemetry BYO-LLM |
| **Snyk** | Developer AppSec giant | Huge dev install base, IDE/CI hooks, scanning agent configs | Generic SAST/SCA breadth; lacks clean-room behavioral skill evals, MCP rug-pull TOFU + Cedar runtime proxy, and OSCAL proof bundles | Purpose-built Agentic/MCP governance + cryptographic attestation + runtime Cedar enforcement |
| **Invariant Labs** | Agentic security specialist | Strong research reputation, runtime tool-use guardrails & MCP security | Narrower compliance/GRC story; less focus on air-gapped NIST OSCAL / WORM / enterprise control plane | Full audit chain (CycloneDX AIBOM + SLSA + in-toto DSSE + OSCAL 1.1.2 + WORM sinks + Cedar WASM) |
| **Lasso Security** | MCP & Intent gateway | Purpose-built MCP gateway & intent baselining | SaaS/gateway-centric; lacks static AST + proof-carrying code remediation + `SKILLCLASH` compilation | Unified static + behavioral + runtime + remediation engine in one self-hosted stack |
| **Lakera (Check Point)** | Real-time LLM guardrails | Fast prompt-injection API & dev brand | Cloud API dependency (data leaves VPC); probabilistic classifier instead of deterministic policy/proof | Zero-telemetry local WASM Cedar policy + deterministic static/AST/sandbox verification |
| **Zenity / Cisco (Astrix)** | Shadow AI & NHI governance | SaaS/low-code agent discovery & non-human identity tracking | Enterprise SaaS deployment model; doesn't fix non-compliant agent code or pin/harden skills | Developer-first shift-left scanning + proof-carrying PR remediation + runtime proxy |
| **Aembit / Bifrost** | Workload identity & MCP gateway | OAuth/credential brokering & MCP gateway mediation | Focused on auth brokering, not static/behavioral skill verification or compliance remediation | Complementary or superior on verification + hardening + compliance attestation |

## Watch Signals for `compass` (Weekly Check)
1. Any incumbent launching **clean-room counterfactual skill evals**, **offline DSSE/OSCAL agent attestations**, or **proof-carrying MCP remediation**.
2. Major **MCP specification changes** (auth, Streamable HTTP, tool signing, registry standards) that create immediate first-mover opportunities for ARX.
3. High-profile **MCP rug-pull / agent-skill CVEs** in the wild where `herald` can publish an instant reproducible ARX detection & hardening demo within 24 hours.
4. Potential **strategic acquirers** showing product gaps ARX fills cleanly: Snyk, Wiz, Datadog, Cloudflare, GitHub, CrowdStrike, HashiCorp/IBM, Palo Alto.
