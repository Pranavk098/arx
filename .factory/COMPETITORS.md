# ARX Competitive Battlecard

**Owner:** `compass` (updated weekly; keep concise and evidence-backed).
**Last Updated:** 2026-12-16

---

## Market Map (Agentic AI & MCP Security)

| Competitor | Category & Backing | Strength | Weakness / Blind Spot | How ARX Beats Them |
| :--- | :--- | :--- | :--- | :--- |
| **Palo Alto Networks (Prisma AIRS + Protect AI + Koi)** | Enterprise platform giant (acquired [Koi](https://www.paloaltonetworks.com/blog/2026/02/securing-the-agentic-endpoint/) Feb 2026 → Cortex AES) | CISO distribution, endpoint local-MCP discovery (Cortex AES), Prisma AIRS OAuth 2.1 agent identity & inline runtime control | Heavy SaaS/enterprise lock-in, expensive, telemetry leaves VPC, opaque proprietary checks | 60-second Apache-2.0 CLI (`npx @arx-sec/cli`), 100% self-hosted/air-gap, offline DSSE/OSCAL proof any auditor can verify |
| **Snyk (Evo + acquired Invariant Labs)** | Developer AppSec giant (acquired [Invariant Labs](https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation/); [`snyk/agent-scan`](https://github.com/snyk/agent-scan) + [Evo](https://snyk.io/news/snyk-launches-agent-security-solution/)) | Massive dev install base, `SKILL.md` / tool-poisoning & rug-pull drift scanning (`agent-scan`), ToxicSkills research brand, Evo Agentic AppSec | Cloud/SaaS telemetry bias; no OS-isolated clean-room counterfactual behavioral eval, no Cedar WASM runtime proxy + kernel sandbox, no offline OSCAL/DSSE proof-carrying remediation | Deterministic verifier kernel (`Before=FAIL -> Patch -> After=PASS`), OS-sandboxed `SKILLCLASH` eval, zero-telemetry Cedar WASM proxy, offline DSSE/in-toto/SLSA/OSCAL bundles |
| **Cisco (AI Defense + acquired Astrix)** | Enterprise networking & security giant (acquired [Astrix](https://www.cisco.com/site/us/en/about/corporate-development/acquisitions/astrix/index.html) Jun 2026 ~$400M + OSS [`mcp-scanner`](https://cisco-ai-defense.github.io/docs/mcp-scanner)) | NHI/shadow-agent discovery (Astrix + Duo/Splunk) + OSS multi-engine MCP scanner (YARA, LLM-as-judge, Cisco Inspect API, MCP 2.0/OAuth) | Scanner relies on heuristic YARA / LLM-as-judge or Cisco cloud API; lacks deterministic proof-carrying code remediation, `SKILLCLASH` behavioral evals, and Cedar runtime gating | Unified static AST + clean-room behavioral + Cedar runtime proxy + deterministic remediation proofs with zero external API dependency |
| **Wiz (Google Cloud)** | Cloud AI-SPM leader ([Google acquisition closed](https://blog.google/innovation-and-ai/infrastructure-and-cloud/google-cloud/wiz-acquisition/) Mar 2026 ~$29.5B) | Multi-cloud posture, code-to-cloud AI pipeline & exposed MCP endpoint discovery | Cloud-layer posture only; does not harden `SKILL.md`, run clean-room counterfactual evals, or emit proof-carrying code PRs | Deep dev-to-runtime lifecycle: `arx scan --code` + `arx eval` + `arx fix` + `arx proxy` Cedar gating |
| **HiddenLayer** | AI-SPM & [Agentic/MCP Runtime Security](https://www.hiddenlayer.com/solutions/agentic-mcp-security) ($155M+) | Enterprise model defense, indirect prompt-injection blocking on MCP responses, skills governance | SaaS/enterprise telemetry model; lacks open developer CLI, clean-room counterfactual `SKILLCLASH` compilation, and proof-carrying code remediation | Deterministic verifier kernel (`Before=FAIL -> Patch -> After=PASS`) + zero-telemetry BYO-LLM + Apache-2.0 CLI |
| **Lakera (Check Point)** | Real-time LLM guardrails (acquired by Check Point) | Fast prompt-injection API & strong developer brand | Cloud API dependency (data leaves VPC); probabilistic classifier instead of deterministic policy/proof | Zero-telemetry local WASM Cedar policy + deterministic static/AST/sandbox verification |
| **Zenity** | Shadow AI & low-code agent posture | Enterprise low-code/no-code agent discovery, sprawl tracking & runtime threat detection | SaaS enterprise deployment model; does not fix non-compliant agent code or pin/harden developer skills | Developer-first shift-left scanning + proof-carrying PR remediation + OS-isolated runtime proxy |
| **Lasso Security** | MCP & AI usage gateway | Purpose-built MCP gateway, browser/shadow-AI visibility & intent baselining | Gateway/SaaS-centric; lacks static AST + proof-carrying code remediation + `SKILLCLASH` evals | Unified static + behavioral + runtime + remediation engine in one self-hosted stack |
| **Aembit / Bifrost** | Workload identity & MCP gateway | OAuth/credential brokering & MCP identity gateway mediation | Focused on auth brokering, not static/behavioral skill verification or audit-grade remediation | Complementary or superior on verification + hardening + cryptographic audit attestation |

---

## Recent Material Shifts (2026-12-16 Sweep)

- **Rapid M&A Consolidation:** Snyk absorbed **Invariant Labs** (`mcp-scan` → `snyk/agent-scan`), Palo Alto Networks acquired **Koi** (endpoint local-MCP defense via Cortex AES), Cisco closed **Astrix Security** (~$400M) while pushing OSS `cisco-ai-defense/mcp-scanner`, and Google closed **Wiz** (~$29.5B). *Implication:* Pure-play MCP scanning alone is now table stakes; ARX's durable moat is **zero-telemetry air-gap + OS-sandboxed behavioral eval (`SKILLCLASH`) + Cedar WASM runtime gating + offline DSSE/OSCAL proof-carrying remediation**.
- **MCP `2026-07-28` Stateless Spec ([blog.modelcontextprotocol.io/posts/2026-07-28/](https://blog.modelcontextprotocol.io/posts/2026-07-28/)):** Removed `Mcp-Session-Id` & `initialize` handshake (SEP-2567/2575); added mandatory `server/discover`, header routing (`Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`), MRTR (`SEP-2322`), RFC 9207 `iss` validation (`SEP-2468`), issuer-keyed credentials (`SEP-2352`), Client ID Metadata Documents (deprecating DCR), and JSON Schema 2020-12. *Implication:* First-mover wedge for `arx proxy` & `arx mcp pin` to enforce stateless header + `iss`/`aud` policies cleanly.
- **High-Impact 2026 MCP CVEs (Active `herald` Fuel):**
  - [`CVE-2026-77254`](https://nvd.nist.gov/vuln/detail/CVE-2026-77254) (CVSS 9.1): `mcp-atlassian` auth bypass falling back to global Jira/Confluence operator credentials.
  - [`CVE-2026-115413`](https://aws.amazon.com/security/security-bulletins/2026-152-aws/): AWS API MCP Server OAuth missing `aud` validation.
  - [`CVE-2026-59950`](https://nvd.nist.gov/vuln/detail/CVE-2026-59950) (MCP Python SDK WebSocket Host/Origin bypass), `CVE-2026-25536` (MCP TS SDK cross-client leak in shared stateless transport), and `CVE-2026-55581` (`mcp-shell` permissive `/bin/bash` RCE).

---

## Watch Signals for `compass` (Weekly Check)
1. Any incumbent launching **clean-room counterfactual skill evals**, **offline DSSE/OSCAL agent attestations**, or **proof-carrying MCP remediation**.
2. Competitor feature creep in **`snyk/agent-scan`** (Evo) and **`cisco-ai-defense/mcp-scanner`** (especially air-gap, runtime proxy, or automated fix PRs).
3. **MCP `2026-07-28`+ specification adoption** (stateless `Mcp-Method`/`Mcp-Name` headers, `server/discover`, RFC 9207 `iss` / RFC 8707 `aud`, tool signing, registry standards).
4. High-profile **MCP auth-bypass / rug-pull / agent-skill CVEs** where `herald` can publish a reproducible 24-hour ARX detection & Cedar hardening demo.
5. Potential **strategic acquirers** showing product gaps ARX fills cleanly: Snyk, Wiz/Google, Datadog, Cloudflare, GitHub, CrowdStrike, HashiCorp/IBM, Palo Alto, Cisco.
