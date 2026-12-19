# ARX Opposition Research & GRC Ecosystem Complementarity Analysis (2026-12)

**Date:** 2026-12-19  
**Sources:** Live 2026-12 web intelligence (OneLeet, Vanta, Drata, Thoropass, Delve, Palo Alto Prisma AIRS, Wiz, Invariant Labs, Lakera/Check Point, HiddenLayer, Zenity, Cisco/Astrix) + deep API/architecture synthesis by `opencode-go/kimi-k3.1-pro`.  
**Parent Plan:** [`docs/sprints/ARX-FRONTIER-MASTER-PLAN.md`](../sprints/ARX-FRONTIER-MASTER-PLAN.md)

---

## 1. Executive Takeaway: Don't Fight GRC Platforms — Plug Underneath Them

Enterprises and high-growth AI startups are already spending **$15k–$50k+/yr** (up to $200k+ in enterprise) on compliance-readiness and GRC platforms (**OneLeet, Vanta, Drata, Thoropass, Delve**). None of those platforms can safely enter an enterprise's private/air-gapped VPC to:
1. Dynamically discover and model **AI agents, `SKILL.md` stacks, MCP servers, external tools, DBs, and validators** with an explicit coverage denominator;
2. Run **deterministic AST + multi-hop cross-tool taint + clean-room behavioral sandboxing** without sending source code or PHI to third-party clouds;
3. **Autonomously rewrite non-compliant code idiomatically** under a 4-gate LLM-free verifier (`Before=FAIL → Patch → After=PASS`) with Dual-Oracle proof tests and human approval; and
4. Enforce **runtime Cedar WASM policies** while emitting offline-verifiable cryptographic evidence (`FindingProof`, `RemediationProof`, DSSE, OSCAL 1.1.2, WORM).

**The Strategic Inversion:** Keep OneLeet, Vanta, Drata, and Thoropass as the customer's organizational system of engagement (policies, HRIS, questionnaires, vCISO, auditor portal) and position **ARX as the self-hosted technical proof & code-remediation plane underneath them**. This turns competitors into **channel partners** and lets ARX win deals without building 400+ generic SaaS integrations.

---

## 2. Compliance-Readiness & GRC Opposition Matrix (2026)

| Platform | Positioning & Pricing | What They Do Well | Structural Gaps on AI/Agentic Codebases | How ARX Complements / Plugs Underneath |
| :--- | :--- | :--- | :--- | :--- |
| **OneLeet** *(often heard as "OneLead" in web ads)* | Security-first managed compliance ("fix-first", not checkbox theater). **$15k–$50k+/yr** custom; ~4.9 G2. | Bundles continuous cloud monitoring (400+ integrations), human-led pentesting (OSCP/OSCE), basic SAST/DAST, dedicated vCISO, AI scoping & questionnaires (SOC 2, ISO 27001, HIPAA, GDPR, PCI, DORA). | Proprietary hosted SaaS; generic SAST has zero awareness of MCP rug pulls, tool poisoning, `SKILLCLASH`, agentic taint, or Cedar runtime controls; no proof-carrying autonomous code rewriting; no air-gap/zero-telemetry VPC execution; API-uploaded evidence lacks provenance owner/timeline without companion receipts. | **Deepest initial plug-underneath channel.** Use OneLeet's public scoped API (`POST /api/v1/tenants/{tenant}/evidence/upload-url` → presigned `PUT` → `EvidenceCreateFromUpload` → `EvidenceUpdateLink`) with least-privilege `WRITE_EVIDENCE` keys. ARX runs inside the customer's VPC, proves & fixes code/agent/MCP findings, and uploads signed narratives + population CSVs + sample digests directly to OneLeet controls for the vCISO/auditor to review. |
| **Vanta** | Dominant "Agentic Trust Platform" ($10k–$50k+/yr+). | 375–400+ integrations, hourly tests, mature ISO 42001 cross-mapping, Trust Centers, OSCAL support, Connectors API + Svix webhooks. | Broad & shallow on actual code/agent behavior; no deterministic behavioral sandbox or proof-carrying code remediation; Custom Tests cannot inspect nested JSON or be created via API. | **Customer-private `CustomResource` full-state sync** (`PUT /v1/resources/custom_resource`) with flattened top-level fields + guided UI Custom Test specs + `POST /v1/documents/{id}/uploads` + `submit` (with mandatory pre-sync snapshot and partial-manifest abort guard so Vanta never silently deletes omitted assets). |
| **Drata** | Engineering-led continuous GRC automation. | Deep cloud/CI monitoring, Custom Connections & Tests with raw JSON schemas, risk-based ISO 42001 tracking, strong Trust Center. | No agentic/MCP runtime proxy, no behavioral eval, no proof-carrying idiomatic code fixing; atomic session completion permanently deletes omitted records if an integration sends a partial page. | **Dedicated `CUSTOM` connection + guarded atomic session upload** (stage all records in `IN_PROGRESS` session, verify count/digest parity before `complete`, block partial manifests) + API-validated **draft** Custom Monitoring Test recipes (human publishes in Drata UI). |
| **Thoropass** | Unified compliance software + bundled CPA audit firm. | Eliminates friction of sourcing external auditors; structured population requests and mapping codes (Drive/SharePoint/Confluence). | Audit & workflow layer only; relies on customer engineering teams to assemble complete, unfiltered technical populations and query lineage manually. | **Auditor-first Population & Sample Packages** engineered directly to Thoropass's population standard: unfiltered population CSV, exact source/query/filter extraction log, tombstone/exclusion register, auditor-selected sample bundles with offline verifier, and audit-specific mapping codes for human "Attach as Evidence." |
| **Delve** | AI-native startup compliance automation (Series A). | Fast baseline SOC 2 / ISO 42001 onboarding via browser screenshot agents, PR checks, and questionnaire automation. | Faces enterprise auditor scrutiny over referral networks and non-deterministic LLM-based verdicts; no public general evidence-intake API verified yet. | **Vendor-neutral export now** (`arx.auditor-evidence/v1`, OSCAL 1.1.2, DSSE + offline verifier) for customer-managed upload. Native connector strictly gated on a partner API & auditor-provenance validation spike. |

---

## 3. Agentic & MCP Security Vendor Landscape (2026)

| Vendor | Primary Pillar | Core Strength | Where ARX Differentiates |
| :--- | :--- | :--- | :--- |
| **Palo Alto Networks (Prisma AIRS + Protect AI + Portkey)** | Enterprise AI Runtime & AI-SPM | Massive CISO distribution, model scanning, cloud runtime inspection & agent traffic orchestration. | Heavy enterprise SaaS suite; lacks Apache-2.0 open-core CLI/Action wedge, air-gapped zero-telemetry solo-deploy simplicity, and 4-gate Dual-Oracle proof-carrying code rewriting. |
| **Invariant Labs** | MCP & Tool-Use Safety | Pioneered MCP tool-poisoning detection and runtime reasoning guardrails. | Point guardrail focus; does not provide full compliance-readiness control catalogs, OSCAL/WORM/GRC population packs, or idiomatic code remediation PRs. |
| **Lakera (Check Point)** | Model & Prompt Firewall | Low-latency prompt-injection / jailbreak firewall integrated into Check Point AI Network Firewalls. | Probabilistic text/network inspection; not deterministic AST/taint code auditing, behavioral clean-room evaluation, or compliance evidence generation. |
| **Cisco (Astrix Security)** | Non-Human Identity (NHI) & Shadow MCP | Maps third-party OAuth tokens, service accounts, and shadow MCP/agent sprawl across SaaS. | Identity/posture visibility layer; does not rewrite code, verify patches with Dual-Oracle tests, or emit signed OSCAL/auditor evidence bundles. |
| **Zenity** | Low-Code / SaaS Agent Posture | Governs Copilot Studio, Power Platform, and business-built SaaS agents. | Focused on enterprise SaaS/no-code ecosystems rather than engineering-built production codebases, custom MCP servers, and self-hosted air-gapped repos. |
| **HiddenLayer** | MLSecOps & Model Defense | Protects ML models against adversarial ML (evasion, inversion, poisoning). | Model-artifact centric rather than agentic tool-use, MCP supply-chain, compliance readiness, or code remediation. |
| **Snyk / Semgrep** | Generic SAST / SCA | Mature developer code scanning across languages. | Generic code scanners do not understand `SKILL.md` conflicts (`SKILLCLASH`), MCP rug pulls, runtime Cedar tool policies, behavioral honeytoken sandboxing, or auditor-grade population/OSCAL proof chains. |

---

## 4. Integration Safety Rules (Non-Negotiable Across All GRC Connectors)

1. **Canonical first, vendor-native second:** Native DSSE/OSCAL bundles in customer WORM remain the root of trust; GRC uploads carry normalized metadata, digests, and offline verifier pointers — **zero raw source code, prompts, secrets, PHI, or card data leave the VPC by default**.
2. **Customer-approved mappings only:** Tenant control IDs are mapped via a signed, human-approved mapping file — no LLM guesses control mappings at delivery time.
3. **Dedicated ARX-owned resources & destructive-sync guards:** Never write into a resource populated by another integration; full-state syncs (Vanta/Drata) MUST snapshot prior state, verify full pagination and count/digest parity, and **abort on any partial/stale manifest** so omitted assets are never silently deleted.
4. **Human submission & review gates:** ARX uploads and stages technical evidence; control review submission, custom-monitor publication, and code-fix merges remain human-approved by default.
5. **Exact honest integration labels on website & docs:** Distinguish strictly between *Native scoped API* (OneLeet), *Customer-private integration* (Vanta), *Guarded custom session* (Drata), *Population/document workflow* (Thoropass), and *Customer-managed export* (Delve).
