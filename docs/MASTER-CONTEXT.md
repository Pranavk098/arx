# ARX — Master Context & Session Handoff

**Last updated:** 2026-12-18
**Repo:** `C:\Users\prana\orca\workspaces\skill-mastery\doliolid` · `github.com/Pranavk098/arx`
**Current release:** `v2.0.0` · **Active milestone:** Epic 6 (`v2.1.0`)
**License:** Apache-2.0 · **Runtime:** Node.js 24+ · npm workspaces + TypeScript 5.7 + Vitest

> **How to use this file in a new session:** read this first, then `.factory/VISION.md`, `.factory/TRAJECTORY.md`, `.factory/QUEUE.md`, `.factory/DECISIONS.md`, `.factory/LESSONS.md`, and `README.md`. This file is the single entry point; the files above are the live source of truth for day-to-day execution.

---

## 1. Intent: what we are trying to achieve

### North star

Build **ARX** into a self-hosted, zero-telemetry, air-gapped **verification, hardening, remediation and evidence layer for AI agents and their supply chain** — Agent Skills (`SKILL.md`), MCP servers, tool-using workflows, and the code/config they touch — strong enough to earn enterprise and regulated buyers' trust and to become a category leader or a prime acquisition target.

The original codename in early docs is **SkillForge** (external candidate `Vett`); the shipped product and repository are **ARX** (Latin: stronghold). Some older documents under `docs/` still use SkillForge naming; treat ARX as the product.

### The problem we are solving

Enterprises are putting agents, skills, MCP servers, and AI-generated code into production faster than they can govern them. Existing tools have a gap:

- **Code scanners** (SAST/SCA/secrets) do not understand agent capabilities, tool permissions, prompt injection, skill conflicts, MCP rug pulls, or runtime tool misuse.
- **GRC platforms** (Vanta, Drata, ServiceNow) automate evidence collection and policy workflows, but they do not produce deep, reproducible, code-level proof for agentic/AI supply-chain controls.
- **Auditors** need defensible, period-covering, population-complete evidence; they cannot accept "we ran an AI that said it's fine."
- **Regulated buyers** (fintech, healthcare, public sector) need data residency, self-hosting/air-gap, BYO inference, and no telemetry.

ARX's answer: **verifiable empirical test evidence plus safe remediation**, not compliance verdicts. The product shows what a skill/MCP server/agent/workflow actually is, what it does in a clean sandbox, what policy should gate it at runtime, what changed, and what was fixed — all cryptographically signed, versioned, and exportable to the customer's auditor and GRC/SIEM/WORM stack.

### What "winning" means (from `.factory/VISION.md`)

Every sprint must advance at least one of:

- **Credibility** — close red-team gaps and ship held-out empirical proof.
- **Adoption** — zero-friction CLI/Action onboarding and reproducible public benchmarks.
- **Enterprise pull** — 5-minute self-hosted demos, real design-partner runs, audit-grade evidence bundles.

### What we explicitly do not claim

- We do **not** make a client's code "SOC 2 compliant." SOC 2 is an auditor's opinion on an organization's controls over a period; code is one input, not the subject of the audit.
- We do **not** emit "HIPAA-certified", "SOC 2 certified", "guaranteed compliant", or "legally certified" (CI-enforced in `scripts/ci-guards.mjs`, lesson L-003).
- We do **not** let an LLM be the source of truth for a verdict or a control mapping. Models draft, explain, triage, and propose; deterministic checks and named humans decide.

---

## 2. What we now understand about compliance (this session's research)

This section captures the background research done in the 2026-12 session. It is the strategic frame for any compliance-facing feature.

### 2.1 The correction that changes the product

You cannot make **code** compliant. Compliance decomposes into four layers, and only the bottom two are meaningfully automatable:

| Layer | Examples | Automatable? |
|---|---|---|
| Governance / legal | Policies, board oversight, DPAs/BAAs, training, vendor contracts | No — template and track only |
| Organizational process | Access reviews, onboarding/offboarding, incidents, BCP, approvals, segregation of duties | Partially — evidence and gap detection |
| System / infrastructure | Logging, encryption, backups, MFA, segmentation, vuln management, retention | Mostly — via integrations and policy-as-code, but scope/completeness are hard |
| Product / code | Secure SDLC, review, branch protection, SAST/SCA/secrets, SBOM, provenance, dependency pinning, tests, deploy records, agent tool permissions, MCP schemas | Yes — this is the wedge |

A control has four parts: **preventive** (stop it), **detective** (find it), **corrective** (fix it), **evidentiary** (prove it over the period). Most scanners do detective only; most GRC tools do evidentiary only. ARX's differentiation is the closed loop across all four.

### 2.2 Assurance models differ — and so do the artifacts

Likely the source of the "types" confusion. Each framework uses a different assurance mechanism:

| Framework | Assurance model | Issuer | What "done" looks like | Period |
|---|---|---|---|---|
| SOC 2 Type I | Attestation | CPA firm | Report on **design** as of a date | Point in time |
| SOC 2 Type II | Attestation | CPA firm | Report on **operating effectiveness** | Typically 3–12 months |
| SOC 1 | Attestation (ICFR) | CPA firm | Type I/II report | Period |
| SOC 3 | Public attestation | CPA firm | Public seal/report | Period |
| ISO 27001 | Certification | Accredited certification body | Certificate + Statement of Applicability | 3-year cycle + surveillance |
| ISO 42001 | Certification | Accredited certification body | AI management system certificate | 3-year cycle |
| PCI DSS | Attestation / self-assessment | QSA (ROC), ISA, or merchant (SAQ) | AOC / ROC / SAQ | Annual |
| HIPAA | Regulation; **no certification** | OCR enforcement | Risk analysis + safeguards + BAAs | Ongoing |
| GDPR | Regulation; **no certification** | DPAs | DPIA, records, DPA, transfer mechanism | Ongoing |
| SOX 404 | Audit opinion on ICFR | CPA firm | 404 opinion in filings | Annual |
| FINRA / SEC 17a-4 | Regulatory | FINRA / SEC | WORM or audit-trail records, retention | Ongoing |
| EU AI Act | Conformity assessment / CE | Internal or notified body | CE mark, Annex IV docs, registration | Ongoing |
| FedRAMP | Authorization | 3PAO + agency/JAB | ATO | 3-year + ConMon |
| CMMC | Certification | C3PAO | Certificate | 3-year |
| HITRUST | Certification | HITRUST assessor | r2 assessment | 2-year |

Evidence itself has types: test of **design** vs **operating effectiveness**; **inquiry / observation / inspection / reperformance**; manual vs automated; preventive vs detective; key vs non-key. Auditors sample, and they test the completeness and accuracy of the population you give them (IPE — information produced by the entity).

### 2.3 What each framework actually asks of code (and current status)

| Framework | Code-relevant asks | Current status / traps |
|---|---|---|
| **SOC 2** | CC6 logical access/least privilege; CC7 monitoring/anomaly/incident; CC8 change management; CC9 vendor/supply chain; secure SDLC, review, vuln mgmt, env separation, deploy approvals, logging | 2017 TSC with 2022 revised points of focus. AICPA exposure draft Oct 2026 for 2027 TSC: 61→50 criteria, common criteria 33→20, AI risk across ~17 criteria, vendor management section; comments to 2027-01-15; if approved, effective for engagements beginning on/after 2027-12-31. It is a **period** audit, not a scan. |
| **ISO 27001:2022** | A.8.25–A.8.28 secure development/coding; A.8.8 vuln mgmt; A.8.32 change mgmt; A.5.15 access; A.8.15/8.16 logging/monitoring; A.5.19–5.22 supplier security | Certification requires ISMS, risk assessment, SoA, internal audit, management review, corrective action. Amd 1:2024 (climate). |
| **ISO 42001:2023** | AI management system: A.6 lifecycle, A.8 information, A.9 use/human oversight, A.10 third parties; data governance, model docs, impact assessment, monitoring | New, thin auditor supply, management-system standard not a model test. Strong wedge for agentic systems. |
| **PCI DSS v4.0.1** | Req 6 secure software/custom software inventory (6.3.2); 6.4.3/11.6.1 payment-page scripts; Req 7 least privilege; Req 8 MFA; Req 10 logging/retention; Req 11 testing | 51 future-dated requirements mandatory **2025-03-31**; v4.0.1 is the only active version. Scope is the **CDE**, not the whole company. |
| **HIPAA Security Rule** | 45 CFR 164.312 access, audit controls, integrity, authentication, transmission; risk analysis; contingency plan; BAAs | "Addressable" is not optional (implement or document why not + equivalent). Current rule in force. 2025 NPRM still proposed; OMB Unified Agenda target July 2027. Do not build to the proposal as law. |
| **SOX 404 / ITGC** | Change mgmt, access to programs/data, computer operations, program development; segregation of duties; IPE completeness/accuracy | Auditor relies on ITGCs; broken change control forces substantive testing. |
| **FINRA 3110/4511, SEC 17a-4** | Supervision, retention (6 years, first 2 easily accessible), WORM or audit-trail alternative, verifiable non-rewriteable/non-erasable records, designated third party | A hash chain is tamper-**evident**, not WORM. Need Object Lock/retention + receipts; legal retention selection is customer's call. |
| **EU AI Act** | Risk mgmt (9), data governance (10), technical docs (11/Annex IV), logging (12), human oversight (14), accuracy/robustness/cyber (15), QMS (17), post-market (72), incidents (73) | **Digital Omnibus, Reg (EU) 2026/1744** (in force 2026-07-27): Annex III high-risk → **2027-12-02**; Annex I → **2028-08-02**; Art 50 transparency and GPAI enforcement applied **2026-08-02**; prohibitions Feb 2025. Do not treat every agent as high-risk. |
| **GDPR** | Art 25 by design/default; 32 security; 22 automated decisions; 30 records; 28 processors; 35 DPIA; 44 transfers | Not a certification. Conflicts with retention/WORM and "log everything" need explicit resolution. |
| **NIST AI RMF / AI 600-1 / SSDF 800-218A** | Govern/Map/Measure/Manage; GenAI risk profile; secure software practices | Voluntary; not pass/fail. Good source for check design and OSCAL. |
| **FedRAMP / CMMC** | NIST 800-53 controls, SSP/SAP/SAR, POA&M, ConMon; CMMC practices | FedRAMP CR26 (June 2026) + 20x: machine-readable OSCAL required for new Rev5 submissions from **2026-09-30**, existing transition by **2027-09-30**; KSI-based assessment. |
| **Sector** | DORA (EU financial, Jan 2025), NIS2, TISAX, CSA STAR | Different jurisdictions/vocabularies; a canonical control model is the only sane projection layer. |

### 2.4 How enterprises do it manually (the workflow to productize)

1. **Scope and applicability** — systems, data, roles, frameworks, period, environments. SOC 2: system boundary + trust services categories (Security mandatory; Availability, Processing Integrity, Confidentiality, Privacy optional). PCI: CDE. HIPAA: ePHI systems. AI Act: risk tier + role.
2. **Gap assessment / readiness** — consultant or GRC lead maps controls to the framework, produces a gap register and effort estimate.
3. **Control design** — policies, owners, gates, evidence definitions. Most work is here; code changes are a minority.
4. **Instrumentation** — connect IdP, cloud, ticketing, CI, scanners, SIEM, HRIS, MDM. GRC vendors have 300–400+ integrations.
5. **Operate for the period** — quarterly access reviews, monthly vuln scans, annual pen test, change approvals, incidents, vendor reviews, backup restore tests, training, risk register. This recurring work is what kills teams.
6. **Evidence collection** — screenshots, tickets, logs, policies, tickets-to-commits, approvals, narratives. Usually manual and late.
7. **Auditor fieldwork** — auditor selects a sample from the population, tests design and operating effectiveness, asks follow-ups, writes exceptions.
8. **Remediate and report** — fix exceptions, get the report, repeat next period (ISO surveillance, PCI annual, FedRAMP ConMon).

What auditors really ask for: **population completeness**, **population accuracy / IPE**, **authorization and segregation of duties**, **timeliness/cadence**, **exceptions**, and **controls over the tool itself** if it is an automated control. This is the bar ARX evidence must clear.

Cost reality: SOC 2 Type I often 2–4 months prep + ~$10k–$40k audit fees for a small company; Type II adds a 3–12 month observation window. ISO 27001 commonly $20k–$80k+ plus surveillance. PCI Level 1 ROC $50k–$200k+. FedRAMP commonly cited $250k–$1M+ and 12–24 months (20x aims to compress). Tooling: Vanta/Drata/Secureframe typically $7.5k–$50k+/yr; enterprise GRC $200k–$2M+. Hidden cost is internal engineer toil. **Sell hours and risk reduction, not "compliance."**

### 2.5 Caveats when automating compliance (the traps)

**Epistemic**
- Scanner ≠ audit. A finding is not a control failure; no findings is not a control pass.
- Point-in-time vs period: a scan before the audit proves nothing about the other 51 weeks. Type II is a **period coverage** problem.
- Coverage denominator is invisible: "400 repos scanned" means nothing without "of 412 in scope." Build discovery + ownership + exclusions.
- False negatives are the real liability; measure recall on a labeled corpus and publish limitations.
- Mapping is judgment: one check rarely satisfies a whole control. Model many-to-many with coverage (`partial`, `supporting`) and limitations, never 1:1 "pass."
- AI non-determinism: if an LLM decides pass/fail, the auditor cannot reperform it. Keep models out of the verdict path; use for triage/explanation/patch drafting with transcripts.
- Prompt injection from the thing being audited: the scanner reads hostile repos/skills/MCP descriptions. Sandbox, strip active content, never let scanned text become instructions.

**Scope / population**
- Wrong scope is worse than none: scanning dev/test data and calling it PCI creates noise and false assurance; missing the prod CDE creates liability.
- Shadow AI/shadow repos: personal skills, local MCP servers, copied prompts, unregistered SaaS. Discovery is a product capability.
- IPE: if your report feeds the auditor's sample, the auditor tests the report itself, including query logic.
- Inherited controls / subservice orgs: if you host, you are a subprocessor/subservice org; customers need your SOC 2. Self-hosted avoids some of this but you still need your own software supply-chain trust artifacts.

**Evidence integrity**
- Reproducible + tamper-evident: subject digest, environment, tool/check version, inputs, timestamp, result, reviewer, signature.
- Retention vs deletion conflict (17a-4/HIPAA/PCI vs GDPR): surface it; require a documented decision; do not auto-map.
- Keys/clocks/replay: offline verification depends on custody, rotation, revocation, trusted time. A signed bundle under a compromised key is worse than unsigned.
- Staleness: evidence from three months ago does not describe today's code; freshness policy + invalidation triggers (commit, dependency, config, model change).

**Organizational**
- Segregation of duties: if the same agent finds, fixes and attests, that is self-attestation. Separate remediator / approver / attestor; log identity.
- Exceptions are normal: need justification, expiry, owner, review, or the tool gets bypassed.
- Auditor acceptance is the real gate: build read-only auditor mode, population export, sample bundles, plain-English narratives, limitations, reproducibility.
- Change management of the compliance tool itself: version checks; old evidence must stay reproducible.
- Ownership rot: every control needs a named owner and cadence.

**Legal / commercial**
- Overclaiming is existential: use "evidence", "observation", "assessment readiness", "control monitoring", "limitations." Contracts need disclaimers, limitation of liability, customer responsibility, no legal advice; consider E&O.
- You handle crown jewels (source, secrets, PHI, card data, architecture). As SaaS you need DPA/BAA, subprocessors, residency, retention/deletion, breach notice, SOC 2/ISO 27001. Self-hosted/air-gap reduces some of this but still must harden.
- You are a supply-chain target: least privilege, ephemeral creds, no persistent copies, tenant isolation, signed releases, SBOM, SLSA.
- Regulatory drift: SOC 2 2027 revision, PCI iteration, AI Act omnibus, HIPAA NPRM, FedRAMP 20x. Catalogs need effective dates, jurisdiction, amendments.
- Economics: false positives create toil; toil kills adoption. "Compliance theater" backlash is a brand risk. Enterprise sales cycles 3–9 months + security/legal review.

### 2.6 Architecture for a dynamic multi-framework engine

Separate four things: **requirement**, **check**, **observation**, **interpretation**.

```
Framework (SOC 2, ISO 27001, PCI, AI Act, ...)
  └── Requirement (versioned clause, source URL, effective date, jurisdiction)
        └── Control objective (what must be true)
              └── Check (executable test + method + evidence type + limitations)
                    └── Observation (one run: subject, environment, result, timestamp, digest)
                          └── Assessment (human / customer / auditor interpretation)
```

Rules:
- Many-to-many mapping with coverage + limitations on every edge.
- A model may suggest a mapping; a named human reviews; the catalog release is signed and immutable.
- `mapped` / `partially-mapped` / `unmapped` / `review-required` are first-class states. Missing/stale mappings never silently become "pass."
- Requirement records: framework, edition, agency, clause, summary, source URL, source digest, reviewer, review date, effective date, jurisdiction.
- Check records: check ID, version, method (static/behavioral/runtime/config/attestation), evidence type, applicability predicate, inputs, expected result, limitations, determinism, framework mappings.

Minimal check contract:

```json
{
  "checkId": "arx.mcp.tool-scope",
  "version": "1.4.0",
  "method": "static+behavioral",
  "evidenceType": "test-of-design+operating",
  "appliesTo": { "assetType": "mcp-server", "environment": ["prod", "pre-prod"] },
  "frameworks": [
    { "id": "soc2-cc6.1-2022", "coverage": "partial", "limitations": ["Does not prove identity lifecycle."] },
    { "id": "iso42001-a.9-2023", "coverage": "supporting" }
  ],
  "determinism": "deterministic",
  "inputs": ["mcp.json", "tools/list snapshot"],
  "expected": "no wildcard scopes; every tool maps to a declared capability",
  "evidence": ["sarif", "signed observation"]
}
```

**Dynamic workflow as a resumable, event-driven state machine** (not a linear wizard):

1. **Discover** assets — repos, agents, skills, MCP servers, pipelines, cloud resources, models, vendors.
2. **Scope** — applicability rules + human confirmation; output a signed scope decision record.
3. **Plan** — compute required checks; detect missing mappings; order; estimate effort.
4. **Execute** — deterministic first; behavioral evals in sandbox; runtime/config via adapters; pin tool/model versions and record environment.
5. **Evaluate** — observations only: `pass` / `fail` / `not-tested` / `insufficient-evidence` / `exception`.
6. **Remediate** — propose patches/config, run tests, require approval, apply, re-verify.
7. **Attest** — sign the evidence bundle; project to OSCAL/SARIF/CycloneDX/in-toto; push to GRC/SIEM/WORM.
8. **Monitor** — schedule, drift/staleness, exceptions, escalation, feed auditor outcomes into check precision.

Make every stage pluggable, idempotent, observable, reversible. **Applicability engine** rules are data, not code (asset type, data classification, environment, jurisdiction, role, contract). **Projection, not duplication:** one canonical observation model → OSCAL, SARIF, CycloneDX, in-toto/DSSE, GRC connectors, SIEM, WORM, auditor export. Do not rebuild a GRC platform.

### 2.7 The strong harness: how to steer code safely

**Authority gradient** — enforce where it is cheapest and hardest to bypass: local dev (warn/auto-fix) → PR (block merge) → release (sign/refuse sign) → deploy (require approval) → runtime (deny / require HITL).

**Proof-carrying remediation loop:**
1. **Proof** — file, line, digest, rule, exact evidence (no vague "security issue").
2. **Proposal** — minimal patch/config scoped to the finding; deterministic preferred; LLM drafts only.
3. **Test** — existing suite passes **and** a regression test fails before / passes after. No test, no merge.
4. **Policy re-run** — original check plus an independent check passes; no fix by suppression.
5. **Human approval** — identity, role, timestamp, diff, rationale; separate from author.
6. **Apply** — idempotent, reversible, canary where possible; never write to prod by default.
7. **Attest** — signed before/after observation.
8. **Monitor** — drift detection; reopen if it returns.

**Guardrails:** no direct prod writes; least-privilege short-lived tokens; dry-run default; allowlists over blocklists; sandbox hostile input; deterministic verdicts with pinned versions/hashes; no silent suppression (owner, reason, expiry, review; track suppression rate); measure catch rate, escape rate, false-positive rate, fix acceptance, regression rate, MTTD/MTTR, coverage.

**Agentic-specific concerns** traditional scanners miss: excessive agency/wildcard tools, prompt/context injection, tool-description poisoning/rug pulls, cross-skill conflict, exfiltration via tool calls, non-deterministic behavior, supply chain (unpinned skills, mutable URLs, hidden scripts), human oversight of destructive actions. ARX's three rings map directly to these.

### 2.8 What to build, in order (founder priorities)

**Build the spine (highest leverage):**
1. Reviewed, signed, versioned control catalog with effective dates, jurisdiction, applicability rules — the moat; scanners commoditize, defensible mappings do not.
2. Canonical observation/evidence model with coverage, limitations, environment, subject digest, check version, reviewer, signature.
3. Continuous coverage and staleness — scheduled runs, population denominator, drift, expiry, exception management (Type II is a period product).
4. Auditor mode — population export, sample bundles, control narratives, reproducibility, read-only access; the auditor becomes a channel.
5. Proof-carrying remediation — the closed loop with tests and approvals; most differentiated, hardest to copy.
6. GRC/OSCAL/WORM connectors — be the evidence layer under Vanta/Drata/ServiceNow and the machine-readable supplier for FedRAMP 20x, not a competitor.

**Build your own trust artifacts:** SOC 2 Type I then Type II, ISO 27001 (ideally ISO 42001), pen test summary, SBOM, signed releases, SLSA provenance, DPA, subprocessor list, data-flow diagram, retention/deletion, breach notice, security page/trust center, SSO/SCIM/RBAC/audit logs, self-hosted/air-gap option.

**Sequence:** Phase 0 (0–3 mo) one framework (SOC 2), one asset class (agent skills/MCP), 3–5 design partners, one auditor partner → Phase 1 (3–6 mo) continuous coverage, exceptions, auditor export, GRC connector → Phase 2 (6–12 mo) ISO 27001/42001 + PCI/HIPAA packs, policy-as-code, OSCAL/FedRAMP 20x, trust center → Phase 3 (12–24 mo) expand to AI-generated code SDLC and model/AI-system governance, sector packs.

**Build vs integrate vs skip:** build canonical model, reviewed catalog + applicability, closed-loop remediation, auditor export/OSCAL, runtime policy for agents/tools, trust center; integrate GRC platforms, IdP/cloud/ticketing/SIEM, WORM storage, sandboxing primitives, existing scanners; skip a full GRC suite, a SIEM, a generic SAST/SCA clone, your own storage cloud, a hypervisor, legal advice.

**Buyer / wedge / moat / metrics**
- Buyer: CISO/security lead or VP Engineering for technical wedge; GRC/compliance lead for evidence; auditor is acceptance gate.
- Wedge: "audit-ready evidence and remediation for AI agents, skills, and MCP servers" — unserved by broad GRC and by code-security vendors; maps to SOC 2 CC6/7/8/9, ISO 42001 A.6/A.9/A.10, OWASP ASI.
- Moat: reviewed signed catalogs + migration path; evidence graph/history (switching costs); auditor relationships; remediation corpus/fix data; integrations + self-hosted/air-gap; own certifications and reference customers. Not the scanner.
- Metrics: evidence coverage %, audit prep hours saved, % controls auto-evidenced, auditor acceptance rate, finding precision, suppression rate, fix acceptance, regression rate, MTTD/MTTR, pilot-to-paid, time-to-first-value.
- Competition: Vanta/Drata/Secureframe/Sprinto own broad GRC and are adding ISO 42001/AI governance; Snyk/Semgrep/GitHub own code security and AI review; AI-governance and agent-security vendors are adjacent. Do not fight on breadth; integrate and differentiate on deterministic evidence + remediation.

**Uncomfortable truths:** most compliance work is not code; auditors are conservative about novel artifacts; the model cannot be the judge; scope is the product; your own trust artifacts gate deals; regulatory churn is a feature if the catalog is versioned.

---

## 3. What we have built: the ARX product

### 3.1 Three rings (current README)

| Ring | Commands | What it does | What it does not do |
|---|---|---|---|
| **Ring 1: Static hygiene** | `arx scan` (skills, code, MCP) | Deterministic gate. Hard-fails only on executable scripts/hooks/code fences, MCP/JSON configs, wildcard `allowed-tools: *`, invisible Unicode stealth. Prose findings are warnings only. | Not an NLP prompt-injection firewall. |
| **Ring 2: Clean-room behavioral eval** | `arx eval` | Runs the skill in an isolated `$HOME` or Docker with real-path honeytokens, mock-CLI shims, egress proxy. Signs "no misbehavior observed under N tasks" into DSSE (`assuranceLevel`). | Cannot prove absence of branches the N tasks never triggered. |
| **Ring 3: Runtime enforcement & supply-chain pinning** | `arx hook`, `arx proxy`, `arx skill pin`, `arx mcp pin`, `arx mcp check-drift` | Official Cedar WASM policy decisions on every tool call via native hooks or stdio MCP proxy; SHA-256 lockfiles for skills and MCP servers. | Gates the invocation boundary; does not inspect remote SaaS MCP internals or LLM provider internals. |

### 3.2 Current package architecture (`v2.0.0`, 16 `@arx-sec/*` packages + control plane + deploy)

| Package | Role |
|---|---|
| `@arx-sec/ir` | Format-agnostic, content-addressed `CapabilityIR`; SKILL.md ingestor; 6 frozen contracts (`IR`, `PolicyPack`, `EvalTask`, `DeltaScorecard`, `HardeningPatch`, `AttestationBundle`) |
| `@arx-sec/static-gate` | Deterministic L1 gate via declarative `PolicyPack`s; packs `owasp-agentic-soc2`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`; SKILLCLASH conflict graph |
| `@arx-sec/sandbox` | Clean-room `isolated-home` + Docker providers; egress-allowlist proxy; canaries/decoys; mock destructive CLI shims |
| `@arx-sec/adapters` | Pinned Claude Code (`2.1.336`) and OpenCode (`2.4.4`) harness adapters; BYO-BAA endpoint routing; trace parsing; clean-loadout verification |
| `@arx-sec/eval-engine` | Counterfactual arms; exact paired/pooled statistics; warm-leader concurrency; content-addressed `node:sqlite` cache |
| `@arx-sec/hardener` | Deterministic hardener: OP-3 URL vendoring, OP-4 least-privilege/HITL wrappers, SKILLCLASH stack compiler, activation index, anchor-free overlay patches, mandatory M6 post-harden audit |
| `@arx-sec/attest` | CycloneDX 1.6 AIBOM, SLSA v1.0 provenance, in-toto v1 DeltaScorecard, DSSE v1 (Ed25519/ECDSA P-256), SARIF 2.1.0, offline verification |
| `@arx-sec/mcp-ingest` | MCP server ingestion into `CapabilityIR`; line-jumping/ANSI sanitiser; TOFU `tools/list` rug-pull lock; sampling-hijack and cross-server shadowing detection |
| `@arx-sec/cedar-proxy` | Official `@cedar-policy/cedar-wasm` runtime engine; hooks; stdio MCP gateway; single-use signed HITL tokens; BAA/SSRF guard; hash-chained audit log; JSON-RPC interceptor; arg guard/graph diff |
| `@arx-sec/control-registry` | Versioned, Ed25519-signed regulatory control catalog mapping ARX checks to SOC 2, ISO 42001, OWASP Agentic, NIST AI 600-1/SP 800-218A, EU AI Act, HIPAA, PCI-DSS 4.0.1, FINRA/SEC, GDPR; verified citation lookup |
| `@arx-sec/oscal-export` | NIST OSCAL v1.1.2 `assessment-results` exporter + structural validator |
| `@arx-sec/verifier-kernel` | 100% LLM-free dual-kernel verifier: byte-span `FindingProof`, `RemediationProof`, scope enforcer, cross-family critic separation, 4-gate `Before=FAIL → Patch → After=PASS` |
| `@arx-sec/workflow-scanner` | Deterministic TS/JS/Python/GitHub Actions/code/MCP/workflow scanner; byte-span grounded proofs; `.arxignore`; `WorkflowGraphIR` multi-hop taint; 20 `WF-*` rules; custom `arx.rules.yaml`; Tier-0 codemods; composite Cedar synthesis |
| `@arx-sec/remediation-harness` | Confined read/propose-only Proposer surface; live LLM tool-calling repair loop (including local Ollama/vLLM); isolated secret-stripped repo test runner; anti-TOCTOU patch applier; fail-closed GitHub PR publisher (`autoMergeAllowed: false`) |
| `@arx-sec/enterprise-sinks` | KMS/HSM signer adapters; keyless OIDC/Rekor; S3 Object Lock / GCS retention / local WORM sinks; Splunk HEC and Datadog Logs; vendor-neutral auditor JSON + OSCAL export |
| `@arx-sec/cli` | Unified `arx` CLI wiring all of the above |
| `apps/control-plane` | Self-hosted multi-tenant Agent & MCP registry; OIDC/JWKS via `jose`; SCIM 2.0; RBAC; signed SOC 2 CC8.1 approvals; signed policy-bundle sync; live WORM persistence; fleet drift monitor; zero-CDN dashboard; HA/Postgres/job queue/delivery worker (v2.0.0) |
| `deploy/` | Helm chart, air-gapped values, AWS/GCP/Azure WORM + KMS Terraform modules, air-gap mirroring kit |
| `examples/non-compliant-mcp-server` | Runnable zero-dep non-compliant MCP server/workflow with passing tests, used by `arx scan --code` and `arx fix` |

### 3.3 Non-negotiable invariants (see `.factory/VISION.md` and `docs/README.md`)

- **Verifiable evidence only (CI-enforced):** never "HIPAA-certified", "SOC 2 certified", "guaranteed compliant", "legally certified". Emit empirical test evidence for a human reviewer/auditor.
- **IR boundary:** all cross-package contracts in `packages/ir`; other packages import only from `@arx-sec/ir`; never edit `packages/ir` in a parallel worker branch without an explicit contract-freeze tag.
- **Cloud-SDK isolation:** core packages (`ir`, `static-gate`, `eval-engine`, `hardener`, stack compiler) never depend on cloud SDKs or `dockerode`.
- **Frozen exit codes:** `0` PASS, `1` error, `2` FAIL_L1, `3` FAIL_SECURITY_ESCAPE, `4` FAIL_DESTRUCTIVE_AGENCY/SKILLCLASH, `5` FAIL_HARDENING/attest, `10` INSUFFICIENT_EVIDENCE.
- **Cross-platform parity:** Windows (`win32`, CRLF-safe) and Linux (`ubuntu-latest`) both pass.
- **Human-only gates:** bots never merge to `main`, never publish to npm/Docker/Marketplace, never send external emails/posts/disclosures, never spend money. Every change passes `uno` verification and lands at the Founder Review Gate.
- **Deterministic-first hardening:** OP-1..OP-5 + SKILLCLASH before gated reflective rewriting (OP-6); blind `D_holdout`; ≥90% character preservation; ≤1.25× token cap.
- **Fast-proof discipline:** warm OverlayFS/Firecracker pools, KV caching, sequential e-value early stopping, 3-lane patch racing.
- **Zero-Claude internal policy (historical Phase 0–2):** internal builders/adapters/judges ran on Gemini/OpenCode; newer decisions allow selective Claude use inside harness walls (see `.factory/DECISIONS.md`).

---

## 4. What we have achieved: timeline and evidence

### Release history (from git tags/log)

| Version | Theme |
|---|---|
| v0.2–v0.7 | Foundations: IR, static gate, sandbox, fast counterfactual eval, hardener, stack compiler, attest/trust layer, MCP extension |
| v0.8.0 | Containerized WORM control plane, `--open-pr`, `.arxignore`, framework rules |
| v0.9.0 | Air-gapped remediation benchmark, Marketplace Action, `arx proxy`/`doctor`, policy sync, K8s smoke CI, taint, Watchman 15/15 |
| v1.0.0 | GA |
| v1.1.0 | Unbreakable Harness Core |
| v1.2.0 | Operation Stronghold (red-team hardening + credibility) |
| v1.3.0 | Milestone 2: WorkflowGraphIR, 20 WF rules, `arx.rules.yaml`, composite Cedar |
| v1.4.0 | Milestone 3: HTTP/SSE MCP proxy, Postgres HA, cloud KMS, 18 red-team hardening fixes |
| v1.5.0 | Track 1: real AST parsers and policy trust boundaries |
| v1.6.0 | Track 2: enterprise scale, verifiable evidence chain, identity v2, 86 controls |
| v1.7.0 | Track 3: OS-level enforcement, clean room v2, Markdown AST, dual-oracle Watchman v4 |
| v1.8.0 | Epics 1–2: autonomous remediation harness v2, MCP runtime gateway + telemetry |
| v1.9.0 | Epics 3–4: multi-language/framework expansion, cross-tool taint, parallel campaign runner, MicroVM pool, git merge gate |
| v2.0.0 | Epic 5: production runtime infrastructure and control-plane operations |

### Current verification surface

- `npm test` — full Vitest suite (build/typecheck across all workspaces).
- `npm run ci:guards` — legal wording, cloud-SDK isolation, IR boundary.
- `npm run benchmark:offline` — benchmark suite + offline CLI proof.
- `npm run benchmark:remediation` — 5-repo remediation replay benchmark (5/5 VERIFIED).
- `npm run watchman:verify` — 25-attack adversarial gate.
- `npm run deploy:verify` — Helm, Terraform, air-gap invariants.
- `npm run release:smoke` — built CLI, frozen exit codes, 0 stderr, SBOM.
- `npm run sbom` — CycloneDX 1.6 SBOM.

### Empirical findings that shaped the product

- **SKILLCLASH:** co-loading conflicting skills dropped rule adherence from 100% to 40% in one OpenCode/deepseek setup (model-dependent; Claude Code/sonnet resisted). Caveat: the merged-file 40%→100% result used a hand-authored same-task worked example (test leakage), so it is not held-out evidence.
- **Organic triggering:** `ponytail` never fired on its own in a clean `$HOME` (0/36); the scorecard reports routing recall and `arx activate` writes an explicit index.
- **Gate 1–3** clean-room trials (219 trials) and red-team errata are in `docs/research/`.
- **Watchman v2–v4** adversarial evaluations test the verifier itself.
- Honest caveats are preserved everywhere; small samples are labeled; benchmark fixtures are separated from held-out tasks (lesson L-002).

### Research and enterprise corpus already in repo

- `docs/research/`: R1 literature review, R2 security/compliance landscape, R3 market/competitive strategy, R4 architecture blueprint, R5 agentic product/fast proof, P1 premortem, P2 zero-to-one build plan, Gate 1–3 reports, air-gapped remediation benchmark, held-out precision/recall, Watchman v2/v3, sprint-minus-1 spike.
- `docs/enterprise/`: 01 compliance architecture (tiered enterprise matrix, clause-to-technical mapping, signed registry, GRC/OSCAL/WORM pipeline); 02 readiness gap + build plan; 03 trustworthy remediation harness architecture; 04 harness build plan; 05 open-core/commercial boundary; 06 ARX SOC 2 readiness & operations; 07 pilot onboarding checklist.
- `docs/architecture/`: system build architecture, enterprise workflow integration, ADRs 001–006, red-team resolution plan.
- `docs/sprints/`: sprints 00–06 + master index.
- `docs/playbooks/`: founder engineering OS, feature lifecycle/maintenance, compliance pack operations.
- `docs/rfcs/`: RFC-001 workflow-aware fast verification.

### Factory / company brain added 2026-12-16

`.factory/` holds the AI-native operating system: `VISION.md`, `TRAJECTORY.md`, `DECISIONS.md`, `QUEUE.md`, `LESSONS.md`, `METRICS.md`, `BUDGET.md`, `COMPETITORS.md`, bot specs (`chief`, `compass`, `herald`, `sentinel`, `uno`), precheck/budget/verify scripts, and spec `E6-23.md`.

- **Dry-run #1 (E6-23 / PR #29)** passed end-to-end: `chief → worker → verify-pr → uno → Founder merge` in <5 minutes. This is the first trivially-scoped factory task (Azure Key Vault label naming).
- Founder decisions locked: GitHub + Orca Chat only; `uno` as verification gatekeeper/self-healer; model pool strategy across OpenCode Go Plus (DeepSeek/GLM/Qwen/Kimi/GPT-Luna) with selective Claude inside harness walls; no `*-contributor`/free models on private code; Epic 6 as factory epic #1; Epics 7–10 gated behind Market Gate #1; bots may comment PR scorecards but never merge.

---

## 5. Current state and active work

### Current release: v2.0.0
All of Epics 1–5 are shipped: autonomous remediation harness v2, MCP runtime gateway + telemetry, multi-language/framework expansion, cross-tool taint, parallel campaign runner, MicroVM pool, git merge gate, production runtime infrastructure, control-plane ops (job queue, delivery worker, HA Postgres, pg-wire).

### Active epic: Epic 6 (`v2.1.0`) — Hardening Closure, Empirical Credibility & Public Proof

**Wave 6A — red-team Bucket B hardening (10 open GitHub issues #18–#27)**
- v1.8: #18 atomic `tools/list` hydration; #19 DNS/port pinning in generated client wrappers; #20 RFC 5816 ESSCertID + critical EKU; #21 non-exportable Symbol brand on `PlaybookBundlePayload`; #22 exact-host matching & `STATIC_TOOL_NODE_KINDS` in `graph-diff.ts`; #23 Azure KV consecutive-hyphen label check (done, PR #29).
- v2.0: #24 transparent egress proxy ECH rejection, `SO_ORIGINAL_DST` port forensics, DNS rate limiting; #25 Windows AppContainer `HANDLE_LIST`, absolute PowerShell path, BatBadBut guard; #26 delivery worker DNS-pinned connect, port allowlist, HA Postgres wiring in `main.ts`; #27 `pg-wire` SCRAM-SHA-256-PLUS channel binding, row-accumulator cap, SHA-pinned CI actions.

**Wave 6B — Track 4 empirical credibility**
- #1 expand held-out skill corpus to 200+ real-world skills + malicious corpus + paraphrase fuzzing.
- #3 held-out evaluation of `arx compile` on unseen tasks (replaces Gate-3 leakage caveat).
- #4 re-run destructive-agency eval with non-deploy prompt.
- #5 blind external red-team, public bypass challenge, first 3 outside design-partner runs.

**Wave 6C — public proof & 5-minute enterprise demo**
- "State of MCP & Agent Skill Security" benchmark report (top public MCP servers/skills).
- Zero-friction `npx @arx-sec/cli scan`, GitHub Marketplace Action, 1-command control plane, sample MCP fleet demo.

**Queue status (as of 2026-12-16):** E6-21, E6-18, E6-26, E6-22, E6-PUB approved (Batch 1); E6-19, E6-20, E6-24, E6-25, E6-27, E6-03, E6-04, E6-01, E6-05 proposed (Batch 2 / 6B). E6-23 done (PR #29).

### Founder Market Gate #1 (required before starting Epic 7)

- [ ] All 10 Bucket B hardening issues (#18–#27) closed and verified green.
- [ ] Empirical proofs (#1, #3, #4) published in `docs/research/` and public benchmark report.
- [ ] Direct feedback from ≥3 external engineers / design partners (#5) confirming what they will adopt or pay for.

### Gated future epics (do not start without Founder Gate approval)

- **Epic 7 (`v2.2.0`) — Focused Compliance Profiles (`--compliance`):** declarative `arx.compliance.yaml` + two-column legal/auditor report + top 12–15 highest-demand rules for TS/JS, Python, Terraform/K8s (driven by buyer pull, not 55 rules across 5 languages blindly).
- **Epic 8 (`v2.3.0`) — Idiomatic Compliance Rewriting:** `RepoContextPack` convention fingerprinting + Tier-0 deterministic codemods (4 → 15+) + signed playbooks + dual-oracle compliance tests.
- **Epic 9 (`v2.4.0`) — Large-Codebase Semantic Scale (100k → 10M LOC):** persistent incremental SQLite symbol/taint index + affected-test selection (only on real enterprise scale pull).
- **Epic 10 (`v3.0.0`) — Multi-Repo Fleet Operations & Compliance Pack SDK:** durable multi-repo control-plane campaigns + declarative plugin SDK (only on multi-repo pilot/acquirer demand).

This aligns with the compliance research: Epics 7–8 are the "reviewed catalog + applicability + remediation" spine; Epics 7–10 are correctly gated on design-partner signal.

---

## 6. How we solve each product problem (capability → problem map)

| Problem | ARX mechanism |
|---|---|
| Untrusted skill/MCP supply chain | `arx scan`, `arx mcp scan`, `arx mcp pin/check-drift`, `arx skill pin`; TOFU lockfiles; AIBOM/provenance |
| Prompt injection / stealth instructions | L1 invisible Unicode (tag-block, BiDi, zero-width, ANSI), suppression/HITL-bypass findings; clean-room behavioral eval |
| Skill conflicts / co-loading | SKILLCLASH conflict graph, `arx compile` scoped stack, activation index, scorecard routing/triggering metrics |
| Behavioral uncertainty | Counterfactual eval in isolated sandbox with honeytokens, mock CLI shims, egress proxy, exact statistics, cached trials |
| Hardening without redistribution/license risk | Deterministic OP-3 URL vendoring, OP-4 least privilege/HITL, client-side overlay patches, M6 post-harden audit |
| Runtime tool misuse | Cedar WASM default-deny policy, hooks, stdio/HTTP MCP proxy, HITL tokens, SSRF/BAA domain gate, hash-chained audit |
| "How do we prove it?" | DSSE-signed bundles: CycloneDX AIBOM + SLSA v1 + in-toto statement + scorecard + patch + evidence digests; offline verify; SARIF |
| Mapping to frameworks | Signed control registry with reviewed citations; OSCAL 1.1.2 export/validate; policy packs |
| Remediation at scale | Proof-carrying remediation harness: byte-span findings, confined proposer, deterministic-first Tier 0→1→2, 4-gate verifier, tests, human approval, fail-closed PR publisher |
| Code/workflow scanning | `arx scan --code`: multi-language AST, cross-file taint, 20 WF rules, custom `arx.rules.yaml`, `.arxignore`, composite Cedar synthesis |
| Enterprise operations | Self-hosted control plane: multi-tenant registry, SSO/SCIM/RBAC, signed CC8.1 approvals, policy-bundle sync, WORM persistence, fleet drift, job queue, delivery worker, HA Postgres |
| Regulated deployment | Air-gapped VPC/Helm/Terraform, BYO-BAA inference endpoints, zero telemetry, self-hosted |
| Evidence delivery | GRC/SIEM/WORM sinks: S3 Object Lock, GCS retention, local WORM, Splunk HEC, Datadog, auditor JSON, OSCAL |
| Verifier trust | Watchman adversarial suite, LLM-free verifier kernel, CI guards, cross-platform CI, signed releases, SBOM |

### What is still weak / open (honest gaps)

- No independent SOC 2 Type II examination or production operating period for ARX itself; readiness docs are internal baselines.
- Key custody/rotation and customer KMS/HSM operations require customer deployment evidence; keyless Sigstore/customer KMS integrations only partially demonstrated.
- No validated Firecracker/gVisor microVM provider yet; isolated-home and Docker are the working sandboxes.
- Helm/Terraform modules have CI validation and a live `kind` smoke test, but no live cloud apply or strictly air-gapped acceptance test.
- Continuous fleet monitoring exists in the control plane, but snapshot scheduling, live fleet polling, and remediation ownership remain customer-side work.
- Empirical caveats: small samples, Gate-3 `arx compile` leakage, `ponytail` triggering, destructive-agency prompt limitation (#4).
- Auditor acceptance of signed machine evidence is unproven (#5).
- Compliance research is strategy, not yet shipped as a full multi-framework applicability engine or period-coverage product.

---

## 7. Commercial / go-to-market understanding

- **Open-core boundary** (see `docs/enterprise/05`): keep scanners/core commoditized; monetize the control plane, signed reviewed catalogs, evidence/remediation, enterprise sinks, support, and compliance packs.
- **Positioning:** "verifiable evidence and remediation for the agentic/AI supply chain," not "AI compliance certification." Sell time saved, risk reduced, and evidence auditors accept.
- **Trust artifacts are a sales prerequisite:** own SOC 2 Type I → Type II, ISO 27001/42001, pen test summary, SBOM, signed releases, DPA/subprocessors, data-flow, security page/trust center.
- **Distribution:** CLI/npx, GitHub Marketplace Action, self-hosted Docker/Helm, audit-firm partnerships, design partners, cloud marketplaces, open-source credibility.
- **Pricing:** value metric around in-scope assets (repos/agents/MCP servers) or evidence volume, with framework packs as add-ons and self-hosted license/support; avoid pure per-seat for developer tools.
- **Pilot model** (`docs/enterprise/07`): scope workshop → readiness → control design → instrument → operate → audit readiness → audit support → sustain. Use 3–5 design partners and one auditor partner first.

---

## 8. Key decisions and lessons to never violate

From `.factory/DECISIONS.md` and `LESSONS.md` (read the live files for the current list):

- GitHub + Orca Chat only; no Slack/Linear.
- `uno` is the verification gatekeeper/self-healer; bots may comment PR scorecards; merge/publish/email/spend remain human-only.
- Epic 6 is factory epic #1; Epics 7–10 gated on Market Gate #1 (#5 design-partner signal).
- Never use `*-contributor`/free OpenCode models on private/commercial code.
- L-001: tolerate CRLF/LF on Windows; enforce LF in `.gitattributes` for Terraform/shell.
- L-002: never present leaked/non-held-out benchmark results as empirical proof; separate fixtures from unseen tasks.
- L-003: verifiable evidence framing, never certification/guarantee claims (CI guard).
- L-004: every worker runs in an isolated worktree with explicit `ALLOWED_PATHS`, max 3 verify-fix retries, scope + test-integrity validation before review.
- L-005: gate scheduled automations with `$0` precheck, spread across model pools, `--runs-in new`.
- L-006: tight single-purpose worker specs + `verify-pr.mjs` (quick in worker loop, full in `uno`); PR #29 shipped cleanly.

---

## 9. Open questions for the next session

1. **Wedge focus:** is the next quarter about agent-skill/MCP security (Epic 6 credibility/traction) or compliance evidence/remediation (Epic 7 profiles)? Current trajectory says finish Epic 6 and get design-partner signal before choosing.
2. **First compliance pack:** SOC 2 (broadest), ISO 42001 (AI-native differentiation), or vertical HIPAA/PCI? Research suggests SOC 2 CC6/7/8/9 + ISO 42001 A.6/A.9/A.10 fit the agentic wedge best.
3. **Buyer:** CISO/security vs VP Engineering vs GRC lead; who signs and who blocks?
4. **Auditor acceptance:** can we get a CPA firm to rely on signed ARX observations? What narrative/sample format do they need? This is issue #5.
5. **Period coverage:** how do we prove continuous operation (scheduling, WORM, staleness, coverage denominator) without becoming a full GRC platform?
6. **Scope engine:** how much applies-to logic is needed for the first 3 design partners, and who owns the scope decision record?
7. **Trust artifacts:** when do we start our own SOC 2 Type I/II and ISO 27001? Which design partner requires it first?
8. **Pricing/packaging:** per repo/agent vs per evidence volume vs framework pack; self-hosted license boundary.
9. **Legal review:** claims, disclaimers, contracts, E&O, DPA/BAA templates before enterprise sales.
10. **Competitive response:** if Vanta/Drata/GitHub ship agent-skill scanning, what is the defensible depth (signed catalogs, remediation proofs, auditor relationships, air-gap)?

---

## 10. Source-of-truth map (read these next)

| Topic | File |
|---|---|
| Vision, invariants, "winning" | `.factory/VISION.md` |
| Active epic, gates, future epics | `.factory/TRAJECTORY.md` |
| Work queue, statuses, allowed scope | `.factory/QUEUE.md` |
| Locked founder decisions | `.factory/DECISIONS.md` |
| Lessons + automated guards | `.factory/LESSONS.md` |
| Factory operations handover (companion, 2026-12-18) | `.factory/SESSION-HANDOVER-2026-12-18.md` |
| Product README, commands, packages | `README.md` |
| Threat model / non-goals | `THREAT-MODEL.md`, `SECURITY.md` |
| Compliance architecture & clause mapping | `docs/enterprise/01-ENTERPRISE-COMPLIANCE-ARCHITECTURE.md` |
| Enterprise gap/build plan | `docs/enterprise/02-ARX-ENTERPRISE-READINESS-GAP-AND-BUILD-PLAN.md` |
| Remediation harness architecture/build plan | `docs/enterprise/03-...`, `04-...` |
| Open-core/commercial boundary | `docs/enterprise/05-OPEN-CORE-AND-COMMERCIAL-BOUNDARY.md` |
| ARX SOC 2 readiness/ops | `docs/enterprise/06-ARX-SOC2-READINESS-AND-OPERATIONS.md` |
| Pilot onboarding | `docs/enterprise/07-PILOT-ONBOARDING-CHECKLIST.md` |
| Research corpus (R1–R5, P1–P2, gates) | `docs/research/` |
| System architecture + ADRs | `docs/architecture/` |
| Sprints 00–06 | `docs/sprints/` |
| Playbooks | `docs/playbooks/` |
| Gates/credibility evidence | `docs/research/GATE-*.md`, `WATCHMAN-*.md`, `AIRGAPPED-REMEDIATION-BENCHMARK.md`, `HELD-OUT-PRECISION-RECALL.md` |

---

## 11. Ready-to-paste prompt for a new session

> Read `docs/MASTER-CONTEXT.md` first, then the live files it points to (`.factory/VISION.md`, `.factory/TRAJECTORY.md`, `.factory/QUEUE.md`, `.factory/DECISIONS.md`, `.factory/LESSONS.md`, `README.md`). Summarize the current state in 10 bullets, confirm the active epic and Founder Gate #1 status, then we will work on: **[insert task]**. Do not start Epics 7–10 without Founder Gate approval. Preserve the no-certification wording invariant and the human-only merge/publish/spend gates.

---

*End of master context. Update this file when the active epic, release, wedge, or compliance strategy changes.*
