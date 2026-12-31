# ARX Founder Home — Live Status, Vision & Next Steps

> **Source of Truth:** Synced automatically from Git (`docs/reviews/FOUNDER-HOME.md`). Human-authored pages in Notion (Design-Partner CRM, Call Notes, Investor/Acquirer Notes) are never overwritten.

## 1. Where We Are Right Now (Snapshot: 2026-12-30)

| Dimension | Current State |
| :--- | :--- |
| **Shipped Release** | **[ARX `v2.2.0`](https://github.com/Pranavk098/arx/releases/tag/v2.2.0)** · IR frozen at **`contract-freeze-v2.2.0`** |
| **Roadmap Progress** | **4 / 10 Sprints DONE** (Sprints 1, 2, 4 complete; Sprint 3 engineering harnesses complete, Market Gate #1 live runs/pilots open in parallel) |
| **Architecture Footprint** | Exact **16** publishable `@arx-sec/*` packages + self-hosted `apps/control-plane` + Helm/Terraform/Air-Gap `deploy/` · **zero** cloud/DB/OTel SDK leaks |
| **Verified Test & Gate Health** | **`2,980 / 2,980`** tests passing · Watchman v5 **`35/35`** (`720/720` sink mutations, `240/240` forged proofs) · Applicability Corpus **`2,000/2,000`** · Discovery 10k Rehearsal **`9/9`** |
| **Live Agile Board** | **[GitHub Project #1 — ARX Enterprise Roadmap](https://github.com/users/Pranavk098/projects/1)** (`37` tracked items across `Backlog`, `Ready`, `In Progress`, `In Review`, `Done`) |

---

## 2. Product Vision & Strategic North Star

ARX is **not** a sixth broad GRC dashboard and **never claims to certify compliance**. Compliance is socio-technical; only accredited auditors, CPAs, QSAs, and regulators issue compliance opinions.

ARX's wedge is becoming the **self-hosted, zero-telemetry, air-gapped technical discovery, deterministic verification, proof-carrying code remediation, and cryptographic compliance-readiness evidence plane _underneath_ enterprise GRC platforms** (OneLeet, Vanta, Drata, Thoropass, Delve):

1. **Model-Agnostic Harness + Deterministic Verifier Kernel (Core Moat):** Runs identically whether a customer brings their own VPC-hosted model (BYOM: Bedrock, Azure OpenAI, Vertex, vLLM) or a hosted router. The LLM is strictly an untrusted, read-only diff proposer; the LLM-free **4-Gate Verifier Kernel + Gate 2.5 Dual-Oracle** mathematically proves the fix removes the finding without introducing new risk before any PR is opened.
2. **Canonical Control Graph + AI Compliance Moat:** Write reusable technical primitives once (PII/PHI sinks, authz/RBAC, TLS/crypto, audit logging, IaC defaults, **slopsquatting**, AI ZDR/model pinning, HITL action gates) and map them declaratively across **SOC 2, ISO 27001, ISO 42001, HIPAA, PCI-DSS, and EU AI Act** so new frameworks are a signed config toggle, not new code.
3. **Cryptographic Auditor Continuity:** Full-snapshot asset discovery with exact denominators (`D = active ∪ missing`, `D = S_r ⊎ O_r ⊎ U_r`, zero unsigned exclusions), bitemporal ledger, offline-verifiable NIST OSCAL 1.1.2 + DSSE + SLSA v1 + CycloneDX 1.6 AIBOM bundles, and native plug-underneath GRC connectors.

---

## 3. 10-Sprint Roadmap At a Glance

| Sprint | Release | Status | Tracked Issues | Focus |
| :--- | :--- | :---: | :--- | :--- |
| **Sprint 1** | `v2.1.0` | **DONE** | `#18–#27` (closed) | Bucket B security closure, Gate 2.5 Dual-Oracle, Ed25519 `CommandAllowlist`, all-16 `ci:guards`, Factory v2 |
| **Sprint 2** | `v2.1.0` | **DONE** | PRs `#50–#55` | `$HOME` decoy isolation, IPv6 egress parity, Ring-3 firewall, Watchman v5 `35/35`, MCP `2026-07-28` |
| **Sprint 3** | `v2.1.x` | **PARTIAL** | `#1` (closed) · **Open:** `#3`, `#4`, `#5` | 211-skill corpus, Reflector, `$0` SDLC Phase 1 · **Open:** live runs `#3`/`#4` & 3 design-partner pilots `#5` |
| **Sprint 4** | `v2.2.0` | **DONE** | PRs `#72–#78` | Dynamic client scope (`arx.compliance.yaml`), `ADR-0007`, 3-valued calculus, full-snapshot discovery & tombstones |
| **Sprint 5** | `v2.2.x` | **READY** | `#83`, `#84`, `#85`, `#86` | Canonical Control Graph (20–25 primitives incl. slopsquatting), 6-framework crosswalk, Two-Column Readiness & official NIST OSCAL 1.1.2 |
| **Sprint 6** | `v2.3.0` | **PLANNED** | `#87`, `#88`, `#89`, `#90` | Bitemporal signed ledger (`node:sqlite` / `pg-wire`), staleness DAG, Exception Ledger, Read-Only Auditor Mode |
| **Sprint 7** | `v2.3.x` | **PLANNED** | `#91`, `#92`, `#93`, `#94` | Plug-underneath GRC connectors: OneLeet, Vanta `CustomResource`, Drata atomic sessions, Thoropass/Delve |
| **Sprint 8** | `v2.4.0` | **PLANNED** | `#95`, `#96`, `#97`, `#98` | IFDS multi-hop taint (`coverage-unknown`), `RepoContextPack` idiomatic rewriter, 15+ codemods, **50-repo multi-model `pass@1` benchmark** |
| **Sprint 9** | `v2.5.0` RC | **PLANNED** | `#99`, `#100` | Multi-repo remediation campaigns (SoD), Control-Plane UI polish, 15-min Helm/Docker wizard, deny-all air-gap proof |
| **Sprint 10** | `v2.5.0` | **PLANNED** | `#101` | Public zero-tracker website, interactive benchmark hub & Trust Center (**strictly last**) |

---

## 4. Immediate Founder Decisions & Next Steps

1. **Approve Sprint 5 (`#83–#86`):** Review `docs/reviews/SPRINT-05-SCOPE-BRIEF.md` and give go-ahead to launch `architect`'s 2-way Flash design bake-off.
2. **Kick Off Market Gate #1 (`#3`, `#4`, `#5`) in Parallel:** Run `--mode live` Flash evals for `#3`/`#4` and start 1–3 external design-partner pilot outreaches using `docs/enterprise/DESIGN-PARTNER-PILOT-KIT.md`.
3. **Triage `In Review` Maintenance PRs on Project #1:** Rebase/merge `#80` (Dependabot dev-tooling guard) and `#66` (`@cedar-policy/cedar-wasm 4.16.0`), plus triage Actions bumps `#67–#71`.
4. **One-Time GitHub Governance & Sync Setup:** Follow `docs/sdlc/NOTION-AND-PROJECT-SETUP.md` (5 minutes total: 3 Project view tabs + GitHub `main` Branch Ruleset + Notion API secret).
