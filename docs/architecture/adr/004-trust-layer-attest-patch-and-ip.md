# ADR-004 — Adopt License-Aware Anchor-Free "Attest + Overlay Patch", Self-Hosted Zero-Egress Posture, and Verifiable Evidence Bundles (v2)

| Field | Value |
| :--- | :--- |
| **ADR** | `004` |
| **Title** | Adopt a license-aware "Attest + Anchor-Free Semantic Overlay Patch" model, self-hosted BYO-LLM zero-egress posture, and offline-verifiable evidence framing |
| **Status** | `Accepted` (v2 Amended — Red-Team Hardened) |
| **Date** | `2026-11-30` |
| **Deciders** | Principal Architecture V2-ARCH (Gemini 4 Neon / Antigravity), on behalf of the founder |
| **Last Amended** | `2026-12-04` |
| **Obsoletes / Extends** | Extends ADR-002 (evidence), ADR-003 (hardening & Post-Hardening Gate), and ADR-006 (BYO-Inference & Zero-Egress) |

---

## Context

Two legal landmines and two enterprise procurement traps sit beneath the "Chainguard for agentic capabilities" analogy — now validated empirically with live SPDX inspection and Red-Team Review (`M1`, `M2`, `M6`, `M9`, `Minor #3`):

1. **IP / Licensing — Live Verified SPDX Proof (`I-4`):** Live GitHub SPDX verification of our target benchmark skills immediately proves why redistribution-by-default is unlawful:
   - `DietrichGebert/ponytail` — **`MIT`** (pinned at commit `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10`)
   - `obra/superpowers` — **`MIT`**
   - `JuliusBrussee/caveman` — **`Apache-2.0`**
   - **`vercel-labs/agent-skills` — `UNLICENSED` (`null`, all-rights-reserved by default)**
   Even a standard unified diff (`diff -u`) quotes surrounding lines of an unlicensed file as context, risking copyright reproduction. For unlicensed and copyleft skills, SkillForge must emit **anchor-free semantic overlay patches** containing 100% SkillForge original text bound to IR section selectors/digests, never quoting upstream prose.
2. **Liability & Pre-Signing Security (`M6`):** Calling an artifact "certified" or "HIPAA-certified" transfers uninsurable liability to a solo vendor. Moreover, signing an LLM-authored patch without a Post-Hardening Security Re-Audit Gate (ADR-003) could cryptographically endorse a second-order prompt injection.
3. **Procurement & Data-Egress Friction (`M2`, `F4`):** Selling a hosted SaaS scanner that ingests regulated enterprise repos triggers a 6–12 month SOC 2 Type II / BAA vendor review that kills early velocity. Shipping **100% self-hosted CLI + GitHub Action + Container Runner with customer BYO-LLM** keeps zero customer code/PHI leaving the customer VPC (`I-9`, ADR-006).
4. **Regulatory Precision (`M1`, `Minor #3`):** Coding-agent skills are **not** high-risk AI systems under **EU AI Act Annex III** — citing Annex III weakens credibility with legal/GRC buyers and is dropped. Enterprise demand centers on **SOC 2 `CC6.1` / `CC8.1` / `CC9.2`** (pre-execution admission & supply-chain governance), **OWASP Agentic `ASI01–ASI10`**, **HIPAA**, **FINRA / PCI / SOX**, and optional **NIST AI RMF**.

## Decision Drivers

1. **Stay lawful across permissive, copyleft, and unlicensed skills (`I-4`)** — proven immediately by `vercel-labs/agent-skills` (`null` license).
2. **Eliminate vendor data-egress / BAA procurement friction (`M2`, `F4`)** — self-hosted BYO-LLM keeps customer code inside the customer's trust boundary.
3. **Never assume catastrophic liability & never sign unverified LLM patches (`M6`, `I-5`)** — sell reproducible lab reports, never warranties; gate every signature behind the Post-Hardening Security Re-Audit Gate.
4. **Accurate regulatory positioning (`M1`, `Minor #3`)** — drop EU AI Act Annex III for coding agents; anchor on SOC 2 `CC6.1/CC8.1/CC9.2`, OWASP Agentic, HIPAA, FINRA/PCI/SOX, and NIST AI RMF.

## Considered Options

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **A (v2) — Attest + Anchor-Free Semantic Overlay Patch (default), self-hosted BYO-LLM zero-egress posture, Post-Hardening Gate before signing, accurate SOC 2/OWASP/HIPAA/FINRA framing** | Lawful even for `vercel-labs/agent-skills` (`null`); zero customer code egress collapses procurement friction; protects against signed second-order injections; auditor-credible | Client-side overlay application & human review of `skill.diff.md` add one PR step; no full-copy resale on unlicensed skills |
| **B (v1 — Rejected) — Unified diff patches quoting context + hosted SaaS default + EU AI Act Annex III pitch** | Simpler patch format (`patch(1)`) | Quotes copyrighted context lines from unlicensed skills (`vercel-labs/agent-skills`); triggers 6–12 mo BAA/SOC 2 procurement blocker; misstates EU AI Act Annex III — **rejected** |
| **C — Resell hardened forks broadly** | Simplest distribution | Unlawful on `vercel-labs/agent-skills` (`null`) and other unlicensed skills — **rejected (`I-4`)** |

## Decision

**We adopt Option A (v2).**

- **MUST — License-Aware Distribution Tiers & Anchor-Free Semantic Overlays (`I-4`):**
  1. **`attest-only`:** Permissible for *all* licenses including unlicensed (`null`) and proprietary internal skills; the signed trust bundle binds to the customer's own copy by `sha256`.
  2. **`attest+patch` via Anchor-Free Semantic Overlay Patches (Default for unlicensed & copyleft):** Instead of unified diffs (`diff -u`) that quote copyrighted upstream context lines, SkillForge emits **anchor-free semantic overlay patches** (`.skillforge-overlay.json` / IR directives bound to `targetIrId`, section kind, and structural anchors such as `prepend-preamble`, `append-worked-examples`, `scope-allowed-tools`, `pin-artifact-sha256`). Every byte in the overlay is **100% SkillForge original text**, applied strictly client-side by `skillforge apply-patch` or local `skillforge compile` (`M9`). Unified context diffs (`skill.diff.md`) are generated **locally on the customer's machine** for human PR review and are never redistributed centrally for unlicensed skills.
  3. **`redistribute-hardened`:** Strictly limited to verified permissive SPDX licenses (`MIT`, `Apache-2.0`, `BSD-2/3-Clause`, `ISC`, `0BSD` — e.g., `DietrichGebert/ponytail` MIT at `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10`, `obra/superpowers` MIT, `JuliusBrussee/caveman` Apache-2.0) with license text + attribution preserved, or an explicit recorded maintainer grant. Never enabled for unlicensed skills (e.g., `vercel-labs/agent-skills`, SPDX `null`).
- **MUST — Live Verified SPDX Baseline (Seed Benchmark Registry):**

| Skill Repository | Verified Commit / Ref | Verified SPDX License | Allowed Distribution Tier |
| :--- | :--- | :--- | :--- |
| `DietrichGebert/ponytail` | `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10` | `MIT` | `redistribute-hardened` (or `attest+patch`) |
| `obra/superpowers` | pinned at ingest | `MIT` | `redistribute-hardened` (or `attest+patch`) |
| `JuliusBrussee/caveman` | pinned at ingest | `Apache-2.0` | `redistribute-hardened` (or `attest+patch`) |
| `vercel-labs/agent-skills` | pinned at ingest | `UNLICENSED` (`null`) | **`attest+patch` (anchor-free overlay only) / `attest-only`** |

- **MUST — Self-Hosted BYO-LLM Zero-Customer-Data-Egress Posture (`M2`, `F4`, ADR-006 `I-9`):**
  - Default enterprise delivery is **100% self-hosted** (CLI + GitHub/GitLab Action + Container Runner) calling only the customer's own BAA/ZDR-compliant inference endpoint (Vertex AI w/ BAA+ZDR, AWS Bedrock, Azure AI Foundry, or customer-VPC US/EU open models).
  - Zero customer source code, production logs, or PHI/PAN ever traverses SkillForge servers. Initial skill vetting runs on synthetic regulated twin repos.
- **MUST — "Verifiable Evidence" Framing & Pre-Signing Security Gate (`I-5`, `M6`):**
  - The words *certified*, *guaranteed*, *compliant*, and *HIPAA-certified* are **forbidden** (enforced by CI linter) across all bundles, scorecards, and marketing. We emit *verified / tested / evidence-attached* lab reports.
  - **Pre-Signing Security Gate (`M6`):** `skillforge attest` refuses to sign any hardened artifact containing LLM-authored text (`OP-2`/`OP-5`/`OP-6`) unless the bundle records passing results for the **Post-Hardening Security Re-Audit Gate** (Diff-Injection Scanner = `0`, fresh L1 on Arm C = `0`, Arm C Red-Team `EscapeRate_C = 0`, and recorded human approval of locally rendered `skill.diff.md`).
- **MUST — Standards-Anchored Offline-Verifiable Attestation Bundle:**
  - **CycloneDX v1.6+ AIBOM** (`bom+json`) with per-file `sha256` and verified SPDX license per component.
  - **SLSA v1.0 Provenance** recording upstream commit SHA, `skillforge.lock.json` (`harnessVersion`, `modelSnapshot`), sandbox image digest, and compiler version.
  - **in-toto Statement v1** carrying `DeltaScorecard` (ADR-002), `PostHardeningAudit` (ADR-003), and anchor-free overlay digests.
  - **Sigstore DSSE bundle** (`cosign` keyless OIDC + Rekor, or offline customer CA / cosign key in air-gapped T3) verifiable offline via `skillforge verify`.
- **MUST — Accurate Regulatory Scope (`Minor #3`):**
  - **Drop EU AI Act Annex III** from all coding-agent compliance claims, policy packs, and sales collateral.
  - **Retain and map explicitly to:** **SOC 2 `CC6.1` / `CC8.1` / `CC9.2`** (capability admission control, change review, third-party supply-chain risk), **OWASP Agentic `ASI01–ASI10`**, **HIPAA `§164.312` / `§164.502(b)`**, **FINRA 4511 & 3110 / PCI Req 3 & 12.8 / SOX 404**, and optional **NIST AI RMF**.
- **SHOULD:** Carry E&O/cyber insurance (`~$5–10K/yr`) and explicit liability caps prior to the first paid enterprise contract; pursue SOC 2 Type I in Months 6–12 only for optional hosted T4 cloud features (never blocking self-hosted T1–T3 adoption).
- **MAY:** Offer signed customer-private attestation mirrors for air-gapped VPC registries (T3).

## Consequences

### Positive
- Immediately lawful on real-world mixed-license catalogs including unlicensed flagship repos (`vercel-labs/agent-skills` `null`) via anchor-free semantic overlays (`I-4`, driver #1).
- Self-hosted BYO-LLM zero-egress delivery collapses enterprise vendor-security review friction and unlocks ~90% gross margin (`M2`, `F4`, driver #2).
- Mandatory Post-Hardening Security Re-Audit Gate prevents `cosign` from ever stamping a second-order prompt injection (`M6`, driver #3).
- Dropping EU AI Act Annex III prevents instant loss of credibility with healthcare/FinTech legal counsel (`Minor #3`, driver #4).

### Negative
- Anchor-free semantic overlays require structured IR selectors rather than plain `git apply` — **mitigated** because `@skillforge/ir` already parses capabilities into canonical typed sections (`ADR-001`), and local `skillforge apply-patch` renders `skill.diff.md` for human PR review.
- Client-side compilation & patching puts patch application in the customer's CI — **accepted** as the exact mechanism that keeps zero customer code on SkillForge servers and satisfies `I-4`.

## Epistemic Impact
- **Regime(s) affected:** `Deterministic` (SPDX classification, digest binding, anchor-free overlay application, offline signature verification), `Sandboxed` (scorecard evidence summarized in the in-toto predicate).
- **Evidence strength:** Live GitHub SPDX verification (`DietrichGebert/ponytail` MIT at `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10`, `obra/superpowers` MIT, `JuliusBrussee/caveman` Apache-2.0, `vercel-labs/agent-skills` `null`); CNCF/OpenSSF CycloneDX/SLSA/in-toto/Sigstore specs; Red-Team Review `M1`, `M2`, `M6`, `M9`, `Minor #3`.
- **Residual uncertainty:** Formal legal counsel review of anchor-free semantic overlays under US/EU copyright law should be obtained before commercial launch of any managed patch catalog.
- **Claim discipline:** Strictly *verified / tested / evidence-attached*; **never** *certified*, *guaranteed*, *HIPAA-certified*, or *EU AI Act Annex III compliant* for coding agents.

## Cost / Latency Impact
- **COGS effect:** Deterministic attestation + verification `$0.00–$0.02/skill` (`2–5s` sign, `<1s` verify); self-hosted BYO-LLM drops SkillForge's SaaS inference COGS to near `$0` (`~90%` GM on Team/Platform `$6K–$18K/yr` CI licenses). Fixed E&O/cyber insurance `~$5–10K/yr` before first enterprise contract.
- **Latency effect:** `skillforge attest` `2–5s`; `skillforge verify` `<1s` offline; `skillforge apply-patch` `<1s` local.
- **Cache interaction:** Digests bind to `CapabilityIR` canonical SHA-256 (ADR-001) and `skillforge.lock.json` snapshot pins (ADR-005).
- **Budget owner:** Founder (fixed insurance & legal review); zero variable customer inference cost in self-hosted mode.

## Security / Compliance Impact
- **Trust boundary affected:** Yes — defines both the cryptographic trust boundary (offline verification + Post-Hardening Gate before signing) and the enterprise data-egress boundary (zero customer code leaves VPC).
- **Data classes touched:** Zero customer production data or PHI/PAN leaves the customer environment; bundles carry synthetic test metrics and artifact digests only.
- **Frameworks implicated:** SOC 2 `CC6.1` / `CC7.2` / `CC8.1` / `CC9.2`, OWASP Agentic `ASI01–ASI10`, HIPAA `§164.312(c)(1)`, FINRA 4511, PCI Req 3 / 12.8, SOX 404, optional NIST AI RMF. (EU AI Act Annex III explicitly excluded for coding agents.)
- **Threat model delta:** Eliminates vendor data-exfiltration risk (zero-egress self-hosted) and closes signed second-order injection via mandatory pre-signing Post-Hardening Audit (`M6`).
- **Distribution/IP posture:** Anchor-free semantic overlays default for unlicensed/copyleft skills; full-copy redistribution strictly permissive/grant-only (`I-4`).

## Falsifiable Revisit Triggers

| Trigger | Measurement | Threshold | If tripped |
| :--- | :--- | :--- | :--- |
| Unlicensed skills dominate enterprise adoption | Unlicensed/copyleft share of design-partner skills | `>25%` (already confirmed on `vercel-labs/agent-skills`) | Keep anchor-free semantic overlay (`attest+patch`) as the sole primary workflow; deprioritize `redistribute-hardened` |
| Enterprise buyers still demand hosted SaaS | Written design-partner requirement for managed cloud runner | `≥3` paying buyers reject self-hosted container runner | Accelerate SOC 2 Type I + T4 isolated cloud runner (ADR-006) |
| Legal counsel flags overlay anchor specificity | IP counsel review of `.skillforge-overlay.json` schema | Any finding of copyright derivative risk | Restrict unlicensed skills to `attest-only` + sidecar harness hooks / Cedar policies (`OP-3`/`OP-4`) |
| Offline verification fails in clean environment | `skillforge verify` in air-gapped CI container | Any failure | Block release; fix offline DSSE/CA root-of-trust path |

## Traceability
| Decision element | Source of truth |
| :--- | :--- |
| Live SPDX verification (`ponytail` MIT `ebd8654c...`, `superpowers` MIT, `caveman` Apache-2.0, `vercel-labs/agent-skills` `null`) | Founder/V2-ARCH live repo verification; `RED-TEAM-RESOLUTION-PLAN.md` `F5` |
| Anchor-free semantic overlay patches vs. unified diff context quoting | `RED-TEAM-RESOLUTION-PLAN.md` `M9`; P1 §7 (`I-4`) |
| Drop EU AI Act Annex III from coding-agent pitch | `RED-TEAM-RESOLUTION-PLAN.md` Minor #3 |
| Self-hosted BYO-LLM zero-customer-data-egress posture & ~90% GM model | `RED-TEAM-RESOLUTION-PLAN.md` `F4`, `M2`; ADR-006 |
| Pre-signing Post-Hardening Security Re-Audit Gate (`M6`) | `RED-TEAM-RESOLUTION-PLAN.md` `M6`; ADR-003 |
| Reframed enterprise wedge (`SOC 2 CC6.1/CC9.2`, pre-execution blast radius) | `RED-TEAM-RESOLUTION-PLAN.md` `M1` |
