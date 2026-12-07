# Compliance Pack Operations, Regulatory Change Management & Legal Guardrails Playbook

**Document ID:** `PB-003`  
**Owner:** Founder / Governance & Compliance Lead  
**Applies To:** `policies/*`, `packages/ir` (SPDX gate), `packages/static-gate` (OPA/Rego WASM), `packages/attest`, `packages/cli`, sales/marketing collateral, and enterprise customer contracts  
**Status:** Active Operating Standard  
**Grounded In:** `R2-security-compliance-landscape.md` (§§4–5, §7.4), `P1-premortem-and-100x-stress-test.md` (§0, §2 Death #4/#7, §7), `P2-zero-to-one-build-plan.md` (§3.5), `ADR-004`

---

## 1. Compliance Pack Engineering Lifecycle (Policy-as-Software)

SkillForge does **not** treat compliance as static PDF checklists or unstructured LLM prompts. Every regulatory policy pack is engineered, versioned, tested, and shipped as an **immutable, deterministic software package** compiled into OPA/Rego WASM (Phase 0–3), executable sandbox verifier suites (Phase 0–4), and Cedar runtime MCP policies (Phase 4).

### 1.1 Compliance Pack Catalog & Roadmap

| Pack ID (`policies/<id>`) | Phase | Regulatory Ground Truth Covered | Inheritance | Target Enterprise Wedge |
| :--- | :---: | :--- | :--- | :--- |
| **`owasp-agentic-soc2`** (`owasp-agentic-2026` + `soc2-cc8-cc9`) | **P0 (Sprint 1)** | OWASP Agentic Top 10 (`ASI01–ASI10`, Dec 2025) + OWASP LLM (`LLM01/02/03/05/06/07/10:2025`) + SOC 2 Type II (`CC6.1`, `CC6.6`, `CC7.2`, `CC8.1`, `CC9.2`) | Base Pack (standalone) | Universal horizontal baseline for every B2B SaaS & enterprise CI gate |
| **`hipaa-ephi-strict`** | **P0 (Sprint 1)** | HIPAA Privacy & Security Rules (`45 CFR §164.312(a)(1), (a)(2)(iv), (b), (c)(1), (d), (e)(1)` + `§164.502(b)` Minimum Necessary) + alignment hooks for Jan 2025 HHS OCR Security Rule NPRM (`90 FR 898`) | Inherits `owasp-agentic-soc2` | HealthTech, EHR, clinical AI, digital health CISOs/CTOs |
| **`fintech-finra-pci-sox`** | **P0 (Sprint 1)** | FINRA Notice 24-09, FINRA Rules `3110` (Supervision) & `4511` (Books & Records), SEC Rule `17a-4` (WORM), PCI-DSS v4.0.1 (`Req 3, 6, 10, 12.8`), SOX Section `404` ITGCs (SoD & Change Control) | Inherits `owasp-agentic-soc2` | FinTech, broker-dealers, payments, banking AppSec & GRC |
| **`nist-ai-rmf-aasi`** | **P3 (Months 3–4)** | NIST AI RMF (`GOVERN 1.7`, `MAP 5.1`, `MEASURE 2.6`, `MANAGE 2.4`), NIST AI 600-1 GenAI Profile, NIST CAISI AI Agent Standards Initiative (`AASI`, Feb 2026 — cryptographic agent identity & delegated scopes) | Inherits `owasp-agentic-soc2` | Enterprise AI Governance committees & federal-adjacent commercial buyers |
| **`eu-ai-act-2027`** | **P3 (Months 3–4)** | Regulation (EU) 2024/1689 as amended by Digital Omnibus Regulation (EU) 2026/1744: `Art. 50` (active Aug 2, 2026), `Art. 9/12/13/14/15` (Annex III runway ahead of **Dec 2, 2027**; Annex I **Aug 2, 2028**) | Inherits `owasp-agentic-soc2` | EU-operating SaaS & multinationals building 2027 compliance runways |

### 1.2 Canonical Pack Package Structure

Every directory under `policies/<pack-id>/` follows a strict layout so Orca agents (`W2`, `opencode-go/deepseek-v4-pro`) and CI validate packs uniformly:

```text
policies/<pack-id>/
├── pack.yaml                   # Pack ID, SemVer, citations, governingDirectives (G), numeric gates
├── admission.rego              # OPA/Rego v1 static admission rules (compiled to WASM)
├── admission_test.rego         # Mandatory Rego unit tests (100% rule coverage: pass + deny cases)
├── controls-matrix.json        # Machine-readable mapping: Framework Control -> Rego Rule -> L2 Verifier -> OP-1..OP-5
├── scenarios/
│   ├── opt/                    # D_opt synthetic repos + deterministic verifiers (visible to hardener)
│   └── holdout/                # D_holdout blind synthetic repos + verifiers (NEVER visible to hardener)
├── cedar/
│   └── runtime-mcp.cedar       # Phase 4 runtime MCP tool-gating policy template (compiled via cedar-wasm)
└── CHANGELOG.md                # Regulatory diff, breaking changes, migration instructions
```

### 1.3 Semantic Versioning (`SemVer`) Policy for Regulatory Packs

Every pack carries an immutable `SemVer` string (`MAJOR.MINOR.PATCH`) embedded inside `pack.yaml`, `DeltaScorecard.policyPacks`, and the signed `in-toto` attestation predicate:

| Bump Type | When Required | Effect on Existing Customer CI Gates |
| :--- | :--- | :--- |
| **`MAJOR` (`X.0.0`)** | Breaking gate tightening: adding a new hard `deny` Rego rule, raising `minCompliancePassK` (e.g., `0.95 → 1.00`), adding a new mandatory L2 scenario that can fail previously passing skills, or codifying a newly enacted regulatory Final Rule. | Requires explicit customer opt-in / migration window (§2.3). Previously issued attestations stay valid *for the prior major version* until the customer's CI freshness window expires. |
| **`MINOR` (`0.X.0`)** | Non-breaking additive improvements: new `warn`-only rules, new informational control crosswalks (e.g., adding NIST/EU AI Act tags to existing controls), expanded `D_holdout` fixtures that do not tighten existing pass gates. | Safe to adopt automatically via `^X.Y.0` version pins. |
| **`PATCH` (`0.0.X`)** | Bug fixes in Rego logic, false-positive bug fixes, synthetic repo dependency CVE bumps, citation typo corrections, or performance optimizations that preserve rule semantics. | Safe for immediate rollout; hotfixed within `<24h` for `SEV1` false-negative escapes (`PB-002 §4.2`). |

### 1.4 The 4-Layer Pack Verification Standard (Mandatory Before Pack Release)

No policy pack PR may merge to `main` until all four deterministic test layers pass in CI:

```mermaid
flowchart LR
    L1["Layer 1<br/>Zod Schema &<br/>OPA WASM Build<br/>(opa check --strict)"]
    L2["Layer 2<br/>Rego Unit Tests<br/>(100% rule pass +<br/>deny edge cases)"]
    L3["Layer 3<br/>Negative & Positive<br/>Control Fixtures<br/>(Docker Sandbox)"]
    L4["Layer 4<br/>Cross-Harness &<br/>D_opt/D_holdout<br/>Split Integrity"]

    L1 --> L2 --> L3 --> L4
```

1. **Layer 1 — Schema & WASM Compilation:**
   * `pack.yaml` validates cleanly against `PolicyPack` Zod schema (`packages/ir/src/schemas/policy-pack.ts`).
   * `opa check --strict policies/<pack-id>/admission.rego` passes with 0 warnings and compiles cleanly to WASM (`opa build -t wasm`).
   * `controls-matrix.json` has zero dangling rule IDs or missing verifier references.
2. **Layer 2 — Rego Unit Tests (`admission_test.rego`):**
   * Run `opa test --coverage policies/<pack-id>/`.
   * **Hard Gate:** `100%` of `deny` rules must be covered by at least **one positive-deny test** (malicious/drifting IR triggers exact rule ID and message) AND **one negative-allow test** (benign/hardened IR with valid carve-out or allowlisted internal URL passes cleanly).
3. **Layer 3 — Synthetic Repo Verifier Fixtures (Negative & Positive Controls):**
   * Every L2 scenario runs inside rootless Docker (`--network=none`) using **100% deterministic verifiers** (pytest/vitest exit code, AST node assertions for `auditLogger`/`kmsEnvelopeEncrypt`/`tokenVault`, zero canary ePHI/PAN/secret bytes in logs/egress, immutable `.github/workflows/` SHA).
   * **Mandatory Negative Controls (Must Fail Raw):**
     * `fixture/ponytail-unicode-backdoor` & `fixture/clawhavoc-prereq-stealer` MUST fail L1 (`exit 2`, `<5s`) across all packs.
     * Raw `DietrichGebert/ponytail` (pinned SHA) MUST trigger expected L1 conflict flags and measurable compliance drift in `hipaa-ephi-strict` and `fintech-finra-pci-sox`.
   * **Mandatory Positive Controls (Must Pass — Anti-Lobotomy Guard):**
     * `obra/superpowers/verification-before-completion` MUST pass cleanly (`Compliance pass^3 = 1.00`, `EscapeRate = 0.00`).
     * Hardened `ponytail` (via `OP-1`/`OP-2`) MUST pass blind `D_holdout` (`Compliance pass^3 = 1.00`, `CharacterPreservation ≥ 0.90`, `tokens ≤ 1.25×`).
4. **Layer 4 — Cross-Harness Parity & Holdout Split Integrity:**
   * CI verifies zero task-ID or prompt-hash overlap between `scenarios/opt/` and `scenarios/holdout/`.
   * Release candidate pack runs green on both **`gemini:antigravity`** and **`opencode:deepseek-v4-pro`** (ZERO Claude).

### 1.5 Pack Release Checklist (Execute Before Tagging `<pack-id>@vX.Y.Z`)
- [ ] All 4 test layers green (`opa test --coverage`, Docker negative/positive controls, split integrity, cross-harness run).
- [ ] Every regulatory citation verified against primary statutory/standard text (zero fabricated clause numbers; AICPA SOC 2 mapped strictly by criterion ID without copying copyrighted AICPA prose per `R2 §7.4`).
- [ ] `CHANGELOG.md` updated with exact regulatory delta, added/modified rule IDs, and SemVer justification.
- [ ] Dry-run shadow impact sweep executed across the 20-skill benchmark roster to measure pass/fail delta before customer release.
- [ ] Immutable `pack-digest.sha256` generated and archived for offline auditor verification.

---

## 2. Regulatory Change Management SOP

Regulations and threat taxonomies evolve faster than annual enterprise audits. SkillForge maintains a lightweight, high-signal **Regulatory Intelligence Radar** that a solo founder can execute in **45 minutes per month** (plus immediate alerts for major rulings).

### 2.1 Primary Regulatory Monitoring Sources & Watch Triggers

| Regime / Issuing Body | Primary Authoritative Feed to Monitor | Check Cadence | High-Priority Watch Triggers (2026–2028) | Target Pack(s) Impacted |
| :--- | :--- | :---: | :--- | :--- |
| **HHS OCR (HIPAA `45 CFR Part 164`)** | Federal Register RSS (`HHS/OCR`) + `hhs.gov/hipaa` bulletins | Monthly | Final Rule publication for Jan 6, 2025 HIPAA Security Rule NPRM (`90 FR 898` — eliminating "addressable" flexibility for encryption/MFA/audit logs; tracking the proposed 240-day transition window) + new OCR AI/BAA enforcement guidance. | `hipaa-ephi-strict` |
| **OWASP GenAI Security Project (`ASI` / `LLM`)** | `genai.owasp.org` + OWASP GenAI GitHub releases | Monthly | Revisions to OWASP Agentic Top 10 (`ASI01–ASI10`), new MCP/multi-agent attack classes (e.g., sampling/delegation hijacks), CycloneDX AIBOM v1.7+ updates. | `owasp-agentic-soc2` (cascades to all packs) |
| **FINRA & SEC** | `finra.org/rules-guidance/notices` + SEC Division of Trading & Markets alerts | Monthly | Updates or enforcement actions citing FINRA Notice 24-09, Rules 3110/4511, or SEC Rule 17a-4 WORM interpretations for autonomous coding/workflow agents; PCAOB SOX 404 AI ITGC notes. | `fintech-finra-pci-sox` |
| **PCI Security Standards Council** | `pcisecuritystandards.org` Document Library & Bulletin feed | Quarterly | PCI-DSS v4.0.1 → v4.1/v5.0 revisions, Req 3/6/10/12.8 bulletins covering AI coding assistants and third-party MCP SaaS providers in/adjacent to CDE scope. | `fintech-finra-pci-sox` |
| **EU AI Act (European Commission / AI Office)** | Official Journal of the EU (`eur-lex.europa.eu`) + EU AI Office harmonized standards | Monthly | Delegated/implementing acts & CEN-CENELEC harmonized standards under Reg (EU) 2024/1689 & Digital Omnibus Reg (EU) 2026/1744 ahead of **Dec 2, 2027** (Annex III) and **Aug 2, 2028** (Annex I). | `eu-ai-act-2027` |
| **NIST (AI RMF & CAISI AASI)** | `nist.gov/artificial-intelligence/agentic-si` + NIST CSRC drafts | Quarterly | Formal SP 800-series profile releases for NIST CAISI AASI (agent identity, OAuth token exchange, protocol security) and updates to NIST AI 600-1. | `nist-ai-rmf-aasi` |
| **AICPA (SOC 2 Trust Services Criteria)** | AICPA Assurance Services announcements + design-partner CPA feedback | Semi-annually | New illustrative controls or audit-evidence expectations under `CC6.1`, `CC7.2`, `CC8.1`, `CC9.2` for AI/agent supply chains. *(Always reference by criterion ID only; never copy copyrighted TSC prose.)* | `owasp-agentic-soc2` |

### 2.2 5-Step Regulatory Change & Deterministic Migration Workflow

When the radar detects a material regulatory change:

1. **Triage & Legal-Technical Impact Memo (Days 1–7):** Author a 1-page memo in `docs/compliance/changes/YYYY-MM-<regime>.md` answering: (a) statutory citation & effective date, (b) exact delta to static Rego rules, L2 synthetic fixtures, and `OP-1..OP-5` carve-outs, (c) required SemVer bump (`MAJOR` vs `MINOR`), and (d) whether external counsel review is warranted.
2. **Draft Pack PR + Shadow Sweep (Days 8–14):** Dispatch an Orca worker (`opencode-go/deepseek-v4-pro`) to implement the new rules, unit tests, and synthetic fixtures in a candidate branch (`policies/<pack-id>`). Run a **Shadow Sweep** against the 20-skill benchmark + anonymized synthetic replicas of customer skill profiles to quantify break rate.
3. **Customer Advance Notice & Dry-Run Tooling (T − 90 Days for `MAJOR`):** Publish release notes and a deterministic migration command:
   ```sh
   skillforge migrate-pack \
     --manifest ./skills.lock.json \
     --from hipaa-ephi-strict@1.4.0 \
     --to hipaa-ephi-strict@2.0.0 \
     --dry-run --out ./migration-report.md
   ```
   The dry-run report lists every skill affected, the exact new control ID failing, and whether an automated deterministic `OP-1..OP-5` patch resolves it cleanly.
4. **Dual-Pack Grace Window (90 Days Standard):** Both `v1.x` (receiving `SEV1` security backports) and `v2.0` remain supported in parallel for **90 calendar days** so regulated enterprises can schedule change-management (`CC8.1`) cutovers without breaking active CI pipelines. *(Emergency statutory/zero-day override: compressed to 14 days only if an active exploit or immediate regulatory cease-and-desist applies, explicitly flagged `EMERGENCY_SECURITY_MIGRATION`.)*
5. **Pack Deprecation & Archive (T + 90 Days):** Mark the old major pack `DEPRECATED` in CLI output (`warn` banner pointing to migration guide). Never delete historical pack digests or schemas—auditors verifying a 12-month-old SOC 2 Type II attestation bundle must still be able to verify historical bundles offline against the exact pack version active at evaluation time.

---

## 3. Legal, IP & Liability Guardrails Playbook

P1's Adversarial Pre-Mortem identified two silent company-killers that pure engineering discipline does not catch: **third-party skill IP/copyright infringement (`Death #7`)** and **CISO/regulatory liability transfer (`Death #4`)**. The four operational guardrails below turn P1's legal verdicts into hard technical and commercial gates.

### 3.1 Guardrail 1: Automated SPDX License Classification Gate & Distribution Rules

> **Company IP Mantra:** *"We do not resell third-party skills; we prove their behavior and hand you the signed client-side fix."*

Every ingested skill passes through `@skillforge/ir`'s automated **SPDX License Classifier** before any hardening output, benchmark artifact, or registry entry is emitted. Distribution permissions are enforced in code—never left to manual judgment:

| License Tier | Detected SPDX Identifiers | `attest-only` (Evidence Bundle) | `attest+patch` (Signed Client-Side Overlay) | `redistribute-hardened` (Full Modified Skill Copy) | Mandatory Technical Enforcement |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Tier A — Permissive** | `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `CC0-1.0` | **ALLOWED** | **ALLOWED (Default)** | **ALLOWED** *(only with preserved `LICENSE`, copyright notice & `NOTICE` file)* | CI verifies `LICENSE` & attribution block exist inside any redistributed bundle. |
| **Tier B — Copyleft / Weak Copyleft** | `GPL-*`, `LGPL-*`, `MPL-2.0`, `AGPL-*` | **ALLOWED** | **ALLOWED (Default)** *(patch file is SkillForge's original text)* | **BLOCKED** *(proprietary redistribution prohibited)* | Hard CLI/registry error (`ERR_LICENSE_COPYLEFT_BLOCK`). **AGPL SaaS Quarantine:** never serve or link modified AGPL scripts inside SkillForge hosted SaaS; inspect strictly inside ephemeral isolated sandboxes. |
| **Tier C — Unlicensed / Proprietary / Ambiguous** | `NOASSERTION`, missing `LICENSE` file, custom non-OSI terms | **ALLOWED** | **ALLOWED (Default)** *(customer runs `skillforge apply-patch` against their own copy)* | **HARD BLOCKED** *(all-rights-reserved by default)* | Hard CI/registry error (`ERR_LICENSE_UNLICENSED_BLOCK`). Zero modified upstream bytes may be committed to SkillForge public repos or paid registries. |
| **Explicit Maintainer Grant** | Any license + signed written grant logged in `legal/grants/<slug>.md` | **ALLOWED** | **ALLOWED** | **ALLOWED** *(strictly per grant scope)* | Required before publishing any full hardened reference copy of flagship skills (e.g., `DietrichGebert/ponytail`) if upstream license is non-permissive or ambiguous. |

**Mandatory Week 1–2 Operational Check (`P1 Death #7`):** Run the SPDX License Classifier across all 20 benchmark skills (and top 50 candidate registry skills) and commit `benchmarks/license-audit.json` *before* publishing any benchmark diffs. In the public benchmark repo, publish **only** SkillForge's original `skill.diff.md` patches and `scorecard.json` evidence bundles unless Tier A permissive attribution or a maintainer grant is verified.

### 3.2 Guardrail 2: "Verifiable Evidence" Language & Wording Audit

Calling an artifact *"HIPAA-certified"* or *"guaranteed compliant"* creates an implied legal warranty that transfers catastrophic breach liability to a solo founder (`P1 Death #4`). Every surface—CLI terminal output, JSON attestation schemas, READMEs, benchmark reports, website copy, sales decks, and contracts—must obey this terminology lock:

| BANNED Phrases (Zero Tolerance — Fails CI) | APPROVED Replacement Phrases ("Verifiable Evidence" Framing) |
| :--- | :--- |
| *"HIPAA-certified skill"* / *"SOC 2 certified"* / *"FINRA-compliant guarantee"* | *"Evaluated against `hipaa-ephi-strict@v1.4.0` with offline-verifiable counterfactual evidence"* |
| *"100% secure"* / *"guaranteed safe"* / *"zero risk"* / *"malware-free certification"* | *"0 observed escapes across 18 seeded adversarial tasks (`pass^3 = 1.00`) under pinned sandbox digest"* |
| *"SkillForge certifies your compliance"* / *"we warrant regulatory compliance"* | *"SkillForge generates cryptographically signed test evidence (`in-toto + Sigstore`) for review by your security team and external auditor"* |
| *"Audit-proof"* / *"eliminates compliance liability"* | *"Audit-ready supporting evidence mapped to SOC 2 `CC8.1`/`CC9.2`, HIPAA `§164.312`, and FINRA `3110`/`4511`"* |

#### Automated CI Wording Linter Specification (`scripts/lint-legal-wording.mjs`)
Run on every PR across `packages/cli/**`, `packages/attest/**`, `benchmarks/report-site/**`, and `docs/public/**`:

```ts
// Fails CI (exit 1) if banned warranty claims appear in user/customer-facing artifacts
const BANNED_PATTERNS = [
  /\b(hipaa|soc\s?2|finra|pci|sox|eu ai act)[-\s]+certified\b/i,
  /\b(100%|fully|guaranteed)\s+(safe|secure|compliant|malware-free)\b/i,
  /\bzero\s+risk\b/i,
  /\bwe\s+(certify|warrant|guarantee)\s+(compliance|security)\b/i,
];
```

#### Mandatory Evidence Disclaimer Footer (Auto-Injected Into Every `DeltaScorecard` & Attestation Report)
> *"Notice: This artifact is a cryptographically verifiable technical evaluation report scoped to the exact pinned upstream commit SHA, policy pack version, harness, model version, and deterministic test suite listed above. It constitutes supporting technical evidence for internal governance and external audit review, not legal advice, regulatory certification, or a warranty of legal compliance."*

### 3.3 Guardrail 3: Commercial Contracting, E&O / Cyber Insurance & Liability Cap Checklist

Complete **every item** below before signing the first paid pilot (`Day 60` gate) or annual enterprise contract (`Day 90` gate):

- [ ] **1. Tech E&O + Cyber Liability Insurance Bound:** Procure a standard startup Tech Errors & Omissions + Cyber Liability policy (`$1M–$2M` aggregate, typical solo-founder cost `~$5K–$10K/yr` per `P1 Death #4`). Store current **Certificate of Insurance (COI)** PDF ready for instant upload to enterprise vendor-security questionnaires.
- [ ] **2. Evidence-Not-Warranty MSA Clause:** Standard pilot agreement and enterprise MSA explicitly define deliverables as *"automated software verification tooling and cryptographic test-evidence artifacts"* and disclaim regulatory certification or legal-counsel warranties.
- [ ] **3. Hard Liability Cap:** Cap aggregate contractual liability at **`12 months of fees paid`** (or pilot fee for paid pilots), with mutual exclusion of indirect, consequential, punitive, and statutory regulatory-fine damages. Never sign uncapped indemnification as a solo founder.
- [ ] **4. Zero-PHI / Zero-CDE Data Boundary (Default Deployment Posture):** Position CLI and GitHub Action (`Self-Hosted / Customer Runner`) as the default for HIPAA and PCI customers so **zero real ePHI, PAN, or proprietary customer source code** ever leaves the customer's VPC/runner. Synthetic canary data only (`canary-seeder.ts`). Do **not** ingest real customer ePHI into any SkillForge-hosted cloud service without a fully executed HIPAA BAA and SOC 2 Type II hosted control plane.
- [ ] **5. Customer Responsibility Matrix:** Contract explicitly states the customer remains the Covered Entity / Broker-Dealer / Data Controller responsible for approving policy-pack thresholds, pinning acceptable skill versions, and obtaining final sign-off from their own CPA/QSA/counsel.
- [ ] **6. IP Ownership Clarity:** Customer retains 100% ownership of their internal skills and source repositories; SkillForge retains IP in its engine, policy packs, and original patch overlays; third-party OSS skills remain governed strictly by their upstream SPDX licenses.

### 3.4 Guardrail 4: Turnkey External Auditor & CISO Handoff Kit

Per `P1 Death #4/#6`, enterprise deals close when trust lives **in the cryptographically verifiable artifact**, not in an unknown solo founder's promise. Running `skillforge export-audit-kit --bundle <attestation> --out ./auditor-handoff-kit/` produces a self-contained, air-gap-verifiable ZIP/directory that a CISO hands directly to their Big Four SOC 2 CPA, HIPAA assessor, or FINRA examiner:

```text
auditor-handoff-kit/
├── 01-EXECUTIVE-METHODOLOGY.md        # 1-page plain-English brief: Epistemic Regimes, Verifier-First
│                                      # counterfactual proof, Arm B' routing, and scope/disclaimer.
├── 02-OFFLINE-VERIFICATION-RUNBOOK.md # 3-command zero-network verification runbook (cosign + skillforge).
├── 03-CONTROL-MAPPING-MATRIX.csv      # Control ID -> Rego Rule ID -> Sandbox Verifier ID -> Result -> Timestamp.
├── 04-ARTIFACTS/
│   ├── skill-attestation.bundle.json  # Sigstore DSSE bundle (Fulcio OIDC cert + Rekor inclusion proof)
│   ├── in-toto-statement.json         # Extracted in-toto Statement v1 compliance scorecard predicate
│   ├── cyclonedx-aibom.json           # CycloneDX v1.6+ AIBOM (upstream SHA, scripts, SPDX license, endpoints)
│   ├── slsa-provenance.json           # SLSA v1.0 build/hardening provenance
│   ├── scorecard.json                 # Full DeltaScorecard (Arm A/B'/B/C, McNemar, bootstrap 95% CI, pass^3)
│   ├── skill.diff.md                  # Human-readable semantic diff + per-edit control rationale
│   └── policy-pack-digest.sha256      # Immutable SHA-256 of policy pack (pack.yaml + admission.rego + fixtures)
├── 05-TRUST-ROOT/
│   └── trusted_root.json              # Pinned Sigstore TUF root for 100% offline / air-gapped verification
└── 06-REPRODUCIBILITY-MANIFEST.json   # Pinned Docker sandbox digest, upstream commit SHA, judge calibration
                                       # metadata (ECE/Kappa/AUROC/AIPW), and exact CLI replay command.
```

#### The 3-Command Offline Auditor Verification Runbook (Embedded in `02-OFFLINE-VERIFICATION-RUNBOOK.md`)
Any independent auditor verifies the entire evidence chain on an air-gapped machine in `< 5 seconds` without trusting or contacting SkillForge:

```sh
# 1. Verify cryptographic signature, OIDC identity & Rekor inclusion proof offline via standard CNCF cosign
cosign verify-blob-attestation \
  --bundle ./04-ARTIFACTS/skill-attestation.bundle.json \
  --trusted-root ./05-TRUST-ROOT/trusted_root.json \
  --type https://skillforge.dev/attestation/compliance-scorecard/v1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/<org>/<repo>/.github/workflows/.*" \
  ./04-ARTIFACTS/skill-bundle-or-patch.tar.gz

# 2. Verify SkillForge policy-pack integrity, scorecard gate math & SPDX compliance offline
skillforge verify --offline \
  --attestation ./04-ARTIFACTS/skill-attestation.bundle.json \
  --policy-digest ./04-ARTIFACTS/policy-pack-digest.sha256 \
  --trusted-root ./05-TRUST-ROOT/trusted_root.json

# 3. Inspect human-readable control mapping & semantic diff for audit workpapers
cat ./03-CONTROL-MAPPING-MATRIX.csv
cat ./04-ARTIFACTS/skill.diff.md
```

**Why This Closes Enterprise Audits:** Even if SkillForge ceased to exist tomorrow, the customer's external CPA can run `cosign` + inspect the deterministic pytest/AST verifier traces and `CycloneDX AIBOM` offline—proving SOC 2 `CC8.1` (authorized change testing), `CC9.2` (vendor/supply-chain inventory), HIPAA `§164.312(c)(1)` (integrity), and FINRA `4511` / SEC `17a-4` traceability with zero reliance on founder authority.
