# Executive Summary & Reconciled 0-to-1 Master Study: Enterprise Agentic Capability Verification, Compilation & Hardening Platform

**Orca Orchestration Run**: `run_1221f1ff8fbe`  
**Date**: 2026-11-30  
**Constraints Honored**: Solo founder, zero shortcuts, 100x product trajectory, **100% agent-driven via Orca using ONLY Google Gemini (`antigravity`) and OpenCode (`opencode-go/deepseek-v4-pro`) — ZERO Claude usage anywhere**.

---

## 1. Complete Deliverable Index (~49,600 Words Across 6 Orca Workers)

| Wave | Track | Agent / Model Used | Deliverable File | Size & Grounding |
| :--- | :--- | :--- | :--- | :--- |
| **Charter** | Coordinator | Google Gemini (Antigravity) | `docs/research/00-CHARTER.md` | Master vision, constraints & 2-wave Orca DAG |
| **Wave 1** | **R1** — Literature Review & Eval Science | `antigravity` (Google Gemini) | `docs/research/R1-literature-review-skill-evals.md` | 8,511 words · **48 verified 2024–2026 sources** (34 papers, 4 industry reports, 1 spec, 6 repos/registries, 3 eval suites) |
| **Wave 1** | **R2** — Security Threat Model & Compliance | `antigravity` (Google Gemini) | `docs/research/R2-security-compliance-landscape.md` | 9,426 words · **36 verified primary sources** (15 disclosures/CVEs, 7 benchmarks, 14 standards) |
| **Wave 1** | **R3** — Market, Competition & 100x Wedge | `opencode` (`opencode-go/deepseek-v4-pro`) | `docs/research/R3-market-competitive-100x-strategy.md` | 5,062 words · Live market & M&A verification + 2×2 whitespace |
| **Wave 1** | **R4** — Technical Architecture & Hardening | `opencode` (`opencode-go/deepseek-v4-pro`)* | `docs/research/R4-technical-architecture-blueprint.md` | ~9,600 words · Unified Capability IR, 3-arm counterfactual math, `ponytail` E2E walkthrough |
| **Wave 2** | **P1** — Adversarial Pre-Mortem & Stress Test | `opencode` (`opencode-go/deepseek-v4-pro`) | `docs/research/P1-premortem-and-100x-stress-test.md` | 7,082 words · 8 cross-report reconciliations, 7 death modes, unit economics, IP/legal verdict |
| **Wave 2** | **P2** — 0-to-1 Build Plan & Parallel Orca DAG | `antigravity` (Google Gemini) | `docs/research/P2-zero-to-one-build-plan.md` | 9,910 words · Monorepo spec, 3 policy packs, 20-skill benchmark, 6-workstream Orca DAG |

*\*Provenance note: R4's spec originally targeted `opencode/muse-spark-1.3`, whose Console API key was expired and whose OpenCode Go `-contributor` endpoint requires training-data opt-in; R4 was retried cleanly on `opencode-go/deepseek-v4-pro` (R4's internal markdown header retained the template string).*

---

## 2. The Brutal Viability Verdict: **CONDITIONAL-GO (High-Conviction 100x Opportunity — IF You Skip the 1x Trap)**

### Why the Problem Is Scientifically & Commercially Real (Verified Evidence)
The empirical literature and 2025–2026 security disclosures overwhelmingly validate your core intuition—and reveal that enterprises face a **two-headed blocker** no existing vendor solves:

1. **Overt Supply-Chain Weaponization:**
   - **Snyk *ToxicSkills* (Feb 2026)**: Audited 3,984 public skills across registries (`ClawHub`, `skills.sh`); **36.82% (1,467 skills)** had security flaws and **13.4%** carried critical/malicious payloads (including **1,100+ ClawHavoc** typosquats deploying AMOS infostealers).
   - **Skill-Inject (`arXiv:2602.20156`)**: **59.5% single-attempt / 80.6% adaptive Attack Success Rate (ASR)** via skill prompt injection.
   - **Trail of Bits (Jun 2026) & Palo Alto Unit 42**: Proved static marketplace scanners are trivially bypassed; MCP exploits (`Line Jumping`, `CVE-2025-6514` CVSS 9.6, `CVE-2025-49596` CVSS 9.4, `CurXecute CVE-2025-54135`, Invariant Labs WhatsApp/GitHub MCP exploits, Unit 42 MCP `sampling` hijacks) show the exact same failure pattern extending into MCPs.
2. **Benign-but-Noncompliant Behavioral Drift & Regression (Invisible to Malware Scanners):**
   - **SkillsBench (`arXiv:2602.12670`)**: Curated skills boost average task pass rates (+16.2 pp), **but 19.0% of tasks regress**, and **LLM self-generated skills underperform the no-skill baseline** (*Generation–Consumption Gap*).
   - **SKILLCLASH (`arXiv:2610.25064`)**: Co-loading competing skills causes catastrophic **Rule Takeover**—rule adherence collapses from **93–99% down to 61–62%**, prose priority warnings fail, and **only compiling conflicting skills into a single unified file (plus cross-boundary worked examples) restores 96–99% compliance**.
   - **Vercel Agent Evals (Jan 2026)**: Dynamic `SKILL.md` skills go **uninvoked 56% of the time** in realistic progressive disclosure.
   - **ETH Zurich (`arXiv:2602.11988`) & Chroma *Context Rot* (2025)**: Bloated context files reduce coding accuracy while inflating inference costs by **>20%**.
   - **Concrete Real-World Case (`DietrichGebert/ponytail`)**: A beloved, 100% benign YAGNI/minimization skill passes every malware scanner on earth—yet its aggressive 7-rung minimization ladder risks nudging agents to strip mandatory **HIPAA `§164.312(b)`** audit logs, bypass FIPS/KMS encryption wrappers (`§164.312(a)(2)(iv)`), reuse full patient-chart queries (`§164.502(b)` Minimum Necessary), or collapse **FINRA Rule 4511 / SEC 17a-4** WORM ledgers as "boilerplate."

### Why the Obvious Product (1x Skill Linter) Is Already Dead
The static detection & red-team layer is already an incumbent consolidation war:
- **Snyk acquired Invariant Labs** (`mcp-scan` / `agent-scan`, Jun 2025)
- **OpenAI acquired Promptfoo** (Mar 2026)
- **Check Point absorbed Lakera** (~Oct 2025), alongside Cisco AI Defense and Palo Alto Networks.

**A static `SKILL.md` warning report gives away zero moat and unblocks zero CISOs.**

### The 100x Category Nobody Owns
> **"We don't scan skills—we *prove*, *compile*, and *harden* agent capabilities into verifiable, regression-free enterprise artifacts."**

Four compounding levers separate a **100x platform** (`SkillForge` / external brand candidate `Vett`) from a 1x linter:
1. **Format-Agnostic Capability IR + Multi-Skill Stack Compiler**: Parses Skills today (and Tools/Plugins/MCPs in Phase 4) into one content-addressed IR; compiles `Enterprise Policy + AGENTS.md + N Skills` into a single conflict-free, token-budgeted artifact solving `SKILLCLASH` and `SkillCascade`.
2. **Verifier-First Counterfactual Proof Engine (with Realistic Triggering Arm)**: Runs **Control (Arm A, shared & cached)** vs. **Natural Triggering (Arm B′)** vs. **Raw Forced (Arm B)** vs. **Hardened (Arm C)** inside isolated sandboxes, anchored on deterministic AST/pytest/canary assertions, exact McNemar + paired cluster bootstrap CIs, and `pass^3` compliance floors—eliminating raw LLM-as-judge inversion (`arXiv:2605.06939`, `arXiv:2611.30742`).
3. **Deterministic-First Closed-Loop Hardening Compiler**: Fixes ~80% of enterprise compliance drift cheaply (`~$0–2/skill`) via typed IR operators (immutable policy boundaries, compliance carve-outs + `SKILLCLASH` worked examples, script hash-pinning/sandboxing, least-privilege tool scoping, trigger calibration) while gating reflective rewriting (`GEPA`/`SkillGrad`) strictly behind blind holdout + `≥90%` Character Preservation.
4. **Offline-Verifiable Attestations + Patch Distribution + Compounding Regression DB**: Emits `CycloneDX v1.6+ AIBOM + SLSA v1.0 + in-toto v1` bundles signed via Sigstore (`cosign`) that a customer's own external auditor can verify offline—solving **SOC 2 Type II (`CC8.1/CC9.2/CC6.1`) + OWASP Agentic (`ASI01–ASI10`)** immediately, with turnkey **HIPAA** and **FinTech (FINRA/SOX/PCI-DSS)** vertical packs (note: EU AI Act Annex III was delayed to Dec 2027 by Regulation (EU) 2026/1744, making SOC 2 + FinTech/HIPAA the fastest 2026–2027 budget wedge).

---

## 3. Critical Reconciliations & Pre-Mortem Vaccines (P1 Applied to P2)

Before writing a single line of code, four critical catches from **P1's Adversarial Pre-Mortem** are locked as hard invariants over **P2's Build Plan**:

| Catch (P1) | Risk Caught | Mandatory Design Lock |
| :--- | :--- | :--- |
| **1. The Routing Mirage** | Force-loading skills misses Vercel's 56% real-world non-invocation. | Every `DeltaScorecard` MUST include **Arm B′ (Dynamic Trigger Recall/Precision/F1)** alongside forced post-activation deltas; label skills with Recall `<0.70` as *explicit-invocation only*. |
| **2. License & IP Landmine** | Forking & reselling hardened copies is illegal for unlicensed repos and copyleft-tainted for GPL/AGPL. | Default distribution model is **Attestation + Signed Hardening Patch/Overlay** applied client-side to the customer's own copy (*"we don't resell your skill; we prove it and hand you the fix"*). Redistribute full hardened copies *only* for MIT/Apache/BSD (with attribution) or explicit maintainer grants. |
| **3. CISO Liability Trap** | Saying *"HIPAA-certified"* transfers catastrophic legal liability to a solo founder. | Never market "certified/guaranteed." Deliver **offline-verifiable cryptographic evidence bundles** (`in-toto + Sigstore`) auditable by the customer's own CPA/auditor; carry E&O/cyber insurance before first enterprise contract. |
| **4. Unit-Economics Margin Trap** | Naive monthly re-verification of 100 skills × 3 frontier models costs ~$104K–$228K/yr (negative margin). | Enforce 4 hard invariants: (a) **Share & cache Arm A (Control)** across all skills on identical `(harness, model, policy, task-suite)` (~33% instant COGS cut), (b) **content-addressed SQLite/R2 memoization**, (c) **change-triggered** (not calendar) drift re-runs, and (d) **T1 PR gate SLA `<120s` and `<$0.20/PR`** (full cert runs only at release). |
| **5. Hardening Scope Discipline** | Reflective LLM rewriting hits the Generation–Consumption Gap and can burn $100/skill without converging. | In Sprint 2 (v0.2), ship **deterministic/template-safe IR operators (`OP-1..OP-5`) first** (`~$0–2/skill`); gate reflective rewriting (`OP-6`/GEPA) strictly behind blind `D_holdout` + `≥90%` Character Preservation with clean fallback to *"Verified + Manual Patch Required."* |

---

## 4. Phased 0-to-1 Solo-Founder Roadmap & Falsifiable Decision Gates

```text
Phase 0 (Weeks 1–2)  ─► Core CLI v0.1: Capability IR + L1 Static Gate (<5s) + 3 Policy Packs + 3-Arm/Routing Docker Eval
Phase 1 (Weeks 3–4)  ─► Hardener v0.2 (OP-1..OP-5 + Pareto Guard) + Viral Public "20-Skill Empirical Benchmark" Launch
Phase 2 (Weeks 5–8)  ─► Multi-Skill Stack Compiler (SKILLCLASH) + Sigstore/in-toto Attestations + GitHub Action CI Gate
Phase 3 (Months 3–4) ─► Enterprise Verified Registry (Attest + Patch + Permissive Packs) + Cross-Harness Matrix (Cursor/Codex)
Phase 4 (Months 5–6) ─► Phase-2 Expansion: Safe-for-Enterprise MCPs & Tools (TOFU Pinning, Line-Jumping Defense, Cedar Proxy)
```

### Hard Falsifiable Go / Pivot Gates (No "Try Harder" Without Signal)
- **Day 14**: 1 flagship skill (`DietrichGebert/ponytail`, pinned commit SHA) runs end-to-end (`ingest → L1 → routing + 3-arm eval → OP-1/OP-2 harden → diff`) in Docker; measurable compliance delta proven (`raw ≤ 0.70 → hardened = 1.00`, `EscapeRate = 0`); L1 catches `≥90%` of seeded red-team corpus in `<5s`.
- **Day 30**: Public open-source benchmark published (20–50 skills, honest passes + failures + `ponytail` before/after diff); **≥3 written buyer statements** from CISOs/AppSec/AI Platform leads (*"we cannot adopt community skills without verifiable evidence/hardening"*), `≥2,000` benchmark views, `≥5` maintainer requests. *(Miss → pivot to pure Verifier + Attestation broker, drop heavy hardener.)*
- **Day 60**: **≥3 paid pilots / signed LOIs (≥$5K each)** in FinTech/Healthcare; live GitHub Action CI gate hitting **`<120s` median latency, `<$0.20/PR` COGS, `>80%` cache hit rate**.
- **Day 90**: **≥$30K committed ACV**, **≥1 external auditor / vendor security review accepting the offline attestation bundle**, and production **≥70% gross margin** (`<$50` full-cert COGS, `<$10/skill/model/mo` drift COGS).

---

## 5. Immediate Next Action: Ready-to-Dispatch Parallel Orca Build DAG (Phase 0–1)

**Zero-Infra Phase 0–1 Stack**: TypeScript 5.7 (`pnpm` monorepo, Node 22 / Bun), Zod contracts, embedded OPA/Rego WASM, rootless Docker sandboxes (behind clean `SandboxProvider` seam), SQLite content-addressed cache, and native **Google Gemini (`antigravity` / `@google/genai`)** + **OpenCode (`opencode-go/deepseek-v4-pro`)** adapters (ZERO Claude).

| Workstream | Window | Agent / Model | Disjoint Directory Ownership | Unlocks |
| :--- | :--- | :--- | :--- | :--- |
| **W1** | Days 1–3 | `antigravity` (Google Gemini) | Root workspace + `packages/ir/**` | Freeze `v0.1-contracts` on Day 2 → unlocks W2, W3, W4 |
| **W2** | Days 3–9 | `opencode` (`opencode-go/deepseek-v4-pro`) | `packages/static-gate/**`, `policies/**` (3 packs) | L1 `<5s` static/Rego gate + compliance task fixtures |
| **W3** | Days 3–9 | `antigravity` (Google Gemini) | `packages/adapters/**` | Gemini + OpenCode adapters + Docker sandbox w/ canaries |
| **W4** | Days 4–12 | `opencode` (`opencode-go/deepseek-v4-pro`) | `packages/eval-engine/**` | Shared Arm A cache + Arm B′ routing + 3-arm McNemar/bootstrap/`pass^3` |
| **W5** | Days 13–21 | `antigravity` (Google Gemini) | `packages/hardener/**` | Deterministic `OP-1..OP-5` + `SKILLCLASH` worked examples + blind holdout Pareto loop |
| **W6** | Days 13–24 | `opencode` (`opencode-go/deepseek-v4-pro` or standalone `muse`) | `packages/cli/**`, `benchmarks/**`, `.github/**` | Single-binary CLI + 20-skill benchmark + interactive leaderboard site |

*See `docs/research/P2-zero-to-one-build-plan.md` §3–§5 for full directory tree, Zod schemas, CLI spec, 20-skill roster, and acceptance tests.*
