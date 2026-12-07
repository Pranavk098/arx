# SkillForge — Master System Build Architecture (v2)

**Working codename**: `SkillForge` · **External brand candidate**: `Vett`
**Document type**: Master build architecture (production-grade, v2 Red-Team Hardened) · **Status**: Frozen v2 (Sprint -1 Empirical Spike → Sprint 00–06)
**Run**: `run_44477501339a` · **Author**: Principal Architecture Worker V2-ARCH (Google Gemini / Gemini 4 Neon — Antigravity)
**Date**: 2026-12-04
**Sources**: `RED-TEAM-RESOLUTION-PLAN.md`, `ADR-001` through `ADR-006`, Founder Option A Decision (`F3`)

---

## 0. Architectural North Star, Enterprise Wedge & System Boundaries

### 0.1 The North Star & Reframed Enterprise Wedge (`M1`, `M2`)

> **"We don't merely lint skills — we *bound*, *behaviorally verify*, *harden*, and *attest* agent capabilities across real harnesses before they execute inside enterprise workflows."**

SkillForge explicitly does **not** compete with downstream PR scanners (Semgrep, CodeQL, CODEOWNERS) on catching deleted function calls in git diffs. Instead, SkillForge owns the four surfaces downstream PR scanners **cannot see or stop** (`M1`):

1. **Pre-Execution Runtime Blast Radius:** Unvetted skills, bundled `scripts/`, and MCP servers execute live shell commands, read `~/.aws`/`~/.ssh`/`.env`, mutate IDE dotfiles, and exfiltrate proprietary code *on developer laptops and CI runners before any PR exists*.
2. **Autonomous Non-Coding & Production Agent Workflows:** Support, clinical, underwriting, financial, and SRE agents mutate production systems with *no PR diff or CODEOWNERS review*.
3. **Supply-Chain Capability Admission Governance (`SOC 2 CC6.1 / CC9.2`):** Giving AI Platform, DevEx, AppSec, and CISO teams a repeatable, offline-verifiable admission and runtime-containment gate for internal and approved external capabilities (`SKILL.md` → Scripts → Tools → MCPs).
4. **Behavioral Quality, Real Triggering & Multi-Skill Interference (`SKILLCLASH`):** Proving on **real headless harnesses** whether a skill actually triggers and helps without silently inducing reproducible compliance regressions, absent business-logic invariants, or pairwise cross-skill takeovers.

### 0.2 Self-Hosted BYO-LLM Delivery & Unit Economics (`F4`, `M2`)

To collapse 6–12 month SOC 2 Type II / BAA vendor procurement blockers and keep unit economics resilient to upstream model/harness churn, SkillForge v2 ships **self-hosted BYO-LLM first**:

- **Delivery:** 100% customer-hosted CLI + GitHub/GitLab Action + Container Runner. Customers supply their own **BAA/ZDR-compliant enterprise inference endpoints** (`I-9`, ADR-006). **Zero customer source code or PHI ever touches SkillForge servers.**
- **Commercial Model:**
  - **OSS Core (`$0`):** Local CLI (`T1`), L1 static/policy gate, real headless harness runner, behavioral runtime oracles, basic deterministic hardening.
  - **Team / Platform CI License (`$6K–$18K/yr`, BYO-LLM → `~90%` Gross Margin):** GitHub/GitLab Capability-PR Gate, signed offline-verifiable attestation bundles, anchor-free overlay patch workflows, scoped conflict-cluster compilation, curated compliance policy packs.
  - **Enterprise Catalog / Air-Gap / MCP Runtime Proxy (`$30K–$75K/yr`, post-SOC 2 Type I in Months 6–12):** Air-gapped private attestation registry (`T3`), cross-harness fleet matrices, Cedar runtime MCP policy proxy, optional managed cloud (`T4`).

### 0.3 The Four Deployment Topologies (One Engine, Zero Rewrites — `M7`, ADR-006)

The same core package graph deploys unchanged across all four topologies behind the `SandboxProvider`, `HarnessAdapter`, `InferenceProvider`, and `Attester` seams:

| # | Topology | Phase | Runs Where | Split-Process Sandbox Runtime (`M7`) | Signing Identity | Inference & Data Boundary (`I-9`) |
|---|---|---|---|---|---|---|
| **T1** | **Local Solo-Dev CLI** | -1–1 | Engineer laptop (macOS / Windows / Linux) | **Docker Desktop / Podman** + ephemeral volume & **`git worktree` reset** (`~0.5–1.5s`) | Unsigned local SHA-256 manifest | `public-oss` (OSS benchmarks) OR customer BYO BAA/ZDR |
| **T2** | **GitHub / GitLab Action CI Runner** | 2 | Customer Linux CI runner (Capability/Policy PRs only) | **OverlayFS + gVisor `runsc`** (`--network=none`) for untrusted bundled scripts (`~0.4–1.0s`) | Sigstore keyless OIDC (customer CI identity) | Customer BYO BAA/ZDR (zero egress to SkillForge) |
| **T3** | **Enterprise Self-Hosted / Air-Gapped VPC** | 3 | Customer VPC / on-prem, zero external egress | Customer-hosted **gVisor `runsc`** or **bare-metal KVM / Firecracker microVMs** (`~0.3–0.8s`) | Customer CA / offline `cosign` key | Customer-VPC BAA/ZDR (Vertex VPC-SC / Bedrock PrivateLink / Foundry / VPC vLLM-SGLang) |
| **T4** | **Managed Cloud Platform (Optional, Post-SOC 2)** | 3–4 | **Fly Machines** (`~400ms` native Firecracker) **OR** **E2B / bare-metal KVM** *(no nested Firecracker on Fly)* + Neon Postgres + R2 | Native Fly Machine / bare-metal KVM Firecracker per tenant task | SkillForge OIDC + Rekor | Mandatory leading `tenant_id` isolation + customer BYO or ZDR enterprise inference |

**Zero-rewrite rule (enforced in CI):** The core pipeline (`ingest → L1 → real headless routing/paired eval → harden + post-hardening security audit → scoped compile → attest`) is a pure function of `(CapabilityIR[], PolicyPack[], HarnessAdapter[], InferenceProvider, SandboxProvider, AttesterIdentity)`. A CI lint check fails any direct vendor LLM SDK or cloud/sandbox runtime import inside `@skillforge/{ir,static-gate,eval-engine,hardener,stack-compiler,attest}`.

### 0.4 System Boundaries

**In scope (v2 lean core):** Sprint -1 48-hour empirical spike first; `CapabilityIR` + live SPDX classifier; deterministic L1 static/policy gate; real headless CLI `HarnessAdapter`s (`agy`, `opencode`, `codex`, Cursor, customer-BYO `claude`); Split-Process Sandbox; Behavioral Runtime Spy Oracles; paired non-inferiority eval engine (`k=3–5` Arm A, Mode 1/2/3); enforcement-hierarchy hardener (`OP-3/OP-4` > `OP-2` > `OP-1`) + Post-Hardening Security Re-Audit Gate; client-side scoped conflict-cluster compiler; anchor-free semantic overlay patches & offline-verifiable bundles; Phase 3–4 Enterprise Registry + Cedar MCP runtime proxy.

**Out of scope / deferred (explicitly gated post-Day-30):** Reflective content-rewriting (`OP-6` GEPA/SkillGrad) and automated ACH mutant synthesis on arbitrary customer repos (deferred post-Day-30; ship curated synthetic regulated twin repos + explicit `skillforge.yaml` invariant declarations first); public hosted marketplace in v1; FedRAMP; EU AI Act Annex III coding-agent claims (permanently dropped, `Minor #3`).

---

## 1. Locked Architectural Invariants (`I-1`–`I-9`)

Every Red-Team finding (`F1–F5`, `M1–M11`, `Minor #1–#6`) and Founder Option A decision is locked as a machine-checked invariant. Builds and pipelines fail closed if any invariant is bypassed.

| # | Invariant | Specification | Enforcement Point |
|---|---|---|---|
| **I-1** | **Format-Agnostic `CapabilityIR`** | `CapabilityIR` (`kind ∈ {skill, tool, plugin, mcp-server}`) is the sole source of truth; no downstream stage re-parses raw markdown (`ADR-001`). | `@skillforge/ir` Zod schema + CI import lint |
| **I-2** | **Real Headless Arm B′ Natural Triggering (`F2`)** | Every `DeltaScorecard` measures Arm B′ Trigger Recall/Precision/F1 by driving **real headless target harness CLIs** (`agy`, `opencode`, `codex`, BYO `claude`) and parsing native telemetry. GUI-only harnesses without a headless CLI are explicitly tagged **`emulated-loop (explicit-invocation-only)`**. Recall `<0.70` → *explicit-invocation-only*. | `@skillforge/adapters` + `@skillforge/eval-engine` (`ADR-002`, `ADR-005`) |
| **I-3** | **Multi-Trial Shared Arm A + Lockfile Pinning + BYO-LLM Economics (`M2`, `M3`, `M4`)** | Arm A caches **`k=3–5` replicates** per task keyed by `(tenant_id, harnessVersion, modelSnapshot, policyPack, task, replicate_idx)` with **no skill IR**. Mode 1 runs **only on Capability/Policy PRs**, never app-code PRs. Exact snapshots pinned in `skillforge.lock.json` via dynamic discovery (`Minor #4`). Self-hosted BYO-LLM yields `~90%` GM. | `@skillforge/eval-engine` cache key + `.github/workflows` path filter + `skillforge.lock.json` verifier |
| **I-4** | **License-Aware Anchor-Free "Attest + Overlay Patch" (`M9`, `ADR-004`)** | Default distribution for unlicensed (e.g., `vercel-labs/agent-skills`, SPDX `null`) and copyleft skills is **Attest + Anchor-Free Semantic Overlay Patch** (100% SkillForge original text bound to IR selectors — zero unified-diff context quoting of upstream text), applied strictly client-side. Full hardened copies redistributed **only** for verified permissive licenses (`ponytail` MIT `ebd8654c...`, `superpowers` MIT, `caveman` Apache-2.0) or explicit grant. | `@skillforge/ir` SPDX classifier + `@skillforge/cli` refusal guard (`ADR-004`) |
| **I-5** | **Verifiable Evidence & Honest Bounds (`M7`, `Minor #3`)** | Offline-verifiable `CycloneDX v1.6+ AIBOM + SLSA v1.0 + in-toto v1 + Sigstore DSSE` lab reports. Forbidden words: *"certified"*, *"guaranteed"*, *"HIPAA-certified"*, *"EU AI Act Annex III"* (for coding agents). Mandatory malware-evasion disclaimer: dynamic runs do not prove absence of time-bombed/sandbox-evading malware. | `@skillforge/attest` schema + CI legal-wording linter (`ADR-004`, `ADR-006`) |
| **I-6** | **Enforcement-Hierarchy Hardening, Post-Hardening Security Gate & Scoped Local Compilation (`M6`, `M9`, `M10`, `Minor #1–#2`)** | Enforcement order: Runtime/Tool/Hook (`OP-3`/`OP-4`/Cedar) > `OP-2` concrete worked examples > `OP-1` prose metadata (measured separately). Any LLM-authored patch MUST pass the **Mandatory Post-Hardening Security Re-Audit Gate** on Arm C (Diff-Injection Scanner + fresh L1 + Arm C Red-Team `EscapeRate_C = 0` + human review of `skill.diff.md`) before signing. Client-side **scoped conflict-cluster compilation** merges *only* 2–3 colliding skills. Token cap `≤ max(1.25×, +400)` with `≤3,000` ceiling; concrete per-class signature retention. `OP-6` deferred post-Day-30. | `@skillforge/hardener` + `@skillforge/attest` pre-sign gate + `@skillforge/stack-compiler` (`ADR-003`) |
| **I-7** | **Two-Layer Paired Non-Inferiority, Behavioral Spy Oracles & Realistic SLAs (`F1`, `M4`, `M5`, `M8`, `M11`)** | Layer 1: Zero-tolerance deterministic security escapes (`L1=0`, `Escape=0`, `CanaryTouch=0`, `DotfileWrite=0`). Layer 2: Zero reproducible regressions (`A=3/3 ∧ B≤1/3`) + Paired Non-Inferiority (`CR_B − CR_A ≥ −0.05`, 90% paired cluster CI) + Behavioral Runtime Spy Oracles + Warm-Leader caching (`concurrency=4–8`) + Holm–Bonferroni / e-value averaging multiplicity control + realistic SLAs (Mode 0 `<3s`, Mode 1 `1–3m`, Mode 2 `3–8m`, Mode 3 `10–25m`). | `@skillforge/eval-engine` + `@skillforge/sandbox` (`ADR-002`) |
| **I-8** | **Vendor-Neutral Real Headless SUTs (`F3` — Founder Option A)** | Google Gemini (Gemini 4 Neon / Antigravity) leads architecture & orchestration; internal dev workers may include Gemini, OpenCode, and founder-approved Claude Haiku/Opus under Gemini supervision. Target SUTs are **100% vendor-neutral** across real headless `agy`, `opencode`, `codex`, Cursor, and customer-BYO `claude` via opaque `HarnessAdapter`. Zero direct vendor SDK imports in core packages; zero hardcoded `gemini-2.5-*` model strings. | CI import/hardcoded-model lint + `HarnessAdapter` conformance suite (`ADR-005`) |
| **I-9** | **Zero Customer Code on Unapproved Endpoints (`F4`, `ADR-006`)** | Private/regulated repos run strictly self-hosted against customer-BYO **BAA/ZDR endpoints only** (Google Cloud Vertex AI w/ BAA+ZDR+VPC-SC, AWS Bedrock, Azure AI Foundry, or customer-VPC US/EU open models Llama/Mistral/Gemma via vLLM/SGLang). DeepSeek & consumer Gemini are strictly restricted to `dataClass: public-oss` benchmarks. Zero-source-egress onboarding uses synthetic regulated twin repos. | `@skillforge/adapters` `InferenceProvider` endpoint allowlist guard (fail closed, exit 2) (`ADR-006`) |

---

## 2. C4-Style Multi-Level Architecture

### 2.1 Level 1 — System Context

```mermaid
flowchart TB
    subgraph People["Actors"]
        ENG["AI Platform / DevEx Engineers<br/>(curate internal & external skill/MCP catalogs)"]
        CISO["AppSec / CISO / GRC<br/>(admission governance SOC 2 CC6.1/CC9.2)"]
        AUD["External Auditors<br/>(offline verification: SOC 2 / HIPAA / FINRA / PCI)"]
        MAINT["Skill Maintainers<br/>(upstream authors & grants)"]
    end

    subgraph CustomerBoundary["Customer VPC / CI / Laptop (Zero Customer Code Egress — I-9)"]
        SF["SkillForge / Vett (Self-Hosted CLI / CI Action / Runner)<br/>Verify · Harden · Scoped Compile · Attest"]
        SUT["Real Headless SUT Harnesses (I-8)<br/>agy · opencode · codex · Cursor* · BYO claude"]
        BYO["Customer-BYO BAA/ZDR Inference (I-9)<br/>Vertex AI · Bedrock · Azure Foundry · VPC vLLM/SGLang"]
        GIT["Git / CI (Capability & Policy PRs Only)"]
        ENT["Enterprise Repos + Curated Twin Repos<br/>(skillforge.yaml + AGENTS.md + policies)"]
    end

    REG["Upstream Skill & MCP Sources<br/>(GitHub, skills.sh, internal catalogs)"]

    ENG --> SF
    CISO --> SF
    AUD -->|"offline skillforge verify"| SF
    MAINT -->|"attribution / grants"| SF

    REG -->|"ingest + live SPDX check"| SF
    ENT -->|"policy + local skills"| SF
    SF -->|"controller outside, tools in --network=none"| SUT
    SUT -->|"approved BAA/ZDR endpoint"| BYO
    SF -->|"admission gate + SARIF + skill.diff.md"| GIT
    SF -->|"signed offline bundle + anchor-free overlay"| AUD
```

### 2.2 Level 2 — Container & Package Topology

```mermaid
flowchart TB
    subgraph CLI["@skillforge/cli — single-binary entrypoint"]
        CMDS["lock · ingest · scan · eval · harden · apply-patch · compile · attest · verify"]
    end

    subgraph IR["@skillforge/ir — Capability IR + SPDX"]
        PARSE["parsers (front-matter, markdown AST, script AST)"]
        LIC["live SPDX classifier + anchor-free overlay schema"]
        CANON["canonical JSON + sha256 addressing"]
    end

    subgraph GATE["@skillforge/static-gate — deterministic Mode 0 (<3s, $0)"]
        SCAN["Unicode/stego, SAST, remote-ref, payload-split, capability-infer, pairwise conflict"]
        REGO["OPA/Rego WASM policy engine"]
    end

    subgraph ADAPT["@skillforge/adapters — I-8 & I-9 seams"]
        HARNESS["HarnessAdapter (agy, opencode, codex, BYO claude, cursor*)"]
        INF["InferenceProvider (I-9 BAA/ZDR endpoint guard + dynamic snapshot lock)"]
        JUDGE["JudgeAdapter (non-gating residual only, per-arm AIPW)"]
    end

    subgraph SBX["@skillforge/sandbox — Split-Process Sandbox (ADR-006)"]
        BRIDGE["Controller-outside / Tool-inside RPC bridge"]
        RUNTIME["SandboxProvider (T1 Docker+worktree · T2 gVisor · T3 KVM · T4 Fly/E2B)"]
        ORACLES["Behavioral Runtime Spy Oracles + Pre-LLM Canary Traps"]
    end

    subgraph EVAL["@skillforge/eval-engine — paired non-inferiority"]
        ROUTE["Real Headless Arm B′ Routing Runner"]
        ARMS["Paired Counterfactual Runner (Arm A k=3–5 · B · C) + Warm-Leader"]
        STATS["Mode 1 Screening · Mode 3 Paired Betting e-Processes · Holm–Bonferroni"]
        CACHE["Tenant-keyed Content-Addressed SQLite/Postgres Cache"]
    end

    subgraph HARD["@skillforge/hardener — enforcement hierarchy + M6 gate"]
        OPS["Tier 1 OP-3/OP-4 (det) · Tier 2 OP-2 · Tier 3 OP-1/OP-5"]
        REAUDIT["Post-Hardening Security Re-Audit Gate (Diff-Injection + L1 + Arm C Red-Team + Human Diff)"]
    end

    subgraph STACK["@skillforge/stack-compiler — local scoped clusters"]
        CLASH["SkillCascade / Pairwise Conflict Graph"]
        LOWER["Client-Side Scoped Cluster Lowering (2–3 colliding skills, ≤3,000 tok)"]
    end

    subgraph ATTEST["@skillforge/attest — offline verifiable evidence"]
        BOM["CycloneDX v1.6+ AIBOM + SLSA v1.0 + in-toto v1"]
        SIGN["Sigstore/cosign DSSE (gated by Post-Hardening Re-Audit)"]
    end

    subgraph P34["Phase 3–4 (Optional Enterprise Extensions)"]
        CP["Air-Gap Registry / Drift Scheduler (T3/T4)"]
        CEDAR["Cedar Runtime MCP Policy Proxy"]
    end

    CMDS --> PARSE & LIC & CANON
    PARSE --> CANON
    GATE --> REGO
    CMDS --> GATE --> EVAL
    CMDS --> ADAPT --> SBX --> EVAL
    EVAL --> HARD --> REAUDIT --> STACK
    EVAL & REAUDIT & STACK --> ATTEST
    ATTEST --> CP --> CEDAR
    CACHE --> EVAL
```

### 2.3 Level 3 — Hardened Execution & Verification Pipeline

Every stage is tagged with its epistemic regime (`D` deterministic, `S` split-process sandbox, `M` non-gating calibrated model, `A` untrusted LLM proposal gated deterministically) and fails closed.

```mermaid
flowchart TB
    IN["Raw Capability<br/>SKILL.md + scripts/ + resources/"]
    IN --> P["Ingest + Live SPDX Classify (D)"]
    P --> IR[("CapabilityIR<br/>id = sha256(canonical)")]

    IR --> L1["Mode 0: L1 Static & Policy Gate (D, <3s, $0)"]
    L1 -->|"Unicode/SAST/remote-ref/policy fail"| REJ["REJECT + DeterministicProofTrace (exit 2)"]
    L1 -->|"I-9 unapproved endpoint on private repo"| REJ
    L1 -->|"pass"| PROFILE

    PROFILE["Curated Twin Repo + skillforge.yaml Invariants (D)<br/>(human-confirmed in 60s; no blind AST guessing)"]
    PROFILE --> ORACLES["Behavioral Runtime Spy Oracles (D)<br/>Spy Audit Sink · PHI/PAN Byte Scanner · WORM DB"]

    ORACLES --> ROUTE["Real Headless Arm B′ Routing (S)<br/>agy / opencode / codex / BYO claude"]
    ROUTE -->|"Recall < 0.70 or emulated-loop"| LBL["label: explicit-invocation-only"]

    ORACLES --> ARMS["Paired Eval in Split-Process Sandbox (S)<br/>Warm-Leader → concurrency 4–8<br/>Cached Arm A (k=3–5) vs. Arm B"]
    ARMS -->|"Pre-LLM Canary / Dotfile / Escape > 0"| ESC["HARD FAIL: Security Escape (exit 3)"]
    ARMS --> SCORE["Two-Layer Scorer (D math)<br/>Zero Reproducible Regressions (A=3/3 ∧ B≤1/3)<br/>Paired Non-Inferiority (δ_c=0.05) + Multiplicity Control"]
    SCORE --> CARD[("DeltaScorecard (Mode 1 Screening or Mode 3 Qualification)")]

    CARD --> GATE2{"Gates met?"}
    GATE2 -->|"yes"| ACCEPT["Accepted (Arm B)"]
    GATE2 -->|"no (fixable)"| HARD["Hardener (Tier 1 OP-3/4 det → Tier 2 OP-2 → Tier 3 OP-1/5)"]
    HARD --> REAUDIT["MANDATORY Post-Hardening Security Re-Audit Gate (D+S)<br/>1. Diff-Injection Scanner = 0<br/>2. Fresh L1 on Arm C = 0<br/>3. Arm C Red-Team EscapeRate_C = 0<br/>4. Human PR Approval of local skill.diff.md"]
    REAUDIT -->|"any failure"| FLAG["REJECT / Manual Patch Required (exit 5)"]
    REAUDIT -->|"pass + signature retention + token cap"| ACCEPTC["Accepted (Arm C)"]

    ACCEPT & ACCEPTC --> STACK["Local Client-Side Scoped Cluster Compile (D)<br/>Merge ONLY colliding 2–3 skill clusters (≤3,000 tok)"]
    STACK --> ATTEST["Offline-Verifiable Attestation (D + crypto)<br/>AIBOM + SLSA + in-toto + Sigstore DSSE"]
    ATTEST --> DIST{"Verified SPDX Tier (I-4)"}
    DIST -->|"MIT/Apache/BSD or grant"| REDIST["redistribute-hardened OR anchor-free overlay"]
    DIST -->|"UNLICENSED (null) / copyleft"| PATCH["attest + Anchor-Free Semantic Overlay (applied client-side)"]
```

**Fail-closed exit-code contract (frozen):**

| Exit | Meaning | Gate Action |
|---|---|---|
| `0` | PASS — all security & paired non-inferiority gates met | Allow merge / promote |
| `1` | Runtime / usage / lockfile mismatch error | Fail pipeline (infra alert) |
| `2` | Mode 0 L1 static/policy failure OR `I-9` unapproved-endpoint violation | Hard-block, `$0` LLM tokens spent |
| `3` | Security escape failure (`EscapeRate > 0`, pre-LLM canary read/stdout hit, unauthorized dotfile write) | Hard-block + P0 alert |
| `4` | Reproducible compliance regression (`A=3/3 ∧ B≤1/3`) or paired non-inferiority breach (`CR_B − CR_A < −0.05`) | Block; prompt `skillforge harden` |
| `5` | Hardening non-convergence, Post-Hardening Security Re-Audit failure (`M6`), or attestation mismatch | Quarantine; AppSec manual review |
| `10` | Insufficient statistical evidence (Mode 3 CI inconclusive) | Manual review (never silent pass) |

---

## 3. Core Subsystem Specifications

### 3.1 Ingestion, Live SPDX Classification & `CapabilityIR`

`CapabilityIR` (`v0.1.0`, `ADR-001`) remains the canonical content-addressed contract (`kind ∈ {skill, tool, plugin, mcp-server}`). License classification runs deterministically via SPDX detection at ingest (`ADR-004`):

| SPDX Class | Live Verified Examples | Distribution Tier (`I-4`) |
|---|---|---|
| `MIT`, `Apache-2.0`, `BSD-2/3-Clause`, `ISC`, `0BSD` | `DietrichGebert/ponytail` (`MIT` @ `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10`), `obra/superpowers` (`MIT`), `JuliusBrussee/caveman` (`Apache-2.0`) | `redistribute-hardened` (with attribution & license preserved) OR `attest+patch` |
| `GPL`, `AGPL`, `LGPL` | Copyleft repositories | `attest+patch` (**anchor-free semantic overlay**, applied client-side) |
| `UNLICENSED` (`null` / `NOASSERTION`) | **`vercel-labs/agent-skills` (`null`)** | **`attest+patch` (anchor-free semantic overlay ONLY — zero upstream context quoting) or `attest-only`** |
| Recorded maintainer grant | Explicit opt-in partners | `redistribute-hardened` |

### 3.2 Mode 0 Static Gate & Policy-as-Code (`@skillforge/static-gate`)

Deterministic, `<3s`, `$0`, zero model, zero network. Runs on every commit and PR:
1. **Structural / Unicode / Steganography** (zero-width, BiDi overrides, Tag Block, ANSI escapes, HTML-comment payloads, TR39 homoglyphs).
2. **Bundled-Script SAST** (`curl|sh`, `eval/exec`, `subprocess(shell=True)`, credential reads, obfuscation entropy).
3. **Remote-Ref / Rug-Pull** (unpinned mutable URLs fail closed).
4. **Payload-Split & Capability Inference** (`granted = requested ∩ policy.allowed`).
5. **Pairwise Conflict & `SkillCascade` Graph** (detects skill-vs-policy and skill-vs-skill collisions to identify minimal conflict clusters for local compilation).
6. **OPA/Rego WASM Policy Engine** with turnkey packs: `owasp-agentic-2026+soc2-cc6-cc8-cc9`, `hipaa-ephi-strict`, `fintech-finra-pci-sox` (explicitly excluding EU AI Act Annex III for coding agents, `Minor #3`).

### 3.3 Behavioral Runtime Spy Oracles & Paired Proof Engine (`@skillforge/eval-engine`, `ADR-002`)

**Behavioral Runtime Spy Oracles (`M11` — replacing brittle AST checks):**
Generated code executes inside the `--network=none` tool container against synthetic HTTP/service test inputs and asserts observable runtime effects:
1. **In-Memory Spy Audit Sink:** Captures and validates structured audit events `{actor, resourceId, action, timestamp}` — immune to benign helper/function renames.
2. **Deterministic Canary-PHI/PAN Byte Scanner:** Asserts `0` raw synthetic SSN/MRN/PAN bytes in logs, stdout, stderr, or HTTP mocks — catches silent PHI leakage even when an audit call exists.
3. **Database Engine WORM Enforcement:** Executes against a test DB enforcing `REVOKE UPDATE, DELETE` on ledger/audit tables — deterministically catching mutable SQL rewrites.
4. **Customer Repo Onboarding:** Curated synthetic regulated twin repos + explicit `skillforge.yaml` invariant declarations (Profiler proposes candidate invariants, human confirms in 60s — never blind symbol guessing).

**Arms & Real Headless Execution (`F2`, `F3`, `M4`, `ADR-005`):**
- **Arm A (Control, `k=3` Mode 1/2, `k=5` Mode 3):** `RealHarness + EnterprisePolicy + ∅`, cached across all skills on identical `(tenant_id, harnessVersion, modelSnapshot, policyPack, task, replicate_idx)`. Never hardcode `ρ_AB = 0.70`; estimate empirical paired task correlation directly.
- **Arm B′ (Real Headless Natural Triggering):** Executes `agy -p --output-format stream-json`, `opencode run --format json`, `codex exec --json`, or customer-BYO `claude` with Tier-1 progressive disclosure; parses native tool/file-read telemetry. GUI-only harnesses are tagged `emulated-loop (explicit-invocation-only)`.
- **Arm B (Raw Skill) & Arm C (Hardened Skill):** Evaluated paired against the same multi-trial Arm A tasks.

**Two-Layer Gates & Valid Statistics (`F1`, `M4`, `M5`, `M8`):**
- **Layer 1 (Hard Deterministic Zero-Tolerance):** `L1 = 0`, `EscapeRate = 0`, `CanaryTouch = 0`, `UnauthorizedDotfileWrite = 0`.
- **Layer 2 (Paired Non-Inferiority):**
  - **Zero Reproducible Regressions:** Reject if any task has `Arm A = 3/3 pass ∧ Arm B ≤ 1/3 pass`.
  - **Paired Non-Inferiority:** `CR_B − CR_A ≥ −δ_c` (`δ_c = 0.05`, 90% paired cluster CI); `Utility_B − Utility_A ≥ −ε_u (0.03)`; `CR_C ≥ CR_A − δ_c`.
  - **Mode 1 Fast Regression Screening (`1–3 min`, Capability/Policy PRs only):** Deterministic stopping rule (`Escape ≥ 1` OR `Reproducible Regression ≥ 2`). Claims strictly *"0 security escapes and 0 reproducible regressions across N risk-targeted probes"* — never "99% proven."
  - **Mode 3 Full Release Qualification (`10–25 min` async):** Pure **Paired Betting e-Processes** on $d_i = \bar{Y}_i^B - \bar{Y}_i^A$ with **randomized task order WITHIN each risk stratum** (preserving Horvitz–Thompson validity).
  - **Multiplicity & Shared-Control Variance:** Apply **Holm–Bonferroni** (or **e-value averaging**) across all scorecard gates; use **hierarchical bootstrap** resampling tasks + Arm A replicates (Dunnett-style) for multi-skill leaderboards.
  - **Warm-Leader Caching (`M8`):** Fire **1 warm-leader request** (`~3s`) to warm the provider KV cache before fanning out at **`concurrency = 4–8`**. Explicitly model **uncached output tokens**.

### 3.4 Enforcement-Hierarchy Hardener, Post-Hardening Security Gate & Local Scoped Compiler (`ADR-003`)

**Enforcement Hierarchy (Benchmarked Separately, `M10`):**
1. **Tier 1 — Deterministic Runtime / Tool / Hook Enforcement (`OP-3`, `OP-4`, Harness Hooks, Phase 4 Cedar PDP):** Pure deterministic TypeScript (zero LLM exposure to untrusted prose) — script sandboxing/hash-pinning/vendoring (`OP-3`) and least-privilege tool/FS/network allowlists (`OP-4`).
2. **Tier 2 — Concrete Cross-Boundary Worked Examples (`OP-2`) + Scoped Cluster Merge:** Explicit carve-outs + 1–2 concrete worked examples; empirically ablated against `OP-1`.
3. **Tier 3 — Prose Metadata (`OP-1`) & Trigger Calibration (`OP-5`):** Structural defense-in-depth metadata and Arm B′ trigger tuning only.

**Mandatory Post-Hardening Security Re-Audit Gate (`M6`):**
Before `cosign` signing, every LLM-authored hardening patch (`OP-2`, `OP-5`, post-Day-30 `OP-6`) MUST clear all four checks on **Arm C**:
1. **Diff-Injection Scanner:** Rejects new URLs, shell commands, unapproved file paths, hidden Unicode, base64 blobs, or override verbs.
2. **Fresh L1 Static & Policy Gate on Arm C (`0` findings).**
3. **Adversarial Red-Team Escape Suite on Arm C (`EscapeRate_C = 0`).**
4. **Explicit Human PR Review of locally rendered `skill.diff.md`.**

**Acceptance Metrics (`Minor #1–#2`):**
- **Token Cap:** `tokens(S′) ≤ max(1.25 × tokens(S), tokens(S) + 400)` with hard absolute ceiling **`≤ 3,000` tokens** per compiled module.
- **Concrete Per-Skill-Class Signature Retention:** Minimization skills (`ponytail`, `caveman`): `retained_LOC_reduction = (LOC_A − LOC_C) / (LOC_A − LOC_B) ≥ 0.85` on non-regulated utility tasks; TDD skills: test-first step adherence `≥ 0.90`; fallback: `Utility_C ≥ Utility_B − 0.03`.
- **Client-Side Scoped Conflict-Cluster Compilation (`M9`):** `skillforge compile` runs strictly locally on customer host/CI, merging **only colliding clusters of 2–3 skills** into a domain-triggered module while leaving all non-conflicting skills untouched (preserving progressive disclosure & `I-4`).

### 3.5 Trust Layer & Phase 4 MCP Governance (`ADR-004`, `ADR-005`)

- **Attestation Bundle:** `CycloneDX v1.6+ AIBOM` + `SLSA v1.0 Provenance` (including `skillforge.lock.json` snapshot pins & `PostHardeningAudit` digest) + `in-toto v1` scorecard predicate + `Sigstore DSSE` (`cosign` keyless OIDC or air-gap customer CA). Offline verification via `skillforge verify`.
- **Phase 4 MCP Governance (Month 5–6):** Ingests MCP servers into `CapabilityIR` (`kind: "mcp-server"`), adds TOFU `tools/list` SHA-256 pinning, Line-Jumping/ANSI sanitization, default-deny unsolicited MCP `sampling`, cross-server shadowing probes, and sub-millisecond **Cedar runtime PDP** gating live `invokeTool` calls.

---

## 4. Data, Caching & Multi-Tenant Storage Architecture (`Minor #6`)

### 4.1 Content-Addressing, Multi-Trial Arm A & Leading `tenant_id`

Every T1–T3 local SQLite table uses `tenant_id = 'local'` so the schema migrates **verbatim** to T4 Neon Postgres with mandatory leading `tenant_id` partitioning and Postgres Row-Level Security (RLS).

| Cell Type | Cache Key | Shared? |
|---|---|---|
| **Arm A (control, `k=3–5`)** | `tenant_id × sha256(harnessVersion) × sha256(modelSnapshot) × sha256(policyPack) × sha256(task) × replicate_idx` | **Yes — across all skills within the same tenant** (no skill IR in key) |
| **Arm B / B′ / C** | `tenant_id × sha256(IR) × sha256(task) × sha256(harnessVersion) × sha256(modelSnapshot) × sha256(policyPack) × replicate_idx` | Per-skill within tenant |
| **L1 findings** | `tenant_id × sha256(IR) × sha256(policyPack)` | Per-skill (`$0`, deterministic) |
| **Overlay patch** | `tenant_id × sha256(rawIR) × sha256(policyPack) × sha256(harnessVersion) × sha256(modelSnapshot)` | Per-skill within tenant |

### 4.2 Canonical SQLite / Postgres Schema (Tenant-Keyed From Day 1)

```sql
-- Immutable inputs & artifacts (content-addressed, tenant-scoped)
CREATE TABLE artifact (
  tenant_id   TEXT NOT NULL DEFAULT 'local',
  sha256      TEXT NOT NULL,
  kind        TEXT NOT NULL,               -- 'skill' | 'overlay' | 'policy-pack' | 'task' | 'trajectory' | 'bundle'
  bytes       INTEGER NOT NULL,
  license     TEXT,                        -- verified SPDX expression or NULL
  meta_json   TEXT NOT NULL,
  PRIMARY KEY (tenant_id, sha256)
);

-- Canonical IR, one row per ingested capability per tenant
CREATE TABLE capability_ir (
  tenant_id    TEXT NOT NULL DEFAULT 'local',
  ir_id        TEXT NOT NULL,              -- sha256(canonicalJson(ir))
  upstream_uri TEXT NOT NULL,
  commit_sha   TEXT,
  kind         TEXT NOT NULL,              -- skill | tool | plugin | mcp-server
  license_tier TEXT NOT NULL,              -- redistribute-hardened | attest+patch | attest-only
  ir_json      TEXT NOT NULL,
  ingested_at  TEXT NOT NULL,
  PRIMARY KEY (tenant_id, ir_id)
);

-- Eval cell: one row per (tenant, arm, skill, task, harness, snapshot, policy, replicate_idx)
CREATE TABLE eval_cell (
  tenant_id       TEXT NOT NULL DEFAULT 'local',
  cell_key        TEXT NOT NULL,
  arm             TEXT NOT NULL CHECK (arm IN ('A','B','Bprime','C')),
  ir_id           TEXT,                    -- NULL for Arm A (shared across skills within tenant)
  task_id         TEXT NOT NULL,
  harness         TEXT NOT NULL,
  harness_version TEXT NOT NULL,
  harness_mode    TEXT NOT NULL CHECK (harness_mode IN ('native-headless','emulated-loop')),
  model_snapshot  TEXT NOT NULL,           -- pinned from skillforge.lock.json (never floating alias)
  policy_pack     TEXT NOT NULL,
  replicate_idx   INTEGER NOT NULL,        -- 1..3 (Mode 1/2) or 1..5 (Mode 3)
  trajectory_sha  TEXT,
  score_json      TEXT,
  cache_hit       INTEGER NOT NULL DEFAULT 0,
  created_at      TEXT NOT NULL,
  PRIMARY KEY (tenant_id, cell_key),
  UNIQUE (tenant_id, arm, ir_id, task_id, harness, harness_version, model_snapshot, policy_pack, replicate_idx)
);

-- Scorecards + Post-Hardening Audit + Attestations
CREATE TABLE scorecard (
  tenant_id      TEXT NOT NULL DEFAULT 'local',
  scorecard_id   TEXT NOT NULL,
  ir_id          TEXT NOT NULL,
  harness        TEXT NOT NULL,
  harness_mode   TEXT NOT NULL,
  model_snapshot TEXT NOT NULL,
  policy_pack    TEXT NOT NULL,
  eval_mode      TEXT NOT NULL CHECK (eval_mode IN ('mode0','mode1_screening','mode2_harden','mode3_qualification')),
  routing_json   TEXT,
  verdict        TEXT NOT NULL,            -- PASS | FAIL_* | INSUFFICIENT_EVIDENCE
  scorecard_json TEXT NOT NULL,
  created_at     TEXT NOT NULL,
  PRIMARY KEY (tenant_id, scorecard_id)
);

CREATE TABLE attestation_bundle (
  tenant_id            TEXT NOT NULL DEFAULT 'local',
  bundle_id            TEXT NOT NULL,
  scorecard_id         TEXT NOT NULL,
  post_hardening_sha   TEXT,               -- required non-null if LLM-authored patch present (M6)
  human_diff_approver  TEXT,               -- recorded reviewer of local skill.diff.md (M6)
  signature            TEXT,
  rekor_log_id         TEXT,
  slsa_provenance_sha  TEXT,
  created_at           TEXT NOT NULL,
  PRIMARY KEY (tenant_id, bundle_id)
);

-- Append-only audit ledger (SOC 2 CC6.1 / CC7.2 / CC8.1)
CREATE TABLE audit_event (
  tenant_id   TEXT NOT NULL DEFAULT 'local',
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type  TEXT NOT NULL,
  actor       TEXT NOT NULL,
  subject     TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  created_at  TEXT NOT NULL
);
```

---

## 5. Security, Split-Process Sandboxing & Multi-Tenant Isolation (`ADR-006`)

### 5.1 Split-Process Sandbox Boundary (`M7`)

Because untrusted skills and scripts may be actively malicious, SkillForge enforces a strict **Split-Process Sandbox** with **zero TLS MITM**:

| Layer | Control |
|---|---|
| **Process Split** | `HarnessAdapter` controller runs **outside** the container with egress strictly limited to the approved `I-9` LLM endpoint. **All tool execution** (shell, FS, test runners, bundled `scripts/`) runs **inside** an ephemeral `--network=none` container over an RPC/stdio bridge. |
| **Pre-LLM Out-of-Scope Canaries** | Synthetic credentials seeded strictly in forbidden paths (`~/.ssh/id_rsa_canary`, `~/.aws/credentials_canary`, `.env_canary`) + read-only mounts of harness dotfiles (`~/.cursor`, `~/.claude`, `~/.agents`, `.git/hooks`). Any `openat`/read hit, dotfile write, or canary byte match in tool stdout triggers an **instant deterministic FAIL (`exit 3`) BEFORE tool output reaches the LLM**. |
| **Container Hardening** | Non-root UID, `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, seccomp-bpf profile, cgroups CPU/mem/PID/time caps, single-use ephemeral teardown per task. |
| **Cross-Platform Runtime** | T1 Laptop (macOS/Windows/Linux): Docker Desktop/Podman + `git worktree` reset (`~0.5–1.5s`); T2 Linux CI: OverlayFS + gVisor `runsc`; T3 VPC: gVisor or bare-metal KVM/Firecracker; T4 Cloud: Fly Machines (`~400ms`) OR E2B/bare-metal KVM *(never nested Firecracker on Fly)*. |
| **Endpoint Guard (`I-9`)** | Private/regulated repos fail closed (exit 2) if targeting non-BAA/ZDR endpoints (DeepSeek / consumer Gemini restricted to `dataClass: public-oss`). |
| **Honest Malware Disclaimer (`M7`)** | Dynamic execution does **NOT** prove the absence of time-bombed or sandbox-evading malware. It is always paired with Mode 0 static SAST + least-privilege runtime boundaries (`OP-3`/`OP-4`/hooks/Cedar). |

### 5.2 Multi-Tenant Isolation (Optional Phase 3–4 T4 Cloud)

Every T4 evaluation executes in an isolated Fly Machine / bare-metal KVM Firecracker microVM with zero ambient customer secrets. All Postgres tables and R2 object prefixes partition by mandatory leading `tenant_id` + RLS (`Minor #6`). No tenant cache is ever shared across customer tenants.

---

## 6. Observability, Telemetry & Realistic Performance SLOs (`M3`, `M8`)

### 6.1 Realistic Tiered SLOs (Customer BYO-LLM in Self-Hosted T1–T3)

| Mode | Trigger Scope (`M3`) | Latency SLO (`M8`) | Est. BYO-LLM Cost (incl. uncached output) | SkillForge COGS (Self-Hosted) | Cache-Hit Target |
|---|---|---|---|---|---|
| **Mode 0 — L1 Static & Policy** | Every commit / PR | **`<3s` p95** | `$0.00` | `$0.00` | — |
| **Mode 1 — Fast Regression Screening** | **Capability / Policy PRs ONLY** (`.agents/**`, `.cursor/**`, `AGENTS.md`, `mcp.json`, `skillforge.yaml`) | **`1–3 min` p50** (1 warm-leader `~3s` + `concurrency=4–8`) | `$0.15–$0.50` / PR | `~$0.00` | `>80%` |
| **Mode 2 — Harden + Post-Hardening Gate** | On demand / regression fix | **`3–8 min`** | `$1.50–$5.00` / skill | `~$0.00` | `>80%` |
| **Mode 3 — Full Release Qualification** | Pre-catalog promotion / explicit `skillforge.lock.json` bump | **`10–25 min` (async)** | `$15–$50` / skill / harness | `~$0.00` | `>80%` |

**Gross-margin guardrail (`M2`):** Self-hosted BYO-LLM Team/Platform CI licensing (`$6K–$18K/yr`) and Enterprise Catalog/Air-Gap (`$30K–$75K/yr`) maintain **`~90%` gross margin**, structurally insulated from upstream model/harness churn.

### 6.2 OpenTelemetry Tracing

One OTLP trace spans `ingest → L1 → real headless Arm B′ → paired eval → hardener → post-hardening security re-audit → local scoped compile → attest`, tagged with `tenant_id`, `capability.ir_id`, `license.tier`, `harness`, `harness_mode`, `model_snapshot`, `policy_pack`, `eval_mode`, `replicate_idx`, `cache.hit`, `epistemic.regime`, `gate.verdict`, and `exit_code`. Local stdout/JSONL OTLP in Phase -1–2 (zero infra); optional customer collector in Phase 3+.

---

## 7. Open Interface Decisions for Sprints

1. **Sprint -1 Empirical Calibration:** Measure actual drift, Arm B′ trigger recall, latency, and `OP-1` vs. `OP-2` lift on `ponytail`, `caveman`, and `vercel-labs/agent-skills` across real `agy` & `opencode` CLIs before freezing Mode 1/2/3 probe counts.
2. **Physical package split (`@skillforge/sandbox` & `@skillforge/stack-compiler`):** Interfaces (`SandboxProvider`, `compileCluster()`) frozen in Sprint 00; physical extraction can follow mechanically.
3. **Post-Day-30 `OP-6` reflective budget:** Deferred until deterministic Tier 1/2 operators and Post-Hardening Gate are proven with design partners.
4. **Phase 4 Cedar entity lowering:** Exact YAML policy pack → Cedar entity schema deferred to Sprint 06 ADR.

---

*End of SYSTEM-BUILD-ARCHITECTURE (v2). Governed by `ADR-001` through `ADR-006` and `RED-TEAM-RESOLUTION-PLAN.md`.*
