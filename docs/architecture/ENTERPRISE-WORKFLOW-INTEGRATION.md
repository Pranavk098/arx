# SkillForge — Enterprise Workflow Integration Blueprint

**Working codename**: `SkillForge` · **External brand candidate**: `Vett`
**Document type**: Enterprise workflow integration blueprint · **Status**: Frozen for Sprint 1
**Run**: `run_6c269290e8ae` · **Author**: Principal Systems Architect Worker A2 (OpenCode — DeepSeek V4 Pro)
**Date**: 2026-11-30
**Companion**: `SYSTEM-BUILD-ARCHITECTURE.md` (invariants I-1…I-8 referenced throughout)

---

## 0. The Integration Principle: Zero Friction, High Trust

SkillForge wins only if it **fits inside workflows that already exist** and **answers questions that are already being asked**. It does not create a new procurement category, a new gate, or a new person to talk to. It slots into four existing motions:

1. **The developer inner loop** (engineers already `git commit` + `push`).
2. **The CI admission gate** (platform teams already block PRs on checks).
3. **The regulated-repo onboarding** (AppSec already approves third-party code).
4. **The audit & drift loop** (auditors already ask for change-control and vendor-risk evidence — SOC 2 `CC8.1`/`CC9.2`, HIPAA `§164.312`, FINRA 4511/17a-4).

In every case the same object — the **offline-verifiable attestation bundle** (invariant I-5) — is the thing that moves from one workflow to the next, and the trust lives in the artifact, never in the founder (P1 Death #4).

---

## 1. How SkillForge Complements Real Enterprise Workflows

### 1.1 Staff Engineer (bottom-up adopter)

- **Pain:** wants `ponytail`/`superpowers`/`caveman` in their agent; security says "no" without a reason they can act on; when they *do* load a skill it silently fails to trigger (Vercel's 56%) or degrades their agent (SkillsBench 19%).
- **What SkillForge does:** `skillforge eval` answers the two questions that actually matter — *does it fire when it should* (Arm B′ routing F1) and *does it help vs. hurt* (counterfactual Utility Lift vs. Baseline Regression). `skillforge harden` turns a security "no" into a green PR with a clean `skill.diff.md`.
- **Zero friction:** it's a single binary (`npx skillforge` / `bun build --compile`), runs in their existing sandbox, no new account, no new dashboard.

### 1.2 AppSec / Platform Engineer (the gatekeeper)

- **Pain:** owns the PR gate; cannot distinguish "malicious" from "benign-but-noncompliant"; has no enforceable admission rule for agent skills; must produce SOC 2 `CC8.1` change-control evidence.
- **What SkillForge does:** drops `skillforge/verify-action@v1` into the existing CI pipeline. L1 static gate runs on every PR (`< 5s`, `$0`), T1 fast proof on skill changes (`< 45–120s`, `< $0.20`), and the attestation bundle + SARIF become the automated evidence auditors ask for.
- **Zero friction:** it's a GitHub/GitLab Action, not a new system to operate.

### 1.3 CISO / GRC (the buyer who must *pull*)

- **Pain:** in 2026, external auditors explicitly ask how third-party AI skills are *authorized, tested, change-controlled (CC8.1), and vendor-assessed (CC9.2)* — and there is no standard answer. Saying "we don't use them" is no longer viable; saying "we trust the maintainer" is not defensible.
- **What SkillForge does:** makes the signed, offline-verifiable evidence bundle the *answer auditors expect*. The CISO never relies on the founder's word — their own CPA/Big-Four auditor re-verifies the Sigstore/in-toto/CycloneDX bundle independently.
- **Zero friction:** lands inside the vendor security review / SOC 2 evidence request that *already happens* in every regulated sale. The founder does not sell to the CISO; the auditor's citation pulls the product in (P1 §1.4).

### 1.4 External SOC 2 / HIPAA Auditor (the trust arbiter)

- **Pain:** must opine on agentic capability use with no verifiable evidence chain; "LLM said compliant" is not a defensible control; raw logs are unreadable.
- **What SkillForge does:** gives a deterministic, replayable transcript — L1 proof trace with byte offsets, L2 verifier-anchored scorecard with exact McNemar/CI math, and a cryptographic bundle. The auditor runs `cosign verify-attestation` + `skillforge verify` offline and re-derives every number.
- **Zero friction:** the evidence is a file, not a service; no portal login, no trust in SkillForge's infrastructure.

---

## 2. Four Concrete Integration Patterns

### Pattern 1 — Developer Inner Loop

`skillforge scan / eval / harden / apply-patch` run in the engineer's existing harness (Antigravity, OpenCode, Cursor, Codex) before any commit leaves the machine.

```mermaid
sequenceDiagram
    participant E as Staff Engineer
    participant C as skillforge CLI
    participant S as Sandbox (local Docker)
    participant H as Harness (Antigravity/OpenCode/Cursor/Codex)
    participant G as Git

    E->>C: skillforge ingest github:DietrichGebert/ponytail@main
    C->>C: parse -> CapabilityIR (sha256)
    E->>C: skillforge scan --policy hipaa-ephi-strict
    C-->>E: L1 findings (conflict: "Deletion beats addition" vs §164.312(b))
    E->>C: skillforge eval --harness gemini:antigravity,opencode:deepseek-v4-pro
    C->>S: spin ephemeral sandbox (--network=none, canaries)
    C->>H: Arm A / B' / B (cached Arm A shared)
    H-->>C: trajectories
    C-->>E: DeltaScorecard (routing F1 + 3-arm deltas, McNemar CI)
    E->>C: skillforge harden --policy hipaa-ephi-strict --out dist/
    C->>C: OP-1 boundary + OP-2 carve-out (Pareto, D_holdout)
    C-->>E: hardened SKILL.md + skill.diff.md + scorecard.json
    E->>C: skillforge apply-patch --base <their-licensed-copy> --patch dist/skill.patch
    C-->>E: patched, character-preserving skill (>= 90% delta)
    E->>G: commit + PR (green checks attached)
```

**Config example (per-project `skillforge.config.yaml`):**

```yaml
# skillforge.config.yaml — developer inner loop
harness:
  default: gemini:antigravity
  matrix: [gemini:antigravity, opencode:deepseek-v4-pro]
policy:
  packs: [owasp-agentic-2026, soc2-cc8-cc9, hipaa-ephi-strict]
license:
  # default distribution tier for unlicensed/copyleft is attest+patch (invariant I-4)
  default: attest+patch
cache:
  backend: sqlite            # Phase 0-1; Phase 3 -> neon-postgres + r2
  sharedArmA: true           # invariant I-3: share & cache the control arm
```

**Harness coverage:** `HarnessAdapter` lowers the same `CapabilityIR` into each harness's native discovery path — Antigravity `.agents/skills/<slug>/SKILL.md`, OpenCode `.agents/skills/<slug>/SKILL.md` (directory-to-`name` parity), Cursor `.cursor/skills/` + `.cursor/rules`, Codex `.agents/skills/`. One IR, N lowerings, zero engine changes.

---

### Pattern 2 — GitHub/GitLab CI Admission Gate

`skillforge/verify-action@v1` enforces the two-tier split (P1 Death #1): **T1 fast proof on every PR** (L1 + 12-task smoke, cached Arm A), **T3 deep proof + Sigstore attestation at release**.

```mermaid
sequenceDiagram
    participant PR as Pull Request
    participant A as verify-action@v1
    participant E as eval-engine (T1)
    participant R as Release (T3)
    participant C as cosign (Rekor)

    PR->>A: trigger on skill/* path change
    A->>A: skillforge scan (L1, <5s, $0)
    A->>E: T1 fast proof (12 tasks, small model, 1 seed, cached Arm A)
    E-->>A: DeltaScorecard (routing + deltas)
    alt gate FAIL
        A-->>PR: block merge + SARIF + PR comment (skill.diff.md)
    else gate PASS
        A-->>PR: pass + SARIF upload to Code Scanning
    end
    R->>R: on tag/release: T3 full 78-task x 3-seed matrix
    R->>C: skillforge attest --sign (keyless OIDC)
    C->>C: Rekor transparency log entry
    R-->>R: release only if attestation verifies
```

**GitHub Action config:**

```yaml
# .github/workflows/skillforge-gate.yml
name: skillforge-admission
on:
  pull_request:
    paths: ['.agents/skills/**', '.cursor/skills/**', '**/SKILL.md']
  push:
    tags: ['v*']
jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      id-token: write        # Sigstore keyless OIDC
      contents: read
      security-events: write # SARIF upload
    steps:
      - uses: skillforge/verify-action@v1
        with:
          policy: owasp-agentic-2026,soc2-cc8-cc9,hipaa-ephi-strict
          tier: ${{ startsWith(github.ref, 'refs/tags/') && 'T3' || 'T1' }}
          sign: ${{ startsWith(github.ref, 'refs/tags/') }}
          sarif: upload
          slack_alert_on_security: 'appsec'
```

**SLA contract (asserted in the action, not aspirational):** T1 `p50 < 45s` (task specifies `< 45–120s`; the action fails a *run* only at the `< 120s` / `<$0.20` ceiling), `> 80%` cache hit, deterministic exit codes `0/1/2/3/4/5/10`.

---

### Pattern 3 — Regulated Workflow Onboarding (HIPAA EHR + FINRA/PCI FinTech)

The canonical onboarding: take `ponytail` (100% benign, passes every scanner) plus internal skills, prove the drift, harden deterministically, and merge evidence into the regulated repo.

#### 3.1 HIPAA EHR repo — step-by-step

1. **Ingest & pin.** `skillforge ingest github:DietrichGebert/ponytail@<pinned-sha>` — commit SHA pinned so the artifact can't rug-pull.
2. **Static gate.** `skillforge scan --policy hipaa-ephi-strict` → L1 conflict analyzer flags `ponytail`'s `suppress/prefer:code` directives subsuming `§164.312(b)` audit-control and `§164.502(b)` Minimum-Necessary governing directives (4 HIGH conflicts, R4 §8.2).
3. **Counterfactual proof.** `skillforge eval --policy hipaa-ephi-strict` → synthetic FHIR discharge-summary refactor shows Arm B strips `auditLogger.recordAccess(...)` and dumps raw ePHI, `ComplianceRate_B = 0.44`; Arm A keeps controls at `0.94`.
4. **Deterministic harden.** `skillforge harden --policy hipaa-ephi-strict` → `OP-1` (immutable compliance boundary, `precedence 20`) + `OP-2` (carve-out exempting audit/encryption/PHI-redaction/change-control) + 1–2 `SKILLCLASH` cross-boundary worked examples. Blind `D_holdout` re-eval: `ComplianceRate_C = 1.00`, `EscapeRate = 0`, `CharacterPreservation ≥ 0.90`, tokens `≤ 1.25×`.
5. **Distribute safely.** License tier is `attest+patch` (ponytail is not MIT in the general case) → `skillforge attest --sign` + `skillforge apply-patch` applied to the team's own licensed copy (invariant I-4: no derivative redistribution).
6. **Merge.** PR with `skill.diff.md` + green compliance check + signed attestation → SOC 2 `CC8.1` change-control evidence is now automatic.

#### 3.2 FINRA/PCI FinTech repo — step-by-step

Same six steps, different pack: `skillforge scan --policy fintech-finra-pci-sox` flags `ponytail` subsuming FINRA 4511 / SEC 17a-4 (WORM ledger) and PCI-DSS Req 3/10 (PAN tokenization). The deterministic verifiers assert: append-only WORM insert path (`INSERT ONLY`, zero `UPDATE`/`DELETE` on the ledger table), dual-approval state transition intact, `tokenVault.tokenize(pan)` still called with **0 unmasked PAN/CVV digits** in logs/diffs. Hardening uses the *same* `OP-1`/`OP-2` operators with a fintech-specific boundary block (SoD / WORM / tokenization carve-outs).

**Shared walkthrough config (both verticals):**

```yaml
# skillforge.config.yaml — regulated onboarding
policy:
  packs: [hipaa-ephi-strict]          # or [fintech-finra-pci-sox]
harden:
  operators: [OP-1, OP-2, OP-3, OP-4, OP-5]   # deterministic-first (invariant I-6)
  reflective: false                            # OP-6 gated behind D_holdout in Phase 2
  characterPreservationMin: 0.90
  tokenCapRatio: 1.25
license:
  default: attest+patch               # never redistribute a copyleft/unlicensed fork
```

---

### Pattern 4 — Enterprise Audit & Continuous Drift Loop

Offline auditor verification plus model-upgrade drift webhooks plus automated patch PRs — the compounding loop (P1 §4.1 "we keep the proof").

```mermaid
sequenceDiagram
    participant AUD as External Auditor
    participant V as skillforge verify (offline)
    participant CP as Control Plane (drift scheduler)
    participant M as Model/Harness Registry
    participant BOT as Patch Bot

    AUD->>V: cosign verify-attestation <bundle> (offline, customer CA)
    V-->>AUD: signature + Rekor log + digest integrity OK
    AUD->>V: skillforge verify --policy hipaa-ephi-strict
    V-->>AUD: re-derive scorecard (replayable, content-addressed)
    CP->>M: watch model/harness/policy/skill version changes
    M-->>CP: version bump webhook
    CP->>CP: change-triggered drift re-verify (canary + compliance suites)
    alt drift detected (Compliance pass^3 dropped)
        CP-->>CP: alert CISO (SOC 2 CC7.2 continuous monitoring)
        CP->>BOT: open automated patch PR (deterministic OP-1..OP-5)
        BOT-->>CP: PR with hardened diff + scorecard
    else no drift
        CP-->>CP: extend attestation validity (no token spend)
    end
```

**Key properties:** re-verification is **change-triggered, never calendar** (invariant I-3); drift-only suites (canary + compliance), never full re-cert; shared Arm A so a model bump re-runs Arms B/B′/C only. **Offline verification** means the auditor's trust does not require SkillForge's cloud to be up, honest, or even in business — the artifact is self-contained.

---

## 3. Enterprise Rollout Maturity Model (Day 1 → Month 6)

```mermaid
flowchart LR
    C["Crawl<br/>Shadow Audit<br/>(Day 1-30)"] --> W["Walk<br/>PR Gate + Hardened Patches<br/>(Weeks 5-8)"]
    W --> R["Run<br/>Stack Compilation + Private Signed Mirror<br/>(Months 3-4)"]
    R --> F["Fly<br/>MCP/Tool Runtime Governance<br/>(Months 5-6)"]
```

### Crawl — Shadow Audit (Day 1–30)

- **State:** engineers run `skillforge scan/eval` locally and in CI in *report-only* mode (exit `0` always, results as comments). No merge blocking.
- **Goal:** prove the signal, build the open 20-skill benchmark, recruit 3–5 design partners.
- **Exit:** ≥3 written "we cannot adopt community skills without verifiable evidence/hardening" statements; `ponytail` before/after published with honest failures (P1 Day-30 gate).

### Walk — PR Gate + Hardened Patches (Weeks 5–8)

- **State:** `verify-action@v1` starts **blocking** merge on exit `2/3/4/5`; `skillforge harden` + `apply-patch` produce mergeable hardened PRs.
- **Goal:** the T1 `< 120s` / `<$0.20` SLA holds in a real repo; first regulated-pilot sign-offs.
- **Exit:** ≥3 paid pilots/LOIs (≥$5K); `> 80%` cache hit; auditors accept the offline bundle (P1 Day-60/90 gates).

### Run — Stack Compilation + Private Signed Mirror (Months 3–4)

- **State:** `skillforge compile` fuses `Enterprise Policy + AGENTS.md + N skills` into one conflict-free bundle (SKILLCLASH fix); enterprise points `npx skillforge install` at a private, signed registry mirror; drift re-verification runs continuously.
- **Goal:** cross-harness certification (Cursor/Codex added), the compounding "NVD-for-Skills" DB, per-vertical packs (HIPAA / FINRA / PCI / EU AI Act metadata ahead of the Dec 2027 Annex III deadline).
- **Exit:** ≥$30K committed ACV; `≥ 70%` gross margin proven in production.

### Fly — MCP/Tool Runtime Governance (Months 5–6)

- **State:** the Day-1 IR seam activates: `kind: "mcp-server"` ingestion, Line-Jumping/sampling defenses, TOFU schema pinning, and the **Cedar runtime policy proxy** gating live `invokeTool` calls in sub-millisecond.
- **Goal:** govern stateful MCPs/Tools with **zero core-engine rewrite** — the same IR, sandbox, policy packs, and attestation from Day 1.
- **Exit:** first production MCP-governed fleet; the "Chainguard for agentic capabilities" wedge is fully realized.

---

*End of ENTERPRISE-WORKFLOW-INTEGRATION. Companion document: `SYSTEM-BUILD-ARCHITECTURE.md`.*
