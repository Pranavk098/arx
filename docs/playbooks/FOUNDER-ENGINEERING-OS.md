# Founder Engineering OS: Solo-Founder + Parallel Orca Swarm Operating Playbook

**Document ID:** `PB-001`  
**Owner:** Founder / Engineering Lead  
**Applies To:** SkillForge (`@skillforge/*`, external brand candidate: **Vett**)  
**Orchestration Stack:** Orca Multi-Agent Worktrees (`antigravity` Google Gemini + `opencode-go/deepseek-v4-pro` + `muse` — **STRICT ZERO CLAUDE**)  
**Status:** Active Operating Standard (Phase 0 → Phase 4)  
**Grounded In:** `docs/research/00-EXECUTIVE-SUMMARY.md`, `P1-premortem-and-100x-stress-test.md` (§§2, 4, 5), `P2-zero-to-one-build-plan.md` (§§2, 5), `docs/architecture/adr/001–005`

---

## 1. Operating Philosophy & Non-Negotiable Company Invariants

A solo founder backed by parallel AI coding agents can ship with the velocity of a 6-to-8-person senior engineering team—**or** create 6× the architectural drift, merge conflicts, and scope explosion in half the time. The difference is operating discipline.

### 1.1 The Solo-Founder / Agent-Swarm Division of Labor

| Responsibility | Owned Exclusively By | Why This Boundary Never Blurs |
| :--- | :--- | :--- |
| **Product thesis, prioritization, Go/Pivot gates, customer/CISO/auditor calls** | **Founder** | Agents optimize locally; only the founder owns falsifiable market truth and kill criteria. |
| **Mini-RFCs, ADRs, Zod contract freezes, disjoint worker specs** | **Founder** *(agents may draft; founder signs off & tags)* | Contracts are the coordination API between parallel agents. Ambiguous contracts create integration wreckage. |
| **Parallel package implementation, unit/contract/integration tests, fixtures, benchmarks** | **Orca Agent Swarm** | Bounded, verifiable coding workstreams execute 3–4× faster in isolated worktrees with zero context switching. |
| **PR merge authority, security/IP sign-off, release tagging, production advisories** | **Founder** | Non-delegable accountability for security, license compliance, and CI latency/COGS SLAs. |

### 1.2 Hard Engineering & Business Locks (Pre-Mortem Vaccines)

Every sprint, RFC, and Orca worker spec is bound by seven **Pre-Mortem Locks** codified from `P1` and `ADRs 001–005`. No PR may violate any lock without an explicit superseding ADR:

1. **Format-Agnostic `CapabilityIR` as Sole Source of Truth (`ADR-001`):** Every downstream package (`static-gate`, `eval-engine`, `hardener`, `stack-compiler`, `attest`) consumes `CapabilityIR` (`skill | tool | plugin | mcp-server`), never raw `SKILL.md` markdown.
2. **Causal Proof with Real Triggering & Shared Control (`ADR-002`):** Every `DeltaScorecard` includes **Arm B′ (Dynamic Natural Triggering: Recall/Precision/F1)** alongside forced post-activation arms; skills with Trigger Recall `< 0.70` are labeled *explicit-invocation only*. **Arm A (Control)** is keyed on the *absence* of a skill and shared across all skills on identical `(harness, model, policy, task-suite)`.
3. **Hard Latency & Unit-Economics SLA (`P1 Death #1 / §3`):** L1 static gate `< 5s` (`$0.00`); T1 CI PR gate `< 120s` median latency, `< $0.20/PR` COGS, `> 80%` warm cache hit rate; full release cert `< $50/skill/harness`; change-triggered drift re-verify `< $10/skill/model/mo`.
4. **Deterministic-First Hardening (`ADR-003`):** Deterministic IR operators (`OP-1..OP-5`, `~$0–2/skill`) + `SKILLCLASH` cross-boundary worked examples ship first. Reflective content rewriting (`OP-6`/GEPA) is strictly gated behind blind `D_holdout`, `≥ 90%` Character Preservation, and `≤ 1.25×` token cap, with clean fallback to *"Verified + Manual Patch Required."*
5. **License-Safe Distribution (`ADR-004`, `P1 Death #7`):** Default distribution is **Attestation + Signed Client-Side Patch/Overlay** (`skillforge apply-patch`). Full hardened copy redistribution is technically blocked unless upstream SPDX is permissive (`MIT`, `Apache-2.0`, `BSD`, `ISC`) or has a logged maintainer grant.
6. **Verifiable Evidence Framing (`ADR-004`, `P1 Death #4`):** Never write "HIPAA-certified," "SOC 2 certified," or "guaranteed safe." Emit offline-verifiable `CycloneDX v1.6+ AIBOM + SLSA v1.0 + in-toto v1 + Sigstore` evidence bundles verifiable by the customer's own auditor.
7. **Strict Zero-Claude Build/Eval Policy (`ADR-005`):** Phase 0–2 internal coding agents, harness adapters, judges, and hardeners use exclusively **Google Gemini (`antigravity`)** and **OpenCode (`opencode-go/deepseek-v4-pro`, `muse`)** — enforced by a hard CI lint check.

---

## 2. Weekly & 2-Week Sprint Cadence

SkillForge runs on **2-week sprints** structured around a strict **Contract-Freeze → Parallel-Wave → Integration-Gate** heartbeat. Every week follows the exact same 5-day rhythm so the founder never stalls waiting on agents and agents never stall waiting on specs.

```mermaid
flowchart LR
    MON["Monday<br/>Spec, RFC & Contract Freeze<br/>Tag v0.X-contracts<br/>Dispatch Orca Wave"]
    TUE["Tuesday - Thursday<br/>Parallel Orca Coding Waves<br/>2-4 Disjoint Worktrees<br/>Founder Reviews + Customer Calls"]
    FRI["Friday<br/>Integration & Dogfooding<br/>Benchmark Regression Check<br/>Go/Pivot Gate Audit"]

    MON --> TUE --> FRI
    FRI -- "Next Week / Sprint N+1" --> MON
```

### 2.1 The 2-Week Sprint Architecture

| Sprint Phase | Days | Core Objective | Concrete Exit Artifact |
| :--- | :--- | :--- | :--- |
| **Sprint Kickoff & Contract Freeze** | Week 1, Mon–Tue AM | Lock sprint scope (including mandatory 15–20% tech-debt slot), approve Mini-RFCs/ADRs, merge `packages/ir` schema updates, cut `v0.X-contracts` tag. | Tagged `v0.X-contracts` commit + 2–4 disjoint Orca worker specs ready. |
| **Parallel Build Wave A** | Week 1, Tue PM–Fri | Fan out 2–4 independent Orca workers across disjoint directories (mock-first against frozen contracts). Merge green leaf packages as they finish. | All leaf package unit & contract tests green on `main`. |
| **Integration & Build Wave B** | Week 2, Mon–Wed | Rebase dependent packages (`eval-engine`, `hardener`, `cli`) onto merged Wave A; run live Docker + LLM (`LIVE_LLM=1`) integration tests. | End-to-end flow green across `Gemini` and `OpenCode` adapters. |
| **Release Gate, Dogfooding & Governance** | Week 2, Thu–Fri | Execute Definition of Done (DoD) checklist, run `ponytail` & red-team regression suite, verify latency/COGS telemetry, cut SemVer tag, run Go/Pivot gate audit. | Signed release tag (`v0.X.0`), updated Changelog, Sprint Review Score. |

### 2.2 Daily Operating Schedule (Monday–Friday Founder Rhythm)

| Day | Morning Block (Deep Founder Work, 3–4h) | Afternoon Block (Swarm Ops & External Loops, 3–4h) | Hard Daily Exit Check |
| :--- | :--- | :--- | :--- |
| **Monday** *(Spec & Freeze)* | 1. Triage inbox/issues & select sprint tickets (reserve 15–20% for tech debt).<br>2. Finalize Mini-RFCs & any required ADR.<br>3. Merge contract changes in `packages/ir` and cut `v0.X-contracts`. | 1. Write crisp, disjoint Orca worker specs from the template (§3.3).<br>2. Spin up Wave worktrees & dispatch 2–4 parallel workers.<br>3. Answer initial worker clarifying questions (`orca orchestration reply`). | Zero ambiguous specs; every active worker has an isolated worktree and non-overlapping directory list. |
| **Tuesday** *(Wave Execution)* | 1. Review overnight `worker_done` outputs using the 12-Point PR Checklist (§4.5).<br>2. Unblock any `escalation` messages immediately.<br>3. Write next-wave fixtures or customer pilot prep. | 1. Run 1–2 customer / CISO / AppSec / auditor discovery calls (never let calls stall agent dispatch).<br>2. Merge green Wave PRs; dispatch follow-on workers. | Zero workers blocked >2 hours; main branch stays 100% green. |
| **Wednesday** *(Wave Execution + Mid-Sprint Sync)* | 1. Mid-sprint scope check: verify zero creep into the v1 Cut-List (§5.2).<br>2. Review PRs from Wave A/B; verify mock-to-live interface parity.<br>3. Inspect cache hit rates and unit-test runtime. | 1. Run 1–2 design-partner / benchmark-outreach sessions.<br>2. Update `benchmarks/manifest.json` or policy fixtures if needed.<br>3. Re-dispatch any worker requiring revision (message existing worker rather than spawning duplicates). | All Wave A packages merged or on track for Thursday integration. |
| **Thursday** *(Integration & Hardening)* | 1. Rebase integration worktrees (`eval-engine`, `hardener`, `cli`) onto latest `main`.<br>2. Execute `LIVE_LLM=1` sandbox integration tests against `DietrichGebert/ponytail` (pinned SHA) + synthetic red-team fixtures. | 1. Run 15–20% tech-debt / refactor worker task (flaky tests, schema cleanup, Docker image patch).<br>2. Audit CLI output & docs against "Verifiable Evidence" wording linter. | End-to-end integration green on both Gemini & OpenCode; zero SEV0/SEV1 open. |
| **Friday** *(Dogfood, Regress & Gate)* | 1. Self-dogfood: run `skillforge scan` on internal repo skills & workflows.<br>2. Run weekly benchmark regression check + PR latency/COGS telemetry audit (`<120s`, `<$0.20/PR`, `>80%` cache hit).<br>3. Kill finished Orca worker terminals & prune merged worktrees. | 1. Complete **Weekly Founder Gate Review** (§5.1) against Day 14/30/60/90 metrics & Death Modes #1–#7.<br>2. Cut sprint tag (on Week 2) & publish 5-bullet weekly progress/changelog update.<br>3. Queue Monday's Mini-RFCs. | Weekly Gate Scorecard logged; repo clean; zero orphaned worktrees. |

---

## 3. Proposal-First Development Flow

No Orca coding agent writes production code from a vague chat prompt. Every non-trivial change moves through a lightweight, high-velocity **Proposal-First Pipeline**:

```mermaid
flowchart LR
    S1["1. Idea / Signal<br/>(Customer, Auditor,<br/>Benchmark, Bug)"]
    S2["2. Mini-RFC<br/>(docs/rfcs/)"]
    S3{"Architectural<br/>Change?"}
    S4["3. ADR<br/>(docs/architecture/adr/)"]
    S5["4. Contract Freeze<br/>(packages/ir Zod +<br/>git tag v0.X-contracts)"]
    S6["5. Disjoint Orca<br/>Worker Specs"]
    S7["6. Automated<br/>Verification<br/>(CI + Sandbox + Guards)"]
    S8["7. Founder Review<br/>& Merge to main"]

    S1 --> S2 --> S3
    S3 -- "Yes" --> S4 --> S5
    S3 -- "No" --> S5
    S5 --> S6 --> S7 --> S8
```

### 3.1 Artifact Escalation Matrix (Avoiding Paperwork Bloat)

| Change Class | Examples | Mini-RFC Required? | ADR Required? | Contract Freeze Tag Required? |
| :--- | :--- | :---: | :---: | :---: |
| **Tier 0 — Trivial / Hotfix** | Typo, doc fix, isolated `<50 LOC` bugfix inside one package with zero schema/API impact. | No | No | No |
| **Tier 1 — Feature / Subsystem Change** | New static scanner rule, new CLI flag, new compliance fixture, adapter bugfix, cache optimization. | **Yes** (1-page Mini-RFC using `000-RFC-TEMPLATE.md`) | No | Only if `packages/ir` types change |
| **Tier 2 — Architectural / Governance Change** | Editing `CapabilityIR`, changing epistemic/statistical scoring, altering hardening operators, changing SPDX/attestation format, adding a new harness family, changing CI latency/COGS SLAs, or touching any v1 Cut-List item. | **Yes** (Full RFC) | **Mandatory** (`000-ADR-TEMPLATE.md`) | **Mandatory** (`v0.X-contracts`) |

### 3.2 Contract Freeze Discipline (`packages/ir` First)

Parallel multi-agent coding breaks if two agents guess different field names. Therefore:
1. All cross-package TypeScript/Zod contracts live exclusively in `packages/ir/src/schemas/` (`CapabilityIR`, `PolicyPack`, `EvalTask`, `DeltaScorecard`, `HardeningPatch`, `AttestationBundle`).
2. Before fanning out parallel workers, the founder merges contract changes **alone** to `main`, runs `pnpm --filter @skillforge/ir test` (verifying JSON Schema export and canonical SHA-256 stability), and tags `git tag v0.X-contracts`.
3. Every parallel worker branches from `v0.X-contracts`. If a worker discovers a missing field mid-sprint, it MUST **escalate** (`orca orchestration ask`) rather than editing `packages/ir` inside its own branch. The founder decides whether to issue a hot contract patch (`v0.X.1-contracts`) and instruct workers to rebase.

### 3.3 Copy-Pasteable Disjoint Orca Worker Spec Template

Save every worker spec in `docs/specs/sprint-<N>-<workstream>.md` (or pass inline to `orca orchestration worker-start`):

```markdown
# Worker Spec: [Workstream ID, e.g., W2-static-gate]
- **Sprint / Base Ref:** Sprint [N] — Branch from git tag `v0.X-contracts`
- **Assigned Agent / Model:** `[antigravity (Gemini) | opencode-go/deepseek-v4-pro | muse]` (ZERO Claude)
- **RFC / ADR Links:** `docs/rfcs/RFC-XXX.md`, `docs/architecture/adr/00X-*.md`

## Objective (2-3 Concrete Sentences)
[Exact capability to build and the invariant it must uphold.]

## Exclusive Directory Ownership (WRITE ONLY HERE)
- `packages/<owned-pkg>/**`
- `policies/<owned-pack>/**` (if applicable)

## Forbidden Paths (DO NOT MODIFY)
- `packages/ir/**` (frozen at `v0.X-contracts`; escalate if contract gap found)
- Any directory owned by sibling workers (`packages/<other>/**`)
- Root lockfiles unless explicitly authorized

## Required Reading
1. `packages/ir/src/schemas/<relevant>.ts`
2. `docs/rfcs/RFC-XXX.md` (§§...)

## Non-Negotiable Constraints
- Honor Zero-Claude policy (no `@anthropic-ai/sdk` or Claude IDs).
- Gate live LLM network tests behind `LIVE_LLM=1`; default `pnpm test` runs 100% offline/deterministic.
- Stay within performance budget: [e.g., `<5s` L1 latency / `$0` LLM calls].

## Definition of Done (Acceptance Tests You Must Run & Pass)
1. `pnpm --filter @skillforge/<pkg> test` passes with 0 skipped tests.
2. `pnpm --filter @skillforge/<pkg> typecheck` passes with 0 errors.
3. [Specific deterministic fixture/edge-case proof #1]
4. [Specific deterministic fixture/edge-case proof #2]

## Required Completion Evidence (in `worker_done` body)
- Exact test command outputs (pass count + runtime)
- Exact list of files created/modified
- Any open risks or deferred follow-ups
```

---

## 4. Parallel Orca Agent Operating Protocol

### 4.1 Worktree Isolation & Git Topology

1. **One Worker = One Child Worktree:** Never run two writing workers in the same checkout. Create an isolated Orca child worktree per workstream off `v0.X-contracts` (`branch: orca/s<N>-<workstream>-<slug>`).
2. **Mock-First Parallelism:** Downstream workers (e.g., `W4 eval-engine` depending on `W3 adapters`) code immediately against the frozen interfaces in `packages/ir` using deterministic mocks during Days 1–5. Once `W2`/`W3` merge to `main`, `W4` rebases onto `main` and runs live integration tests.
3. **Merge Order Rule:** Always merge in topological DAG order (`ir` → `static-gate` & `adapters` → `eval-engine` → `hardener` & `stack-compiler` & `attest` → `cli` & `benchmarks`). Squash-merge each worker PR with a structured commit message referencing its RFC/ADR and workstream ID.
4. **Clean Teardown:** Immediately after merging a worker's PR, verify `git status` is clean, close its worker terminal, and remove the child worktree so stale branches never accumulate.

### 4.2 Disjoint Directory Ownership Matrix (Phase 0–4)

| Workstream / Subsystem | Exclusive Write Ownership | Typical Parallel Peers | Merge Dependency |
| :--- | :--- | :--- | :--- |
| **W1 — Core IR & Workspace** | Root config (`package.json`, `pnpm-workspace.yaml`, `tsconfig.base.json`, `vitest.config.ts`), `packages/ir/**` | None (runs first; freezes contracts) | Root |
| **W2 — Static Gate & Policies** | `packages/static-gate/**`, `policies/**` | W3, W4 | `W1` |
| **W3 — Adapters & Sandbox** | `packages/adapters/**` *(and `packages/sandbox/**` when split)* | W2, W4 | `W1` |
| **W4 — Counterfactual Eval Engine** | `packages/eval-engine/**` | W2, W3 (mock-first) | `W1` (integrates `W2`, `W3`) |
| **W5 — Hardening Compiler** | `packages/hardener/**` | W6, W7, W8 | `W1`, `W2`, `W4` |
| **W6 — CLI, Benchmarks & CI** | `packages/cli/**`, `benchmarks/**`, `.github/workflows/**` | W5 | `W1–W5` |
| **W7 — Stack Compiler (Phase 2)** | `packages/stack-compiler/**` | W8 | `W1`, `W2`, `W5` |
| **W8 — Attestation & Trust (Phase 2)** | `packages/attest/**` | W7 | `W1`, `W4` |
| **W9 — MCP Proxy / Cedar (Phase 4)** | `packages/mcp-proxy/**`, `policies/*/cedar/**` | W6 | `W1`, `W2`, `W8` |

> **Automated Ownership Guard:** Run `git diff --name-only origin/main...HEAD` during PR review (and in CI via a branch-scope check) to confirm zero edits leaked outside the worker's assigned directory list.

### 4.3 Model Routing Matrix (Strict Zero-Claude Policy)

Assign each Orca worker to the model whose verified strengths match the task, while strictly honoring the **Zero-Claude Charter** and data-privacy rules:

| Agent / Model Identifier | Sweet Spot (Assign Here) | Do NOT Assign Here | Operational / Privacy Guardrails |
| :--- | :--- | :--- | :--- |
| **`antigravity` (Google Gemini)** | • Greenfield system architecture & Zod/IR schema design (`W1`)<br>• Complex cross-module integration & Docker sandbox/adapter engineering (`W3`)<br>• Reflective Pareto hardening orchestration & semantic AST edits (`W5`, `W7`)<br>• Playbooks, compliance mappings, RFCs & executive docs | Pure mechanical boilerplate better parallelized on cheaper/faster coding loops. | Primary coordinator & architect model; best for ambiguous multi-file reasoning. |
| **`opencode` (`opencode-go/deepseek-v4-pro`)** | • Deterministic security scanners, SAST/AST patterns & OPA/Rego policy packs (`W2`)<br>• Exact statistical/math engines: McNemar, cluster bootstrap, `pass^k`, AIPW (`W4`)<br>• SQLite/Postgres caching, CycloneDX/in-toto/Sigstore serialization (`W8`)<br>• Adversarial pre-mortems, code audits & red-team fixture generation | Large subjective visual UI design (use `muse` if available, else DeepSeek). | Default high-precision OpenCode worker; zero training-data opt-in hazard on standard `opencode-go` endpoint. |
| **`opencode` (`muse` / `muse-spark-1.3`)** | • Fast CLI UX polish, ANSI tables, SARIF/Markdown reporters (`W6`)<br>• Static interactive benchmark leaderboard UI (`benchmarks/report-site/`)<br>• Repetitive synthetic task fixture scaffolding | Critical security policy rules or statistical math cores. | **Mandatory Pre-Flight Check:** Verify active non-expired Console API key AND confirm endpoint is **NOT** a `-contributor` training-data-opt-in tier (see `00-EXECUTIVE-SUMMARY.md` §1 provenance note). If unavailable or privacy-restricted, route cleanly to `opencode-go/deepseek-v4-pro`. |
| **Claude / Anthropic (`claude-*`, `@anthropic-ai/sdk`)** | **PROHIBITED** in Phase 0–2 internal dev, CI, eval, judging, and hardening. | **Everywhere** inside Phase 0–2 repo & Orca runs. | Enforced by automated Zero-Claude CI Guard below. (`HarnessAdapter` interface stays clean/generic for future Phase 3+ enterprise customer bring-your-own-harness adapters.) |

### 4.4 Mandatory Zero-Claude CI Guard

Add this exact fail-closed check to `.github/workflows/ci.yml` (owned by `W6`) so no worker or transitive dependency silently reintroduces Claude during Phase 0–2:

```yaml
- name: Enforce Zero-Claude Charter Policy (Phase 0-2)
  run: |
    set -euo pipefail
    FORBIDDEN='(@anthropic-ai/sdk|anthropic-sdk|claude-3|claude-4|claude-sonnet|claude-opus|claude-haiku|api\.anthropic\.com)'
    if grep -rnEi "$FORBIDDEN" packages/adapters packages/eval-engine packages/hardener packages/cli package.json; then
      echo "ERROR: Forbidden Claude/Anthropic reference detected in Phase 0-2 internal engine."
      exit 1
    fi
    echo "PASS: Zero-Claude guard clean."
```

### 4.5 Orca Orchestration Daily Command Reference

```sh
# 1. Dispatch a parallel worker in its own isolated worktree
orca orchestration worker-start \
  --from <coordinator-terminal-id> \
  --spec-file docs/specs/sprint-1-W2-static-gate.md \
  --worktree new \
  --agent opencode \
  --json

# 2. Check incoming worker questions, escalations, and completions (reactive, never poll-loop)
orca orchestration check --terminal <coordinator-terminal-id>

# 3. Answer a worker's blocking question (answers once, plainly, directly)
orca orchestration reply \
  --from <coordinator-terminal-id> \
  --id <message-id> \
  --body "Add field triggerMode to DeltaScorecard? No—keep v0.1-contracts frozen; emit explicit-only flag in verdict metadata for Sprint 1."

# 4. Inspect worktree diff & test evidence before merging
git -C <worker-worktree-path> diff --stat origin/main...HEAD
```

### 4.6 The 12-Point Founder PR Review & Merge Checklist (Agent-Authored Code)

Never blind-merge agent-authored code. Every worker PR must pass all 12 checks before squash-merge to `main`:

- [ ] **1. Disjoint Scope Verified:** `git diff --name-only` touches *only* the directories authorized in the Worker Spec.
- [ ] **2. Contract Parity:** Zero unapproved mutations to `packages/ir/src/schemas/*`; all data crosses boundaries via Zod `.parse()`.
- [ ] **3. Zero-Claude Guard Clean:** CI zero-Claude lint check passed; no `@anthropic-ai/sdk` added to `pnpm-lock.yaml`.
- [ ] **4. Real Tests, Zero Cheating:** Tests assert real behavior (deterministic AST/Rego/math/sandbox checks), not mocked-out pass-throughs or skipped `it.skip` blocks.
- [ ] **5. Epistemic Honesty:** No raw LLM-as-judge scores used as gating pass/fail without deterministic verifier anchoring; Arm B′ routing metrics not stubbed as `TODO`.
- [ ] **6. Shared Arm A Cache Invariant Intact:** Cache key for Arm A excludes skill IR hash so control runs share cleanly across skills.
- [ ] **7. Latency & COGS Budget Met:** L1 `< 5s`; T1 smoke `< 120s` and `< $0.20/PR`; offline unit tests run in `< 30s` with `LIVE_LLM` unset.
- [ ] **8. Security & Sandbox Isolation:** Docker flags intact (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, read-only dotfile mounts); zero unsanitized shell interpolation.
- [ ] **9. License & IP Gate Honored:** No unlicensed/copyleft third-party skill bytes committed for redistribution; default hardening output is a patch/overlay.
- [ ] **10. Verifiable Evidence Wording Clean:** Zero occurrences of "HIPAA-certified," "SOC 2 certified," or "guaranteed safe" in CLI output, JSON predicates, or docs.
- [ ] **11. Reproducible Evidence Inspected:** Founder re-runs the worker's exact verification command locally or inspects full green CI run log.
- [ ] **12. Rollback & Observability Clear:** Deterministic exit codes (`0, 1, 2, 3, 4, 5, 10`) preserved; structured error messages include rule ID / control ID / remediation hint.

---

## 5. Decision Hygiene & Kill-Criteria Governance

Solo founders rarely die from lack of effort—they die from **optimism bias**, **sunk-cost rationalizations**, and **scope creep** (P1 Death #5). Governance exists to make bad news undeniable early.

### 5.1 Enforcing P1's Falsifiable Day 14 / 30 / 60 / 90 Go/Pivot Gates

Every Friday at 15:00, the founder scores the company against the current active milestone gate. **Rule of Iron:** Missing a quantitative gate triggers the pre-committed pivot—never an informal *"let's try two more weeks of the same thing."*

| Milestone Gate | Falsifiable GO Criteria (All Must Pass) | Objective Evidence Source | Mandatory NO-GO / Pivot Trigger |
| :--- | :--- | :--- | :--- |
| **Day 14** *(Core Loop Real)* | 1. `DietrichGebert/ponytail` (pinned exact commit SHA) runs E2E in Docker: `ingest → L1 → Arm B′ routing + 3-arm eval → OP-1/OP-2 harden → diff`.<br>2. Measurable compliance delta proven: raw `ComplianceRate_B ≤ 0.70` → hardened `ComplianceRate_C = 1.00` across ≥16 scenarios, `EscapeRate = 0`.<br>3. **Arm B′ (Natural Triggering)** returns measured Recall/Precision/F1 (not `TODO`).<br>4. Deterministic L1 catches `≥ 90%` of 20 seeded malicious skills in `< 5s` each. | Reproducible CI run artifact + `scorecard.json` + `skill.diff.md` committed in `benchmarks/results/`. | • Cannot finish 1 skill E2E or cannot separate arms → **STOP feature work; debug harness/verifiers for 7 days max or abort.**<br>• Arm B′ Trigger Recall `< 0.40` across skills → **Pivot to explicit-invocation-only attestation** and drop automated-trigger claims. |
| **Day 30** *(Trust Artifact Demand)* | 1. Public OSS benchmark live covering `≥ 20–50` skills, `≥ 10` before/after diffs (`ponytail` flagship), **explicitly publishing both clean passes and our own failures**.<br>2. `≥ 3` written buyer statements from CISOs / AppSec / AI Platform leads (*"we cannot adopt community skills without verifiable evidence/hardening"*).<br>3. Distribution signal: `≥ 2,000` benchmark views + `≥ 5` skill maintainer requests. | Live public URL + analytics screenshot + archived verbatim buyer emails/DMs in CRM folder. | Zero CISO/AppSec buyer pull after 30 days → **Execute P1/R3 Pivot:** drop heavy auto-hardening ambition and reposition purely as **Counterfactual Verifier + Attestation Broker** before writing Phase 2 cloud code. |
| **Day 60** *(Paid Pilots & CI SLA)* | 1. `≥ 3` paid pilots or signed LOIs (`≥ $5K` each) in FinTech / Healthcare wedge.<br>2. T1 CI GitHub Action live in ≥1 real customer repo blocking merge on gate failure with **median latency `< 120s`**, **COGS `< $0.20/PR`**, and **cache hit rate `> 80%`**. | Signed LOIs/invoices + 14-day live GitHub Action telemetry export. | • Zero paid pilots → **Pivot to OSS engine + paid AppSec/GRC audit consultancy** (validate willingness to pay via services).<br>• Cannot hit `< 120s` / `< $0.20` SLA → **Kill synchronous PR CI gate; sell release-time attestation only.** |
| **Day 90** *(Unit Economics & Auditor Acceptance)* | 1. `≥ $30K` committed ACV (non-pilot) or 1 signed enterprise annual contract.<br>2. `≥ 1` external auditor or customer vendor-security review accepts the offline `in-toto + Sigstore` attestation bundle in real procurement.<br>3. Production unit economics proven: full-cert COGS `< $50/skill/harness`, drift COGS `< $10/skill/model/mo`, **gross margin `≥ 70%`**. | Executed contract + anonymized auditor/vendor-review acceptance email + Stripe/API billing COGS ledger. | • Auditor refuses bundle → Re-audit wording/evidence kit in 1 account (14 days max); if structural refusal persists → **Shut down or fold IP into scanner vendor.**<br>• Negative/sub-50% gross margin → Freeze enterprise onboarding until caching/model-tiering restores `≥ 70%` margin. |

### 5.2 The Scope-Creep Circuit Breaker (Enforcing P1 §4.3's 5 v1 Cuts)

During Phase 0–1 (Days 1–60), the founder enforces a **Zero-Exception Cut-List**. Any idea, worker suggestion, or prospect request touching these 5 traps is immediately moved to `docs/backlog/POST-V1-PARKING-LOT.md`:

1. **CUT #1 — Hosted Marketplace / Registry UI:** v1 ships flat signed artifacts + git repos + CLI. Registry comes *after* Day 60 demand & data moat exist.
2. **CUT #2 — Reflective LLM Rewriting (`GEPA`/`SkillGrad` prose rewriting):** v1 ships deterministic `OP-1..OP-5` only (`~$0–2/skill`). If a skill needs core instruction rewriting, emit *"Verified + Manual Patch Required."*
3. **CUT #3 — 6-Harness × 3-Model Matrix:** v1 runs 2 native harnesses (`Gemini/Antigravity` + `OpenCode DeepSeek/Muse`). Cursor/Codex expand in Phase 3 after revenue.
4. **CUT #4 — SaaS Control Plane, SSO, Billing Portal, Cedar Runtime PDP:** v1 = Local CLI + GitHub Action + Offline Attestation Bundle. Cedar/Control Plane are Phase 3–4.
5. **CUT #5 — Defense / Gov / FedRAMP Sales:** Strictly refuse Year-1 Defense/Gov RFPs; stay 100% locked on FinTech (FINRA/PCI/SOX) and Healthcare (HIPAA) + horizontal SOC 2/OWASP.

> **Override Rule:** Promoting any Cut-List item into an active sprint requires a written ADR proving (a) the current milestone gate is already `GO`, and (b) the addition will not breach the `< 120s / < $0.20` SLA or 2-week delivery cap.

### 5.3 Weekly Pre-Mortem Early Warning Dashboard (P1 Death Modes #1–#7)

Track these 7 indicators every Friday alongside the Milestone Gate:

| Death Mode (P1 §2) | Weekly Metric Checked | Green | Yellow (Investigate) | Red (Stop-the-Line Trigger) |
| :--- | :--- | :--- | :--- | :--- |
| **#1 Eval Cost/Latency Explosion** | Median T1 PR latency & COGS | `< 90s`, `< $0.15` | `90–120s` or `$0.15–$0.20` | `> 120s` or `> $0.20/PR` → Freeze features; optimize cache/tasks |
| **#2 Goodhart / Lobotomy** | `D_holdout` gap & Character Preservation | Gap `< 5pp`, Char `≥ 92%` | Gap `5–10pp`, Char `90–92%` | Char `< 90%` or engineer says "feels neutered" → Disable operator |
| **#3 Incumbent Crushing** | Weekly Snyk / OpenAI / GitHub release diff | Scanners only | Beta signing announced | Behavioral counterfactual or stack compiler shipped → Accelerate open benchmark & cross-vendor positioning |
| **#4 CISO Liability Refusal** | Count of "who's liable / indemnify" objections | `0` unresolved | `1–2` questions (solved by offline kit) | `≥ 3` stalled deals over liability → Audit wording + bind E&O immediately |
| **#5 Solo-Founder Scope Explosion** | % of weekly commits advancing E2E demo vs. infra | `≥ 60%` E2E/user-facing | `40–59%` | `< 40%` or no E2E skill by Week 2 → Kill infra tickets; force vertical slice |
| **#6 Cold-Start Trust Deficit** | Benchmark views, GitHub stars, written buyer quotes | On trajectory for Day 30 | Low views (`< 500` wk 4) | `0` buyer statements by Day 30 → Trigger R3 verifier-only pivot |
| **#7 Skill Author IP / Licensing** | % unlicensed/copyleft in target skill set; maintainer complaints | `0` unauthorized redistribs | High unlicensed % (handled by patch mode) | Any maintainer IP complaint → Immediately verify `attest+patch` only; remove cached bytes |

### 5.4 Weekly Founder Review Log Template

Append one entry every Friday to `docs/decisions/WEEKLY-REVIEW-LOG.md` (created once operations start):

```markdown
## Weekly Review — YYYY-MM-DD (Sprint N, Week X | Day D of 90)
- **Active Gate:** Day [14 | 30 | 60 | 90] — Status: [ON TRACK | AT RISK | TRIGGER PIVOT]
- **Shipped to `main`:** [List merged workstreams & release tags]
- **Telemetry Snapshot:** L1 p95: __s | T1 PR p50: __s | T1 COGS: $__ | Warm Cache Hit: __% | Monthly LLM Spend: $__
- **Pre-Mortem Radar:** Death #1 [G/Y/R] #2 [G/Y/R] #3 [G/Y/R] #4 [G/Y/R] #5 [G/Y/R] #6 [G/Y/R] #7 [G/Y/R]
- **Customer / Auditor Signal:** [Count of calls, verbatim quotes, objections, signed LOIs]
- **Tech-Debt Allocation Spent:** __% (Target: 15-20%)
- **Kill / Defer Decisions Made This Week:** [Explicitly name 1-3 things we said NO to]
- **Monday Top-3 Priorities:** 1. ... 2. ... 3. ...
```
