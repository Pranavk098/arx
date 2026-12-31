# ARX Frontier Master Plan — Product, Harness Engineering & Bot Factory v2

**Last Updated:** 2026-12-30  
**Current Shipped Release:** `v2.2.0` (16 `@arx-sec/*` packages + `apps/control-plane` + `deploy/`, IR frozen at `contract-freeze-v2.2.0`)  
**GitHub Agile Tracking:** [Project Board (`#1`)](https://github.com/users/Pranavk098/projects/1) · [Milestones](https://github.com/Pranavk098/arx/milestones) · [Open Issues (`#3–#5`, `#83–#101`)](https://github.com/Pranavk098/arx/issues) · [SDLC Blueprint](../sdlc/SOLO-FOUNDER-SDLC-BLUEPRINT.md)  
**Permanent Location:** `docs/sprints/ARX-FRONTIER-MASTER-PLAN.md`  
**Companion Deep-Dive Docs (Git-Tracked):**
- **Harness Red-Team Audit & Safekeeping:** [`docs/research/HARNESS-ADVERSARIAL-AUDIT-2026-12.md`](../research/HARNESS-ADVERSARIAL-AUDIT-2026-12.md) *(authored by `opencode-go/deepseek-v4-pro`)*
- **Opposition Research & GRC Complementarity:** [`docs/research/OPPOSITION-AND-MARKET-ANALYSIS-2026-12.md`](../research/OPPOSITION-AND-MARKET-ANALYSIS-2026-12.md) *(live 2026-12 web intel + `opencode-go/kimi-k3.1-pro`)*
- **Frontier Product & Research-First Architecture:** [`docs/research/FRONTIER-PRODUCT-STRATEGY-2026-12.md`](../research/FRONTIER-PRODUCT-STRATEGY-2026-12.md) *(authored by `opencode-go/kimi-k3.1-pro`)*
- **Autonomous Bot Factory v2 Architecture:** [`.factory/FACTORY-V2-ARCHITECTURE.md`](../../.factory/FACTORY-V2-ARCHITECTURE.md) *(authored by `opencode-go/qwen4-max`)*

---

## 1. Strategic North Star & Core Product Thesis

ARX is **not** a sixth broad GRC dashboard and **never claims to certify compliance**. Compliance is socio-technical; only accredited auditors, CPAs, QSAs, and regulators issue compliance opinions.

ARX's frontier wedge is becoming the **self-hosted, zero-telemetry, air-gapped technical discovery, deterministic verification, proof-carrying code remediation, and cryptographic evidence plane _underneath_ the GRC & managed-compliance platforms enterprises already buy** (OneLeet, Vanta, Drata, Thoropass, Delve):

```mermaid
flowchart TB
    subgraph VPC["Customer VPC / Air-Gapped Enclave (Zero Telemetry · Zero Source Egress)"]
        SRC["Production Codebases · Agent Skills · MCP Servers<br/>External Tools · Validators · DBs · IaC"]
        S1["1. Full-Snapshot Discovery & Three-Valued Applicability<br/>Native vs Content ID · Denominator D = S ∪ O ∪ U · Signed Scope Record"]
        S2["2. Multi-Ring Deterministic & Behavioral Audit<br/>Ring 1: Polyglot AST + Multi-Hop Taint (explicit coverage-unknown)<br/>Ring 2: Clean-Room Sandbox · Ring 3: Official Cedar WASM Runtime"]
        S3["3. Unbreakable Proof-Carrying Code Rewriter<br/>RepoContextPack → Tier-0 $0 Codemods → Confined Read-Only Proposer<br/>→ Mandatory Dual-Oracle Gate 2.5 (Before=FAIL → Patch → After=PASS)<br/>→ Human PR Approval (Segregation of Duties)"]
        S4["4. Bitemporal Continuous Evidence Ledger & Auditor Mode<br/>Freshness DAG · Exception/Waiver Ledger · DSSE + OSCAL 1.1.2 + WORM"]
        SRC --> S1 --> S2 --> S3 --> S4
    end

    subgraph DIST["Plug-Underneath GRC & Auditor Channels (Normalized Proof Only)"]
        OL["OneLeet<br/>Scoped API Upload & Control Link"]
        VN["Vanta<br/>Private CustomResource Full-State Sync"]
        DR["Drata<br/>Guarded Atomic Session + Draft Monitors"]
        TH["Thoropass & External Auditors<br/>Population Manifest + Offline Verifier"]
        DV["Delve<br/>Vendor-Neutral Export (Partner-Gated)"]
    end

    S4 --> OL & VN & DR & TH & DV
```

### Non-Negotiable Architecture & Legal Invariants
1. **Exact 16 Publishable `@arx-sec/*` Packages (`I-1`):** Never add a 17th directory under `packages/`. All new capabilities fit inside the existing 16 packages or `apps/control-plane`.
2. **Zero Cloud/DB/OTel SDK Leaks (`I-2`):** Pure Node.js 24 (`node:crypto`, `node:http2`/`fetch`, `node:net`/`tls`, `node:sqlite`, `pg-wire`). No `@aws-sdk/*`, `@google-cloud/*`, `@azure/*`, `pg`, or `dockerode` bloat.
3. **Verifiable Technical Evidence Only (`I-3`):** Never emit certification or guaranteed-compliance language anywhere in code, docs, README, OSCAL, or marketing (`scripts/ci-guards.mjs`, expanded in Sprint 1).
4. **Frozen IR & Exit Codes (`I-4`):** Additive IR updates require a solo contract-freeze ADR; CLI exit codes (`0, 1, 2, 3, 4, 5, 10`) remain frozen.
5. **Zero Execution Primitives on LLM Proposer (`I-5`):** The LLM proposer is strictly read-only + in-memory hunk edit; verdicts belong exclusively to the deterministic LLM-free Verifier Kernel.
6. **Human-Only Gates (`I-6`):** Bots never merge to `main`, publish packages/containers, send external communications, or spend money (`$0` extra spend over flat-rate subscriptions; zero `*-contributor`/`*-free` models on private code).

---

## 2. Live Multi-Model Subagent Validation (Dec 19, 2026)

Before locking this plan, we tested **3 parallel OpenCode Go Plus subagents across 3 independent model pools** against the live repository to validate both our multi-pool strategy and the depth of this plan:

| Model Pool | Assigned Workstream | Result | Highest-Leverage Discovery |
| :--- | :--- | :---: | :--- |
| **`opencode-go/deepseek-v4-pro`** | Adversarial Red-Team Audit of ARX Product & Factory Harnesses | **PASS (567 lines)** | Caught **10 concrete real-code harness holes** — most critically: `runDualOracleVerification` is NOT wired into `pipeline.ts`'s Kernel verdict, `declaredNewCommands` lets the LLM whitelist its own shell commands, default `host-isolated` leaks host `$HOME`, `verify-pr.mjs` skips `.factory/` self-edits, and `ci-guards.mjs` omits 12 of 16 packages. |
| **`opencode-go/qwen4-max`** | ARX Bot Factory v2 Dynamic DAG & Multi-Pool Architecture | **PASS (492 lines)** | Diagnosed all 7 structural v1 bottlenecks (`1.25 PRs/day`, flat markdown queue conflicts, provider-level budget blindness throttling 9 pools, missing `architect`/`sentinel`, unguarded `L-002`) and designed a 6-bot file-lock DAG org targeting 3–4× throughput at `$0` extra spend. |
| **`opencode-go/kimi-k3.1-pro`** | Opposition Research & Research-First Product Sprint Architecture | **PASS (746 lines)** | Mapped exact real integration semantics for **OneLeet** (`EvidenceCreateUploadUrl` / `EvidenceCreateFromUpload`), **Vanta** (private `CustomResource` flat-property full-state sync), **Drata** (guarded destructive atomic sessions), **Thoropass** (population manifests & mapping codes), and **Delve** (partner-gated), plus formal CS research spikes for every sprint. |

---

## 3. Research-First Sprint Operating Protocol (Mandatory For Every Sprint)

Every major sprint follows a strict **5-phase frontier engineering cycle** (never superficial feature checklists):

1. **Research Spike (20–30% of sprint, timeboxed):** Formal threat model, CS/security prior art, concrete hypotheses, explicit non-goals, and kill criteria.
2. **2-Way Competitive Design Bake-Off (`architect` bot):** Two independent designs from distinct model families judged by a third independent family against deterministic invariant filters + security/complexity/testability rubrics → compiled into exact file-locked specs.
3. **Parallel File-Disjoint Implementation (`chief` DAG swarm):** 3–4 parallel isolated child-worktree workers across separate OpenCode Go Plus pools (+ harnessed Claude Pro for hard security/OS/crypto surfaces).
4. **Continuous Adversarial Red-Team Attack (`sentinel` bot):** Diff-scoped attack + Watchman mutation/fuzzing against every new surface; every confirmed break becomes a permanent Watchman fixture ratcheting `attacksBlocked`.
5. **Independent Cross-Model Verification (`uno` bot) → Batched Founder Merge Gate:** Full `$0` gauntlet + cross-family audit (`qwen3.8-max` / `gpt-6-luna`, never the builder's family) → reported cleanly in the **Daily Founder Standup** (GitHub Issue `#39`).

---

## 4. Complete 10-Sprint Frontier Roadmap (Harness First · Product Depth · Website Strictly Last)

> **Why Harness Engineering moves to Sprints 1–2:** Our `deepseek-v4-pro` audit proved that building dynamic compliance profiles and multi-file code rewriters on top of a harness where the dual-oracle isn't wired into the Kernel verdict or where `host-isolated` leaks `$HOME` would produce a fragile product. We harden the harness and upgrade the factory **first**, earn external proof in Sprint 3 (**Market Gate #1**), build the frontier compliance-readiness & plug-underneath GRC engine in Sprints 4–9, and launch the advertisable website in Sprint 10 once everything is battle-tested.

| Sprint | Release | Status | GitHub Tracking | Theme | Mandatory Exit Gate |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Sprint 1** | `v2.1.0` | **DONE** | `#18–#27` (closed), PRs `#28–#49` | **Hardening Closure + P0 Harness Core + Factory v2 Boot** | `0` open Bucket B issues; mandatory Gate 2.5 Dual-Oracle; self-hashed `verify-pr.mjs`; all-16 `ci:guards`; Factory v2 live. |
| **Sprint 2** | `v2.1.0` | **DONE** | PRs `#50–#55`, Release `v2.1.0` | **Harness Confinement, Egress, Watchman v5 & MCP `2026-07-28`** | `35/35` Watchman v5 (`720/720` mutations, `240/240` forged proofs, `52/52` replays); `$HOME` decoy isolation; IPv6 egress parity; stateless MCP `2026-07-28`. |
| **Sprint 3** | `v2.1.x` | **PARTIAL** | `#1` (closed), PRs `#56–#64` · **Open:** `#3`, `#4`, `#5` (`Market Gate #1`) | **Empirical Proof, Reflector, `$0` SDLC Phase 1 & 3 Pilots** | `#1` (211-skill corpus) done; `#3`/`#4` leak-free harnesses & `#5` Pilot Kit merged; **live `--mode live` runs (`#3`,`#4`) & 3 external design-partner pilots (`#5`) open in parallel**. |
| **Sprint 4** | `v2.2.0` | **DONE** | Milestone `Sprint 04` (closed), PRs `#72–#78`, tag `contract-freeze-v2.2.0` | **Dynamic Client Scope, 3-Valued Applicability & Full-Snapshot Discovery** | `2,000/2,000` applicability corpus (`100%` explained, `100%` `UNKNOWN`, `0` unsigned exclusions); `9/9` 10k discovery rehearsal (`100%` count reconciliation, exit `10` fail-closed); `arx init --compliance`, `arx scope`, `arx snapshot`. |
| **Sprint 5** | `v2.2.x` | **NEXT UP** | Milestone `Sprint 05` · `#83`, `#84`, `#85`, `#86` | **Canonical Technical Compliance Primitives, Framework Crosswalk & Official OSCAL 1.1.2** | 20–25 reusable code/IaC/AI primitives (incl. slopsquatting, PII/PHI, RBAC, audit logging, ZDR/HITL) mapped declaratively to SOC 2, ISO 27001, ISO 42001, HIPAA, PCI-DSS, EU AI Act; Two-Column Readiness Report; `<5%` FPR; `100%` vendored NIST OSCAL 1.1.2 schema pass. |
| **Sprint 6** | `v2.3.0` | **PLANNED** | Milestone `Sprint 06` · `#87`, `#88`, `#89`, `#90` | **Continuous Bitemporal IPE, Staleness DAG, Exceptions & Auditor Mode** | Append-only signed ledger (`node:sqlite` / `pg-wire`); dependency-DAG staleness invalidation; Exception/Waiver Ledger; read-only `arx audit-pack --period`; 90-day adversarial sim with `0` silent gaps. |
| **Sprint 7** | `v2.3.x` | **PLANNED** | Milestone `Sprint 07` · `#91`, `#92`, `#93`, `#94` | **Native "Plug-Underneath" GRC Distribution (OneLeet, Vanta, Drata, Thoropass)** | `100%` count/digest parity on 10k rehearsals; `0` uncontrolled deletions on missing-page/timeout drills; `0` secret canaries leaving VPC; 2 external auditor walkthroughs. |
| **Sprint 8** | `v2.4.0` | **PLANNED** | Milestone `Sprint 08` · `#95`, `#96`, `#97`, `#98` | **Enterprise Code Rewriter & Multi-Hop Taint Soundness (BYOM / Hosted)** | IFDS taint (`1,500`-case corpus: `>=95%` recall, `>=98%` precision, `100%` `coverage-unknown` exposed); `RepoContextPack` idiom fingerprinting; 15+ Tier-0 codemods; 25+ signed playbooks; **50-repo multi-model `pass@1` benchmark** (`0` regressions, `>=80%` blind idiom preference). |
| **Sprint 9** | `v2.5.0` RC | **PLANNED** | Milestone `Sprint 09` · `#99`, `#100` | **Closed-Loop Fleet Remediation, Packaging, Air-Gap & Trust Baseline** | `0` outbound network/DNS attempts in deny-all air-gap run; `<15 min` cold Helm/Docker install; 100-repo campaign rehearsal (`0` duplicate PRs, `0` auto-merges); `0` P0/P1 bugs. |
| **Sprint 10** | `v2.5.0` | **PLANNED** | Milestone `Sprint 10` · `#101` | **Advertisable Product Website & Commercial Launch (STRICTLY LAST)** | Only starts after 3 production references, 2 auditor reviews, 30 days clean stability; Lighthouse `>=95`, WCAG 2.2 AA, `100%` reproducible benchmark links, legal review of every claim. |

---

## 5. Upgraded Bot Factory v2 & Daily Founder Ritual (15–20 Min/Day)

Full technical design lives in [`.factory/FACTORY-V2-ARCHITECTURE.md`](../../.factory/FACTORY-V2-ARCHITECTURE.md). Summary of how we double engineering throughput at **$0 extra spend**:

1. **Six Tightly Scoped Persistent Bots + Ephemeral Worker Pools:**
   - **`compass`** (`antigravity`) — Daily lightweight CVE/spec/competitor watch (07:30) + Monday deep opposition & regulatory sweep (08:00).
   - **`architect`** (`antigravity`, *new*) — Runs 2-way competitive design bake-offs on distinct OpenCode Pro pools + independent cross-family judge → compiles exact file-locked specs & DAG nodes.
   - **`chief`** (`antigravity`) — Sole writer of `.factory/sprints/active-dag.json`; dispatches **3–4 parallel file-disjoint workers** across 2 daily waves (09:00 & 13:00 PT) + event-driven re-dispatch + auto-rebase on `main` drift.
   - **`sentinel`** (`claude` harnessed `<70%` wk → fallback `kimi-k3.1-pro`, *new*) — Continuous adversarial breaker attacking every merge within 24h + daily Watchman replay; every break auto-generates a permanent Watchman fixture ratcheting `attacksBlocked`.
   - **`uno`** (`$0 verify-pr.mjs` → `qwen3.8-max` / `gpt-6-luna` alternating, never builder's family) — Independent verifier, CI self-healer, lesson-to-guard compiler (`guards.json`), and **Daily Founder Standup Reporter**.
   - **`herald`** (`deepseek-v4.1-flash` + `glm-5.4`) — Public `$0` benchmark campaigns, demos, docs, metrics, and draft-only GTM assets.
2. **9-Pool OpenCode Go Plus Credit Maximization:** `budget-guard.mjs` v2 tracks per-model pools (`deepseek-v4-pro`, `glm-5.4`, `qwen4-max`, `kimi-k3.1-pro`, `deepseek-v4.1-flash`, `glm-5.3-flash`, `minimax-m3.1-flash`, `qwen3.8-max`, `gpt-6-luna`) so one hot model never throttles the other 8 pools (respecting 20%/5h and 50%/wk rolling limits, targeting `≤35%/wk/model`).
3. **Zero-Spam Daily Founder Standup (Live Now on GitHub Issue `#39`):**
   - Weekdays at **18:00 PT**, precheck-gated by [`.factory/scripts/daily-standup.mjs`](../../.factory/scripts/daily-standup.mjs) (`--check-only` skips silent idle days at `$0`).
   - Delivers one natural, simple update with: *(1) What we developed today, (2) PRs merged today (1–2 line summary + improvement per PR), (3) What we are developing tomorrow, (4) Permissions & dependencies on you (today & tomorrow)*.

---

## 6. Proposed Sprint 1 Batch — Awaiting Founder Approval

Once you review this Master Plan and reply **"Approve Sprint 1"**, we will flip the following **3 disjoint parallel workstreams** into `APPROVED` in `.factory/QUEUE.md` (and `.factory/sprints/sprint-01.json`):

### Track 1A — Bucket B Security Closure (`6` remaining GitHub issues)
- `E6-22` (`#22`): Exact-host matching & `STATIC_TOOL_NODE_KINDS` in `graph-diff.ts` (`opencode-go/qwen4-max`)
- `E6-19` (`#19`): DNS-pinning dispatcher & port pinning in generated client wrappers (`opencode-go/glm-5.4`)
- `E6-27` (`#27`): `pg-wire` SCRAM-SHA-256-PLUS channel binding, row cap & SHA-pinned CI (`opencode-go/deepseek-v4-pro`)
- `E6-20` (`#20`): RFC 3161 `ESSCertID`/`ESSCertIDv2`, critical EKU & CA `pathLenConstraint` (`claude` harnessed)
- `E6-24` (`#24`): Transparent egress proxy ECH rejection, `SO_ORIGINAL_DST` & DNS rate-limit (`claude` harnessed)
- `E6-25` (`#25`): Windows AppContainer `HANDLE_LIST`, absolute PowerShell path & BatBadBut (`claude` harnessed)

### Track 1B — P0 Harness Safekeeping Fixes (Audit Findings `#1, #2, #3, #5, #8`)
- `H1-ORACLE`: Wire `runDualOracleVerification` as mandatory Gate 2.5 in `packages/verifier-kernel/src/pipeline.ts` + mechanical `BEFORE=FAIL` re-fire for `WF-*` findings (`opencode-go/deepseek-v4-pro`)
- `H1-CMD`: Remove model-controlled `declaredNewCommands` from `CandidateProposalSchema`; require signed operator `CommandAllowlist` (`opencode-go/qwen4-max`)
- `H1-GUARDS`: Fix `scripts/ci-guards.mjs` (`CORE_PACKAGES` → all 16 packages; extend wording guard to `docs/`, `README.md`, `.factory/`) (`opencode-go/deepseek-v4.1-flash`)
- `H1-FACTORY-LOCK`: Harden `.factory/scripts/verify-pr.mjs` (stop skipping `.factory/`, self-hash pin, gate `--allow-ir` behind verified freeze tag, sign JSON verdict) + default `budget-guard.mjs` to fail-closed (`opencode-go/glm-5.4`)

### Track 1C — Bot Factory v2 Boot (`.factory/**`)
- `F2-ENGINE`: Build `.factory/scripts/dag-engine.mjs`, per-model `budget-guard.mjs` v2 + `budget-ledger.json`, `guard-compiler.mjs` + `guards.json` (with first automated guard for `L-002` test leakage!) (`opencode-go/deepseek-v4.1-flash` + `qwen4-max`)
- `F2-BOTS`: Create `.factory/bots/architect.md`, upgrade `sentinel.md`, provision `architect` and `sentinel` bots in Orca, and enable the upgraded multi-wave schedule (`antigravity` + Founder accept cards)

*(Optional fast-follow if Sprint 1 finishes early: `E6-MCP26` stateless MCP `2026-07-28` bake-off via `architect`.)*
