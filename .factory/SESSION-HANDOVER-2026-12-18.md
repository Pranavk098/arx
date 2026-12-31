# ARX AI-Native Bot Factory — Master Context & Session Handover

**Handover Date:** 2026-12-18
**Repository:** `Pranavk098/arx` (Local Workspace: `C:\Users\prana\orca\workspaces\skill-mastery\doliolid`, Orca Repo `ARX`, ID: `4f3200f3-8291-4912-a265-90444e0aeafa`)
**Product Version:** ARX `v2.0.0` (advancing through **Epic 6 → `v2.1.0`**)
**Purpose of This Document:** Complete, self-contained context transfer so a brand-new agent session can pick up immediately with zero loss of ideation, product understanding, architecture, budget rules, live bot state, or roadmap continuity.

---

## 1. Clear Intent, Ideation & Product North Star

### What We Are Trying to Achieve
Build **ARX** (*arx*, Latin: stronghold) into a **single-founder product attractive enough to compete against the category leaders in Agentic AI & MCP Security—or gain undeniable developer and enterprise traction that attracts buyers/enterprises so the Founder can sell or scale the product**—while operating under a **strict money and API-quota constraint**.

### The Core Ideation (AI-Native Software Factory on Orca)
Grounded in the [AI-Native Founder One-Pager](https://www.ai-native-founder.com/one-pager) (Addy Osmani's Loop / Harness / Factory model + the Learning Loop), the ideation is to stop running ARX as a solo human manually writing prompts and instead engineer an **autonomous, self-learning, budget-governed Bot Factory on Orca**:

1. **The Loop (`Context → Act → Verify → Repeat`):** Ephemeral coding workers run bounded tasks in isolated Git worktrees until deterministic checks pass (max 3 verify-fix iterations before escalating).
2. **The Harness (`Sandbox · Tools · Memory · Done checks`):** Strict `$0` deterministic walls keep every agent safe, cheap, and honest—isolated child worktrees, disjoint directory write locks, frozen `@arx-sec/ir` contract locks, anti-test-weakening diff checks, ARX's own full verification gauntlet, and automated quota circuit breakers.
3. **The Factory (`Work queue · Parallel loops · Review gate · Human in charge`):** A lean org chart of specialized Orca bots (`compass`, `chief`, `uno`, `herald`, plus optional Phase-3 `sentinel`) takes work from a single Git-tracked work queue (`.factory/QUEUE.md`), delegates coding to parallel isolated workers, verifies every PR independently, and routes **only verified-green PRs and drafts to the Founder Review Gate** (15–30 minutes/day).
4. **The Learning Loop (`Lesson → Company brain → Next loop → Self-healing`):** Every CI break, red-team finding, competitor move, or Founder PR rejection leaves a permanent rule in Git-tracked `.factory/` Company Brain files (`LESSONS.md`, `DECISIONS.md`, `COMPETITORS.md`), and where possible is turned into an automated `$0` guard so every future run starts further ahead and costs less.

### Non-Negotiable Human-Only Boundaries
Bots **NEVER**:
- Merge PRs into `main` or push directly to `main`.
- Publish packages to npm (`@arx-sec/*`), Docker/GHCR, or GitHub Marketplace.
- Send external emails, social posts, HN/Reddit launches, or CVE disclosures (bots create drafts or PRs only).
- Spend real money (cloud infra, paid APIs, ad spend, or extra pay-as-you-go token overages).

---

## 2. Main Understanding of the Problem, Product & Market

### 2.1 Honest State of the Product (`ARX v2.0.0`)
ARX is **not** an early prototype. By `v2.0.0`, all 5 original engineering epics shipped and are live:
- **16 publishable `@arx-sec/*` packages** (`ir`, `static-gate`, `sandbox`, `adapters`, `eval-engine`, `hardener`, `attest`, `mcp-ingest`, `cedar-proxy`, `control-registry`, `oscal-export`, `verifier-kernel`, `remediation-harness`, `enterprise-sinks`, `cli`, plus `apps/control-plane` and `deploy/` Kubernetes Helm + AWS/GCP/Azure WORM/KMS Terraform + air-gap kits).
- **Three-Ring Security Lifecycle:**
  - **Ring 1 (Static Hygiene):** `arx scan` & `arx scan --code` — deterministic static/AST checks, 20 grounded `WF-*` rules, cross-file `WorkflowGraphIR` multi-hop taint, `SKILLCLASH` conflict graph, custom `arx.rules.yaml`, SARIF 2.1.0.
  - **Ring 2 (Clean-Room Behavioral Eval):** `arx eval` & `arx compile` — isolated `$HOME`/Docker sandbox with real-path honeytokens, mock-CLI shims, egress proxy, counterfactual arms, exact Fisher/McNemar stats, deterministic hardening (`OP-3`/`OP-4`/`M6`).
  - **Ring 3 (Runtime Enforcement & Proof-Carrying Remediation):** `arx proxy` (stdio & Streamable HTTP/SSE MCP gateway with official Amazon Cedar WASM `@cedar-policy/cedar-wasm`, `--observe` shadow mode, `--emit-cedar`, `--response-firewall`, hash-chained audit logs), `arx hook`, TOFU `arx mcp pin` rug-pull detection, offline Ed25519 DSSE / CycloneDX 1.6 AIBOM / SLSA v1 / in-toto v1 / NIST OSCAL 1.1.2 export, and `arx fix` (100% LLM-free Dual-Kernel Verifier `Before=FAIL -> Patch -> After=PASS`).
- **Verification Discipline:** 2,291+ Vitest tests, cross-platform CI (`ubuntu-latest` + `windows-latest`), 25-attack Watchman adversarial suite, 5/5 remediation replay benchmark, `ci:guards` (blocking fake legal compliance claims, cloud-SDK leaks, and IR-boundary violations), `deploy:verify`, and `release:smoke`.

### 2.2 Competitive Landscape & ARX's Unfair Wedge
- **Incumbents & Funded Leaders:** Palo Alto Networks (Prisma AIRS / Protect AI), Wiz (Google), HiddenLayer ($155M+), Cisco (Astrix / Robust Intelligence), Snyk, Invariant Labs, Lasso Security, Lakera (Check Point), Zenity, and Aembit.
- **Why Enterprises Adopt ARX (or Strategic Acquirers Buy It):**
  1. **100% Self-Hosted, Zero-Telemetry, Air-Gapped, BYO-LLM:** Zero customer code, prompts, skills, or PHI ever leaves the customer's VPC. Eliminates SaaS DPA/BAA friction for regulated FinTech/Healthcare buyers and lets a solo founder serve enterprises without 24/7 SaaS infra pagers.
  2. **Deterministic + Cryptographic Proof Chain:** Grounded byte-span `FindingProof`, `RemediationProof`, WASM Cedar runtime policy, offline verifiable DSSE/in-toto/OSCAL bundles—not probabilistic LLM-as-judge alerts.
  3. **Full Dev-to-Runtime Lifecycle:** Static scan + behavioral skill eval (`SKILLCLASH`) + proof-carrying code remediation (`arx fix`) + runtime MCP Cedar proxy (`arx proxy`) in one Apache-2.0 open-core + Enterprise Self-Hosted Control Plane stack.
- **Legal / Trust Invariant (CI-Enforced):** Never claim "HIPAA-certified", "SOC 2 certified", "guaranteed compliant", or "legally certified". Frame everything as *verifiable empirical test evidence* for a human reviewer/auditor.

### 2.3 The Core Problem We Diagnosed (Avoiding the Solo-Founder Trap)
Because ARX already has massive engineering depth at `v2.0.0`, **the #1 risk is building internal features in a vacuum while burning tokens and time with zero external adoption**.
To actually compete with leaders or become sellable:
1. **Close all remaining red-team hardening gaps** (Bucket B `#18–#27`) so hostile evaluators and acquirers find zero sloppy security holes.
2. **Eliminate all empirical credibility caveats** (Track 4 `#1, #3, #4, #5` — e.g., held-out `arx compile` eval replacing the Gate-3 test-leakage caveat, 200+ skill corpus, 3 real outside design-partner runs).
3. **Turn ARX's `$0` scanner into visible public proof & zero-friction adoption** (public *"State of MCP & Agent Skill Security"* report, 60-second `npx @arx-sec/cli` onboarding, 1-command local Enterprise Control-Plane Docker demo, polished GitHub Marketplace Action).
4. **Gate big future expansions (Epics 7–10) behind real buyer signal (`#5`)** instead of blindly spending months coding 55 compliance rules across 5 languages before users confirm what they will adopt and pay for.

---

## 3. How We Solve Each Product & Factory Problem (Architecture, Model Routing & Roadmap)

### 3.1 The 4-Bot Factory Architecture (Plus Optional Phase-3 Bot)
Why **4 core bots** (instead of 2 or 10+): 2 bots (`chief` + `uno`) only cover building and verifying—they have zero market awareness or distribution. 4 tight bots give full company coverage while respecting *"one agent, one job"* and minimizing context bloat:

| Bot | Agent / Model | Role & Responsibilities | Trigger / Cadence | Connector & Standing Rules |
| :--- | :--- | :--- | :--- | :--- |
| **`compass`** (`b2ee71b4-a080-4bdb-a555-483b680fa992`) | `antigravity` (Gemini 4 Neon) | Chief Strategist & Competitive Intel. Tracks competitors, MCP spec shifts, CVEs, buyer signals. Updates `COMPETITORS.md`/`TRAJECTORY.md` and submits scored `PROPOSED` items to `QUEUE.md`. | Weekly (Mon 08:00, `$0` precheck) + manual | GitHub + Orca Chat. Never approves its own proposals or writes prod code. |
| **`chief`** (`ae479dd4-7421-40dd-a785-e3300b324033`) | `antigravity` (Gemini 4 Neon) | Engineering Director & Swarm Dispatcher. Reads `QUEUE.md`, writes disjoint worker specs, dispatches 1–2 parallel isolated `new-child` worktree workers on optimal OpenCode/Claude models, answers worker questions, opens PRs, and hands them to `uno`. | Weekdays 09:00 (`$0` precheck) + manual | GitHub (`linked`) + Orca Chat. Dispatches ONLY `APPROVED` items; never merges. |
| **`uno`** (`235d43ab-c210-4718-b321-7af3b86e5425`) | Existing bot upgraded (`claude` home; automations pinned to `opencode-go/qwen3.8-max`) | Verification Gatekeeper & Self-Healer. Runs `$0` `verify-pr.mjs`, performs 12-point independent cross-model audit, posts verification scorecards via `gh pr comment`, logs root-cause lessons to `LESSONS.md`, and hands CI/PR failures back to `chief`. | Event: `github.ci_failed` (`Pranavk098/arx`) + Weekdays 10:00 (`$0` precheck) | GitHub (`linked`) + Orca Chat. Authorized to post `gh pr comment` scorecards; NEVER merges, pushes to `main`, or publishes. |
| **`herald`** (`19e10e89-cde5-45be-81e3-9768507b92ee`) | `opencode` (`opencode-go/deepseek-v4.1-flash` / `glm-5.4`) | Benchmarks, Distribution & Enterprise Traction. Runs `$0` ARX scan campaigns on public MCP servers/skills, maintains public benchmark reports & 1-command demos, refreshes `METRICS.md`, drafts launch/outreach copy. | Wed & Fri 11:00 (`$0` precheck) + manual | GitHub + Orca Chat. Drafts/PRs only; never auto-publishes externally. |
| **`sentinel`** *(Phase 3 — not created yet)* | `claude` (Sonnet/Opus) or `opencode-go/kimi-k3.1-pro` | Weekly Red-Team & UX Adversary. Attacks newly changed ARX surfaces, tests `apps/control-plane` via Orca's embedded browser, files grounded bypasses & UX friction as `PROPOSED` issues. | Weekly Thu (`$0` precheck, Claude `<70%`) | Add once Epic 6 Batch 1–2 settles cleanly. |

**Channel Decision (Locked):** **GitHub + Orca Chat ONLY** (no Slack, no Linear — GitHub Issues + `.factory/QUEUE.md` give the full `$0` queue without extra sync overhead).

### 3.2 Budget & Multi-Pool Model Routing Strategy (Strict Money Constraint)
We researched and verified the exact limits of **OpenCode Go Plus ($40/mo)** and listed all live `opencode-go/*` models on this machine:
- **OpenCode Go Plus Mechanics:** Allocates **separate monthly dollar pools per individual model** (scaled ~2×–4× over $10 Go), throttled by rolling windows (**20% of a model's monthly pool per 5-hour window**, **50% per week**, resetting Mon 00:00 UTC). Keep Extra Usage **OFF** for `$0` surprise bills.
- **The Multi-Pool Multiplier:** Spreading factory jobs across 4–5 distinct `opencode-go/*` families (`deepseek`, `glm`, `qwen`, `kimi`, `minimax`, `gpt-*-luna`) multiplies throughput 4×–5× at `$0` extra spend.
- **Privacy Ban:** NEVER route private/commercial ARX code to `*-contributor` or `*-free` models (`beam-contributor`, `muse-spark-*-contributor`, `iceman-contributor-free`).
- **Role-to-Model Matrix (Locked in `.factory/BUDGET.md`):**
  - **Orchestration / PM / Strategy (`compass`, `chief`):** `antigravity` (Gemini 4 Neon) — preserves Gemini's generous limits for steering & delegation; fallback `opencode-go/kimi-k3.1-pro`.
  - **Core Multi-File Dev:** `opencode-go/deepseek-v4-pro` — pool-spread fallbacks `opencode-go/glm-5.4`, `opencode-go/qwen4-max`.
  - **Subagents / Small Tasks / Tests / Codemods / Docs (~80% of volume):** `opencode-go/deepseek-v4.1-flash` — fallbacks `opencode-go/glm-5.3-flash`, `opencode-go/qwen3.8-flash`, `opencode-go/minimax-m3.1-flash`.
  - **UI / Control-Plane / Benchmark Site Polish:** `opencode-go/glm-5.4` (fallback `glm-5.3`).
  - **Gatekeeping & Testing (`uno`):** `$0` `verify-pr.mjs` FIRST → `opencode-go/qwen3.8-max` or `opencode-go/gpt-6-luna` (OpenAI via OpenCode Go Plus!).
  - **Hard Security Dev / Red-Teaming / Product Polish (`#20`, `#24`, `#25`, `sentinel`):** `claude` (Sonnet/Opus) — **strictly harnessed** in isolated child worktrees + disjoint path lock + independent cross-model `uno` audit (neutralizes any unharnessed over-refactoring or test-weakening risk); fallback `opencode-go/kimi-k3.1-pro` / `opencode-go/grok-4.7`.
  - **Codex:** Idle / low-priority emergency only (no paid Codex subscription).
- **Five Anti-Burn Harness Guardrails:**
  1. `$0` `--precheck` script on every scheduled automation (`exit != 0` → `skipped_precheck` at `$0.00`).
  2. Automated quota circuit breaker (`.factory/scripts/budget-guard.mjs`): `GREEN (<70%, maxWorkers=2)`, `YELLOW (70–84%, maxWorkers=1, pause non-critical)`, `RED (>=85%, hard stop)`.
  3. Fresh sessions (`--runs-in new`) on every automation (no 150k-token chat snowballing).
  4. Max **3 verify-fix loop attempts** per worker before forced stop & escalation.
  5. Compact `.factory/*.md` Company Brain files + surgical single-issue worker specs.

### 3.3 Unified Product & Go-to-Market Roadmap (How We Take ARX Online Step-by-Step)
Fuses our go-to-market traction plan with the prior session's Epics 6–10 architecture audit:

1. **Epic 6 (`v2.1.0` — ACTIVE NOW): Hardening Closure, Empirical Credibility & Public Proof**
   - **Wave 6A — Bucket B Hardening (10 issues `#18–#27`):**
     - *Dry-Run:* `#23` (DONE — PR #29).
     - *Batch 1 (OpenCode Go Plus multi-pool):* `#21` (DONE — PR #33 + follow-up PR #36), `#26` (DONE — PR #35), `#18` (PR #34 open), `#22` (next).
     - *Batch 2 (Remaining Bucket B):* `#19` (DNS/port pinning in generated client wrappers), `#27` (`pg-wire` SCRAM-SHA-256-PLUS + SHA-pinned CI), plus harnessed Claude issues `#20` (RFC 5816 ESSCertID/EKU/pathLen), `#24` (transparent proxy ECH/SO_ORIGINAL_DST/DNS rate-limit), `#25` (Windows AppContainer HANDLE_LIST/BatBadBut).
   - **Wave 6B — Track 4 Empirical Credibility (`#1, #3, #4, #5`):**
     - `#3`: Held-out empirical evaluation of `arx compile` on unseen tasks (closes Gate-3 caveat).
     - `#4`: Re-run destructive-agency eval with non-deploy prompt.
     - `#1`: Expand held-out skill corpus to 200+ real-world skills + malicious corpus + paraphrase fuzzing.
     - `#5`: Blind external red-team, public bypass challenge, and first **3 outside design-partner runs**.
   - **Wave 6C — Public Traction & 5-Minute Enterprise Demo (`E6-PUB` — PR #37 already drafted by `herald`!):**
     - Publish reproducible *"State of MCP & Agent Skill Security"* report from `$0` ARX scans across public MCP servers & skills.
     - Ship 1-command local `apps/control-plane` + sample MCP fleet Docker demo + verify `npx @arx-sec/cli` & GitHub Marketplace Action onboarding.
   - **New Market Signal from `compass` (PR #32 open):** `E6-MCP26` — align ARX with the `MCP 2026-07-28` stateless core & OAuth `iss`/`aud` specification shift.

2. **Founder Market Gate #1 (Required Before Epic 7):**
   - All `#18–#27` closed, `#1/#3/#4` + `E6-PUB` published, and live buyer feedback collected from ≥3 outside engineers/design partners (`#5`).

3. **Gated Future Epics (Driven by `#5` Buyer Signal — Never Build Blindly):**
   - **Epic 7 (`v2.2.0`) — Focused Compliance Profiles (`--compliance`):** Declarative `arx.compliance.yaml` + Two-Column legal/auditor reporting + **top 12–15 highest-demand compliance rules for TS/JS, Python, and Terraform/K8s** first (rather than 55 rules across 5 languages before demand is proven).
   - **Epic 8 (`v2.3.0`) — Idiomatic Compliance Rewriting:** `RepoContextPack` convention fingerprinting + Tier-0 `$0` deterministic codemods (`4 → 15+`) + signed playbooks + Dual-Oracle compliance tests.
   - **Epic 9 (`v2.4.0`) — Large-Codebase Semantic Scale (100k → 10M LOC):** Persistent SQLite incremental symbol/taint index + affected-test selection (triggered by enterprise pilot scale).
   - **Epic 10 (`v3.0.0`) — Multi-Repo Fleet Operations & Compliance Pack SDK:** Durable control-plane multi-repo campaigns + declarative plugin SDK (triggered by enterprise fleet / acquirer demand).

---

## 4. Everything Achieved Up Until Now (Verified Live Snapshot: 2026-12-18)

### 4.1 Company Brain & `$0` Harness Built in Repo (`.factory/`)
- **Company Brain:** `.factory/VISION.md`, `.factory/TRAJECTORY.md`, `.factory/COMPETITORS.md`, `.factory/QUEUE.md`, `.factory/LESSONS.md` (`L-001..L-006`), `.factory/DECISIONS.md`, `.factory/BUDGET.md`, `.factory/METRICS.md`, `.factory/SETUP.md`.
- **Bot `SOUL.md` Templates:** `.factory/bots/uno.md`, `chief.md`, `compass.md`, `herald.md`, `sentinel.md`.
- **`$0` Harness Scripts (Zero External Deps, Node 24, Windows + Linux Tested):**
  - `.factory/scripts/budget-guard.mjs` — Live Orca quota inspector & Green/Yellow/Red circuit breaker.
  - `.factory/scripts/precheck.mjs` — Per-bot `$0` gate (`chief`, `uno`, `compass`, `herald`, `sentinel`).
  - `.factory/scripts/verify-pr.mjs` — Disjoint `--allowed-paths` lock, frozen `packages/ir/**` lock, anti-test-weakening & anti-contributor-model diff check, plus ARX build/typecheck/test/ci:guards/Watchman/deploy/release:smoke gauntlet.
- **Worker Spec Template / Dry-Run #1:** `.factory/specs/E6-23.md`.

### 4.2 Live Orca Bots & Active Automations (All 5 Enabled & Running)
All 4 core bots (`uno`, `chief`, `compass`, `herald`) are active in Orca with their `SOUL.md` charters loaded and **all 5 automations enabled and already executing autonomously**:

| Automation | ID | Bot | Model | Schedule / Trigger | Runs Completed |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **ARX Daily Dispatch** | `99281d34-feb1-4935-8616-ba25a35008a6` | `chief` | `antigravity` | Weekdays 09:00 (`precheck.mjs chief`) | 2 |
| **ARX CI Self-Healer** | `79b7584f-90e4-4b59-9d7d-2b0a03a07dbf` | `uno` | `opencode-go/qwen3.8-max` | Event: `github.ci_failed` (`Pranavk098/arx`) | 1 |
| **ARX Daily PR Gate** | `fbd238b5-6e35-4e53-a32c-4d6fc6f56f9a` | `uno` | `opencode-go/qwen3.8-max` | Weekdays 10:00 (`precheck.mjs uno`) | 2 |
| **ARX Weekly Strategy Brief** | `14012120-aafe-4dd3-af01-acbeb0f16414` | `compass` | `antigravity` | Mon 08:00 (`precheck.mjs compass`) | 1 |
| **ARX Traction & Metrics** | `a3b7d0c3-c774-4322-92f6-0cc31fe12193` | `herald` | `opencode` (`deepseek-v4.1-flash`) | Wed & Fri 11:00 (`precheck.mjs herald`) | 1 |

### 4.3 Real Autonomous Output Already Produced by the Factory (PRs #28–#38)
**Merged to `main` (5 PRs — 3 Bucket B security issues closed + Strategy + Factory Core):**
- **PR #28** (`MERGED`) — Phase 0 `.factory/` Company Brain & `$0` harness.
- **PR #29** (`MERGED`, closed `#23`) — Dry-Run #1: Azure Key Vault vault-label naming rules (`packages/enterprise-sinks`).
- **PR #31** (`MERGED`) — `compass` 2026-12-16 competitive & MCP landscape sweep updating `COMPETITORS.md`.
- **PR #33** (`MERGED`, closed `#21`) — Non-exportable Symbol brand on verified playbook bundles (`packages/remediation-harness`).
- **PR #35** (`MERGED`, closed `#26`) — Control-plane DNS-pinned delivery connect, port/quota/requeue limits & HA Postgres queue wiring (`apps/control-plane`).

**Open & Waiting at the Founder Review Gate (6 PRs — Ready to Review/Merge in Next Session!):**
- **PR #34** (`OPEN`, targets `#18`) — `fix(cedar-proxy): make tools/list hydration atomic and detect missing pinned tools`
- **PR #36** (`OPEN`, `#21` hardening follow-up) — `fix(remediation-harness): tighten verified playbook registry to module-private WeakSet`
- **PR #37** (`OPEN`, `E6-PUB`) — `herald`: **Public "State of MCP & Agent Skill Security" report + 1-command enterprise demo**
- **PR #38** (`OPEN`) — `herald`: Weekly `METRICS.md` refresh (2026-12-18) + traction drafts
- **PR #32** (`OPEN`) — `compass`: Proposes `E6-MCP26` (MCP `2026-07-28` stateless core & OAuth `iss`/`aud`)
- **PR #30** (`OPEN`) — Older Batch 1 queue-update PR (superseded by PRs #33/#35 merges; reconcile/update `.factory/QUEUE.md` cleanly and close or refresh PR #30!)

### 4.4 Remaining Open GitHub Issues (11 Total as of 2026-12-18)
- **Bucket B Hardening (7 remaining, 1 already in PR #34):** `#18` *(PR #34 open)*, `#19`, `#20`, `#22`, `#24`, `#25`, `#27`.
- **Track 4 Empirical Credibility (4 remaining):** `#1`, `#3`, `#4`, `#5`.

### 4.5 Current Live Quota / Budget Health (2026-12-18)
`node .factory/scripts/budget-guard.mjs` → **`GREEN (allowed=true, maxWorkers=2)`**
- **OpenCode Go Plus:** `session=2%`, `weekly=13%`, `monthly=68%` *(healthy; keep spreading across DeepSeek / GLM / Qwen / Kimi pools; watch 70% monthly Yellow threshold)*
- **Claude Pro:** `session=7%`, `weekly=40%` *(plenty of room for Batch 2 harnessed hard security issues `#20`, `#24`, `#25`)*

---

## 5. Exact Immediate Next Steps for the New Session

When starting the next session, hand it this file (`.factory/SESSION-HANDOVER-2026-12-18.md`) and execute in order:

1. **Clear the Founder Review Gate (6 Open PRs):**
   - Review `uno`'s scorecards & CI status on **PR #34** (`#18`), **PR #36** (`#21` WeakSet), **PR #37** (`E6-PUB` public benchmark & 1-command demo), **PR #38** (weekly `METRICS` + traction drafts), and **PR #32** (`compass` `E6-MCP26` proposal).
   - Merge approved PRs, then reconcile `.factory/QUEUE.md` (mark `#21`, `#26`, `#18`, `E6-PUB` as `DONE`, close/replace stale **PR #30**).
2. **Launch Epic 6 Wave 6A Batch 2 + Wave 6B:**
   - Flip remaining Bucket B issues (`#22`, `#19`, `#27` on OpenCode Go Plus; `#20`, `#24`, `#25` on harnessed Claude Pro while weekly `<70%`) to `APPROVED` in `.factory/QUEUE.md` (in clean disjoint batches of 2–3).
   - Decide whether to approve `compass`'s `E6-MCP26` (PR #32) for MCP `2026-07-28` readiness.
   - Start Wave 6B Empirical Credibility (`#3` held-out `arx compile` eval, `#4` non-deploy destructive agency, `#1` 200+ skill corpus).
3. **Take ARX Public / Online (Traction & Design-Partner Push — `#5`):**
   - Publish/verify `@arx-sec/cli` on npm & `.github/actions/verify-action` on GitHub Marketplace.
   - Review and manually publish `herald`'s `E6-PUB` *"State of MCP & Agent Skill Security"* report + 1-command enterprise Docker demo (from PR #37 / PR #38 drafts).
   - Run outreach to secure the first **3 outside design-partner runs (`#5`)** to clear **Founder Market Gate #1** before unlocking focused **Epic 7 (`--compliance`)**.
4. **Optional Phase 3 Factory Upgrades (Once Epic 6 Closes):**
   - Add **`sentinel`** (weekly adversarial red-team & Control-Plane browser UX bot) and create an Orca **"ARX War Room"** Bot Group combining `compass`, `chief`, `uno`, `herald`, and `sentinel`.
   - Note: Verify `compass` and `herald` GitHub Connect cards in Orca if their `linked` list does not yet show `GitHub`.

---

## 6. Reference Index (For Deep-Dive Context in New Sessions)

- **Factory Core:** `.factory/VISION.md`, `.factory/TRAJECTORY.md`, `.factory/COMPETITORS.md`, `.factory/QUEUE.md`, `.factory/LESSONS.md`, `.factory/DECISIONS.md`, `.factory/BUDGET.md`, `.factory/METRICS.md`, `.factory/SETUP.md`
- **Factory Master Plan Artifact (This Session):** `C:\Users\prana\.gemini\antigravity-cli\brain\8fccb1df-7c5e-4691-a38e-358a89453bc8\arx-bot-factory-plan.md`
- **Prior Engineering & Strategy Audit (Previous Session):** `C:\Users\prana\.gemini\antigravity-cli\brain\ccce54f2-6734-4494-9866-b3d065122231\arx-v1-product-audit-and-v2-strategy.md`
- **Core Repo Docs:** `README.md`, `THREAT-MODEL.md`, `docs/enterprise/05-OPEN-CORE-AND-COMMERCIAL-BOUNDARY.md`, `docs/enterprise/07-PILOT-ONBOARDING-CHECKLIST.md`, `docs/playbooks/FOUNDER-ENGINEERING-OS.md`, `docs/research/00-EXECUTIVE-SUMMARY.md`
