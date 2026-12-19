# ARX Autonomous Engineering Factory v2 — Architecture Report

**Author:** Principal AI Systems & Autonomous Software Factory Architect (dispatched worker, task_8e4be6d13c48)
**Date:** 2026-12-19
**Repo inspected (read-only):** `C:\Users\prana\orca\workspaces\skill-mastery\doliolid` (`Pranavk098/arx`, Orca repo id `4f3200f3-8291-4912-a265-90444e0aeafa`)
**Status:** Design blueprint. No repo file was modified. Everything below is a proposal for Founder-gated implementation.

**Hard invariants respected throughout (from `.factory/VISION.md` §3.6 and task constraints):**
- Human-only merge to `main`; human-only npm/Docker/Marketplace publish; human-only external emails/posts/disclosures; human-only spend.
- `$0` extra spend: flat-rate subscriptions only — OpenCode Go Plus multi-pool + Gemini Antigravity + Claude Pro. Extra pay-as-you-go stays OFF.
- NEVER route private ARX code to `*-contributor` or `*-free` models (privacy ban, `DECISIONS.md` 2026-12-16, enforced in `verify-pr.mjs` diff check).
- Frozen `packages/ir` boundary, frozen exit codes (0/1/2/3/4/5/10), Windows+Linux parity, verifiable-evidence-only wording.

---

## Part 0 — What Was Inspected (evidence base)

Every file below was read in full or in relevant part; line references are to the current `main` worktree.

| Artifact | Key facts extracted |
| :--- | :--- |
| `.factory/VISION.md` (25 ln) | North Star, unfair wedge (zero-telemetry + deterministic/crypto proof + 3-ring lifecycle), 6 non-negotiable invariants, human-only gates. |
| `.factory/TRAJECTORY.md` (40 ln) | v2.0.0 shipped; Epic 6 (`v2.1.0`) active: Wave 6A (10 Bucket B issues #18–#27), 6B (#1/#3/#4/#5 empirical credibility), 6C (public proof + 5-min demo); Market Gate #1 before Epics 7–10. |
| `.factory/BUDGET.md` (35 ln) | Go Plus per-model monthly dollar pools; rolling caps **20% of a model's monthly pool per 5h window, 50% per week (Mon 00:00 UTC reset)**; role→model routing table; GREEN/YELLOW/RED circuit breaker (70%/85%); max 2 workers GREEN (3 sprint push); max 3 verify-fix attempts; privacy ban. |
| `.factory/QUEUE.md` (38 ln) | Flat markdown table; 11 `PROPOSED` items awaiting Founder Sprint-Batch approval; status flips are manual; rule line already names `architect` and `sentinel` as proposers although neither is provisioned. |
| `.factory/DECISIONS.md` (15 ln) | Locked: GitHub+Orca Chat only; reuse `uno`; model strategy; contributor ban; Epic 6 first; Market Gate #1; `uno` scorecards via `gh pr comment`; **2026-12-19: Daily Founder Standup via single GitHub Standup Issue (1 comment/weekday when active)**; **2026-12-19: permanent Frontier Master Plan in `docs/sprints/ARX-FRONTIER-MASTER-PLAN.md` + Sprint-Batch approval**. |
| `.factory/LESSONS.md` (52 ln) | L-001 CRLF parity (guarded), L-002 test leakage (**NO automated guard**), L-003 legal wording (guarded), L-004 scope/anti-reward-hacking (guarded), L-005 multi-pool discipline (guarded), L-006 tight specs + two-speed verification (guarded). |
| `.factory/bots/*.md` (5 files) | SOUL templates for `chief`, `compass`, `uno`, `herald`, `sentinel`. **No `architect.md` exists.** `sentinel.md` is a Phase-3 template, not provisioned (confirmed by METRICS.md line 20). |
| `.factory/scripts/budget-guard.mjs` (156 ln) | Reads `orca account list --json`; summarizes **provider-level** `session/weekly/monthly` windows for opencode/claude/gemini (lines 84–88); `maxWorkers = 2` GREEN / 1 YELLOW / 0 RED (line 103). **No per-model pool awareness.** |
| `.factory/scripts/precheck.mjs` (165 ln) | `$0` gate per bot; parses QUEUE.md **with a regex over markdown table rows** (lines 35–60); supports chief/uno/compass/herald/sentinel only — `architect` returns exit 1 "Unknown bot" (line 147). |
| `.factory/scripts/verify-pr.mjs` (228 ln) | `$0` gauntlet: scope+IR lock, anti-test-weakening/anti-contributor diff integrity, then build→typecheck→test→ci:guards (+watchman:verify/deploy:verify/release:smoke in full mode), stop at first failure. Solid; keep as-is and extend. |
| `.factory/SETUP.md` (78 ln) | 5 automations registered: chief Daily Dispatch weekdays 09:00; uno CI Self-Healer on `github.ci_failed`; uno Daily PR Gate weekdays 10:00; compass Weekly Mon 08:00; herald Wed/Fri 11:00. **No standup automation, no sentinel automation, no architect.** |
| `.factory/METRICS.md` (34 ln) | Week 1: 5 PRs merged, 6 open at Founder gate; first-pass uno rate 100% (n=3); quota end-of-week: OpenCode 5h/wk/mo = 2%/13%/**68%**, Claude wk 40%, Antigravity 5h/wk 11%/57%; extra spend $0.00. |
| `.factory/COMPETITORS.md` (40 ln) | Last updated **2026-12-16** (3 days stale at inspection); rich battlecard + MCP 2026-07-28 spec shift + 5 active MCP CVEs; weekly-only refresh cadence. |
| `.factory/SESSION-HANDOVER-2026-12-18.md` (200 ln) | Full live state: 4 bots provisioned, 5 automations enabled, PRs #28–#38 history, **PR #30 stale queue-update conflict** (markdown queue edited by multiple actors), sentinel "not created yet". |
| `.factory/specs/E6-23.md`, `E6-MCP26.md`; `.factory/drafts/*` (3) | Worker spec format is good (ALLOWED_PATHS, lessons, DoD, verify command); drafts are correctly draft-only. |
| `package.json`, `scripts/ci-guards.mjs`, `benchmarks/watchman/manifest.json` | Gauntlet scripts exist (`ci:guards`, `watchman:verify`, `deploy:verify`, `release:smoke`, `benchmark:*`); ci-guards has 3 deterministic invariant checks; Watchman manifest is a **static** 30-attack suite with `releaseGate.attacksBlocked: 30` — nothing today grows it automatically. |
| `docs/sprints/` | SPRINT-00…06 exist; **`ARX-FRONTIER-MASTER-PLAN.md` referenced by DECISIONS/QUEUE does not exist on `main` yet** (presumably in an open PR). v2 must land it. |

---

## Part 1 — Brutal Diagnosis: Why the Current Factory Is Too Basic, Naive, and Slow

The v1 factory is a genuinely good *harness* (worktree isolation, `$0` prechecks, anti-reward-hacking diff checks, independent verification). But as an *engineering organization* it is a single-lane assembly line with a human bottleneck at every gear shift. Seven structural defects, each with evidence:

### D1. Flat queue = manual, serialized, conflict-blind scheduling
- `QUEUE.md` is a markdown table with no dependency edges, no file-lock graph, no lane concept. `chief` re-derives "what can run in parallel" every morning by eyeballing `Allowed Write Scope` against `orca worktree ps --json` (`chief.md` step 3). That is O(n²) human-style reasoning an LLM does inconsistently.
- Real consequence visible in the queue today: `E6-22` (`workflow-scanner` + `cedar-proxy`) and `E6-19` (`remediation-harness` + `cedar-proxy`) *appear* to conflict at directory granularity and would be serialized, even though their actual file sets inside `cedar-proxy` are almost certainly disjoint. Directory-granular locking wastes parallelism; no locking at all risks merge conflicts. v1 has neither file-level locks nor a conflict graph.
- `precheck.mjs` parses this table with string splitting (lines 35–60). Any formatting drift silently changes factory behavior. Multiple bots appending rows via PRs already produced one stale/conflicted queue PR (**#30**, handover §4.3). Markdown is a view, not a database — v1 uses it as a database.

### D2. One dispatch wave per day, hard-capped at 2 workers
- `chief` runs weekdays 09:00 only (SETUP.md). `budget-guard.mjs` line 103 caps `maxWorkers=2` (3 only during an explicit "sprint push" that requires human initiative). There is no second wave, no event-driven re-dispatch when a worker finishes at 09:40, no weekend utilization.
- Week-1 actuals: 5 merged PRs in ~4 days ≈ **1.25 PRs/day**, with 6 more pile up at the Founder gate. The bottleneck is not model capacity — it is dispatch frequency, worker cap, and per-item approval latency.

### D3. Provider-level budget blindness wastes the multi-pool multiplier
- BUDGET.md correctly documents that Go Plus has **separate per-model monthly pools** (9+ usable models). But `budget-guard.mjs` only reads *provider-aggregate* `opencodeGo.session/weekly/monthly` (lines 84–88). One hot model throttles the *entire factory* (`maxWorkers` collapses to 1 or 0) while 8 other pools sit idle.
- METRICS shows monthly at **68%** — two points from YELLOW, which would halve throughput factory-wide even if the aggregate is dominated by one or two models. The routing table in BUDGET.md is advisory prose; nothing measures per-model burn, nothing enforces rotation, nothing exploits flash pools for the ~80% mechanical volume they were designed for.
- Net effect: the factory pays for a 9-pool speedway and drives on one lane.

### D4. No architecture/research lane, no design bake-offs
- Specs are written by `chief` directly from GitHub issue text. There is no `architect` bot (QUEUE.md's rule line names one; `bots/architect.md` doesn't exist; `precheck.mjs` rejects it). No frontier research step, no two-way design competition, no spec compiler. Hard, ambiguous items (e.g., `E6-MCP26` stateless MCP core + OAuth `iss`/`aud`) get exactly one design — the first one an LLM improvises — and the proposal sat in PR #32 for days.
- For a security product whose moat is *correctness*, single-design-no-adversarial-review is the most expensive naive shortcut in the whole pipeline: a wrong design discovered by `uno` costs a full bounce cycle; discovered by a hostile CISO it costs the market.

### D5. Opposition intel is a weekly snapshot, not a continuous sensor
- `compass` runs Monday 08:00 only; `COMPETITORS.md` was last updated 12-16. In a week where MCP CVEs drop and incumbents ship (Snyk/agent-scan, Cisco mcp-scanner, MCP 2026-07-28 adoption), a 7-day latency means `herald`'s "24-hour rapid-response CVE demo" opportunity (COMPETITORS.md watch signal #4) is structurally impossible — the intel arrives up to 6 days late. No regulatory watch (OSCAL/NIST updates, EU AI Act timelines, HIPAA guidance) exists at all despite the enterprise-regulated wedge.

### D6. No automated red-team breaker loop
- `sentinel` exists only as a SOUL template: **not provisioned, no automation registered** (METRICS line 20, handover §3.1). Even as designed it is weekly-Thursday, Claude-quota-gated, and diff-focused only.
- The Watchman suite is static (30 attacks, fixed `releaseGate`). When a real break is found, nothing *automatically* converts it into a permanent fixture + regression test + release-gate increment. L-002 (test leakage) still has **no automated guard** three days after being logged. The learning loop is prose-first, code-second — the inverse of what a self-improving factory needs.

### D7. Scattered visibility + per-item Founder approvals = founder time sink
- Founder-facing surface today: Orca Chat briefs from 4 bots, PR scorecards, a weekly METRICS file, a markdown queue, and 6 open PRs to triage individually. The 2026-12-19 DECISIONS lock (single Daily Standup Issue comment) has **no implementing automation**. Sprint-Batch approval is locked in DECISIONS but the queue still flips per-item.
- Every `PROPOSED → APPROVED` flip is a separate human decision; every merge is a separate context switch. At 11 proposed items this is already 15–30+ min/day of pure coordination — before any actual review.

**Summary verdict:** v1 automates *tasks*; it does not automate *flow*. Throughput is capped by (a) 1 wave/day × 2 workers, (b) per-item human approvals, (c) provider-level throttling, and (d) absence of research/attack lanes that would catch defects before they consume verification cycles. v2 below removes all four caps while keeping every human-only gate intact.

---

## Part 2 — ARX Factory v2: Organization Design

### 2.1 Shape of the org

```
                        FOUNDER (15–20 min/day)
                          │  Sprint-Batch approval (1×/sprint)
                          │  Merge gate (batched, uno-green + sentinel-clear only)
                          │  Publish / external comms / spend (human-only, always)
                          ▼
   ┌─────────────── COMPANY BRAIN (Git, .factory/) ───────────────┐
   │ VISION / TRAJECTORY / DECISIONS / LESSONS / COMPETITORS      │
   │ sprints/sprint-NN.json (approved, immutable)                 │
   │ sprints/active-dag.json (live state, single-writer: chief)   │
   │ budget-ledger.json (per-model pool telemetry)                │
   │ guards.json (lesson → deterministic guard registry)          │
   └──────────────────────────────────────────────────────────────┘
        ▲            ▲             ▲             ▲            ▲
   compass      architect       chief        sentinel       uno ──── herald
   (intel)      (research/     (DAG swarm    (continuous   (verify/   (benchmarks/
                 bake-offs/     orchestrator) breaker)     heal/      docs/GTM)
                 spec compiler)                            standup)
                     │             │
                     ▼             ▼
            2 bake-off workers   3–4 parallel impl workers (ephemeral,
            (read-only, distinct  new-child worktrees, disjoint file locks,
             model families)      rotating Go Plus pools + harnessed Claude)
```

**Six persistent bots, one job each** (extends v1's "one agent, one job" rule; adds the two missing lanes):

| Bot | Agent / home model | Mission (tightly scoped) | Cadence | Writes allowed |
| :--- | :--- | :--- | :--- | :--- |
| **compass** — Opposition & Regulatory Intel | `antigravity` (Gemini) | Continuous competitor/spec/CVE/regulatory sensor; scored `PROPOSED` items; rapid-response briefs to herald. | Daily lightweight watch (07:30) + Monday deep sweep (08:00) + event-driven on high-signal keywords | `.factory/COMPETITORS.md`, `.factory/intel/*.md`, queue proposals via sprint-batch PR |
| **architect** — Frontier Research & 2-Way Design Bake-Offs + Spec Compiler | `antigravity` (synthesis/judging) | For every non-trivial approved item: research brief → **two independent designs from different model families** → deterministic rubric + cross-family judge → compiled worker spec + DAG node metadata. | On-demand when sprint batch contains `needsDesign` items (Tue–Thu waves) | `.factory/research/*.md`, `.factory/specs/*.md`, design artifacts in read-only worktrees |
| **chief** — Dynamic Sprint-DAG Swarm Orchestrator | `antigravity` | Sole writer of `active-dag.json`; computes ready-set from dependency + file-lock conflict graph; dispatches **3–4 parallel disjoint workers**; auto-rebase on main drift; opens PRs; routes lanes; renders QUEUE.md view. | Weekdays 09:00 wave 1 + 13:00 wave 2 + event-driven on `worker_done`/merge | `.factory/sprints/active-dag.json`, `.factory/specs/*` (dispatch metadata), `.factory/QUEUE.md` (generated view), PR creation |
| **sentinel** — Continuous Adversarial Harness & Product Red-Teamer | `claude` (harnessed, weekly <70%) → fallback `opencode-go/kimi-k3.1-pro` | Per-merge diff attacks within 24h; rotating deep surface audit; quickstart/UX friction; **every confirmed break → permanent Watchman fixture + regression test + gate increment**. | Daily breaker run 11:00 ($0 watchman first) + Thursday deep audit + per-merge event | `benchmarks/watchman/**` and test files **only via chief-dispatched fix workers**; findings as issues/PROPOSED tickets |
| **uno** — Independent Cross-Model Verifier, Self-Healer & Daily Standup Reporter | `$0 verify-pr.mjs` FIRST → `opencode-go/qwen3.8-max` (odd days) / `opencode-go/gpt-6-luna` (even days) — never the dev worker's family | Full gauntlet + 12-point audit; scorecards; bounce-to-chief self-heal (max 2); lesson→guard compiler; **natural Daily Founder Standup comment**. | On PR-ready event + weekdays 15:00 batch + `github.ci_failed` + 17:30 standup | PR comments, `.factory/LESSONS.md`, `.factory/guards.json`, standup issue comment |
| **herald** — Public Benchmarks, Pilot Assets, Docs & GTM | `opencode-go/deepseek-v4.1-flash` (bulk) + `glm-5.4` (polish) | `$0` scan campaigns, living "State of MCP & Agent Skill Security" report, 60-sec onboarding + 5-min demo verification, pilot onboarding assets, METRICS, draft-only launch/outreach. | Wed/Fri 11:00 + Sat 10:00 long campaign + Fri 16:00 GTM draft pack | `benchmarks/**`, `docs/**`, `README.md`, `.factory/METRICS.md`, `.factory/drafts/**` (all via PR) |

**Ephemeral worker pools (not bots):**
- **Impl pool:** 3–4 concurrent `new-child` worktree workers per wave, models rotated per pool ledger (§4). Max 3 verify-fix attempts (L-004/L-006 unchanged).
- **Bake-off pool:** 2 concurrent read-only design workers on *different* model families per architect run; outputs are design docs, never code.
- **Fix pool:** flash-tier workers spawned by chief for uno bounces, rebase conflicts, flaky-test repairs, and sentinel fixture PRs.

**Authority boundaries (unchanged from v1, restated because v2 adds power):** no bot merges to `main`, publishes, sends external comms, or spends money. `sentinel` never edits production code directly. `architect` never writes production code. `chief` never dispatches anything not inside a Founder-approved sprint batch. `uno` never weakens tests. All external artifacts remain drafts/PRs at the Founder Gate.

### 2.2 Why 6 bots and not 10
Each bot maps to one *lane* of the engineering value stream (sense → design → build → attack → verify → distribute). Merging lanes (v1's chief writing specs, v1's missing attack lane) is exactly what made v1 naive. Splitting further (separate "rebase bot", "metrics bot") would add coordination mail overhead without removing a bottleneck — the DAG engine script does the mechanical work at `$0`. Six persistent contexts + ephemeral workers is the minimum org that covers the full loop with independent checks (builder ≠ attacker ≠ verifier, three different model families).

---

## Part 3 — Dynamic Sprint-to-DAG Execution Engine

### 3.1 Approval model: Sprint-Batch, not per-item

1. **Sprint proposal (Monday, compass+architect+chief):** one PR containing:
   - `docs/sprints/ARX-FRONTIER-MASTER-PLAN.md` delta (the permanent plan locked in DECISIONS 12-19; must actually land on main),
   - `.factory/sprints/sprint-NN.json` — the full batch with scored items (compass's `Score = (EnterprisePull × Moat × SpeedToProof) / Effort`), recommended models, write scopes, dependency edges, and `needsDesign` flags,
   - a rendered human summary table (auto-generated by `dag-engine.mjs render`).
2. **Founder approves once per sprint** (~10–15 min): edits one field per item (`"status": "PROPOSED" → "APPROVED"`) or approves the batch PR wholesale. Merging that PR *is* the approval event. No per-item flips, ever.
3. `sprint-NN.json` is **immutable after approval** (scope changes require a new batch PR). `chief` expands it into `active-dag.json` live state.

### 3.2 Machine-readable DAG manifest

**`.factory/sprints/active-dag.json`** — single writer: `chief`. Every other bot reads; proposals go through sprint-batch PRs. This kills the PR #30-class markdown merge conflicts.

```jsonc
{
  "schemaVersion": "arx-dag/1",
  "sprint": "sprint-07",
  "sprintFile": ".factory/sprints/sprint-07.json",
  "baseRef": "origin/main",
  "mainShaAtPlan": "<sha>",
  "updatedAt": "2026-12-21T09:00:00Z",
  "writerLock": { "bot": "chief", "acquiredAt": "...", "ttlMinutes": 30 },
  "nodes": [
    {
      "id": "E6-22",
      "issue": 22,
      "lane": "impl",
      "status": "ready",            // pending|ready|running|attack|verify|gate|done|blocked|failed
      "dependsOn": [],
      "needsDesign": false,
      "specPath": ".factory/specs/E6-22.md",
      "allowedPaths": ["packages/workflow-scanner/src/graph-diff.ts",
                        "packages/workflow-scanner/test/**",
                        "packages/cedar-proxy/src/tool-node-kinds.ts"],
      "forbiddenPaths": ["packages/ir/**"],
      "fileLocks": ["packages/workflow-scanner/src/graph-diff.ts",
                     "packages/cedar-proxy/src/tool-node-kinds.ts"],
      "model": "opencode-go/qwen4-max",
      "pool": "qwen4-max",
      "worktree": null, "branch": "factory/e6-22-exact-host", "pr": null,
      "attempts": 0, "maxAttempts": 3,
      "rebaseCount": 0,
      "estimateWindows": 1
    },
    {
      "id": "E6-MCP26-DESIGN",
      "lane": "research",
      "status": "pending",
      "dependsOn": [],
      "needsDesign": true,
      "bakeOff": { "designerA": "opencode-go/deepseek-v4-pro",
                    "designerB": "opencode-go/qwen4-max",
                    "judge": "opencode-go/kimi-k3.1-pro" },
      "outputs": [".factory/research/E6-MCP26-design.md", ".factory/specs/E6-MCP26.md"]
    },
    {
      "id": "E6-MCP26",
      "lane": "impl",
      "status": "pending",
      "dependsOn": ["E6-MCP26-DESIGN"],
      "allowedPaths": ["packages/cedar-proxy/src/stateless/**",
                        "packages/mcp-ingest/src/**"],
      "model": "opencode-go/glm-5.4"
    },
    {
      "id": "E6-22-ATTACK",
      "lane": "attack",
      "status": "pending",
      "dependsOn": ["E6-22"],
      "owner": "sentinel",
      "scope": "diff-of-PR-for-E6-22"
    },
    {
      "id": "E6-22-VERIFY",
      "lane": "verify",
      "status": "pending",
      "dependsOn": ["E6-22", "E6-22-ATTACK"],
      "owner": "uno"
    }
  ]
}
```

Key properties:
- **File-level locks, not directory-level.** `allowedPaths` may use globs, but `fileLocks` enumerates the *exact* files the spec expects to touch (architect compiles them from the design; chief refines from the issue). Two nodes conflict only if their lock sets intersect (or a glob provably overlaps). `E6-22` and `E6-19` can now run in parallel despite both naming `cedar-proxy/**`, because their actual files differ. `verify-pr.mjs --allowed-paths` remains the enforcement backstop — the DAG planner is an optimization, the harness is the law.
- **IR barrier:** any node touching `packages/ir/**` requires an explicit `contractFreezeTag` approved by the Founder in the sprint batch, runs **solo** (barrier: no other running node), and gets `--allow-ir` only for that tag.
- **Attack and verify nodes are first-class DAG citizens** — the red-team step can't be silently skipped, and `gate` status is reachable only when both `*-ATTACK` (clear or findings-fixed) and `*-VERIFY` (uno PASS) are done.

### 3.3 Scheduler: `dag-engine.mjs` (new `$0` script, deterministic)

Commands (all pure Node 24, no deps, Windows+Linux, CRLF-safe per L-001):

| Command | Behavior |
| :--- | :--- |
| `plan --sprint sprint-NN.json` | Validate approved batch (models must be in the allowed routing table; **reject any `*-contributor`/`*-free` model at plan time**, not just diff time); expand attack/verify nodes; compute conflict graph; write `active-dag.json`. |
| `ready [--slots N]` | Emit the ready-set: `status=pending ∧ all dependsOn=done ∧ no file-lock/glob conflict with any running node ∧ IR-barrier respected`, ordered by (priority, critical-path length, pool health). Pure function of the manifest — chief never eyeballs overlaps again. |
| `advance --node <id> --event <started|done|failed|merged> ...` | State transition with invariants (e.g., `done` on impl requires PR number + green `verify-pr --quick` evidence; `gate` requires attack+verify done). Rejects illegal transitions loudly. |
| `rebase-check` | `git fetch origin main`; list running nodes whose branch base ≠ current main SHA; output rebase work orders for chief. |
| `render` | Regenerate `.factory/QUEUE.md` (human view) and the sprint summary table from JSON. Bots stop hand-editing the table. |
| `selftest` | Assert-based unit checks of the conflict matcher, ready-set, transition invariants (ponytail rule: new non-trivial logic ships with its check). |

**Dispatch loop (chief, event-driven + 2 scheduled waves):**
1. `$0` precheck (extended `precheck.mjs chief`: approved sprint exists ∧ ready-set non-empty ∧ per-model budget GREEN).
2. `dag-engine ready --slots N` where `N = min(4, count of healthy distinct pools matching ready nodes)` (§4).
3. For each ready node: write/refresh spec → `orca orchestration worker-start --worktree new-child --agent opencode|claude --model <pool-rotated> --spec-file ...` → `advance --event started`.
4. On `worker_done`: green quick-gauntlet → open PR → spawn/queue `*-ATTACK` (sentinel) and `*-VERIFY` (uno) → `advance`. Failed → attempts++ → bounce to fix pool (flash model) → at 3 attempts: `blocked` + lesson + Founder escalation in next standup.
5. On merge event (Founder merged): `advance --event merged` → unblock dependents → `rebase-check` → clean worktrees.

**Auto-rebase on main drift:**
- Trigger: any merge to main (event) or pre-wave `rebase-check`.
- For each running branch: in its worktree, `git fetch && git rebase origin/main`. Clean → re-run `verify-pr --quick` ($0) → continue. Conflict → chief hands the *exact conflicting files* back to the owning worker as a bounded fix task (counts against the 3-attempt cap); after 2 failed auto-rebases on one node → `blocked` + escalate. Never force-push over a conflict; never rebase a branch that is already at the Founder gate (freeze it; if main drift breaks it, uno re-verifies post-merge-rebase as a new patch).

### 3.4 The three-lane routing pipeline (six stages)

```
[1 RESEARCH]      compass intel + architect frontier brief        (Gemini + flash bulk)
      ▼
[2 SPEC/BAKE-OFF] architect: 2 designs (distinct families) →      (pro pools A/B + judge C)
                  deterministic rubric + cross-family judge →
                  compiled spec + fileLocks + DAG nodes
      ▼
[3 PARALLEL IMPL] chief: 3–4 disjoint workers, pool-rotated       (Go Plus 9-pool rotation;
                  new-child worktrees, quick-gauntlet in-loop       harnessed Claude for hard security)
      ▼
[4 RED-TEAM]      sentinel: diff-scoped attack on the PR branch   (Claude <70% wk, else kimi)
                  + Watchman replay; break → fixture + ticket
      ▼
[5 VERIFY]        uno: $0 full gauntlet + independent cross-model (qwen3.8-max / gpt-6-luna,
                  12-point audit + scorecard                        never the dev's family)
      ▼
[6 FOUNDER GATE]  batched merge decisions in the Daily Standup;   (HUMAN ONLY)
                  publish/external/spend remain human-only forever
```

Bake-off rubric (deterministic-first, so judging isn't LLM handwaving — mirrors ARX's own product philosophy):
1. **Hard filters ($0):** does the design respect IR boundary, frozen exit codes, cloud-SDK isolation, cross-platform parity? Any violation → disqualified.
2. **Scored axes (judge model, structured JSON output):** invariant-safety (×3), attack-surface minimization (×3), testability/proof-chain fit (×2), implementation effort in worker-windows (×1), pool cost (×1).
3. **Tie-break:** lower estimated token effort wins; if still tied, the design with more deterministic verification hooks wins. Judge must cite concrete file/line evidence for every score; uno spot-audits one bake-off per sprint.
4. Bake-offs run **only** for `needsDesign` items (new surfaces, protocol shifts, crypto/OS work). Mechanical fixes skip straight to spec — don't burn pro pools on ceremony.

---

## Part 4 — Credit-Maximizing Multi-Pool Schedule

### 4.1 Fix the measurement first: per-model budget-guard v2

`budget-guard.mjs` v2 changes (backward-compatible CLI):
- Read **per-model** windows from `orca account list --json` where exposed. Where Orca only exposes provider aggregates, maintain `.factory/budget-ledger.json`: every `worker-start` and automation run appends `{ts, bot, model, estTokens, lane}`; the guard computes conservative per-model burn estimates and reconciles against provider aggregates weekly. (Flag: verify the per-model API surface during Phase 1; the ledger fallback makes the design robust either way.)
- Tier **per model**, not per provider: GREEN <70%, YELLOW 70–84%, RED ≥85% of that model's normalized 5h/weekly/monthly windows.
- `maxWorkers = min(4, number of distinct GREEN pools that match the ready-set's routing needs)`; a RED pool removes only its own lane. Factory-wide hard stop only when *all* candidate pools are RED or Claude/Gemini are RED for their exclusive lanes.
- Output a **routing hint per pool** (`qwen4-max: GREEN 5h=12% wk=22% mo=41% → eligible for core dev`) that chief consumes mechanically.
- Keep fail-closed behavior for SEV0 automations; keep `$0` precheck contract (exit ≠ 0 → `skipped_precheck`).

### 4.2 The cap math (why 3–4 parallel × 2 waves is safe)

- Caps: **20% of a model's monthly pool per 5h window; 50% per week** (Mon 00:00 UTC reset). These are ceilings, not targets. A tight v1-calibrated worker run (single issue, exact files, ≤3 verify loops — L-006 dry-run finished in <5 min) burns a small single-digit % of a monthly pool. The ledger calibrates actual per-run burn in week 1 of v2.
- Planning budget: **≤2 heavy windows per model per day**, weekly ledger target **≤35% per model** (headroom under the 50% cap), monthly ≤80%. With 9 Go Plus pools that is up to ~18 heavy windows/day of headroom; the factory plans **6–8 worker-windows/day** (3–4 parallel × 2 waves) plus flash-tier fix workers — comfortably inside caps even if estimates are 2× off.
- Weekly reset dynamics: schedule the heaviest pro-pool work **Mon–Wed** (fresh weekly budget); Thu–Fri favor flash pools + verification; weekend = `$0` CLI campaigns + cheap fuzzing only.
- Claude Pro is the scarce lane: **≤2 harnessed Claude windows/day, only while weekly <70%** (sentinel precheck already enforces strict-GREEN). Hard security issues (#20/#24/#25 class) and Thursday deep red-team get priority; everything else falls back to `kimi-k3.1-pro`.
- Gemini/Antigravity: orchestration, synthesis, bake-off judging, intel — generous limits, but keep `--runs-in new` and compact-brain rules (no whole-repo reads; exact files + 3–5 lesson IDs, BUDGET.md law 3).

### 4.3 Pool role assignments (9 Go Plus pools + Gemini + Claude)

| Pool | Factory role | Lane |
| :--- | :--- | :--- |
| `deepseek-v4-pro` | Core multi-file security dev, bake-off designer A | impl / research |
| `glm-5.4` | Core dev rotation + UI/control-plane/benchmark-site polish, bake-off designer B | impl / herald |
| `qwen4-max` | Core dev rotation (current session model), bake-off designer B alt | impl |
| `kimi-k3.1-pro` | Bake-off judge (independent family), sentinel fallback, orchestration fallback | research / attack |
| `deepseek-v4.1-flash` | ~80% mechanical volume: tests, codemods, small fixes, docs, corpus expansion, herald bulk | impl-fix / herald |
| `glm-5.3-flash` | Fix-pool rotation, rebase-conflict repairs | impl-fix |
| `minimax-m3.1-flash` | Fix-pool rotation, flaky-test repair, fixture authoring | impl-fix / attack-fix |
| `qwen3.8-max` | **uno verifier (odd days)** — independent of dev families | verify |
| `gpt-6-luna` | **uno verifier (even days)** + research bulk synthesis fallback | verify / research |
| `antigravity` (Gemini) | compass, chief, architect homes; synthesis & judging | sense / orchestrate |
| `claude` (Pro, harnessed) | Hard security dev (#20/#24/#25 class), sentinel deep audits | impl-hard / attack |

Independence rule (verifier ≠ builder family) is enforced at `plan` time: the DAG rejects a verify node whose model family matches the impl node's. `qwen3.8-max`/`gpt-6-luna` are reserved for uno so dev rotation never collides with the gate.

### 4.4 Exact weekly cadence (all automations: `--runs-in new` + `$0` precheck)

**Weekdays (Mon–Fri):**

| Time | Bot / automation | Model lane | Precheck skip condition ($0) |
| :--- | :--- | :--- | :--- |
| 07:30 | compass **Daily Intel Watch** (new) | Gemini | No new CVE/spec/competitor/regulatory signal since last watch (keyword feed diff, `$0`) |
| 08:00 Mon | compass **Weekly Deep Sweep** (existing) + sprint-batch proposal prep | Gemini | COMPETITORS.md <5d old and no material signal |
| 08:30 Tue–Thu | architect **Bake-Off Lane** (new) | Gemini + 2 pro pools + judge | No `needsDesign` items in active sprint |
| 09:00 | chief **Wave 1** (existing, upgraded to DAG engine) | 3–4 rotated pools | No approved sprint / empty ready-set / all candidate pools RED |
| 11:00 | sentinel **Daily Breaker** (new) | $0 Watchman first → Claude (<70% wk) else kimi | No new merges since last breaker ∧ no open attack nodes |
| 11:00 Wed/Fri | herald **Traction & Metrics** (existing) | flash + glm-5.4 | No APPROVED herald items ∧ METRICS fresh |
| 13:00 | chief **Wave 2 + Rebase/Unblock** (new) | flash fix pool + rotated pro | Empty ready-set ∧ no rebase orders ∧ no bounces |
| 15:00 | uno **Verify Batch** (existing 10:00 moved; event-driven runs remain immediate) | qwen3.8-max / gpt-6-luna alternating | 0 PRs in `verify` status ∧ 0 failed CI |
| 17:30 | uno **Daily Founder Standup** (new, implements DECISIONS 12-19) | qwen3.8-max (small) | Zero activity day (no merges, no gate-ready PRs, no blockers, no asks) → silent |
| event | uno **CI Self-Healer** (existing `github.ci_failed`) | qwen3.8-max | — (event-gated) |
| event | chief **worker_done / merge handler** | Gemini | — (event-gated) |

**Weekend:**

| Time | Bot / automation | Model lane | Purpose |
| :--- | :--- | :--- | :--- |
| Sat 10:00 | herald **Long Benchmark Campaign** (new) | `$0 arx scan` + flash synthesis | Refresh 50→200-repo public corpus scans; no Founder needed (scans are read-only public) |
| Sat 14:00 | sentinel **Corpus Fuzz & Fixture Gardening** (new) | kimi / minimax-flash | Paraphrase fuzzing over Watchman fixtures (#1 fuel), quarantine flaky fixtures, grow attack corpus |
| Sun | **Idle** except SEV0 self-heal + budget-RED alerts | — | Founder rest day; factory accrues no quota burn |
| Mon 00:00 UTC | (weekly reset) → heavy pro-pool nodes auto-scheduled first in Wave 1 | — | Exploit fresh 50% weekly budgets |

**Quota-aware behavior:** YELLOW pool → that pool's nodes defer to next wave and chief routes to the next GREEN pool in the same role class; RED pool → lane paused, standup reports it; all-pools RED → factory idle at `$0`, only SEV0 human-escalation path remains. herald/sentinel skip on YELLOW as today (they are non-critical lanes).

---

## Part 5 — Self-Healing & Self-Improving Factory Loop

**Principle: a failure is not closed until it has become a deterministic guard.** LESSONS.md already says "if a lesson can be enforced deterministically, turn it into code" — v2 makes that a *pipeline with an owner and a registry*, not a suggestion.

### 5.1 Guard compiler pipeline (owner: uno; executors: fix-pool workers)

```
failure event ──► L-NNN entry ──► classify ──► guard PR ──► guards.json ──► gauntlet grows
(uno FAIL / CI red /    (Trigger, RootCause,   (decision      (flash worker,    (registry:      (every future
 sentinel break /      PermanentRule,         tree below)     disjoint scope,   lesson→guard→    run starts
 flaky test /          GuardTarget)                           uno-verified)     test→PR)         further ahead)
 Founder rejection)
```

Classification decision tree (deterministic, in `guard-compiler.mjs` proposal logic):

| Failure class | Permanent guard target | Example |
| :--- | :--- | :--- |
| Repo-wide invariant violated (wording, SDK leak, IR boundary, exit codes) | new rule in `scripts/ci-guards.mjs` | L-003 pattern |
| Diff-level reward-hacking (skip/only/ts-ignore/contributor model/scope leak) | new check in `.factory/scripts/verify-pr.mjs` | L-004 pattern |
| Adversarial bypass of ARX detection/verification | **new Watchman fixture** (`benchmarks/watchman/fixtures/A<n>-<class>/` + manifest entry with `expectedGate`/`expectedVerdict`/`expectedReasonPattern`) + bump `releaseGate.attacksBlocked` | sentinel break on cedar-proxy |
| Behavioral regression in a package | focused Vitest regression test in the owning package (exact failing input → exact expected output/exit code) | L-001 pattern |
| Empirical-integrity / process failure | new `$0` check in benchmarks validation or precheck/DAG policy | **L-002 (currently unguarded): add a held-out fixture overlap detector to `benchmarks/validate-suites.mjs` — first guard-compiler ticket in v2** |
| Flaky test (same test fails ≥2× in 7 days without related code change) | quarantine *ticket* (never skip/delete — verify-pr blocks that) + determinism fix worker (seed/clock/temp-path/CRLF) | Windows timeout flakes in METRICS week-1 benchmark (3×180s) |

**`.factory/guards.json` registry** (new): `{ lessonId, guardType, file, testOrFixtureId, addedByPR, addedAt }`. uno audits it weekly: every lesson with `Automated Guard: No` automatically becomes a `PROPOSED` guard ticket in the next sprint batch. Coverage metric goes into METRICS (`guarded lessons / total lessons`, target 100% of guardable lessons).

### 5.2 Sentinel breaker loop (continuous, not weekly)

1. **Per-merge:** within 24h of any main merge, sentinel attacks the diff (new/changed security surfaces first) + replays the `$0` Watchman suite against the new build.
2. **Daily 11:00 breaker:** `$0` watchman:verify + quickstart smoke in a clean temp dir; only escalates to LLM attack reasoning when `$0` checks or diff heuristics flag something.
3. **Every confirmed break** (grounded: file/line + repro payload + severity, per sentinel.md rule 3) produces, in one PR: (a) the failing Watchman fixture or Vitest regression, (b) the L-NNN entry, (c) a `PROPOSED` fix ticket scored by compass's rubric. SEV0/SEV1 → immediate handoff to uno+chief and a standup interrupt (§6).
4. The release gate ratchets: `attacksBlocked` only ever grows. The factory's own product hardens itself — this is ARX's proof-chain philosophy applied to ARX's factory.

### 5.3 Weekly factory retro (uno, `$0`-first, 15 min of tokens max)

From DAG history + ledger: first-pass verify rate, avg attempts/node, wall-time per lane, rebase frequency, per-model utilization vs caps, guard coverage, founder-minutes spent. Output: ≤3 process lessons → guards or DECISIONS proposals. This is the Learning Loop applied to the factory itself, with numbers instead of vibes.

---

## Part 6 — Zero-Spam Founder Interface (15–20 min/day)

**One inbox, two rituals, four interrupt conditions. Everything else is silent.**

### 6.1 Ritual 1 — Sprint-Batch approval (once per sprint, ~10–15 min, Monday)
Single PR: master-plan delta + `sprint-NN.json` + auto-rendered summary (item, score, model, pool cost estimate, write scope, dependencies, risk flags, bake-off verdicts). Founder flips one status field per item or approves the batch. That is the *only* planning approval surface — no per-item QUEUE flips, no chat negotiations.

### 6.2 Ritual 2 — Daily Standup (weekday 17:30, ~5–10 min, one GitHub issue comment)
Implements the locked 2026-12-19 DECISIONS entry. A single pinned issue **"ARX Daily Standup"**; uno posts **one natural-language comment per active weekday** (silent on idle days — precheck enforced). Format (prose, not bot-spam; no per-PR pings anywhere else):

> **Shipped today:** merged PRs + closed issues, one line each.
> **Ready for your merge (2-min decisions):** PR links with uno scorecard ✓ and sentinel-clear ✓, one-line summaries — batched, oldest first.
> **Tomorrow:** next DAG wave (3–4 items), any bake-off verdicts.
> **Needs you (only what a human must do):** sprint-batch approval if due; publish/external actions queued as drafts (e.g., benchmark report publish, design-partner email); contract-freeze request if any.
> **Health:** one line — pool tiers, quota %, blockers/escalations if any.

Founder merge flow: open standup → click each gate-ready PR → scorecard already there → merge. Target ≤2 min/PR, batched once/day. Publish/emails/posts remain manual Founder actions performed from herald's drafts — never automated.

### 6.3 Interrupts (the only things allowed to ping outside the standup)
1. **SEV0** security break (sentinel/uno) — immediate Orca Chat + standup flag.
2. **Budget RED / fail-closed** factory stop.
3. **3-strike worker escalation** (node blocked after max attempts).
4. **IR contract-freeze request** (blocks a whole barrier lane).

All other questions bot-to-bot mail resolves itself; worker questions go to chief, not the Founder. Orca Chat stays quiet by default; GitHub standup issue is the single source of daily truth; METRICS.md remains the weekly archive.

**Time budget check:** 10–15 min Monday (sprint) amortized ≈ 2–3 min/day + 5–10 min standup/merges + rare interrupts ≈ **15–20 min/day** — versus v1's per-item approvals + 6-PR triage + 4-bot chat noise.

---

## Part 7 — Migration Plan (Founder-gated, 4 phases, all work via the factory itself)

**Phase 0 — Reconcile & land the blueprint (Founder + one chief batch, ~1 day):**
- Merge/clear the 6 open gate PRs (#34/#36/#37/#38/#32, close stale #30) per handover §5.
- Land `docs/sprints/ARX-FRONTIER-MASTER-PLAN.md` on main (currently referenced but absent) including this v2 blueprint as its Factory section.
- Founder approves the v2 migration sprint batch (the scripts below are `.factory/**`-scoped, disjoint, flash-tier).

**Phase 1 — Harness v2 (`$0` scripts, built by 3–4 disjoint flash workers):**
- `budget-guard.mjs` v2 (per-model tiers + ledger) + `budget-ledger.json`.
- `dag-engine.mjs` (plan/ready/advance/rebase-check/render/selftest) + `active-dag.json` schema + `sprint-NN.json` for the first v2 sprint.
- `precheck.mjs` v2: add `architect`, DAG-aware chief gate, standup activity gate, per-model routing.
- `guard-compiler.mjs` proposal logic + `guards.json`; first ticket: deterministic guard for L-002.
- `standup.mjs` renderer (activity detection + natural-language comment assembly; uno posts via `gh issue comment`).
- QUEUE.md becomes generated output; bots' SOULs updated to stop hand-editing it.

**Phase 2 — Provision the two missing bots + automations:**
```sh
orca bot create --offer --name architect \
  --purpose "ARX Frontier Research & 2-Way Design Bake-Off bot compiling winning designs into disjoint worker specs and DAG nodes" \
  --agent antigravity \
  --watches "needsDesign items in approved sprint batches; frontier MCP/spec/research shifts" \
  --does "Runs 2-design bake-offs on distinct model families with cross-family judging; compiles specs + fileLocks into .factory/specs and sprint DAG nodes" \
  --reports "Bake-off verdicts and compiled specs to chief; research briefs to Founder via standup"

orca bot create --offer --name sentinel \
  --purpose "ARX Continuous Adversarial Harness & Product Red-Teamer turning every break into a permanent Watchman fixture" \
  --agent claude \
  --watches "Every merge to main; daily breaker schedule; rotating core surfaces" \
  --does "Diff-scoped attacks, $0 Watchman replay, quickstart/UX friction checks; authors fixture+regression PRs via chief; files grounded SEV-scored findings" \
  --reports "SEV0/1 immediately to uno+chief; everything else in the Daily Standup"
```
- Copy SOULs from `.factory/bots/architect.md` (new) and `sentinel.md` (exists; upgrade to continuous cadence).
- Register new automations per §4.4 **`--disabled` first**, test each with `orca automations run <id>`, then enable. Keep all 5 existing automations (chief/uno gates upgraded in place).
- Create the pinned "ARX Daily Standup" GitHub issue; register uno's 17:30 standup automation.

**Phase 3 — First v2 sprint (calibration):**
- Batch: remaining Bucket B (#19, #20, #22, #24, #25, #27) + `E6-MCP26` (with bake-off — it's the canonical `needsDesign` case) + Track 4 kickoff (#1 corpus on flash, #3 held-out eval).
- Run the full 6-stage pipeline end-to-end; calibrate ledger per-run burn, DAG wall-times, and founder-minutes against the 15–20 target. Adjust caps/slots from data, not guesses.

**Phase 4 — Continuous loops on:**
- Per-merge sentinel attacks, daily compass watch, guard-compiler coverage drive (L-002 first), weekly retro, Saturday long campaigns. Market Gate #1 tracking stays with compass; Epics 7–10 remain gated.

### Risks & mitigations
| Risk | Mitigation |
| :--- | :--- |
| Orca may not expose per-model quota windows | Ledger-estimate fallback (§4.1); conservative caps; reconcile weekly against provider aggregates |
| `active-dag.json` writer crash / stale lock | `writerLock` TTL 30 min; `advance` refuses writes under stale lock; chief re-acquires idempotently; manifest is regenerable from sprint file + PR/branch state |
| File-lock prediction wrong (worker touches unexpected file) | `verify-pr.mjs --allowed-paths` remains the hard enforcement; violation = attempt burned + lesson; locks refined from actual diffs each sprint |
| Rebase storms on fast-moving main | Batch merges at the daily gate (main moves ≤1×/day in practice); rebase only running branches; gate-frozen branches never auto-rebased |
| Bake-off token burn | Only `needsDesign` items; 2 designers + 1 judge, read-only, capped outputs; rubric hard-filters run `$0` first |
| Markdown→JSON migration drift | `render` regenerates QUEUE.md; precheck v2 reads JSON only; one-time reconciliation PR in Phase 0 |
| More bots = more chat spam | Standup is the only daily Founder surface; interrupt whitelist (§6.3); bot-to-bot mail never copies Founder except the 4 interrupt classes |

### Invariant compliance map
| Invariant | v2 mechanism |
| :--- | :--- |
| Human-only merge | `gate` status reachable only by Founder merge event; no bot has merge authority; standup batches decisions |
| Human-only publish / external comms / spend | herald drafts-only (unchanged); extra usage OFF; all automations `$0`-prechecked; ledger tracks burn, never purchases |
| No `*-contributor`/`*-free` on private code | Rejected at DAG `plan` time + existing verify-pr diff check + BUDGET routing table |
| IR boundary / exit codes / parity / wording | Bake-off hard filters, IR barrier nodes with contract-freeze tags, existing ci-guards + full gauntlet unchanged |
| Verifiable evidence only | Bake-off judges cite file/line; sentinel findings require repro payloads; guard registry makes lessons executable; uno scorecards remain the merge currency |

---

## Appendix A — v1 → v2 delta summary

| Dimension | v1 (today) | v2 |
| :--- | :--- | :--- |
| Bots | 4 provisioned (+1 unprovisioned template) | 6 provisioned + ephemeral impl/bake-off/fix pools |
| Queue | Flat markdown, regex-parsed, hand-edited, per-item approval | Immutable sprint JSON + live DAG manifest, generated markdown view, Sprint-Batch approval |
| Parallelism | 2 workers, 1 wave/day, directory-overlap eyeballing | 3–4 workers, 2 waves/day + event-driven, file-lock conflict graph, dependency auto-sequencing |
| Main drift | Manual | Auto-rebase with bounded retries + quick-gauntlet re-verify |
| Budget | Provider-aggregate tiers; one hot model throttles all | Per-model tiers + ledger; pool rotation across 9 Go Plus pools; Gemini orchestration; harnessed Claude scarcity lane |
| Design quality | Single improvised design per issue | 2-way cross-family bake-offs + deterministic rubric + spec compiler |
| Intel | Weekly Monday snapshot | Daily watch + weekly deep sweep + regulatory lane + event-driven rapid response |
| Red-team | Weekly template, not provisioned; static 30-attack suite | Continuous per-merge breaker; every break ratchets Watchman gate permanently |
| Learning | Prose lessons, 1 unguarded | Guard-compiler pipeline + guards.json registry + coverage metric + weekly retro |
| Founder time | Per-item approvals + scattered chat/PR triage | 15–20 min/day: sprint batch + one standup comment + 4 interrupt classes |

*End of report. Written outside the repository per task constraints; repo untouched.*