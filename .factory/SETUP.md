# ARX Bot Factory — Orca Setup & Bootstrap Guide (`SETUP.md`)

> Everything in `.factory/` is committed to Git so every Orca bot and worker shares the exact same Company Brain and `$0` harness.

## 1. Phase 1 Bootstrap (Upgrade `uno` + Create `chief` + Connect GitHub)

Open **`uno`'s Home Chat** in Orca and paste this single setup prompt (or send it via `orca orchestration send --to bot:uno`):

```text
You are being upgraded to ARX's Verification Gatekeeper & Self-Healing Bot for repo ARX (Pranavk098/arx, path C:\Users\prana\orca\workspaces\skill-mastery\doliolid).

Please do these 3 setup steps:
1. Read C:\Users\prana\orca\workspaces\skill-mastery\doliolid\.factory\bots\uno.md and replace your SOUL.md with it (keeping any personal preferences our owner previously set).
2. Run `orca bot connectors` — if GitHub is not connected yet, run `orca bot connectors --offer github` so our owner gets the 1-click Connect card.
3. Propose our Engineering Director bot `chief` by running:
   orca bot create --offer --name chief --purpose "ARX Engineering Director & Swarm Dispatcher reading .factory/QUEUE.md and dispatching disjoint coding workers" --agent antigravity --watches "APPROVED items in .factory/QUEUE.md and worker completions/escalations" --does "Writes disjoint worker specs, dispatches isolated child-worktree OpenCode/Claude workers per .factory/BUDGET.md, opens PRs for uno" --reports "PR readiness and escalations to Founder in Orca Chat and uno"
```

## 2. Phase 2 Bootstrap (After Dry-Run #1 Merges — Create `compass` & `herald`)

From **`chief`'s Home Chat** (or `uno`'s Home Chat), propose the next two bots:

```sh
# Strategy & Competitive Intel Bot (Gemini — weekly)
orca bot create --offer --name compass \
  --purpose "ARX Chief Strategist & Competitive Intelligence Bot keeping ARX ahead of AI/MCP security leaders" \
  --agent antigravity \
  --watches "Competitor releases, MCP spec shifts, AI-sec CVEs, and ARX trajectory gates" \
  --does "Updates .factory/COMPETITORS.md and .factory/TRAJECTORY.md and proposes scored epics into .factory/QUEUE.md" \
  --reports "Concise weekly Founder strategy brief in Orca Chat"

# Benchmarks, Docs & Enterprise Traction Bot (OpenCode Go Plus — 2x/week)
orca bot create --offer --name herald \
  --purpose "ARX Benchmarks, Distribution & Enterprise Traction Bot turning ARX v2+ into public proof and inbound adoption" \
  --agent opencode --model opencode-go/deepseek-v4.1-flash \
  --watches "Merged ARX releases, public MCP servers/skills, and .factory/METRICS.md cadence" \
  --does "Runs $0 ARX benchmark scans, polishes README/docs/demo PRs, updates METRICS.md, and drafts launch/outreach copy (draft-only)" \
  --reports "Benchmark PRs, weekly metrics, and draft posts to Founder in Orca Chat"
```

Once accepted, copy each bot's `SOUL.md` from `.factory/bots/<name>.md` into that bot's home.

## 3. Register `$0` Precheck-Gated Scheduled Automations (Start `--disabled` First!)

All automations MUST use `--runs-in new` (no token-bloat history) and `--precheck` (`$0` skip when idle or over quota):

```sh
# chief — daily weekday check (skips at $0 if no APPROVED items in QUEUE.md or budget RED)
orca automations create --bot chief --name "ARX Daily Dispatch" \
  --trigger weekdays --time 09:00 --runs-in new --disabled \
  --precheck "node C:/Users/prana/orca/workspaces/skill-mastery/doliolid/.factory/scripts/precheck.mjs chief" \
  --prompt "Read .factory/VISION.md, .factory/QUEUE.md, .factory/BUDGET.md, and .factory/LESSONS.md. Dispatch top disjoint APPROVED item(s) within budget-guard maxWorkers."

# uno — GitHub CI failure self-healing (after GitHub connector is linked)
orca automations create --bot uno --name "ARX CI Self-Healer" \
  --on "github.ci_failed in=Pranavk098/arx" --runs-in new --disabled \
  --prompt "Inspect the failed GitHub Actions run on Pranavk098/arx, diagnose root cause, log a lesson draft for .factory/LESSONS.md, and hand off a targeted fix brief to bot:chief."

# uno — daily PR gate check (skips at $0 if 0 open PRs and 0 failed CI runs)
orca automations create --bot uno --name "ARX Daily PR Gate" \
  --trigger weekdays --time 10:00 --runs-in new --disabled \
  --precheck "node C:/Users/prana/orca/workspaces/skill-mastery/doliolid/.factory/scripts/precheck.mjs uno" \
  --prompt "Audit open PRs on Pranavk098/arx using .factory/scripts/verify-pr.mjs and post 12-point verification scorecards."

# compass — weekly Monday strategy & competitor brief (skips at $0 if quota != GREEN)
orca automations create --bot compass --name "ARX Weekly Strategy Brief" \
  --trigger weekly --day 1 --time 08:00 --runs-in new --disabled \
  --precheck "node C:/Users/prana/orca/workspaces/skill-mastery/doliolid/.factory/scripts/precheck.mjs compass" \
  --prompt "Run the weekly competitive & trajectory sweep per SOUL.md, update .factory/COMPETITORS.md via PR if material changes exist, and post a <40-line Founder brief."

# herald — twice-weekly benchmarks & metrics (Wed/Fri, skips at $0 if quota != GREEN or idle)
orca automations create --bot herald --name "ARX Traction & Metrics" \
  --trigger "0 11 * * 3,5" --runs-in new --disabled \
  --precheck "node C:/Users/prana/orca/workspaces/skill-mastery/doliolid/.factory/scripts/precheck.mjs herald" \
  --prompt "Execute APPROVED herald/6B/6C items or refresh .factory/METRICS.md and draft benchmark/traction updates per SOUL.md."
```

Test each automation once manually with `orca automations run <id>` before removing `--disabled` via `orca automations edit <id> --enabled`.
