# ARX Bot Factory — Budget & Model Routing Policy (`BUDGET.md`)

> **Hard Goal:** Near-$0 marginal spend beyond existing subscriptions (**Gemini / Antigravity + OpenCode Go Plus $40/mo + Claude Pro**). Extra pay-as-you-go usage stays **OFF**.

## 1. OpenCode Go Plus Pool Mechanics & Flash-First Rule
- **FOUNDER RULE (2026-12-19 — STRICT):** **NEVER dispatch heavy usage-consumption OpenCode models (`deepseek-v4-pro`, `qwen4-max`, `glm-5.4`, `kimi-k3.1-pro`, `qwen3.8-max`, `gpt-6-luna`, `grok-4.7`) on any subagent or worker UNLESS explicitly instructed by the Founder.** Default ALL OpenCode subagents and workers to lightweight **Flash** pools (`deepseek-v4.1-flash`, `glm-5.3-flash`, `qwen3.8-flash`, `minimax-m3.1-flash`).
- **Monthly per-model dollar pools** (Go Plus = ~2×–4× base Go pools).
- **Rolling caps:** 20% of a model's monthly pool per 5-hour window; 50% per week (resets Mon 00:00 UTC).
- **Rule:** Spread parallel workers across distinct Flash model families so no single 5-hour pool throttles the factory.
- **Privacy Ban:** NEVER select `*-contributor` or `*-free` models (`beam-contributor`, `muse-spark-*-contributor`, `iceman-contributor-free`).

## 2. Verified Role-to-Model Routing Table (Flash-First Default)

| Responsibility | Default Model | Pool-Spread Fallbacks | Heavy Escalation (Founder-Instructed ONLY) |
| :--- | :--- | :--- | :--- |
| **Orchestration, PM & Strategy** (`compass`, `chief`, `architect`) | `antigravity` (Gemini 4 Neon) | `opencode-go/deepseek-v4.1-flash` | `opencode-go/kimi-k3.1-pro` *(only if Founder instructs)* |
| **Core Feature Dev & Multi-File Implementation** | `opencode-go/deepseek-v4.1-flash` | `opencode-go/glm-5.3-flash`, `opencode-go/qwen3.8-flash`, `opencode-go/minimax-m3.1-flash` | `opencode-go/deepseek-v4-pro` / `qwen4-max` / `glm-5.4` *(only if Founder instructs)* |
| **Subagents / Tests / Codemods / Docs / Benchmarks** | `opencode-go/deepseek-v4.1-flash` | `opencode-go/glm-5.3-flash`, `opencode-go/qwen3.8-flash`, `opencode-go/minimax-m3.1-flash` | Never needed |
| **UI / Control-Plane / Benchmark Site** | `opencode-go/glm-5.3-flash` | `opencode-go/deepseek-v4.1-flash` | `opencode-go/glm-5.4` *(only if Founder instructs)* |
| **Testing, Gatekeeping & Self-Healing** (`uno`) | `$0` `verify-pr.mjs` FIRST → `opencode-go/qwen3.8-flash` | `opencode-go/glm-5.3-flash`, `opencode-go/minimax-m3.1-flash` | `opencode-go/qwen3.8-max` / `gpt-6-luna` *(only if Founder instructs)* |
| **Research & Product Fit** (`compass`, `herald`) | `antigravity` (synthesis) + `opencode-go/deepseek-v4.1-flash` (bulk) | `opencode-go/qwen3.8-flash` | `opencode-go/kimi-k3.1-pro` *(only if Founder instructs)* |
| **Hard Security / Crypto / OS / Red-Teaming** (`sentinel`, `#20/#24/#25`) | `claude` (Sonnet / Opus, strictly harnessed, weekly `< 70%`) | `opencode-go/qwen3.8-flash` | `opencode-go/kimi-k3.1-pro` *(only if Founder instructs)* |
| **Emergency Only** | `codex` | — | No paid subscription; keep idle |

## 3. Automated Circuit Breakers (Enforced by `.factory/scripts/budget-guard.mjs`)

| State | Condition (`orca account list --json`) | Factory Behavior |
| :--- | :--- | :--- |
| **GREEN** | All active provider windows `< 70%` | Normal: up to **2 parallel workers** (max 3 during sprint push). All scheduled bots eligible. |
| **YELLOW** | Any active provider window `70%–84%` | Throttle: **1 worker max**; skip `herald`/`sentinel`; route workers away from the hot provider. |
| **RED** | Active provider window `≥ 85%` (or Claude weekly `≥ 85%` for Claude jobs) | Hard stop: `precheck.mjs` exits non-zero (`skipped_precheck`, `$0` spent) for all non-SEV0 automations; alert Founder. |

## 4. Per-Run Anti-Burn Laws
1. Every scheduled automation MUST set `--precheck "node .factory/scripts/precheck.mjs <bot>"` and `--runs-in new`.
2. Every coding worker MUST cap `Act -> Verify` loops at **max 3 attempts** before logging to `LESSONS.md` and escalating.
3. Never tell a worker to "read the whole repo" — pass only exact target files, relevant IR types, and 3–5 relevant `LESSONS.md` IDs.
