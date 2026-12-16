# ARX Bot Factory — Budget & Model Routing Policy (`BUDGET.md`)

> **Hard Goal:** Near-$0 marginal spend beyond existing subscriptions (**Gemini / Antigravity + OpenCode Go Plus $40/mo + Claude Pro**). Extra pay-as-you-go usage stays **OFF**.

## 1. OpenCode Go Plus Pool Mechanics
- **Monthly per-model dollar pools** (Go Plus = ~2×–4× base Go pools).
- **Rolling caps:** 20% of a model's monthly pool per 5-hour window; 50% per week (resets Mon 00:00 UTC).
- **Rule:** Spread parallel workers across distinct model families so no single 5-hour pool throttles the factory.
- **Privacy Ban:** NEVER select `*-contributor` or `*-free` models (`beam-contributor`, `muse-spark-*-contributor`, `iceman-contributor-free`).

## 2. Verified Role-to-Model Routing Table

| Responsibility | Primary Model | Pool-Spread Fallbacks | Notes |
| :--- | :--- | :--- | :--- |
| **Orchestration, PM & Strategy** (`compass`, `chief`) | `antigravity` (Gemini 4 Neon) | `opencode-go/kimi-k3.1-pro` | Generous Gemini limits; reserve for steering & specs |
| **Core Feature Dev** (multi-file, security logic) | `opencode-go/deepseek-v4-pro` | `opencode-go/glm-5.4`, `opencode-go/qwen4-max` | Rotate across pools on parallel waves |
| **Subagents / Small Tasks** (tests, codemods, small fixes, docs) | `opencode-go/deepseek-v4.1-flash` | `opencode-go/glm-5.3-flash`, `opencode-go/qwen3.8-flash`, `opencode-go/minimax-m3.1-flash` | Handles ~80% of coding volume cheaply |
| **UI / Control-Plane / Benchmark Site** | `opencode-go/glm-5.4` | `opencode-go/glm-5.3` | Strongest Go Plus frontend/UI craft |
| **Testing, Gatekeeping & Self-Healing** (`uno`) | `$0` `verify-pr.mjs` FIRST → `opencode-go/qwen3.8-max` | `opencode-go/gpt-6-luna` *(OpenAI via OpenCode)* | Independent model family from dev workers |
| **Research & Product Fit** (`compass`, `herald`) | `antigravity` (synthesis) + `opencode-go/deepseek-v4.1-flash` (bulk) | `opencode-go/gpt-5.6-luna`, `opencode-go/gemini-4-argon` | Keep weekly synthesis concise |
| **Hard Dev, Red-Teaming & Product Polish** (`sentinel`, crypto/OS/proxy) | `claude` (Sonnet / Opus) *(strictly harnessed)* | `opencode-go/kimi-k3.1-pro`, `opencode-go/grok-4.7` | Watch Claude Pro weekly %; never use for bulk loops |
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
