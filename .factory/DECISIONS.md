# Founder Decisions Ledger (`DECISIONS.md`)

> Records settled Founder calls so bots never re-propose rejected tools, workflows, or scope.

| Date | Decision | Rationale | Status |
| :--- | :--- | :--- | :--- |
| 2026-12-16 | **GitHub + Orca Chat ONLY** (no Slack, no Linear) | Solo founder; GitHub Issues + `.factory/QUEUE.md` + Orca Chat provide the full work queue and notifications at `$0` with zero extra sync overhead. | Locked |
| 2026-12-16 | **Reuse & upgrade existing Orca bot `uno`** as ARX Verification Gatekeeper & Self-Healer | Avoids redundant bots and uses `uno`'s existing home/setup cleanly. | Locked |
| 2026-12-16 | **Model Strategy:** Gemini (`antigravity`) for orchestration/PM/strategy; OpenCode Go Plus multi-pool (`deepseek`, `glm`, `qwen`, `kimi`, `minimax`, `gpt-*-luna`) for ~80% of dev/subagents/testing/research; Claude Pro selectively for hard dev/red-teaming inside strict harness walls; Codex low-priority/idle. | Maximizes productivity on existing subscriptions, protects Claude Pro weekly limits, and eliminates unsubscribed Codex burn. | Locked |
| 2026-12-16 | **No `*-contributor` / `*-free` OpenCode models on private/commercial code** | Avoids prompt logging/training exposure on proprietary ARX commercial work. | Locked |
| 2026-12-16 | **Epic 6 (`v2.1.0`) is Factory Epic #1**, fusing Bucket B (`#18–#27`) + Track 4 (`#1,#3,#4,#5`) + Public Proof & 5-Min Demo (`E6-PUB`). | Clears all red-team issues and produces undeniable external proof before deciding how deep to build Epics 7–10. | Locked |
| 2026-12-16 | **Gate Epics 7–10 behind Market Gate #1 (`#5` design-partner signal)** | Prevents 3+ months of building 55 compliance rules across 5 languages without buyer validation. Epic 7 starts focused on top 12–15 rules for TS/JS, Python, and Terraform/K8s. | Locked |
| 2026-12-16 | **Authorize `uno` to post PR verification scorecards via `gh pr comment`** | Keeps review evidence visible on every PR while keeping merge, publish, email, and spend 100% human-only. | Locked |
| 2026-12-19 | **Daily Founder Standup via single GitHub Standup Issue (natural, non-spammy, 1 comment/weekday when active)** | Simple zero-OAuth inbox delivery summarizing what shipped today, 1–2 line summaries of merged/ready PRs, tomorrow's plan, and exact Founder permissions/dependencies — never spams on idle days. | Locked |
| 2026-12-19 | **Permanent Frontier Master Plan lives in `docs/sprints/ARX-FRONTIER-MASTER-PLAN.md` + Sprint-Batch approval gate** | Keeps the evolving product, harness engineering, opposition research, and Bot Factory v2 blueprint versioned in Git rather than temporary scratch paths; Founder approves each sprint batch after reviewing the full sprint overview. | Locked |
