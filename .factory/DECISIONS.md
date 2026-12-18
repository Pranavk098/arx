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
| 2026-12-16 | **Authorize `uno` to post PR verification scorecard comments (`gh pr comment`)** | Dry-Run #1 (PR #29) proved clean gatekeeping; PR comments give Founder 1-glance verification evidence. Merge/push to `main` remains strictly Founder-only. | Locked |
| 2026-12-16 | **Approve Wave 6A Batch 1 (`E6-21`, `E6-18`, `E6-26`, `E6-22`) + Traction (`E6-PUB`) and enable all 5 `$0`-prechecked automations** | All 5 items run on OpenCode Go Plus across separate model pools (`deepseek-v4-pro`, `glm-5.4`, `qwen4-max`, `deepseek-v4.1-flash`) with disjoint pairs and zero Claude Pro burn; Claude-heavy hardening (`#20`, `#24`, `#25`) queued cleanly for Batch 2. | Locked |
