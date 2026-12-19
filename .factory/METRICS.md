# ARX Factory Weekly Metrics (`METRICS.md`)

> Updated every Friday before the 15-minute Founder Gate Review.

## Baseline — 2026-12-16 (Factory Setup — ARX v2.0.0)
- **Active Epic:** Epic 6 (`v2.1.0`) — 10 Bucket B issues open (`#18–#27`), 4 Track 4 issues open (`#1, #3, #4, #5`).
- **Tests / Guards:** `ci:guards`, `watchman:verify`, `deploy:verify`, `release:smoke`, Vitest suite.
- **Traction Baseline:** Pre-public benchmark launch; 0 external design partners (`#5`).
- **Quota Snapshot:** OpenCode Go Plus monthly `62%` (session `0%`, weekly `0%`); Claude Pro weekly `20%` (session `9%`, extra `$0`).
- **Factory Bots Live:** `uno` (upgrading), `chief` (Phase 1), `compass` (Phase 2), `herald` (Phase 2), `sentinel` (Phase 3).

---

## Week of 2026-12-18 (Factory Week 1 — snapshot ~2026-12-19T00:15Z)
- **PRs Shipped to `main`:** 5 — `#28` (factory brain/harness scaffold, internal), `#29` (E6-23 Azure Key Vault label validation, closes `#23`), `#31` (`COMPETITORS.md` sweep, internal), `#33` (E6-21 playbook `Symbol` brand, closes `#21`), `#35` (E6-26 control-plane delivery HA, closes `#26`). Closed issues: `#21`, `#23`, `#26`.
- **First-Pass `uno` Verification Rate:** `100%` (`3/3` factory feature PRs with `uno` PASS scorecards before Founder merge: `#29` dry-run, `#33`, `#35`; n=3, small sample). Open PRs awaiting `uno`/Founder gate: `#30` (Batch 1 + E6-PUB approval), `#32` (E6-MCP26 proposal), `#34` (E6-18), `#36` (E6-21 follow-up), `#37` (herald E6-PUB report + demo draft PR).
- **Self-Healed Failures / New Lessons Logged:** 0 new lessons on `main`; `L-006` (Dry-Run #1 calibration) is in open PR `#30` awaiting merge.
- **Traction Signals:** GitHub stars: `0` | forks: `0` | watchers: `0` | npm `@arx-sec/cli` weekly downloads: `1,841` (2026-12-11→17; `3,159` last 30 days; latest `2.0.0`) | Design partners (`#5`): `0/3` | Benchmark snapshot (draft PR `#37`): 50 selected, 46 scanned, 11 PASS / 35 FAIL_L1 / 4 documented errors (3 × 180 s timeout, 1 × SKILL.md YAML ingestion); 966 skill dirs; 11,636 static findings | Enterprise Docker demo (draft PR `#37`): local 5/5 checks pass, Docker Compose config valid; **Docker runtime not yet executed** (daemon down on this host).
- **Quota End-of-Week:** OpenCode Go Plus (5h/wk/mo): `2%` / `13%` / `68%` | Claude Pro (wk): `40%` (5h `7%`) | Antigravity (5h/wk): `11%` / `57%` | Extra Spend: `$0.00`.
- **Factory Bots Live:** `uno`, `chief`, `compass`, `herald` (4 provisioned in Orca); `sentinel` not yet provisioned. Automations enabled: ARX CI Self-Healer, ARX Daily Dispatch, ARX Daily PR Gate, ARX Traction & Metrics, ARX Weekly Strategy Brief.
- **Founder Review Decisions:** Merged `#28/#29/#31/#33/#35`; proposed approval in PR `#30` (pending merge at snapshot): Wave 6A Batch 1 (`E6-21`, `E6-18`, `E6-26`, `E6-22`) + `E6-PUB`. Deferred/Killed: none; Wave 6A Batch 2 (`#19`, `#20`, `#24`, `#25`, `#27`) and Track 4 (`#1`, `#3`, `#4`, `#5`) remain `PROPOSED` on `main`.

---

## Weekly Log Template
```markdown
## Week of YYYY-MM-DD
- **PRs Shipped to `main`:** N (list #PRs & closed GitHub issues)
- **First-Pass `uno` Verification Rate:** __% (target >= 80%)
- **Self-Healed Failures / New Lessons Logged:** N (`L-XXX..`)
- **Traction Signals:** GitHub stars: __ | npm weekly downloads: __ | Design partners (`#5`): __/3
- **Quota End-of-Week:** OpenCode Go Plus (5h/wk/mo): __% / __% / __% | Claude Pro (wk): __% | Extra Spend: $0.00
- **Founder Review Decisions:** Promoted to APPROVED: [...] | Deferred/Killed: [...]
```
