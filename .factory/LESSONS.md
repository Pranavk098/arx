# ARX Company Brain — Learning Loop (`LESSONS.md`)

> **Every failure, CI break, red-team finding, or Founder PR rejection MUST leave a permanent lesson here.**
> Bots read the relevant lessons before starting work; `uno` appends new ones after every failure or rejection.
> Keep entries crisp (3–4 lines each). If a lesson can be enforced deterministically, turn it into code in `scripts/ci-guards.mjs`, `.factory/scripts/verify-pr.mjs`, or a Vitest test.

---

## Format
`### L-NNN · YYYY-MM-DD · [Area]`
- **Trigger:** What failed or was rejected.
- **Root Cause:** Why it happened.
- **Permanent Rule:** What every future loop must do.
- **Automated Guard:** `Yes (<file>)` or `No (manual checklist)`.

---

### L-001 · 2026-12-15 · Cross-Platform / Windows CRLF
- **Trigger:** `deploy:verify` failed on `windows-latest` checkouts when `*.tf` files checked out with CRLF line endings (commit `592ab87`).
- **Root Cause:** String/regex checks assumed LF-only line endings on Windows worktrees.
- **Permanent Rule:** Always tolerate both `\r\n` and `\n` in parsers, regexes, and test assertions, and enforce LF in `.gitattributes` for Terraform/shell assets.
- **Automated Guard:** Yes (`.gitattributes` + `deploy/validate-deploy.mjs` + cross-platform CI).

### L-002 · 2026-12-10 · Empirical Integrity / Test Leakage
- **Trigger:** Gate-3 `arx compile` `40% -> 100%` result used a hand-authored file containing a same-task worked example.
- **Root Cause:** Evaluation fixture overlapped with the held-out task prompt.
- **Permanent Rule:** Never present non-held-out or leaked benchmark results as empirical proof; separate training/example fixtures from unseen held-out tasks (`#3`).
- **Automated Guard:** No (enforced by `uno` + `herald` review checklist).

### L-003 · 2026-12-08 · Legal & Compliance Wording
- **Trigger:** Risk of warranty/certification liability if docs or CLI claim "HIPAA-certified" or "SOC 2 certified".
- **Root Cause:** Confusing verifiable technical evidence with legal compliance attestation.
- **Permanent Rule:** Frame all ARX output strictly as verifiable empirical test evidence for a human auditor; never write certification or guarantee claims.
- **Automated Guard:** Yes (`scripts/ci-guards.mjs` — `legal-wording`).

### L-004 · 2026-12-16 · Multi-Agent Scope & Anti-Reward-Hacking
- **Trigger:** Unharnessed coding agents can edit unrelated files or weaken/skip tests to force a passing run.
- **Root Cause:** Missing path boundaries and missing test-integrity diff checks.
- **Permanent Rule:** Every worker runs in an isolated child worktree with explicit `ALLOWED_PATHS`, max 3 verify-fix retries, and mandatory `.factory/scripts/verify-pr.mjs` scope + test-integrity validation before `uno` review.
- **Automated Guard:** Yes (`.factory/scripts/verify-pr.mjs`).

### L-005 · 2026-12-16 · Budget & OpenCode Go Plus Multi-Pool Discipline
- **Trigger:** Hammering one model hits the 20% 5-hour cap or burns Claude Pro weekly quota quickly.
- **Root Cause:** Sending mechanical tasks to flagship models or waking scheduled bots with no pending work.
- **Permanent Rule:** Gate every scheduled automation with `$0` `.factory/scripts/precheck.mjs`, spread OpenCode Go Plus workers across DeepSeek / GLM / Qwen / Kimi / GPT-Luna pools, never use `*-contributor` tiers on private code, and always run automations with `--runs-in new`.
- **Automated Guard:** Yes (`.factory/scripts/budget-guard.mjs` + `.factory/scripts/precheck.mjs`).

### L-006 · 2026-12-16 · Dry-Run #1 Validation (`E6-23` / PR #29)
- **Trigger:** First full autonomous loop (`chief -> opencode-go/deepseek-v4.1-flash worker -> verify-pr -> uno -> Founder merge`).
- **Root Cause:** N/A (positive calibration baseline).
- **Permanent Rule:** Keep worker specs tight and single-purpose with explicit `ALLOWED_PATHS` and `verify-pr.mjs --quick` in the worker loop + full `verify-pr.mjs` in `uno` — this shipped PR #29 cleanly in <5 minutes with ~0% OpenCode session impact and +1% Claude weekly impact (now moved to `opencode-go/qwen3.8-max` for automated `uno` runs).
- **Automated Guard:** Yes (`.factory/scripts/verify-pr.mjs` + Orca bot automations).

### L-007 · 2026-12-16 · Test Hygiene / Background Git Processes
- **Trigger:** `verify (ubuntu-latest)` failed on run 49935323373 (PR #30 commit `d74517d`, docs-only): `git-pr.test.ts > publishVerifiedPr: fail-closed gates > dryRun validates everything…` — before/after `snapshotTree` diff was a single transient `.git/objects/maintenance.lock`.
- **Root Cause:** `snapshotTree` deep-hashes all of `.git/` (including lock files); modern git spawns background `maintenance` on ubuntu runners, creating/removing `.git/objects/maintenance.lock` mid-test. Flake, not a regression.
- **Permanent Rule:** Fixtures that snapshot `.git` internals must disable background git work at setup (`maintenance.auto=false`, `gc.auto=0`), and snapshot helpers must ignore transient `.git/**/*.lock` entries. Never deep-equal a raw `.git` tree without excluding lock files.
- **Automated Guard:** Yes (`packages/remediation-harness/test/helpers.ts` `snapshotTree` + fixture config in `packages/remediation-harness/test/git-pr.test.ts`).
