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
- **Automated Guard:** Yes (`.factory/scripts/guard-compiler.mjs` — `--check` held-out overlap + `.factory/guards.json`).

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

### L-006 · 2026-12-16 · Tight Worker Specs & Two-Speed Verification
- **Trigger:** Dry-Run #1 (`E6-23`, PR #29) completed end-to-end (`chief -> worker -> verify-pr -> uno -> Founder merge`) in under 5 minutes with zero retries.
- **Root Cause:** Single-purpose worker spec with explicit `ALLOWED_PATHS`, fast `--quick` local gauntlet in the worker loop, and full deterministic gauntlet in `uno`.
- **Permanent Rule:** Keep worker specs tight and disjoint; run `verify-pr.mjs --quick` inside worker loops and full `verify-pr.mjs` inside `uno` before Founder Gate.
- **Automated Guard:** Yes (`.factory/scripts/verify-pr.mjs`).

### L-007 · 2026-12-19 · Flash-First OpenCode Subagent Discipline
- **Trigger:** Running 3 heavy planning subagents + 3 heavy parallel coding workers (`deepseek-v4-pro`, `qwen4-max`, `glm-5.4`) exhausted OpenCode Go Plus's 5-hour session window (100%) mid-bounce on PR #43, while `deepseek-v4.1-flash` completed PR #41 cleanly at low burn.
- **Root Cause:** Defaulting OpenCode subagents to heavy/pro models instead of Flash pools.
- **Permanent Rule:** NEVER use heavy usage-consumption OpenCode models (`deepseek-v4-pro`, `qwen4-max`, `glm-5.4`, `kimi-k3.1-pro`, `qwen3.8-max`, `gpt-6-luna`) on subagents/workers unless explicitly instructed by the Founder; default all OpenCode workers to lightweight Flash models (`deepseek-v4.1-flash`, `glm-5.3-flash`, `qwen3.8-flash`, `minimax-m3.1-flash`).
- **Automated Guard:** Yes (`.factory/scripts/dag-engine.mjs`).

### L-008 · 2026-12-20 · Never Use `@botname` Mentions on GitHub
- **Trigger:** Writing `@Herald` (or `@uno` / `@chief` / `@compass` / `@architect` / `@sentinel`) in GitHub PR/issue text pings unrelated real GitHub accounts (e.g., `github.com/Herald`).
- **Root Cause:** Using `@` prefixes for internal Orca bot names in GitHub Markdown.
- **Permanent Rule:** NEVER prefix Orca bot names with `@` in GitHub PR descriptions, comments, issues, or commits — always wrap them in backticks without `@` (e.g. `` `herald` ``, `` `uno` ``, `` `chief` ``, `` `architect` ``, `` `sentinel` ``, `` `compass` ``).
- **Automated Guard:** No (enforced in bot charters and worker specs).

### L-009 · 2026-12-20 · Anti-Vacuous Mutation Corpora & Harmless Twins
- **Trigger:** First pass of Watchman v5 (`PR #54`) replaced entire fixture files, causing rule A5 (symbol deletion) to reject 290/540 mutations even with sink detectors stubbed out.
- **Root Cause:** Corpus generator asserted only "some error occurred" instead of preserving baseline symbols, matching the specific detector reason, and verifying a matched harmless twin.
- **Permanent Rule:** Every adversarial mutation corpus MUST preserve baseline exports, assert the exact expected detector reason regex, include a matched harmless twin per template (`0` false-REJECT), and verify identifier-normalized structural uniqueness.
- **Automated Guard:** Yes (`benchmarks/watchman/v5-corpus.mjs` + `packages/verifier-kernel/test/watchman-v5-corpus.test.ts`).

### L-010 · 2026-12-20 · Legacy Protocol Parity & Strict Wire Framing
- **Trigger:** Rewriting SSE framing for `server/discover` (`PR #55`) initially dropped legacy comments/`id`/`retry` frames and left unknown/BOM-prefixed field lines relayed raw.
- **Root Cause:** Applying new-endpoint filtering rules to a shared legacy code path and copying unknown wire lines instead of rebuilding strictly allowlisted protocol fields.
- **Permanent Rule:** Whenever a spec states legacy behavior is unchanged, assert exact legacy wire-output parity in tests; always parse wire framing per spec (`\n`, `\r\n`, `\r`, split chunks) and emit only strictly allowlisted rebuilt fields.
- **Automated Guard:** Yes (`packages/cedar-proxy/src/http-proxy.ts` `SseFramer` + `packages/cedar-proxy/test/mcp-2026-oauth.test.ts`).

### L-011 · 2026-12-29 · Release Versioning / Deploy Artifact Drift
- **Trigger:** `release(v2.1.0)` push (`b824701`) reddened `deploy-acceptance` (`validate-deploy` FAIL `mirror-manifest.json: tarballs match packages/*/package.json`) while deploy artifacts stayed at `2.0.0`.
- **Root Cause:** Release bump updated only `package.json` files while `deploy/airgap/mirror-manifest.json`, `deploy/helm/arx/Chart.yaml`, and hardcoded `'2.0.0'` literals in `deploy/validate-deploy.mjs` drifted.
- **Permanent Rule:** Every version bump must propagate atomically to `deploy/airgap/mirror-manifest.json` and `deploy/helm/arx/Chart.yaml`, and validators must derive expected versions from root `package.json` instead of hardcoding version literals.
- **Automated Guard:** Yes (`deploy/validate-deploy.mjs` derives expected version dynamically from root `package.json`, fixed in `3f4cc17`).

### L-012 · 2026-12-30 · No Absolute Wall-Clock Budgets in Unit Tests
- **Trigger:** Main push `ee9f403`, `windows-latest` `npm test` failed `expected 10.357 to be less than 10` in `packages/cedar-proxy/test/arg-guard-otel-mtls.test.ts` `p95` check while Ubuntu and subsequent pushes passed.
- **Root Cause:** A unit test asserted a tight absolute latency bound (`p95 < 10 ms`) via `performance.now()` with no warm-up loop; shared CI runner scheduling/GC jitter easily crosses tight wall-clock bounds.
- **Permanent Rule:** Unit tests must not assert tight absolute wall-clock timings; performance checks in unit tests must include a warm-up loop and use a loose regression tripwire (`>= 5x` typical latency with a `// perf-tripwire` comment), while tight budgets belong in advisory benchmark jobs.
- **Automated Guard:** Yes (`packages/cedar-proxy/test/arg-guard-otel-mtls.test.ts` warm-up + `// perf-tripwire` 50 ms tripwire).

### L-013 · 2026-12-30 · Toolchain Deps With API Surface Are Product Dependencies
- **Trigger:** Dependabot weekly `dev-tooling` PR #65 bundled majors `typescript ~5.7.3 -> ~7.1.2` and `@types/node ^24 -> ^26`, failing `npm run build` across Ubuntu, Windows, and `postgres-live` (run `52669733143`).
- **Root Cause:** `.github/dependabot.yml` `dev-tooling` lacked `update-types`, yet ARX imports the TypeScript compiler API in shipped code (`packages/workflow-scanner/src/graph/ts-ast.ts`, `packages/verifier-kernel/src/ast-diff-guard.ts`) and TS 7 removes the JS compiler API; `@types/node` 26 broke `packages/enterprise-sinks`.
- **Permanent Rule:** Dependencies whose API is imported by shipped code (`typescript`, `@types/node`) must never receive automated major updates. Note that `groups.<name>.update-types: ["minor", "patch"]` only filters the grouped PR — ungrouped matching deps still get individual major PRs (PRs #67-#71) — so every Dependabot npm entry must ALSO carry `ignore:` rules with `version-update:semver-major` for each protected dep; major toolchain upgrades require a tracked Founder-gated migration.
- **Automated Guard:** Yes (`scripts/ci-guards.mjs` + `scripts/ci-guards.test.mjs` — `dependabot-toolchain-majors` guard enforces BOTH the group `update-types` filter AND the npm `ignore:` `version-update:semver-major` rules).
