# ARX Solo-Founder $0 SDLC Blueprint

**Status:** Phase 1 permanent operating manual (`SDLC-P1`)
**Applies to:** `Pranavk098/arx` — Apache-2.0 monorepo: 16 `@arx-sec/*` packages + `apps/control-plane`, driven by the 6-bot Orca Factory v2.
**Budget constraint:** $0/mo recurring. Every tool below is on a free tier whose published limits cover this repo's current scale; each choice cites the free-tier number that makes it fit.

This is the single SDLC process document. `.factory/FACTORY-V2-ARCHITECTURE.md` covers bot internals; this covers how work moves from idea → spec → merged code → release, for one human plus an autonomous bot factory.

---

## Pillar 1 — Task Management & Agile Planning

**Stack: GitHub Projects v2 + GitHub Issues + Milestones, mirrored by `.factory/sprints/sprint-NN.json`.**

### Why this beats the alternatives at $0

| Option | Verdict for ARX | Why |
| --- | --- | --- |
| **GitHub Projects v2** | **Adopted** | Free unlimited public-repo projects; Issues are already the bot factory's native work object (PRs, `verify-pr`, CI all hang off them), so boards cost zero sync effort. Table/Board/Roadmap views + Iteration & Status custom fields replace Jira-style planning. |
| Linear Free | Rejected | 250-issue cap on **active** (non-archived) issues in the free plan; factory-generated bug/enhancement issues crowd that quota before archiving can keep pace, and issue→PR linkage lives outside the repo the bots operate in. |
| Jira Free | Rejected | 10-user cap is not the problem — the deep mismatch is a second ticket system with no native tie to GitHub PR checks; bots would maintain two truths. |
| Trello / Asana | Rejected | Cards detached from commits/PRs reintroduce the dual-entry tax below. |

**The dual-entry tax argument (decisive for a bot factory):** an autonomous factory spawns and closes work items constantly. If planning lives outside GitHub, every bot run needs an extra API integration, idempotency keys, and reconciliation logic — pure failure surface. When Issues *are* the board, a bot closes work by merging a PR that says `Closes #NN` and GitHub moves the card itself. Zero sync code, zero drift.

### Setup checklist (~15 minutes, one time)

1. **Create one project per quarter** (`Projects → New project → Board`), linked to the `arx` repo.
2. Add custom fields: **Status** (Backlog, Ready, In Progress, In Review, Done), **Sprint** (Iteration field, 1-week iterations matching sprint cadence), **Type** (Feature / Bug / Sprint task / Governance), **Prio** (P0–P3).
3. Views:
   - **Kanban** — grouped by Status, filtered to current Sprint → daily driver for reviewing bot PRs.
   - **Roadmap** — grouped by Milestone (sprints map to milestones: `Sprint 04`, …) → founder's planning view.
   - **Iteration** — table filtered to `Status = Done`, grouped by Sprint → velocity evidence, fed to `.factory/METRICS.md`.
4. One **Milestone per sprint** in the repo; sprint JSON and milestone share the number (`sprint-04.json` ↔ milestone `Sprint 04`).
5. `.factory/sprints/sprint-NN.json` stays the **machine-readable sprint contract** (tasks, allowed paths, model budgets); the GitHub issue references it, not the reverse. Do not store task descriptions in two places — issues link to the JSON.

### Cadence

- **Weekly:** standup bot files status issues; founder triages Ready column against sprint JSON (one pass, ~20 min).
- **Sprint boundary:** close milestone, diff Done vs JSON plan, feed misses into `.factory/LESSONS.md`.

---

## Pillar 2 — Docs & Architecture Specs (Hybrid Human + Bot Model)

**Stack: Notion Free = Founder Cockpit (human) · Git-native docs = single source of truth (bots + code) · Cloudflare Pages + Fumadocs = public site (from Sprint 10).**

### The split, and why

- **Notion Free (human workspace only):** strategy notes, design-partner CRM, call notes, GTM drafts, pricing sketches, founder journal. These are *pre-decision* material: fuzzy, frequently rewritten, and useless to a bot. Notion Free's limits (unlimited pages for solo use, 10 guest editors) fit one human exactly.
  - **Why Notion over Confluence Free for a solo founder:** Confluence Free's 10-user cap is fine, but Confluence only makes sense next to Jira — which Pillar 1 already rejected. Without Jira you pay Atlassian's steeper setup cost for a wiki; Notion's databases, templates, and quick capture do CRM + notes + scratchpad in one tool at $0.
- **Git-native docs (machine-readable source of truth):** anything a bot must read or a PR must cite lives in-repo:
  | Path | Role |
  | --- | --- |
  | `docs/adr/` + `docs/architecture/adr/` | Accepted decisions; PRs cite ADR ids (see `docs/adr/README.md`) |
  | `.factory/specs/` | Task specs bots execute against |
  | `.factory/sprints/` | Sprint contracts (JSON) |
  | `docs/sprints/` | Human-readable sprint narratives |
  | `docs/guides/`, `docs/playbooks/`, `docs/rfcs/` | Product docs, runbooks, pre-ADR drafts |
  | `THREAT-MODEL.md`, `SECURITY.md`, `CONTRIBUTING.md` | Governance files `CODEOWNERS` locks |
  - Why in Git: bots already read the checkout; docs version with the code they describe; review = PR; drift is a failed `verify-pr` scope check, not a silent wiki rot. One rule: **if it gates a merge, it is in Git; if it is a human thinking out loud, it is in Notion.**
- **Public docs/website (from Sprint 10):** Cloudflare Pages Free (unlimited static bandwidth, 500 builds/mo) + Fumadocs (or Docusaurus) pulling *from the repo docs* — the site is a rendered view of the git source, never a second editor.

### Decision record rule

Architecture choices get an ADR **before** implementation merges (template: `docs/adr/0000-template.md`). Phase-1 backfills queued: ADR-0001 Frozen IR Boundary, ADR-0002 Zero-SDK Pure Node 24, ADR-0003 Mandatory Gate 2.5 Dual-Oracle, ADR-0004 Guardrail-Locked Experience Reflector.

---

## Pillar 3 — Source Control, CI/CD & Governance

**Stack: GitHub branch Rulesets + CODEOWNERS + Actions (7 workflows: `ci`, `codeql`, `scorecard`, `gitleaks`, `docker-control-plane`, `k8s-smoke`, `release`) + Dependabot + private vuln reporting + Release Please (roadmap).**

### Branch Rulesets on `main` — exact 2-minute founder checklist (solo-maintainer-safe)

`Settings → Rules → Rulesets → New ruleset`, target branch `main`:

1. **Restrict deletions** ✔ · **Require a pull request before merging** ✔ with **0 required approvals** — GitHub never counts the author's own review, and every PR here (bot or human) is authored under the single founder account, so requiring 1 approval + Code Owner review (the only owner *is* the author) with no bypass would deadlock every merge. Enforcement comes from checks, not approvals.
2. **Require status checks to pass**, listed by their exact **check-run names** (Rulesets match check-run names, not workflow names — a required check named `ci`, `codeql` or `gitleaks` never reports and leaves PRs stuck "Expected — waiting"):
   `verify (ubuntu-latest)` · `verify (windows-latest)` · `deploy-acceptance` · `postgres-live` · `Analyze (javascript-typescript)` · `Analyze (actions)` · `Scan for secrets`
3. **Block force pushes** ✔ · **Bypass list:** add `@Pranavk098` (Repository Admin) as the sole bypass actor so an emergency fix can still land; bypass is a founder key, never granted to bots.
4. **Enforce `include administrators`** ✔ (rulesets apply to you too — that is the point; bypass actor above is the single controlled exception).
5. **Future upgrade path:** once PRs are authored by a separate machine/GitHub-App account or a second maintainer joins, tighten to **1 required approval + Require review from Code Owners** (`.github/CODEOWNERS` locks `packages/ir/`, `.github/`, factory scripts, `SECURITY.md` to `@Pranavk098`) — at that point the reviewer is a different identity than the author, so the rule is satisfiable.

Until then, CODEOWNERS still *requests* owner review on locked paths; the hard gate is the 7 required checks + the `verify-pr` scope gate, and the founder reading the diff is the human gate.

### CI surface (no new costs; Actions Free = 2,000 min/mo on GitHub Free, unlimited for public repos — ARX is public)

| Workflow | Trigger | Role |
| --- | --- | --- |
| `ci.yml` (existing) | push `main` + PRs | build, typecheck, vitest, `ci:guards`, benchmarks, deploy validation |
| `codeql.yml` | push/PR `main` + weekly Mon 04:23 UTC | SAST for `javascript-typescript` + `actions` |
| `scorecard.yml` | push `main`, ruleset changes + weekly Tue 05:17 UTC | supply-chain posture, published results + SARIF |
| `gitleaks.yml` | push `main` + PRs | secret scan over full history |
| `docker-control-plane.yml` / `k8s-smoke.yml` / `release.yml` (existing) | as defined | image build, smoke, release |

All third-party actions in the new workflows are **pinned to 40-char commit SHAs, never floating `@vN` tags** — a tag retag is a supply-chain attack vector the $0 stack has no excuse for.

### Dependency & vulnerability pipeline

- **Dependabot** (`.github/dependabot.yml`): weekly grouped `npm` + `github-actions` bumps, capped at 5 open PRs so the queue stays reviewable in one sitting; `ci` gates every bump like any PR.
- **Dependabot security updates + alerts:** `Settings → Code security and analysis` → enable both (free for public repos).
- **Private Vulnerability Reporting:** enable in the same settings page; intake path documented in `SECURITY.md` and the issue-template config link.
- **Releases:** tag-steady flow now (`release.yml`); **Release Please** on the roadmap once npm publishing is regular — conventional-commit PRs → auto-managed release PR → one click to version+tag. Deferred here because semver automation earns its keep only with external consumers on a cadence.

### Merge protocol (the human's only daily job)

PR opened → all 7 required check-runs green (`verify (ubuntu-latest)`, `verify (windows-latest)`, `deploy-acceptance`, `postgres-live`, `Analyze (javascript-typescript)`, `Analyze (actions)`, `Scan for secrets`; the `--quick`/full `verify-pr` gate runs before push) → founder reads the diff → merge (squash) → milestone/board card moves itself via `Closes #NN`. Under the solo ruleset the hard gates are the checks plus the founder reading the diff; CODEOWNERS owner-review enforcement (1 required approval) activates with the second PR author per the upgrade path above.

---

## Pillar 4 — Agentic Dev Guardrails (Factory v2, deterministic)

Bots are cheap to run and cheap to get wrong. The factory's answer is that **no bot output is trusted because it was reviewed once — it is trusted because a deterministic guard re-checks it every run.** Each lesson `L-001..L-010` in `.factory/guards.json` maps to an enforced file + test id:

| Mechanism | File | What it makes impossible |
| --- | --- | --- |
| **SHA-256 self-pin** | `.factory/scripts/verify-pr.mjs` + `verify-pr.sha256` | The verifier silently editing itself: the script's hash must match the pinned one before it runs, so a tampered gate fails closed. |
| **Scope + IR lock** (L-004) | `verify-pr.mjs --allowed-paths` | Out-of-scope changes: every dispatch declares `ALLOWED_PATHS`; edits outside them (incl. `packages/ir/**`, Invariant I-1) fail the PR. |
| **Two-speed gate** (L-006) | `verify-pr --quick` / full | Slow feedback killing bot throughput *and* shallow final checks: iterate on `--quick`, merge only on the full gate. |
| **CI invariant guards** (L-003) | `scripts/ci-guards.mjs` | Marketing drift: forbidden warranty/certification wording, forbidden external-module imports in core packages (I-2), missing evidence claims. |
| **Guard compiler** | `guard-compiler.mjs` + `guards.json` | Lessons that live only in prose: recurring failures compile into machine-checked guards with `lessonId` → `testOrFixtureId` records. |
| **Experience reflector write-fence** (L-008) | `experience-reflector.mjs` → `.factory/tips/**` | Runaway self-modification: bots may write tips only inside the fenced directory; tips carrying bot `@`-mentions or non-factual content are rejected by the content check, and only reviewed tips promote into `guards.json`. |
| **Budget circuit breaker** (L-005) | `budget-guard.mjs` + `.factory/BUDGET.md` | Runaway token spend: fail-closed evaluation against caps before any model call. |
| **Flash-first model gate** (L-007) | `dag-engine.mjs` | Expensive-model drift: the DAG defaults to cheap Flash models; a heavy model requires explicit `founderApproval` in the dispatch. |
| **L-008 (no bot mentions)** | tips check + PR rules | Bot-on-bot notification loops on GitHub: no `@`-mentions of bot accounts in issues/PRs/tips, ever. |

**Founder review rule:** read diffs, not summaries; the gates above are what lets you skim volume — if something has no guard behind it, it is not "process", it is hope.

---

## Pillar 5 — Infra, Observability, Security & Incident Management

### The boundary (Invariant I-2 — this is non-negotiable)

| | ARX product (self-hosted) | Founder's hosted surface (staging/demo/website) |
| --- | --- | --- |
| What | 16 packages + `apps/control-plane` running on the customer's own infrastructure | Demo instance, waitlist, docs site, status page |
| Telemetry | **Zero.** Core packages import no external cloud/DB/OTel SDKs: `scripts/ci-guards.mjs` `FORBIDDEN_MODULE_RE` fails PRs importing `@aws-sdk/*`, `@google-cloud/*`, `@azure/*`, `@opentelemetry/*`, `pg`, or `dockerode` | Free hosted tiers allowed: their whole point is showing the product off |
| Data | Customer's secrets, traces, policies never leave their network (product claim, kept honest by I-2 + the zero-SDK check) | Only synthetic/demo data — never real customer data |

Mixing these two is the classic open-core trust failure: a "self-hosted" product that phones home. The guard chain enforces the banned-import line in code, not policy prose — with one honest gap: `@sentry/*` and `@supabase/*` are **not yet in `FORBIDDEN_MODULE_RE`**. Keeping them out of `packages/*` is a binding architectural invariant of I-2 (they belong to the founder-hosted column only), and adding both patterns to the regex is tracked as a separate Founder-locked follow-up PR (`scripts/ci-guards.mjs` is CODEOWNERS-locked and outside this document's scope).

### Founder-hosted stack (all $0 at current scale, each with its free-tier number)

| Need | Tool | Free tier limit | Escape hatch when outgrown |
| --- | --- | --- | --- |
| APM / metrics / logs for demo + site | **Grafana Cloud Free** (OTLP ingest) | Up to 3 users, 10k active metric series, 50 GB logs/traces/profiles per month, 14-day retention | Self-host Grafana on same box as demo (already runs containers) |
| Error tracking | **Sentry Developer Free** | 5k errors/mo, 1 member | Self-host Sentry; founder-side only — the product never bundles an error SDK (I-2) |
| Uptime + status page | **Better Stack Free** | 10 HTTP monitors + public status page | Move monitors into self-hosted health checks |
| Demo/waitlist DB (future) | **Supabase Free Postgres** | 500MB DB, pausable — note the **7-day inactivity pause** on free projects | ARX `pg-wire` talks to plain Postgres directly, so swapping to self-hosted Postgres is a DSN change, not a rewrite — the reason Supabase is safe to adopt here despite I-2 |
| Website hosting | **Cloudflare Pages Free** | Unlimited static bandwidth, 500 builds/mo | none needed |

### Incident management (solo scale)

1. **Detection:** `gitleaks`/`codeql`/Dependabot alerts on the repo; Better Stack pings for the hosted demo; Sentry digests for site errors.
2. **Triage:** security vulnerabilities and secret leaks go **exclusively** through GitHub Private Vulnerability Reporting per `SECURITY.md` — issue forms are public, so they are never a sensitive-report path; `bug_report.yml` is for non-sensitive bugs only. Severity by blast radius: *product trust* (I-1/I-2 violation, secret leak) > *pipeline* (CI broken, bot loop) > *surface* (demo down).
3. **Containment defaults:** secret leaked → rotate immediately, then history-scrub and record in ADR; runaway bot → `budget-guard` cap down + pause dispatches; vuln reported → `SECURITY.md` disclosure timeline.
4. **Post-incident:** every incident ends in (a) a `LESSONS.md` entry and (b) if recurring-risk, a new guard in `guards.json` compiled to a check — incidents that only produce prose are unmanaged incidents.

---

## Compliance note (L-003)

Every claim in this blueprint is either a configuration this repo controls (workflow file, settings path, script name) or a published free-tier limit of the named vendor at time of writing. No tool here is described as "certified", "guaranteed", or "audit-proven"; vendors publish their own SOC-2/ISO material and those claims are theirs, checkable at their sites — this document does not restate them. Re-verify each free-tier number annually (and before any adoption decision) against the vendor's pricing page; that check is part of the ADR workflow, not this file's problem forever.
