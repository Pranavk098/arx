# ARX GitHub Project v2, Notion Cockpit & Solo-Founder Productivity Setup Guide

Everything in this setup runs at **$0/month** on permanent free tiers while keeping **Git** as the machine-readable single source of truth, **GitHub Project #1** as your live agile execution cockpit, and **Notion Free** as your human-readable reading room + founder CRM.

---

## 1. GitHub Project #1 — Finish the 4 Saved Views & Native Workflows (~2 Minutes)

Your live board is **[ARX Enterprise Roadmap (Project #1)](https://github.com/users/Pranavk098/projects/1)** — already populated with 37 items (`Backlog`, `Ready`, `In Progress`, `In Review`, `Done`), `Sprint`, `Track`, `Priority`, `Target Release`, `Size`, `Owner / Pool`, `Start Date`, `Target Date`, and `Exit Gate`.

GitHub's API provisions fields and items, while view tabs and built-in workflow toggles live in the web UI. Open Project #1 and make these quick clicks once:

### A. Create 4 Views (Top Bar `+ New view`)
1. **View 1 — `Current Sprint Kanban` (Board layout):**
   - `Column by`: **Status** (`Backlog`, `Ready`, `In Progress`, `In Review`, `Done`)
   - Filter: `sprint:"Sprint 05","Market Gate #1","Maintenance"`
   - Visible card fields: `Priority`, `Track`, `Owner / Pool`, `Exit Gate`, `Milestone`
2. **View 2 — `Roadmap Timeline` (Roadmap layout):**
   - `Date fields`: **Start Date** → **Target Date**
   - `Group by`: **Sprint**
   - `Zoom`: Quarter (shows Sprints 5–10 + Market Gate #1 Gantt timeline bars!)
3. **View 3 — `In Review & Triage` (Table layout):**
   - Filter: `status:"In Review"`
   - Columns: `Title`, `Sprint`, `Priority`, `Owner / Pool`, `Exit Gate`, `Linked pull requests`
4. **View 4 — `PMF & Market Gates` (Table layout):**
   - Filter: `track:"PMF & Proof"`
   - Columns: `Title`, `Status`, `Sprint`, `Target Date`, `Exit Gate`

### B. Enable Native Built-In Project Workflows (Top-Right `...` → `Workflows`)
Turn ON these 4 zero-maintenance native automations:
- **Item closed** → Set `Status = Done`
- **Pull request merged** → Set `Status = Done`
- **Item reopened** → Set `Status = Ready`
- **Auto-add to project** → Repository `Pranavk098/arx`, filter `is:issue is:open` (and a second rule for `is:pr is:open`)

*(Optional upgrade: add a classic PAT with `project` scope as repository secret `PROJECT_PAT` in `Settings → Secrets and variables → Actions` so `.github/workflows/project-sync.yml` automatically sets new PRs to `In Review` and draft PRs to `In Progress`.)*

---

## 2. Connect Your Notion Founder Cockpit (Zero Copy-Paste, Auto-Synced From Git, ~3 Minutes)

The sync script [`scripts/sync-notion-cockpit.mjs`](../../scripts/sync-notion-cockpit.mjs) and workflow [`.github/workflows/notion-sync.yml`](../../.github/workflows/notion-sync.yml) keep **23 core ARX docs** organized into 5 clean Notion sections automatically on every merge to `main`:

1. **🏠 01 · Founder Home & Live Status** (`FOUNDER-HOME.md`, `README.md`)
2. **🗺️ 02 · Master Roadmap & Sprint Reviews** (`ARX-FRONTIER-MASTER-PLAN.md`, `SPRINT-01-TO-03-REVIEW.md`, `SPRINT-04-REVIEW.md`, `SPRINT-05-SCOPE-BRIEF.md`, `S4-SCOPE.md`)
3. **🏗️ 03 · Architecture, ADRs & Product Specs** (`ADR Index`, `ADR-0007`, `COMPLIANCE-SCOPE.md`, Enterprise & Harness Architecture)
4. **🔬 04 · Research, Benchmarks & Market Gate #1** (Opposition Analysis, Strategy, Harness Audit, Precision/Recall, 50-Repo Study, Design-Partner Pilot Kit, Red-Team Protocol)
5. **⚙️ 05 · SDLC, GitHub Project & Bot Factory** (`SOLO-FOUNDER-SDLC-BLUEPRINT.md`, this guide, `FACTORY-V2-ARCHITECTURE.md`, `QUEUE.md`)

**Important:** The sync engine ONLY updates its own synced pages (marked with a Git SHA callout) and **NEVER touches your human-authored Notion pages** (e.g., `06 · Design-Partner CRM`, `07 · Call & Investor Notes`).

### 3-Minute Setup
1. In Notion Free, create one top-level page named **`ARX Founder Cockpit`**.
2. Go to [notion.so/profile/integrations](https://www.notion.so/profile/integrations) → **New integration** → name it `ARX Git Sync` → select your workspace → Capabilities: **Read content, Update content, Insert content** → copy the secret token (`ntn_...`).
3. Open your `ARX Founder Cockpit` page in Notion → click top-right `...` → **Connections** → connect **`ARX Git Sync`**.
4. Copy the page ID from the Notion URL (the 32-char hex string at the end of the URL, e.g. `https://www.notion.so/ARX-Founder-Cockpit-<32-char-id>`).
5. In GitHub (`Pranavk098/arx` → `Settings → Secrets and variables → Actions`), add two secrets:
   - `NOTION_TOKEN` = your `ntn_...` integration token
   - `NOTION_ROOT_PAGE_ID` = your 32-char Notion page ID
6. Trigger the first live sync from GitHub **Actions → `notion-sync` → Run workflow** (or locally: `$env:NOTION_TOKEN='...'; $env:NOTION_ROOT_PAGE_ID='...'; node scripts/sync-notion-cockpit.mjs`).

*(Prefer to import without an API token first? Run `node scripts/sync-notion-cockpit.mjs --export-dir .arx/notion-export` and drag the exported folder into Notion's Markdown import.)*

---

## 3. Enable the 2-Minute `main` Branch Ruleset (Governance Lock)

In `Pranavk098/arx` → `Settings → Rules → Rulesets → New branch ruleset` (target `main`):
- **Restrict deletions** ✔ · **Block force pushes** ✔ · **Require a pull request before merging** ✔ (`0` required approvals so solo-founder merges don't deadlock; bypass actor: `@Pranavk098`)
- **Require status checks to pass** (exact check-run names):
  `verify (ubuntu-latest)` · `verify (windows-latest)` · `deploy-acceptance` · `postgres-live` · `Analyze (javascript-typescript)` · `Analyze (actions)` · `Scan for secrets`

---

## 4. Curated `$0` External Tools Worth Adding (Zero Bloat, Strictly High ROI)

Only add external tools where GitHub + Notion cannot do the job — and keep **zero third-party SaaS SDKs inside `@arx-sec/*` packages (`I-2`)**:

| Category | Tool (`$0` Tier) | Why It Increases Velocity / PMF | Boundary Rule |
| :--- | :--- | :--- | :--- |
| **Design-Partner Scheduling (`#5`)** | **Cal.com Free** | 1-click booking link for 20-min pilot onboarding & auditor walkthrough calls (embed in Pilot Kit & Notion CRM). | Founder GTM only |
| **Async Product Demos (`#5`)** | **Loom Free** (or OBS Studio) | 3-minute recorded terminal + proof-pack walkthrough converts cold outreach 3× faster than long text. | Founder GTM only |
| **Release Automation (post-`v2.2.0`)** | **Release Please** (GitHub Action) | Auto-maintains `CHANGELOG.md` and drafts semver release PRs from conventional commits once release cadence picks up. | GitHub CI only |
| **Hosted Demo Uptime & Errors (Sprint 9–10)** | **Better Stack Free** + **Sentry Free** | Monitors public demo/website availability & frontend errors at `$0`. | **Hosted demo/site ONLY — never imported in `@arx-sec/*` (I-2)** |
| **Public Website & Docs (Sprint 10)** | **Cloudflare Pages Free** + Fumadocs | Unlimited static bandwidth rendering directly from Git `docs/` with zero trackers. | Strictly last (Sprint 10) |
