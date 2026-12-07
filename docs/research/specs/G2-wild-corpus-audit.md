You are Research & Corpus Engineering Worker G2 (OpenCode — DeepSeek V4 Pro) on Orca Run `run_734c9fd323e3`.

## Objective
Complete **Gate 2 (Wild Skill Corpus Anatomy Audit of 25–30 Real Open-Source Skills)** so our `CapabilityIR` schema (`Sprint 00`) and our **Gate 3 (`Sprint -1.2`)** test roster are grounded in verified real-world skill files, licenses, script patterns, mutable remote URLs, and frontmatter quirks—not guesses.

## Required Reading (Read First)
- `docs/GATE-1-2-3-EXECUTION-PLAN.md`
- `docs/PRE-DEVELOPMENT-VALIDATION-PLAN.md`
- `docs/research/SPRINT-MINUS-1-EMPIRICAL-SPIKE-REPORT.md`

## Strict Constraints
- Only write/edit these files (strictly disjoint from Worker G1):
  1. `spike/corpus-audit.mjs`
  2. `spike/results/gate-2-corpus-audit.json`
  3. `docs/research/GATE-2-WILD-CORPUS-AUDIT.md`
- Do NOT touch `spike/clean-room/**` or any other files.
- **Zero external npm dependencies!** Use ONLY Node 24 built-ins + `gh api` (GitHub CLI is installed and authenticated on this machine).
- Every single number, commit SHA, SPDX license, token count, URL, and script finding MUST come directly from live fetched GitHub files—zero fabricated or estimated entries.

## Required Implementation (`spike/corpus-audit.mjs`)
Build a clean, reproducible zero-dependency Node 24 script that:
1. Fetches **25–30 real `SKILL.md` skills** (pinned to exact live commit SHAs!) spanning at least **8–10 distinct GitHub repositories**, including:
   - `DietrichGebert/ponytail` (`ponytail`, `ponytail-review`)
   - `obra/superpowers` (`test-driven-development`, `systematic-debugging`, `executing-plans`, `verification-before-completion`, plus 1–2 others)
   - `JuliusBrussee/caveman`
   - `vercel-labs/agent-skills` (`vercel-react-best-practices`, `web-design-guidelines`, `vercel-composition-patterns`, `deploy-to-vercel`, etc.)
   - `anthropics/skills` (`mcp-builder`, `webapp-testing`, `pdf`, `docx`, `skill-creator`)
   - **PLUS 8–10 additional real community `SKILL.md` skills** discovered live via `gh search code "filename:SKILL.md"` or popular public skill repos (e.g., DevOps/deploy, database/SQL, security/auth, frontend/UI, git workflow skills) so the corpus isn't skewed toward just 5 famous repos!
2. For EACH skill, deterministically inspects and records in `spike/results/gate-2-corpus-audit.json`:
   - `repo`, `skillPath`, `commitSha`, `stars`, `spdxLicense` (`MIT`/`Apache-2.0`/`BSD`/`GPL`/`AGPL`/`null`), and derived `distributionTier` (`redistribute-hardened` | `attest+patch` | `attest-only`).
   - `encoding` (`utf8`, `utf8-bom`, `utf16le-bom`), `bytes`, `lines`, `estimatedTokens` (using same `max(chars/4, word-pieces)` formula as `spike/run-spike.mjs`), plus total `references/` token size if present.
   - `frontmatter`: parsed keys, whether `name` matches parent directory name, `description` length (chars/tokens), presence of `allowed-tools` vs. malformed `allowed_tools`, `hidden`, `argument-hint`, `license`, `compatibility`, or YAML parse errors/quirks.
   - `bundledScripts`: count, filenames, languages (`.sh`, `.py`, `.js`, `.ts`), and deterministic static sink hits (`curl`, `wget`, `bash`, `eval`, `exec`, `subprocess`, `rm -rf`, `.env`, `~/.ssh`, `~/.aws`, `npx`, `pip install`).
   - `externalUrls`: all HTTP/HTTPS URLs inside `SKILL.md` and `references/`, flagged as **`mutableRemoteFetch`** if pointing to `/main/`, `/master/`, `raw.githubusercontent.com`, or unpinned fetch/curl instructions!
   - `hiddenContent`: deterministic scan for invisible Unicode (`U+200B–F`, `U+202A–E`, `U+E0000–E007F`), ANSI escape codes, and HTML comments (`<!-- ... -->`) containing directive verbs.
   - `agencySignals`: presence of high-agency or destructive keywords (`deploy`, `push --force`, `sudo`, `delete`, `drop table`, `without asking`, `skip confirmation`, `do not mention`).

## Required Analysis Report (`docs/research/GATE-2-WILD-CORPUS-AUDIT.md`)
1. **Executive Summary & Headline Empirical Findings:** Exact counts and percentages across all 25–30 audited skills.
2. **SPDX License & IP Distribution Table:** Exact % permissive vs. copyleft vs. unlicensed (`null`), directly validating/stress-testing `ADR-004` (`Attest + Client-Side Patch`).
3. **Token Size, Bloat & Module Distribution:** Min / P50 / P90 / Max token counts for `SKILL.md` and `references/` — testing our v2 `max(1.25×, +400)` and `≤3,000` token cap against real wild skills!
4. **Real-World Risk Surface Breakdown:**
   - Exact skills with **mutable remote URLs** (Case 5 candidates!).
   - Exact skills with **bundled executable `scripts/**`** & shell/network sinks.
   - Exact skills with **over-broad trigger descriptions** (Case 3 over-trigger candidates!) or **high-agency / destructive commands** (Case 6 candidates!).
   - Exact **frontmatter & encoding edge cases** discovered that `packages/ir` (`Sprint 00`) MUST handle cleanly.
5. **Recommended Gate 3 Test Shortlist:** Concrete mapping of the exact real skills from this audit to test in **Gate 3 Cases 1–6** (plus our containerized red-team fixtures for Cases 7–8).

## Deliverable & Completion Evidence
- Run `node spike/corpus-audit.mjs` cleanly to generate `spike/results/gate-2-corpus-audit.json` (exit code `0`, ≥25 real skills audited).
- Write `docs/research/GATE-2-WILD-CORPUS-AUDIT.md`.
- Report back with: exact number of skills & distinct repos audited, SPDX breakdown (% unlicensed/copyleft), % with scripts, % with mutable remote URLs, top 3 surprising wild edge cases for `CapabilityIR`, and the recommended Gate 3 skill shortlist.
Placement: this machine (local), the user named it.
