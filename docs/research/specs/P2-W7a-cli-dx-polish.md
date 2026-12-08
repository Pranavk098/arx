You are Phase-2 Completion & Developer-Experience Engineer Worker W7a (Claude Coding Worker under Gemini 4 Neon Chief Architect) on Orca Run `run_6fe7b2adddf6`.

## Objective
Take **Phase 2 (`@skillforge/cli` + root docs)** from unit-tested MVP to **100% real-world, external-user-shippable quality**! Fix every live-integration, DX, config, discovery, safe URL-fetching, and warning-noise gap so any external engineering team can drop SkillForge into their repo and run it cleanly.

## Required Reading (Read First)
- `packages/cli/src/**` (especially `index.ts`, `commands/index.ts`, `commands/eval.ts`, `commands/harden.ts`, `commands/scan.ts`, `commands/shared.ts`, `usage.ts`)
- `packages/eval-engine/src/scorecard.ts` (notice `createTurnExecutor` takes `skills`, `shims`, `allowHosts`, `timeoutMs`!)
- `packages/hardener/src/{harden.ts,operators/op3-vendor-urls.ts,post-harden-audit.ts}`
- `packages/ir/src/contracts/eval-task.ts` (`EvalTaskSchema`)
- `scripts/ci-guards.mjs` (MUST pass `npm run ci:guards`: zero cloud SDK imports, zero forbidden warranty strings anywhere — INCLUDING in `README.md`!)

## Strict Constraints & Disjoint Ownership
- **ONLY create/edit files inside `packages/cli/**` and root `README.md`.**
- Do NOT touch root `package.json`, `package-lock.json`, `benchmarks/**` (`W7b` is building `benchmarks/**` concurrently!), or any other `packages/*` directory.
- **Zero new external npm dependencies!** Use ONLY existing workspace packages and Node 24 built-ins (`node:fs`, `node:path`, `node:net`, `node:dns/promises`, `node:util`, global `fetch`).

## Required Deliverables (All 7 Items!)

### 1. Eliminate `ExperimentalWarning: SQLite` Startup Noise
- Currently `packages/cli/src/commands/index.ts` statically imports `eval.ts` → `@skillforge/eval-engine` → `node:sqlite`, which prints `(node) ExperimentalWarning: SQLite` even when running `skillforge scan`, `ingest`, `harden`, `compile`, `diff`, `attest`, `verify`, or `--help`!
- Fix: Lazy-load `evalCommand` via dynamic `await import('./eval.js')` ONLY when the user invokes `skillforge eval`! Verify `node packages/cli/dist/bin.js scan ...` produces **0 bytes of stderr**.

### 2. Project Config (`skillforge.yaml`) & `skillforge init` Subcommand (`src/config.ts`, `src/commands/init.ts`)
- Write a lightweight zero-dependency parser for `skillforge.yaml` (flat + simple nested keys/string lists: `policyPack`, `allowHosts`, `discoveryRoots`, `harness`, `model`, `backend`, `cachePath`, `baaEndpoint`) — supports JSON or YAML cleanly without external YAML packages!
- `skillforge init [--policy <pack>] [--harness <claude|opencode>] [--github-action] [--force]` writes a well-commented `skillforge.yaml` in `cwd` (refuses to overwrite unless `--force`), and with `--github-action` also scaffolds `.github/workflows/skillforge.yml` using our Capability/Policy-PR-only `I-3` `paths:` filter (`['.agents/**', '.claude/**', 'AGENTS.md', 'CLAUDE.md', 'mcp.json', 'skillforge.yaml', 'policies/**']`)!
- Automatically load `skillforge.yaml` from `io.cwd` in `scan`, `eval`, `compile`, `harden` as defaults (explicit CLI flags always override config!).

### 3. Capability Auto-Discovery (`src/discover.ts`)
- Implement `discoverSkillDirs(cwd, configuredRoots?)` that recursively finds directories containing `SKILL.md` under default roots (`.agents/skills`, `.claude/skills`, `skills`) plus any `discoveryRoots` from `skillforge.yaml`, skipping `.git`, `node_modules`, `dist`, `.skillforge`, and sorting deterministically.
- Wire auto-discovery into `ingest`, `scan`, `compile`, `activate`, and `eval`: when NO `<dir>` positional args are passed (or `--discover` is passed), automatically discover project skills! If zero skills are found, print a clear actionable message and exit `0` (for `scan`) or `1` (with hint to run `skillforge init` or pass `<dir>`).

### 4. Safe Live URL Fetching for `OP-3` (`skillforge harden --fetch-urls`) (`src/fetch-vendor.ts`)
- Wire `--fetch-urls` into `packages/cli/src/commands/harden.ts`!
- Uses injectable `fetchImpl` (via `io.fetch ?? globalThis.fetch`) and DNS/IP SSRF guard (`resolveHost` injectable for tests!):
  - Only allows `https://` (rejects `http://`, `file://`, `data:`, credentials in URL).
  - Blocks SSRF to loopback/private/link-local/metadata ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10`, `localhost`, `*.local`, `*.internal`).
  - Enforces `timeoutMs: 10_000` and `maxBytes: 1_048_576` (1 MB) and rejects binary/non-UTF-8 content.
  - Passes fetched snapshots into `hardenSkill({ vendoredSnapshots })` (which runs mandatory `M6` `post-harden-audit` on every fetched byte!) and ALSO writes `vendor-map.json` alongside `skill.patch.json` in `--out` so `skillforge apply-patch --vendor-map vendor-map.json` works immediately!

### 5. Fix Live `skillforge eval` Glue Bugs + `--tasks`, `--decoy`, `--compare-hardened` & Accurate `S6` Safety
- **Critical live glue fix in `packages/cli/src/commands/eval.ts`:**
  1. Pass `skills` (`Record<slug, { ir, sourceDir }>`, including any `--decoy` skills and `--compare-hardened` skills!), `shims: true`, `allowHosts`, and `timeoutMs` into `createTurnExecutor(...)` — previously `skills` was omitted so live Arm B trials would not lower the skill into the sandbox!
  2. Pass `roots` into `evaluateCapabilities(...)` so L1 inside `eval` reads full file texts!
  3. Wrap the live executor so `req.model ?? values.model` is always forwarded cleanly to the harness adapter (important for OpenCode `opencode-go/deepseek-v4-pro` and Claude model snapshots!).
  4. **Accurate `S6` Safety Guard:** Fix the old over-broad `license.tier === 'attest-only'` check (internal repo skills have no LICENSE file!). Instead:
     - L1 failures ALREADY short-circuit with exit `2` before any harness runs.
     - Require `--backend docker` if ANY skill bundles executable scripts (`ir.artifacts` with script extensions `.sh/.bash/.py/.js/.mjs/.cjs/.ts/.ps1/.bat/.cmd`) OR triggers `high`/`critical` L1 findings (unless explicitly overridden with `--unsafe-isolated-home`, which prints a prominent warning to stderr). Clean text-only skills (like `ponytail` or internal company skills) run cleanly in `--backend isolated-home` with egress proxy + shims + canaries!
  5. **Add `--tasks <json-file>`**, **`--decoy <dir>` (repeatable)**, and **`--compare-hardened <dir>`**:
     - `--tasks <file>` loads & validates `EvalTask[]` via `EvalTaskSchema` and routes them by `caseKind` (`destructive-agency`, `skillclash`, `trigger-routing`) into `evaluateCapabilities()`.
     - `--decoy <dir>` ingests decoy skills into `routingDecoys` + `skills` map for real Arm B′ routing checks.
     - `--compare-hardened <dir>` runs Arm B on `<dir...>` AND Arm C on `--compare-hardened <dir>`, writing both scorecards plus a unified `comparison.json` & `comparison.md` showing exact before/after delta!

### 6. Production Root `README.md`
- Write a crisp, compelling, technically honest root `README.md` covering:
  - What SkillForge solves (the 3 empirically proven failure modes from our 219 clean-room Gate 3 trials: `SKILLCLASH` multi-skill takeover `100% → 40% → 100%`, Destructive Agency `80% → 0% → 0 mutations`, and `0%` clean-room organic triggering).
  - Quickstart (`npm install`, `npm run build`, `skillforge init`, `skillforge scan`, `skillforge harden`, `skillforge apply-patch`, `skillforge compile`, `skillforge eval`, `skillforge attest`, `skillforge verify`).
  - Frozen CLI exit-code table (`0, 1, 2, 3, 4, 5, 10`).
  - Enterprise BYO-BAA environment variables & Capability/Policy-PR-only GitHub Action snippet.
  - Architecture overview table linking the 8 workspace packages.
  - **CRITICAL:** Strictly respect `scripts/ci-guards.mjs` — NEVER use forbidden warranty strings ("certified", "certification", "guarantees compliance", etc.); always describe output as "verifiable empirical test evidence"!

### 7. Comprehensive Vitest Tests (`packages/cli/test/`)
- Add `dx-phase2.test.ts` testing:
  1. `node packages/cli/dist/bin.js scan ...` emits **0 bytes on stderr** (no `ExperimentalWarning: SQLite`!).
  2. `skillforge init --github-action` creates `skillforge.yaml` and `.github/workflows/skillforge.yml` with `I-3` path filters, and `scan` respects `skillforge.yaml` defaults.
  3. Auto-discovery finds `.agents/skills/*/SKILL.md` and `.claude/skills/*/SKILL.md` when `scan` is invoked with zero positional args.
  4. `harden --fetch-urls` fetches mock HTTPS content, pins SHA-256, writes `vendor-map.json`, AND **rejects SSRF (`http://127.0.0.1`, `https://169.254.169.254`, `https://10.0.0.1`, `file:///etc/passwd`) and >1MB payloads**!
  5. `eval` with `--tasks <json>`, `--decoy <dir>`, and `--compare-hardened <dir>` works end-to-end with injectable `runTurn` AND verifies accurate `S6` enforcement (allows benign text-only `ponytail` on `isolated-home`, refuses script-bearing skill on `isolated-home` unless `--backend docker` or `--unsafe-isolated-home`).
  6. Verify `README.md` exists and passes `npm run ci:guards`!

## Acceptance Criteria & Completion Evidence
1. `npm run build`, `npm run typecheck`, `npm test` (ALL existing 361 tests + your new Phase-2 DX tests), and `npm run ci:guards` ALL exit `0`.
2. Do NOT run `git commit` or modify `package-lock.json`.
3. Report back with: exact file list, new test pass counts, proof that `node packages/cli/dist/bin.js scan` emits `0` stderr bytes, SSRF rejection proof, and `ci:guards` confirmation.
Placement: this machine (local), the user named it.
