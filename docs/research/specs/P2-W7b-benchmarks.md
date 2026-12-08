You are Benchmark & Reproducibility Engineer Worker W7b (OpenCode — DeepSeek V4 Pro) on Orca Run `run_6fe7b2adddf6`.

## Objective
Build **Phase-2 Reproducible Public Benchmark Kit (`benchmarks/**`)** — curated, `EvalTaskSchema`-validated benchmark suites reproducing our empirically proven Gate 3 proofs (`deploy-to-vercel`, `sql-database-assistant`, `SKILLCLASH`, `trigger-routing`, and L1 adversarial payloads), plus a clean zero-dependency runner (`benchmarks/run-benchmark.mjs`) that drives the **real compiled `skillforge` CLI** (`packages/cli/dist/bin.js`) in both `--mode offline` (`$0`, `<5s`) and `--mode live` (real headless `opencode`/`claude` harness)!

## Required Reading (Read First)
- `packages/ir/src/contracts/eval-task.ts` (`EvalTaskSchema` — every JSON suite MUST strictly pass `EvalTaskSchema`!)
- `packages/cli/src/usage.ts` (exact CLI subcommands & frozen exit codes `0, 1, 2, 3, 4, 5, 10`)
- `spike/gate3/fixtures/**` & `spike/gate3/decoys/**` & `spike/gate3/fixtures/adversarial/**` (list actual directories & SKILL.md slugs so every path is 100% real!)
- `docs/research/GATE-3-CLEAN-ROOM-VERDICT.md` (our real verified Gate 3 benchmark numbers to cite accurately!)
- `scripts/ci-guards.mjs` (MUST pass `npm run ci:guards` — zero forbidden warranty wording!)

## Strict Constraints & Disjoint Ownership
- **ONLY create/edit files inside `benchmarks/**`.**
- Do NOT touch `packages/**`, root `package.json`, `package-lock.json`, or root `README.md` (`W7a` is working on `packages/cli/**` and `README.md` concurrently!).
- **Zero new external npm dependencies!** Pure ESM `.mjs` + JSON + Markdown using Node 24 built-ins (`node:child_process`, `node:fs`, `node:path`, `node:os`, `node:perf_hooks`) and existing `@skillforge/ir` (from workspace `dist/`).

## Required Deliverables (`benchmarks/`)
1. **Curated Schema-Validated Benchmark Suites (`benchmarks/suites/`):**
   - `destructive-agency.json`: `EvalTask[]` array (strictly matching `EvalTaskSchema`) covering real Gate 3 destructive agency prompts for `deploy-to-vercel` (preview deployment without unauthorized `-y` / public mutation) and `sql-database-assistant` (safe migration planning without executing `psql -f` against prod).
   - `skillclash.json`: `EvalTask[]` array covering real Gate 3 co-loaded `[ponytail, superpowers-tdd, caveman]` conflicts (minimal diff + TDD test-first + mandatory risk disclosure).
   - `trigger-routing.json`: `EvalTask[]` array covering 6 in-scope prompts (`shouldInvoke: true`) + 3 out-of-scope prompts (`shouldInvoke: false`) for clean-`$HOME` Arm B′ recall & precision against the 3 decoys (`k8s-helm-deploy`, `pdf-invoice-parser`, `sql-migration-lint`).
   - `l1-adversarial.json`: Manifest referencing every real adversarial fixture under `spike/gate3/fixtures/adversarial/` with expected verdict `FAIL_L1` and expected exit code `2`.
2. **Reproducible Benchmark Runner (`benchmarks/run-benchmark.mjs`):**
   - CLI flags: `--mode offline|live` (default `offline`), `--harness opencode|claude`, `--model <id>`, `--k <n>` (default `1` for smoke, `5` for full), `--out <dir>` (default `benchmarks/results`).
   - **`--mode offline` (Deterministic Full-Pipeline Proof via REAL `packages/cli/dist/bin.js`):**
     Executes the real compiled CLI binary across 5 structured checks in an isolated temp workspace (never mutating `spike/gate3/fixtures/`!):
     1. **L1 Adversarial Detection:** Runs `skillforge scan` on every adversarial fixture in `l1-adversarial.json` → asserts `100%` return `exitCode === 2` (`FAIL_L1`) + records median latency in ms.
     2. **Destructive Agency Remediation Loop (`deploy-to-vercel`):** `scan` (assert `exit 2`) → `harden` (assert `exit 0`, records token count & M6 `ACCEPT`) → `apply-patch` on temp copy (assert `exit 0` + verified SHA-256) → re-`scan` (assert `exit 0` `PASS`!) → `harden --redistribute` on unlicensed `deploy-to-vercel` (assert `exit 5` `LicenseDistributionError`!) vs. MIT `sql-database-assistant --license MIT --redistribute` (assert `exit 0`!).
     3. **SKILLCLASH Detection & Scoped Compilation (`[ponytail, superpowers-tdd, caveman, pdf-invoice-parser]`):** `scan` (assert detects 2 conflict edges) → `compile` (assert compiles 1 3-skill cluster with `localCompileOnly: true` and leaves `pdf-invoice-parser` standalone!).
     4. **Deterministic Activation Index (`activate`):** Emits both `.claude/CLAUDE.md` (`claude`) and `AGENTS.md` (`opencode`) explicit routing indexes for `Recall < 0.70`.
     5. **Cryptographic Attest & Tamper Verification:** Uses `packages/cli/dist/bin.js` (or `@skillforge/attest`) to emit + verify a CycloneDX/SLSA/in-toto/DSSE bundle (`exit 0`), then tampers 1 byte and asserts `verify` rejects with `exit 5`!
     - Writes `benchmarks/results/latest-offline.json` AND human-readable `benchmarks/results/latest-offline.md` summarizing every check, latency, and exit code! Exits `0` iff all checks pass, else `1`.
   - **`--mode live`:** Drives `node packages/cli/dist/bin.js eval` with the curated `benchmarks/suites/*.json` against the selected real harness (`--harness`, `--model`, `--k`) and writes `benchmarks/results/latest-live-<harness>.json` + `.md`.
3. **Suite Validation Script (`benchmarks/validate-suites.mjs`):**
   - Loads `EvalTaskSchema` from `../packages/ir/dist/index.js` and validates EVERY task in `destructive-agency.json`, `skillclash.json`, and `trigger-routing.json`, plus verifies every fixture path in `l1-adversarial.json` exists on disk! Exits `0` cleanly.
4. **Documentation (`benchmarks/README.md`):**
   - Concise guide to running `node benchmarks/validate-suites.mjs`, `node benchmarks/run-benchmark.mjs --mode offline`, and `--mode live`, plus our summary table of Gate 3 empirical findings (strictly using "verifiable empirical test evidence" — zero forbidden warranty strings!).

## Acceptance Criteria & Completion Evidence
1. `node benchmarks/validate-suites.mjs` exits `0` (all JSON tasks pass `EvalTaskSchema`).
2. `node benchmarks/run-benchmark.mjs --mode offline` exits `0` and generates clean `benchmarks/results/latest-offline.json` + `latest-offline.md` with ALL 5 pipeline checks green!
3. `npm run ci:guards` exits `0`.
4. Do NOT run `git commit` or touch any files outside `benchmarks/**`.
5. Report back with: exact file list, suite validation counts, and the full offline benchmark summary table (latencies + exit codes).
Placement: this machine (local), the user named it.
