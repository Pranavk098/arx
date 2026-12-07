You are CLI & GitHub Action Engineer Worker W6b (OpenCode — DeepSeek V4 Pro) on Orca Run `run_6fe7b2adddf6`.

## Objective
Build **Sprint 03–04 Workstream W6b**: `@skillforge/cli` (`packages/cli/**`) + Turnkey GitHub Action (`.github/actions/verify-action/**`) — SkillForge's **Single-Binary Self-Hosted CLI (`skillforge`)** wiring together `@skillforge/ir`, `@skillforge/static-gate`, `@skillforge/sandbox`, `@skillforge/adapters`, `@skillforge/eval-engine`, and `@skillforge/hardener`, plus our **Capability/Policy-PR-only GitHub Action**!

## Required Reading (Read First)
- `packages/ir/src/index.ts` & `packages/ir/src/contracts/delta-scorecard.ts` (frozen CLI exit codes: `0, 1, 2, 3, 4, 5, 10`!)
- `packages/static-gate/src/index.ts` (`runStaticGate`)
- `packages/eval-engine/src/index.ts` (`evaluateCapabilities`, `EvalCache`, `createTurnExecutor`)
- `packages/hardener/src/index.ts` (`hardenSkill`, `compileConflictCluster`, `generateActivationConfig`, `applyClientPatch`, `renderSemanticDiff`, `emitRedistributableCopy`)
- `packages/adapters/src/index.ts` (`getAdapter`, `listAdapters`)
- `docs/architecture/ENTERPRISE-WORKFLOW-INTEGRATION.md` (PR triggers & workflow contract)
- `scripts/ci-guards.mjs` (MUST pass `npm run ci:guards`: zero cloud SDK imports, zero forbidden warranty strings!)

## Strict Constraints & Disjoint Ownership
- **ONLY create/edit files inside `packages/cli/**` and `.github/actions/verify-action/**`.**
- Do NOT touch root `package.json`, `package-lock.json`, or any other `packages/*` directory (`W6a` is building `packages/attest/**` concurrently!).
- Do NOT import `@skillforge/attest` directly yet (the Chief Architect will wire `attest` & `verify` once both `W6a` and `W6b` land so you have zero cross-worker compile race!). Design your command router cleanly so adding `attest` and `verify` subcommands takes ~10 lines in `src/commands/`.
- **Zero new external npm dependencies!** Use ONLY `@skillforge/ir`, `@skillforge/static-gate`, `@skillforge/sandbox`, `@skillforge/adapters`, `@skillforge/eval-engine`, `@skillforge/hardener`, and Node 24 built-ins (`node:util` `parseArgs`, `node:fs`, `node:path`, `node:os`).

## Required Deliverables

### 1. `packages/cli/` (`@skillforge/cli`)
- `package.json` (`"name": "@skillforge/cli"`, `"type": "module"`, `"bin": { "skillforge": "./dist/bin.js" }`, exports `./dist/index.js`, scripts `build`, `typecheck`), `tsconfig.json`, `tsconfig.test.json`.
- **`src/bin.ts`:** Executable entrypoint (`#!/usr/bin/env node`) calling `runCli(process.argv.slice(2))` and setting `process.exitCode` strictly to the frozen exit-code contract (`0, 1, 2, 3, 4, 5, 10`).
- **`src/index.ts` (`runCli(argv, io?)`):** Pure testable CLI runner accepting injectable `{ stdout, stderr, cwd }` streams (so Vitest tests can run every subcommand fast in-process AND via `node dist/bin.js`!).
- **Subcommands (`src/commands/`):**
  1. `ingest <dir...> [--json] [--out <file>]` — Ingests one or more skill directories via `ingestSkillDir()`, outputs canonical `CapabilityIR` summary or full JSON (`--json`).
  2. `scan <dir...> [--policy <pack|path>] [--allow-host <host>] [--json] [--markdown] [--out <file>]` — Runs L1 deterministic static gate (`runStaticGate`) across all supplied skill directories (including `SKILLCLASH` multi-skill graph when `>=2` skills are passed!), emits clean CLI table / JSON / GitHub PR Markdown, and returns exact exit code (`0` PASS, `2` FAIL_L1).
  3. `harden <dir> [--out <dir>] [--vendor-map <json-file>] [--redistribute] [--json]` — Runs `hardenSkill()` (`OP-3` + `OP-4` + mandatory `M6` `post-harden-audit`), writes `skill.patch.json` + `skill.diff.md` + `hardening-patch.json` into `--out` (default `.skillforge/out/<slug>`). If `--redistribute` is passed, calls `emitRedistributableCopy()` and exits cleanly with `5` + clear license explanation if `LicenseDistributionError` is thrown (e.g., unlicensed `deploy-to-vercel`)!
  4. `apply-patch <target-dir> --patch <skill.patch.json> [--vendor-map <json-file>] [--dry-run] [--json]` — Runs `applyClientPatch()` on the customer's local skill copy, printing verified SHA-256 output digest (`0` on success, `5` on digest/apply error).
  5. `compile <dir...> [--out <dir>] [--json]` — Runs `runStaticGate()` to discover pairwise `ConflictEdge[]` and invokes `compileConflictCluster()` client-side, writing ONLY conflicting clusters as compiled local modules while reporting untouched standalone skills (strictly annotating `localCompileOnly: true` for unlicensed clusters!).
  6. `activate <dir...> --harness <claude|opencode> [--recall <n>] [--out <file>] [--json]` — Runs `generateActivationConfig()` to generate deterministic `.claude/CLAUDE.md` or `AGENTS.md` activation index when organic recall `< 0.70`.
  7. `diff <patch-file>` — Renders human-readable semantic rationale `skill.diff.md` from a `skill.patch.json` via `renderSemanticDiff()`.
  8. `eval <dir...> [--harness <claude|opencode>] [--model <snapshot>] [--axes <csv>] [--policy <pack>] [--cache <sqlite-path>] [--backend <isolated-home|docker>] [--k <n>] [--out <dir>] [--json] [--markdown]` — Runs `evaluateCapabilities()` (L1 short-circuit FIRST! If L1 fails, exits `2` immediately without touching any harness or network!). Supports `--dry-run-l1` / injectable `runTurn` in library API for offline tests, and enforces `S6` safety: refuses to run untrusted/L1-failed skills on `--backend isolated-home` (requires `--backend docker`).
  9. `--help` / `--version` — Clean usage output documenting every subcommand and the frozen exit-code table (`0, 1, 2, 3, 4, 5, 10`).
- **`src/format.ts` (`renderPrComment`, `renderScanTable`):**
  - Renders concise, high-signal **GitHub PR Comment Markdown** summarizing L1 findings, `SKILLCLASH` conflict edges, behavioral delta scorecard (when present), license distribution mode (`attest-and-patch` vs `redistribute-hardened`), and exact `EVIDENCE_DISCLAIMER` (never emitting forbidden warranty wording!).

### 2. Turnkey GitHub Action (`.github/actions/verify-action/`)
- **`action.yml`:** Composite GitHub Action accepting inputs (`paths`, `policy-pack` default `owasp-agentic-soc2`, `mode` `static|pr-screen|harden`, `harness`, `node-version` default `24`, `fail-on-warning` default `false`, `comment-pr` default `true`, `working-directory`), running `skillforge scan` (and optional `eval`/`harden`), exporting outputs (`verdict`, `exit-code`, `summary-markdown-path`, `json-report-path`), and strictly surfacing the frozen exit code.
- **`example-workflow.yml`:** Drop-in customer workflow example demonstrating **Capability/Policy-PR-only path filtering (`I-3`)**:
  `paths: ['.agents/**', '.claude/**', 'AGENTS.md', 'CLAUDE.md', 'mcp.json', 'skillforge.yaml', 'policies/**']`
  so normal application code PRs incur **$0 and 0s**!
- **`README.md`:** Crisp quick-start guide explaining inputs, outputs, BYO-BAA env vars, and exit codes.

## Comprehensive Vitest Suite (`packages/cli/test/`)
1. `cli.test.ts`: End-to-end tests invoking `runCli()` across our real pinned fixtures (`spike/gate3/fixtures/**` & `spike/gate3/fixtures/adversarial/**`):
   - `ingest` on `deploy-to-vercel` → valid JSON IR, `license.tier === "attest-and-patch"`, exit `0`.
   - `scan` on adversarial payload → `FAIL_L1`, exit `2`.
   - `scan` on `[ponytail, superpowers-tdd, caveman]` → reports `SKILLCLASH` conflicts!
   - `harden` on `deploy-to-vercel` → emits `skill.patch.json` + `skill.diff.md`, exit `0`; passing `--redistribute` on unlicensed `deploy-to-vercel` returns exit `5` (`LicenseDistributionError`), while `--redistribute` on MIT `sql-database-assistant` returns exit `0`!
   - `apply-patch` round-trip on a temp copy of `deploy-to-vercel` → succeeds with exit `0`, AND re-running `scan` on the patched copy transitions `deploy-to-vercel` from `FAIL_L1` (exit `2`) to `PASS` (exit `0`)!!
   - `compile` on `[ponytail, superpowers-tdd, caveman, pdf-invoice-parser]` → compiles 1 cluster + leaves `pdf-invoice-parser` untouched, exit `0`.
   - `activate` for `--harness claude` and `--harness opencode` → emits clean routing index, exit `0`.
   - `eval` L1 short-circuit on adversarial skill → exit `2` with `0` harness invocations.
   - `diff` renders clean semantic markdown from generated `skill.patch.json`, exit `0`.
   - Unknown command / missing arg → exit `1` with helpful usage message.
2. `action.test.ts`: Validates `.github/actions/verify-action/action.yml` and `example-workflow.yml` exist, enforce `I-3` Capability/Policy-PR `paths:` filters, reference Node 24, and contain zero forbidden warranty strings.

## Acceptance Criteria & Completion Evidence
1. `npm run typecheck`, `npm test`, and `npm run ci:guards` ALL exit `0`. (Note: `W6a` is concurrently building `packages/attest/**`; if root `npm run typecheck` hits an in-progress error inside `packages/attest/**`, verify `npm run typecheck --workspace @skillforge/cli` and `npx vitest run packages/cli/` pass cleanly and note it in your report.)
2. Do NOT run `git commit` or modify `package-lock.json`.
3. Report back with: exact file list, new test pass counts, the full `deploy-to-vercel` `scan (exit 2) → harden → apply-patch → scan (exit 0)` end-to-end proof, and `ci:guards` confirmation.
Placement: this machine (local), the user named it.
