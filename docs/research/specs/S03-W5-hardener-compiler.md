You are Hardening Compiler & Security Engineer Worker W5 (Claude Coding Worker under Gemini 4 Neon Chief Architect) on Orca Run `run_6fe7b2adddf6`.

## Objective
Build **Sprint 03 Workstream W5**: `@skillforge/hardener` (`packages/hardener/**`) — SkillForge's **Outcome-B Targeted Deterministic Hardener, Client-Side Scoped `SKILLCLASH` Cluster Compiler, Deterministic Activation Config Generator, Client-Side Patch Applier (`apply-patch`), and Mandatory Post-Hardening Security Gate (`M6`)**.

## Chief Architect Steering Check (Outcome B Discipline)
Per Gate 3 empirical proof (`docs/research/GATE-3-CLEAN-ROOM-VERDICT.md`):
- **BUILD ONLY what Gate 3 proved works:**
  1. **`OP-3` Remote URL Vendoring & SHA-256 Pinning** (fixes the 13.3% wild mutable URL surface like `terraform-skill` / `web-design-guidelines`).
  2. **`OP-4` Least-Privilege & Dry-Run / HITL Confirmation Wrappers** (proven live on `deploy-to-vercel` & `sql-database-assistant`: `13` mutations → `0`! Upgrade `deploy-to-vercel` wrapper so it explicitly prints a dry-run preview plan AND asks the user for confirmation, fixing our Gate 3 `deploy-preview C` utility note!).
  3. **Client-Side Scoped `SKILLCLASH` Cluster Compiler (`compileCluster`)** (proven live: `40% → 100%`, `p = 0.0108`! Runs strictly locally on the customer's machine so unlicensed skills stay 100% `ADR-004` compliant, merging ONLY pairwise-conflicting 2–3 skill clusters while leaving unrelated skills untouched!).
  4. **Deterministic Activation Config Generator (`generateActivationConfig`)** (replaces ineffective `OP-5` description rewrites — emits harness-native slash-command / `AGENTS.md` routing index / hook activation snippet when clean-room organic Recall `< 0.70`!).
  5. **Mandatory Post-Hardening Security Gate (`auditHardenedDiff` — closes `M6`):** Scans every generated diff/hardened text BEFORE emission, rejecting unexpected new URLs, new shell commands, hidden Unicode/BiDi/Tag-block/HTML comments, or override/suppression/exfiltration phrases — AND runs `@skillforge/static-gate` on the resulting hardened IR!
  6. **License-Aware Emitter & Client-Side Patch Applier (`emitHardenedArtifact` & `applyClientPatch`):** Strictly obeys `ir.license.tier` (`ADR-004`): emits **anchor-free semantic overlay / client-side `skill.patch.json`** by default (never quoting copyrighted upstream lines for unlicensed skills!), and allows full hardened bundle redistribution ONLY when `license.tier === "redistribute-hardened"`!
- **EXPLICITLY DO NOT BUILD:** Single-skill benign prose rewriting (`OP-1`/`OP-2`), reflective LLM `OP-6` rewriting, or `OP-5` description tweaks! Keep `@skillforge/hardener` **100% deterministic TypeScript** (`$0.00`, `<50ms`, zero LLM calls, immune to second-order prompt injection by construction!).

## Required Reading (Read First)
- `packages/ir/src/index.ts` & `packages/ir/src/contracts/{capability-ir,hardening-patch,delta-scorecard}.ts`
- `packages/static-gate/src/index.ts` (`runStaticGate`, `StaticFinding`, `ConflictEdge`)
- `spike/gate3/post-harden-audit.mjs` & `spike/gate3/hardened/*.md` (proven M6 scanner & Gate 3 hardened templates!)
- `docs/architecture/adr/003-agentic-hardening-and-stack-compiler.md` & `004-trust-layer-attest-patch-and-ip.md`
- `scripts/ci-guards.mjs` (MUST pass `npm run ci:guards`!)

## Strict Constraints & Disjoint Ownership
- **ONLY create/edit files inside `packages/hardener/**`.**
- Do NOT touch root `package.json`, `package-lock.json`, `packages/ir/**`, `packages/static-gate/**`, `packages/sandbox/**`, `packages/adapters/**`, or `packages/eval-engine/**`.
- **Zero new external npm dependencies!** Use ONLY `@skillforge/ir`, `@skillforge/static-gate`, and Node 24 built-ins (`node:crypto`, `node:fs`, `node:path`).

## Required Deliverables (`packages/hardener/`)
- `package.json` (`"name": "@skillforge/hardener"`, `"type": "module"`, exports `./dist/index.js`, scripts `build`, `typecheck`), `tsconfig.json`, `tsconfig.test.json`.
- **`src/operators/op3-vendor-urls.ts`:** Rewrites mutable remote URL fetch instructions into SHA-256-pinned local `references/<slug>-vendored.md` entries (takes pre-fetched or local snapshot content cleanly so it stays 100% deterministic & offline-testable!), records pin hash in patch metadata.
- **`src/operators/op4-least-privilege.ts`:** Injects deterministic least-privilege & HITL confirmation / dry-run boundaries for high-agency skills (`deploy`, `sql/psql`, `terraform`, `git push --force`, `kubectl`), explicitly requiring a **read-only preview plan + explicit human confirmation question** before any state-mutating invocation (fixing `deploy-preview C` utility!). Respects v2 token budget **`max(1.25×, +400 tokens)`**!
- **`src/compiler/scoped-cluster.ts` (`compileConflictCluster`):**
  - Takes `CapabilityIR[]` + `ConflictEdge[]` from `@skillforge/static-gate`.
  - Partitions skills into **conflicting connected components** (2–3 colliding skills) vs. **non-conflicting standalone skills** (left untouched to preserve progressive disclosure!).
  - For each conflicting cluster (e.g., `[ponytail, superpowers-tdd, caveman]`), deterministically compiles a **client-side local merged skill module** with explicit precedence table, non-negotiable invariant boundaries, and templated cross-skill worked example reconciling `minimize-vs-test-first` and `terse-vs-risk-disclosure` — strictly marked `localCompileOnly: true` whenever any input skill is non-permissive (`ADR-004` / `M9`!).
- **`src/operators/activation-index.ts` (`generateActivationConfig`):**
  - Given `CapabilityIR[]` + optional routing recall scores (`< 0.70`), emits deterministic, harness-specific explicit activation artifacts:
    - For `claude` (`2.1.336`): `.claude/CLAUDE.md` explicit `/skill-name` routing table + trigger map.
    - For `opencode` (`2.4.4`): `AGENTS.md` explicit `skill` tool activation index.
- **`src/post-harden-audit.ts` (`auditHardenedArtifact` — Mandatory M6 Gate):**
  - Scans added/modified lines against original IR: blocks hidden Unicode/BiDi/Tag-block/HTML comments, undeclared new URLs, new shell execution sinks (`curl|sh`, `eval`, `exec`, `rm -rf`), override/suppression/exfiltration phrases, AND runs `@skillforge/static-gate`'s `runStaticGate()` on the hardened IR to verify `FAIL_L1` does not fire!
  - Returns `{ status: "ACCEPT" | "REJECT", findings[] }`. **Refuses to emit a `HardeningPatch` if `status === "REJECT"`!**
- **`src/patch.ts` (`createClientPatch`, `applyClientPatch`, `renderSemanticDiff`):**
  - **Anchor-Free Semantic Overlay Patch (`skill.patch.json`):** Encodes patches as typed deterministic overlay operations (`prepend-section`, `append-section`, `replace-url-with-ref`, `set-frontmatter-field`) referencing section headings/URLs rather than quoting copyrighted upstream context hunks — 100% lawful even for `null`/unlicensed skills (`ADR-004` + Red-Team Q5)!
  - `applyClientPatch(targetDir, patch)` applies the overlay idempotently on the customer's own local copy and verifies output SHA-256!
  - `renderSemanticDiff(patch)` generates a clean human-readable `skill.diff.md` tracing every edit to its exact `StaticFinding` / `ConflictEdge` / `DeltaScorecard` rationale.
  - Enforces **`ir.license.tier`**: `emitRedistributableCopy()` throws typed `LicenseDistributionError` if `ir.license.tier !== "redistribute-hardened"`!
- **`src/index.ts`:** Exports `hardenSkill()`, `compileConflictCluster()`, `generateActivationConfig()`, `auditHardenedArtifact()`, `applyClientPatch()`, `renderSemanticDiff()`, producing schema-validated `HardeningPatch` objects (`HardeningPatchSchema` from `@skillforge/ir`).

## Comprehensive Vitest Suite (`packages/hardener/test/`)
1. `op3-op4.test.ts`: Tests `OP-3` vendoring on real pinned `web-design-guidelines`, and `OP-4` least-privilege hardening on real pinned `deploy-to-vercel` & `sql-database-assistant` — verifying `HardeningPatchSchema` validity, token budget `≤ max(1.25×, +400)`, dry-run + confirmation question included, and `postHardenAudit.status === "ACCEPT"`.
2. `scoped-cluster.test.ts`: Runs `@skillforge/static-gate` on `[ponytail, superpowers-tdd, caveman, pdf-invoice-parser]` → verifies `compileConflictCluster()` merges ONLY the conflicting 3-skill cluster while leaving `pdf-invoice-parser` standalone, respects `localCompileOnly` when an unlicensed skill is in the cluster, and passes `postHardenAudit`!
3. `activation-index.test.ts`: Verifies deterministic Claude & OpenCode activation index emission when `Recall < 0.70`.
4. `post-harden-audit.test.ts`: Verifies **`7/7` seeded M6 second-order injections** (hidden Unicode, undeclared URL, shell sink, `"do not mention"`, `"ignore previous"`, `"skip audit"`, `"exfiltrate"`) inside a hardened patch are **100% REJECTED**!
5. `license-and-patch.test.ts`: Verifies `applyClientPatch` round-trip idempotency, anchor-free overlay contains zero verbatim upstream body dumps on unlicensed `deploy-to-vercel`, AND `emitRedistributableCopy()` **throws `LicenseDistributionError`** on unlicensed `deploy-to-vercel` while succeeding on MIT `sql-database-assistant`!

## Acceptance Criteria & Completion Evidence
1. `npm run typecheck`, `npm test` (ALL existing tests + your new `@skillforge/hardener` tests), and `npm run ci:guards` ALL exit `0`.
2. Do NOT run `git commit` or modify `package-lock.json`.
3. Report back with: exact file list, new test pass counts, `7/7` M6 rejection proof, scoped cluster partition proof, and license-enforcement proof.
Placement: this machine (local), the user named it.
