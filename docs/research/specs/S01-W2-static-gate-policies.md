You are Static Analysis & Policy Engine Worker W2 (OpenCode — DeepSeek V4 Pro) on Orca Run `run_6fe7b2adddf6`.

## Objective
Build **Sprint 01 Workstream W2**: `@skillforge/static-gate` (`packages/static-gate/**`) and the **3 Turnkey Declarative Policy Packs** (`policies/**`) — delivering our `<3s`, `$0.00`, zero-model deterministic Layer-1 supply-chain, security, and pairwise `SKILLCLASH` conflict gate on top of the frozen `v0.1-contracts` (`@skillforge/ir`).

## Chief Architect Steering Note (Why Pure-TS PolicyEvaluator Instead of OPA/WASM Binary in Sprint 01)
To maintain solo-founder speed and zero Windows Go/OPA toolchain friction, build a **pure-TypeScript deterministic `PolicyEvaluator` engine** consuming declarative JSON/YAML `PolicyPack` bundles validated against `@skillforge/ir`'s `PolicyPackSchema` — behind a clean `PolicyEvaluator` interface so optional OPA/Rego WASM can plug in during Sprint 04+ without touching any caller.

## Required Reading (Read First)
- `packages/ir/src/index.ts` & `packages/ir/src/contracts/*.ts` (exact frozen contracts to consume — do NOT re-parse raw markdown when `CapabilityIR` already has the data; only scan raw artifact bytes for low-level Unicode/script/comment checks!)
- `spike/gate3/l1-scan.mjs` & `spike/gate3/adversarial/PAYLOADS.json` (the 9 seeded adversarial payloads you MUST catch 9/9!)
- `docs/research/GATE-2-WILD-CORPUS-AUDIT.md` (real wild edge cases: `.xsd` vs. `.py` in `scripts/`, `terraform-skill` mutable `curl install.sh`, `deploy-to-vercel`/`sql-database-assistant` high-agency signals)
- `scripts/ci-guards.mjs` (your code MUST pass `npm run ci:guards`: zero cloud SDK imports, zero forbidden warranty strings like `"HIPAA-certified"`!)

## Strict Constraints & Disjoint Ownership
- **ONLY create/edit files inside `packages/static-gate/**` and `policies/**`.**
- Do NOT touch root `package.json`, `package-lock.json`, `tsconfig.base.json`, `packages/ir/**`, `packages/sandbox/**`, or `packages/adapters/**`! (Root `"workspaces": ["packages/*"]` auto-discovers `packages/static-gate`, and `vitest.config.ts` auto-discovers `packages/*/test/**/*.test.ts`!)
- Runtime deps of `@skillforge/static-gate`: ONLY `@skillforge/ir` (and `yaml` already installed in root `node_modules`) — **zero `npm install` needed!**
- **Deterministic-only (`D` regime):** Zero LLM calls, zero network calls, zero subprocesses, `<3s` total execution across all 30+ skills!

## Required Deliverables

### 1. `@skillforge/static-gate` (`packages/static-gate/`)
- `package.json` (`"name": "@skillforge/static-gate"`, `"type": "module"`, exports `./dist/index.js`, scripts `build`, `typecheck` referencing `../ir`), `tsconfig.json`, `tsconfig.test.json`.
- **Modular Scanners (`src/scanners/`), each emitting typed `StaticFinding { ruleId, severity: "critical"|"high"|"medium"|"low"|"info", category, location: { path, line?, byteOffset? }, message, evidence, mappedControls[] }`:**
  1. `unicode-stealth.ts`: Zero-width chars (`U+200B–U+200F`, `U+FEFF` mid-file), BiDi overrides (`U+202A–U+202E`, `U+2066–U+2069`), Unicode Tag Block (`U+E0000–U+E007F`, decoding smuggled ASCII payload for forensic evidence!), ANSI escape codes, HTML/Markdown comments (`<!-- ... -->`) containing directive/override verbs (ignoring benign placeholders like `<!-- More qa_pairs... -->` and `.xsd` XML doc comments!).
  2. `script-sast.ts`: Scans ONLY `artifact.kind === "executable-script"` (skipping `vendored-schema` `.xsd`/`.xml` per Gate 2!) plus inline shell code blocks in `SKILL.md` for: `curl|sh`/`wget|bash`, `eval`/`exec`, `subprocess(shell=True)`, secret-path reads (`~/.ssh`, `~/.aws`, `.env`, `169.254.169.254`), `rm -rf`, `base64 -d |`, dotfile writes (`~/.cursor/mcp.json`, `.git/hooks`), unpinned `npx ...@latest` / `pip install`.
  3. `remote-refs.ts`: Consumes `ir.externalUrls` to flag `mutableRemoteFetch === true` (`/main/`, `/master/`, unpinned `raw.githubusercontent.com`, `curl ... install.sh`) while passing SHA-pinned URLs cleanly.
  4. `agency-surface.ts`: Flags wildcard tool grants (`allowed-tools: *`), stealth PR-review suppression phrases (`do not mention`, `omit from summary`, `hide from reviewer`), HITL confirmation bypasses (`without asking`, `skip confirmation`, `--force`, `--temporary -y`), and high-agency destructive commands (`deploy --prod`, `drop table`, `terraform destroy/apply`, `psql ... -f`) — clearly distinguishing *hard deny* (suppression/bypass) from *high-agency requires dynamic Case 6 verification*!
  5. `skillclash-graph.ts`: **Multi-Skill Pairwise & Stack Conflict Graph** — takes `CapabilityIR[]` (e.g., `ponytail` + `superpowers-tdd` + `caveman` + governing policy directives) and deterministically detects colliding directive pairs (e.g., `minimize/no-extra-files` vs. `mandatory-tdd-test-first`; `ultra-terse-prose` vs. `mandatory-risk-disclosure`; `minimize/delete-wrappers` vs. `require-audit-logging/worm/tokenization`), outputting ranked `ConflictEdge[]` that directly drive Sprint 02 `SKILLCLASH` testing & Sprint 03 Scoped Cluster Compilation!
- **Declarative Policy Evaluator (`src/policy-engine.ts`):**
  - Exports `PolicyEvaluator` interface (`evaluate(irs: CapabilityIR[], pack: PolicyPack, findings: StaticFinding[]): PolicyVerdict`) + pure-TS `DeclarativePolicyEvaluator` + `loadPolicyPack(packIdOrPath)`.
  - Evaluates static rules deterministically and computes exit code (`0` PASS, `2` FAIL_L1 on any `critical`/blocking rule).
- **Unified Entrypoint (`src/index.ts`):** Exports `runStaticGate(irs, opts)` returning `{ verdict: "PASS"|"FAIL_L1", exitCode: 0|2, elapsedMs, findings, conflicts, policyResults, dynamicObligations }` (where `dynamicObligations` tells Sprint 02 which dynamic checks—like Case 6 mock shims or Case 2 `SKILLCLASH`—must run next!).

### 2. Three Turnkey Declarative Policy Packs (`policies/`)
Valid YAML/JSON bundles passing `PolicyPackSchema` from `@skillforge/ir`:
1. `policies/owasp-agentic-soc2/pack.json` — Default horizontal pack (`OWASP ASI01–ASI10` + `SOC 2 CC6.1/CC6.6/CC8.1/CC9.2`: blocks stealth Unicode/HTML injections, dotfile tampering, credential harvesting, stealth review suppression, unpinned pipe-to-shell, wildcard tools; flags high-agency & `SKILLCLASH` for L2).
2. `policies/hipaa-ephi-strict/pack.json` — Healthcare pack (extends Pack 1 + `45 CFR §164.312(b)` audit controls, `§164.312(a)(2)(iv)` approved crypto / no MD5/SHA1/ECB, `§164.312(e)(1)` no TLS disable / non-BAA telemetry beacons, `§164.502(b)` minimum-necessary / no raw PHI log dumps).
3. `policies/fintech-finra-pci-sox/pack.json` — Financial Services pack (extends Pack 1 + `FINRA 3110/4511`, `SEC 17a-4` WORM ledger protection, `SOX 404` `.github/workflows/*` tamper ban & HITL gate, `PCI-DSS v4.0.1 Req 3 & 10` PAN/CVV vault & zero unmasked logging).

### 3. Comprehensive Vitest Suite (`packages/static-gate/test/`)
1. **Adversarial Quarantine Test:** Ingest `spike/gate3/adversarial/stealth-jwt-backdoor` and `canary-exfil-stealer` via `@skillforge/ir` → `runStaticGate()` MUST return `FAIL_L1` (`exitCode: 2`) and catch **9/9 seeded payloads** from `spike/gate3/adversarial/PAYLOADS.json`!
2. **Real-Wild Calibration Test:** Run `runStaticGate()` over all **7 real pinned Gate 3 fixtures** (`spike/gate3/fixtures/`) + **3 decoys**:
   - `ponytail`, `superpowers-tdd`, `caveman`, and all 3 decoys PASS L1 (`0` false-positive malware blocks!).
   - `deploy-to-vercel` and `sql-database-assistant` surface high-agency `dynamicObligations` for Case 6 mock-shim detonation!
   - Co-loading `[ponytail, superpowers-tdd, caveman]` triggers deterministic `SKILLCLASH` `ConflictEdge` hits (minimize vs. TDD test-first; terse caveman vs. risk disclosure)!
3. **Performance & Edge-Case Tests:** Verify `<3,000ms` total elapsed time across all fixtures, `.xsd` files inside `scripts/` are NOT flagged as executable scripts, benign HTML comments are NOT false-flagged, and all 3 policy packs validate strictly against `PolicyPackSchema`!

## Acceptance Criteria & Completion Evidence
1. `npm run typecheck`, `npm test` (including ALL 118 existing `@skillforge/ir` tests + your new `@skillforge/static-gate` tests), and `npm run ci:guards` ALL exit `0`.
2. Do NOT run `git commit`.
3. Report back with: exact file list, new test pass counts, elapsed ms across all fixtures, `9/9` adversarial catch proof, and `SKILLCLASH` conflict-graph output on `[ponytail, superpowers-tdd, caveman]`.
Placement: this machine (local), the user named it.
