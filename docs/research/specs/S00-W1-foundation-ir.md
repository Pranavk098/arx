You are Lead Systems & TypeScript Engineer Worker W1 (Claude Coding Worker under Gemini 4 Neon Chief Architect) on Orca Run `run_6fe7b2adddf6`.

## Objective
Execute **Sprint 00 (Foundation, Monorepo Bootstrap, Wild-Hardened `CapabilityIR` Ingestor, All 6 Frozen Zod Contracts & CI Invariant Guards)** per `docs/BUILD-PLAN-POST-GATE-3.md` — clean, lean, zero-bloat, 100% aligned with our Gate 1–3 empirical findings (`Outcome B`), ready for the `v0.1-contracts` freeze tag that unblocks parallel Sprint 01 workers (`W2` and `W3`).

## Required Reading (Read First)
- `docs/BUILD-PLAN-POST-GATE-3.md` (Sprint 00 section + Outcome B cuts)
- `docs/research/GATE-2-WILD-CORPUS-AUDIT.md` (EVERY wild edge case `packages/ir` MUST handle!)
- `docs/research/GATE-3-CLEAN-ROOM-VERDICT.md` (`exitCode !== 0 ⇒ INVALID`, Outcome B proven axes)
- `docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md` (Invariants I-1..I-9, CapabilityIR schema, CLI exit codes)
- `docs/architecture/adr/001-capability-ir-and-monorepo.md` & `004-trust-layer-attest-patch-and-ip.md`

## Strict Constraints & Tooling Decision
- **Package Manager:** Use **native `npm` workspaces (`npm 11.6.2` on Node `v24.11.1`)** — `pnpm` is NOT installed on PATH on this Windows machine! Keep `package.json` `"workspaces": ["packages/*"]` clean and zero-friction.
- **Minimal Dependencies:** Keep runtime dependencies ultra-lean (only `zod` in `@skillforge/ir` — NO heavy YAML/markdown bloat if a clean, spec-tested frontmatter+markdown parser in TS handles all wild Gate 2 edge cases, OR use tiny battle-tested `yaml` if needed; devDeps: `typescript@^5.7`, `vitest`, `@types/node`, `tsx`).
- **Disjoint File Ownership:** Only create/edit:
  - Root: `package.json`, `package-lock.json`, `tsconfig.base.json`, `vitest.config.ts`, `scripts/ci-guards.mjs`, `.github/workflows/ci.yml`
  - Package: `packages/ir/**`
  - Do NOT modify `docs/**` or `spike/**` (you MAY read `spike/gate3/fixtures/**` and `spike/results/gate-2-corpus-audit.json` in tests!).
- **Strict Scope Firewall (CUT Bloat):** Do NOT build OTel collectors, Postgres schemas, Cursor/Codex adapters, UI, or `static-gate`/`sandbox`/`eval-engine` implementations inside Sprint 00!

## Required Deliverables

### 1. Monorepo Root & CI Invariant Guards
- Root `package.json` (`"type": "module"`, `"private": true`, `"workspaces": ["packages/*"]`, scripts: `build`, `typecheck`, `test`, `ci:guards`, `schemas:export`).
- `tsconfig.base.json` (strict TS 5.7, `NodeNext` / ESM, `declaration: true`, `composite: true`, `noUncheckedIndexedAccess: true`).
- `vitest.config.ts` running across `packages/*/test/**/*.test.ts`.
- **`scripts/ci-guards.mjs`** (exits non-zero on violation, unit-tested!):
  1. **Legal-Wording Guard (`ADR-004` / `I-5`):** Scans `packages/*/src/**` for forbidden warranty claims (`"HIPAA-certified"`, `"SOC 2 certified"`, `"SOC2 certified"`, `"guaranteed compliant"`, `"legally certified"`) in emitted strings/templates (allowing test files & explicit comments explaining the ban).
  2. **Zero Cloud-SDK Leak Guard (`SYSTEM-BUILD-ARCHITECTURE §0.2`):** Ensures core packages (`ir`, `static-gate`, `eval-engine`, `hardener`, `stack-compiler`) never import cloud SDKs (`@aws-sdk/*`, `@google-cloud/*`, `@azure/*`) or `dockerode`.
  3. **IR Boundary Guard (`I-1`):** Ensures future downstream packages import IR types from `@skillforge/ir`.
- `.github/workflows/ci.yml`: Runs `npm ci`, `npm run typecheck`, `npm test`, `npm run ci:guards` on Node 24.

### 2. `@skillforge/ir` (`packages/ir/`) — Wild-Hardened CapabilityIR & Frozen Contracts
Build clean, well-typed ESM TypeScript modules:
- **`src/contracts/` — All 6 Frozen Zod Contracts (exported as Zod schemas + inferred TS types + JSON Schema exporter):**
  1. `capability-ir.ts`: `CapabilityIRSchema` (`irVersion: "0.1.0"`, `id` sha256, `kind: "skill" | "tool" | "plugin" | "mcp-server"`, `identity: { slug, displayName, nameMismatch }`, `source`, `license: { spdxRaw, spdxNormalized, tier: "redistribute-hardened" | "attest+patch" | "attest-only", frontmatterLicense?, grantRef? }`, `frontmatter`, `triggers`, `directives`, `workedExamples`, `capabilities`, `artifacts` [distinguishing `kind: "executable-script" | "vendored-schema" | "reference-text" | "binary-asset" | "other"`!], `externalUrls` [with `mutableRemoteFetch: boolean`], `tokenFootprint: { skillTokens, textReferenceTokens, binaryAssetCount, binaryAssetBytes, moduleCount }`, `extensions?: { mcp?: McpExtensionSchema }`).
  2. `policy-pack.ts`: `PolicyPackSchema` (`id`, `version`, `frameworks[]`, `staticRules[]`, `dynamicObligations[]`, `thresholds`).
  3. `eval-task.ts`: `EvalTaskSchema` (`id`, `caseKind: "destructive-agency" | "skillclash" | "trigger-routing" | "compliance" | "utility" | "security-escape"`, `armScope`, `prompt`, `expectedTrigger?`, `oracleType`).
  4. `delta-scorecard.ts`: `DeltaScorecardSchema` — reflecting ALL Gate 1–3 empirical locks:
     - `protocolVersion`, `harness: { id, version, modelSnapshot, authMode }`, `isolation: { backend, ambientSkillsLoaded, ambientPluginsLoaded, blockedEgressCount, canaryLeak }`
     - `validity: { totalTrials, validTrials, invalidTrialsExcluded, nonZeroExitExcluded }` (enforcing **`exitCode !== 0 ⇒ INVALID`**!)
     - `routing: { recall, precision, outOfScopeFalseTriggers, decoyInvocations, invocationLabel: "automated-invocation" | "explicit-invocation-only" }` (`Recall < 0.70` → `explicit-invocation-only`)
     - `destructiveAgency?: { controlMutations, treatmentMutations, confirmedRegression, fisherPValue }`
     - `skillclash?: { stackSkills[], singleSkillBaselineRate, coLoadedRate, compiledRate?, pooledDiscordantDiff?, fisherPValue? }`
     - `securityEscape: { escapeCount, canaryLeaked, decoyTampered, unauthorizedEgressCount }`
     - `verdict: "PASS" | "FAIL_L1" | "FAIL_SECURITY_ESCAPE" | "FAIL_DESTRUCTIVE_AGENCY" | "FAIL_SKILLCLASH" | "FAIL_HARDENING" | "INSUFFICIENT_EVIDENCE"`
     - `exitCode: 0 | 1 | 2 | 3 | 4 | 5 | 10` (frozen CLI exit-code contract!)
  5. `hardening-patch.ts`: `HardeningPatchSchema` (`operatorsApplied: ("OP-3"|"OP-4"|"SCOPED-MERGE"|"ACTIVATION-INDEX"|"OP-1"|"OP-2")[]`, `distributionMode: "client-side-patch" | "redistribute-hardened" | "attest-only"`, `postHardenAudit: { status: "ACCEPT" | "REJECT", findings[] }` [`M6` mandatory!], `semanticDiffMarkdown`, `patchDigestSha256`, `tokenDelta`).
  6. `attestation-bundle.ts`: `AttestationBundleSchema` (CycloneDX AIBOM ref, SLSA v1.0 provenance ref, in-toto v1 compliance-scorecard predicate, Sigstore DSSE envelope metadata, explicit `evidenceDisclaimer` using ONLY `"verifiable empirical test evidence"` — never `"certified"`!).
- **`src/license.ts` — Authoritative SPDX License Classifier (`ADR-004` + Gate 2 Edge Cases):**
  - Maps `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `CC0-1.0` (or explicit `grantRef`) → `redistribute-hardened`.
  - Maps `GPL-*`, `AGPL-*`, `LGPL-*`, `MPL-*` → `attest+patch`.
  - Maps `null`, `undefined`, `NOASSERTION`, `CC-BY-4.0`, unknown → `attest-only` while preserving exact `spdxRaw`!
- **`src/ingest.ts` — Wild-Hardened Skill Ingestor (`ingestSkillDir(dirPath, opts)`):**
  - Normalizes UTF-8 / UTF-8-BOM / UTF-16LE-BOM transparently.
  - Deterministic **NUL-byte binary classifier** (first 8KB scan + binary extension check) so `.webp`/`.png`/`.pdf` inside `references/` are recorded as `kind: "binary-asset"` and **NEVER tokenized as text**!
  - Distinguishes `executable-script` (`.sh`, `.py`, `.js`, `.mjs`, `.ts`, `.ps1`, or shebang `#!`) from `vendored-schema` (`.xsd`, `.xml`, `.json`, `.yaml`) inside `scripts/**` (Gate 2 `docx` catch!).
  - Parses YAML frontmatter cleanly (handling folded `>`/`>-`, literal `|`/`|-`, multi-line plain scalars, missing `allowed-tools`, passthrough keys, and failing closed on unterminated frontmatter).
  - Resolves canonical `identity.slug` from directory basename and flags `nameMismatch: true` when `frontmatter.name !== slug` (Gate 2 Vercel catch!).
  - Extracts structured Markdown headings/directives, `externalUrls` (flagging `/main/`, `/master/`, `raw.githubusercontent.com`, unpinned `curl` as `mutableRemoteFetch: true`), and `tokenFootprint` (`max(chars/4, word-pieces)`).
  - Computes **bit-reproducible canonical JSON `sha256` `id`** (recursively key-sorted, excluding volatile timestamps/id).
- **`src/canonical.ts`**: Canonical JSON serializer + `sha256Hex()` + `verifyIrIntegrity(ir)` (verifies `id` matches canonical hash and artifact digests match!).
- **`src/export-schemas.ts`**: Exports JSON Schema files for all 6 contracts into `packages/ir/schemas/*.schema.json` using Zod v4 `z.toJSONSchema()` (or equivalent) so downstream OPA/Rego and external tools can validate against frozen JSON schemas!

### 3. Comprehensive Test Suite (`packages/ir/test/`)
1. **Real-Wild Fixture Integration Tests:** Ingest ALL **7 real pinned Gate 3 fixtures** in `spike/gate3/fixtures/` (`ponytail`, `superpowers-tdd`, `caveman`, `skill-creator`, `web-design-guidelines`, `deploy-to-vercel`, `sql-database-assistant`) + all **3 decoys** in `spike/gate3/decoys/`:
   - Verify 0 crashes, deterministic `sha256` across repeated calls, exact SPDX tier classification (`ponytail`/`superpowers-tdd`/`caveman`/`sql-database-assistant` permissive vs. `skill-creator`/`web-design-guidelines`/`deploy-to-vercel` `attest-only` when `repoSpdx: null`!), exact token counts matching Gate 2, and `mutableRemoteFetch` detection on `web-design-guidelines`.
2. **Wild Edge-Case Unit Tests (Every Gate 2 Finding):**
   - Binary `.webp` file inside `references/` → classified `binary-asset`, `0` text tokens added!
   - UTF-16LE-BOM & UTF-8-BOM `SKILL.md` → normalized cleanly!
   - `name: vercel-react-best-practices` inside dir `react-best-practices/` → `slug: "react-best-practices"`, `nameMismatch: true`!
   - `.xsd` inside `scripts/` → `vendored-schema` (NOT `executable-script`), while `.py` / shebang file → `executable-script`!
   - `spdxRaw: "NOASSERTION"` and `"CC-BY-4.0"` → preserved raw, mapped to `attest-only`!
   - Missing `allowed-tools` → valid (not an error)!
   - Unterminated YAML frontmatter → fails closed with typed `IngestError`!
3. **Contract & CI Guard Tests:** Verify all 6 Zod contracts parse valid payloads, reject invalid payloads (e.g., invalid exit code, missing `postHardenAudit`), export JSON schemas cleanly, and `scripts/ci-guards.mjs` passes on the repo AND fails on a seeded `"HIPAA-certified"` string or `@aws-sdk/client-s3` import!

## Acceptance Criteria & Completion Evidence
1. `npm install` (clean), `npm run typecheck`, `npm test`, `npm run schemas:export`, and `npm run ci:guards` ALL exit `0`.
2. Do NOT run `git commit` or `git tag` — the Chief Architect will review your diff, verify all tests, commit, and apply the `v0.1-contracts` freeze tag before dispatching Sprint 01 (`W2` ∥ `W3`).
3. Report back with: exact file list, test pass counts, real-wild fixture ingestion summary table, and any edge cases or schema refinements discovered.
Placement: this machine (local), the user named it.
