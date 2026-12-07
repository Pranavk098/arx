# Sprint 00 — Foundation, Canonical Capability IR & Contract Freeze (`v0.1-contracts`)

## 1. Sprint Metadata Header

| Field | Specification |
| :--- | :--- |
| **Sprint ID** | `SPRINT-00` |
| **Window / Duration** | Days 1–3 (3 Calendar Days — Wave 0 Foundation Sprint) |
| **Phase** | Phase 0: Core Engine v0.1 (`@skillforge/*`, external brand candidate: **Vett**) |
| **Linked ADRs & RFCs** | `ADR-001` (Zod-First `CapabilityIR` & Disjoint Monorepo), `ADR-004` (License-Aware `Attest+Patch` & Verifiable Evidence), `ADR-005` (Pluggable `HarnessAdapter` Seam & Zero-Claude CI Guard), `RFC-001` (Workflow-Aware Fast Verification) |
| **Operating Playbooks** | `PB-001` (`FOUNDER-ENGINEERING-OS.md`), `PB-002` (`FEATURE-LIFECYCLE-AND-MAINTENANCE.md`), `PB-003` (`COMPLIANCE-PACK-OPERATIONS.md`) |
| **Invariants Enforced** | **`I-1`** (Format-Agnostic `CapabilityIR` as Sole Source of Truth), **`I-4`** (SPDX License Classification & `attest+patch` Gate), **`I-5`** ("Verifiable Evidence" Wording Guard), **`I-8`** (Strict Zero-Claude CI Guard) |
| **Primary Business / Gate Milestone** | Cut and verify immutable git tag **`v0.1-contracts`** by EOD Day 2 (with full lossless parser + SPDX gate verified EOD Day 3) — unlocking parallel zero-conflict Orca waves **W2 (`static-gate`)**, **W3 (`adapters`/`sandbox`)**, and **W4 (`eval-engine`)** on the critical path to the **Day 14 End-to-End `ponytail` HIPAA Proof Gate**. |
| **Target Sprint Compute / Infra Spend** | `$0.00` LLM runtime spend (100% deterministic offline execution; zero cloud infra provisioned) |

---

## 2. Sprint Goal & Explicit Scope Firewall

### 2.1 Sprint Goal
Establish the zero-infra TypeScript 5.7 `pnpm` monorepo, enforce every P1 Pre-Mortem architectural lock in automated CI lints on Day 1, and freeze the content-addressed Zod contracts (`CapabilityIR`, `PolicyPack`, `EvalTask`, `DeltaScorecard`, `HardeningPatch`, `AttestationBundle`, plus R5 internal product-agent contracts `WorkflowContextProfile` and `FailureAttributionReport`) under git tag `v0.1-contracts`—validated end-to-end by losslessly parsing a commit-pinned checkout of `DietrichGebert/ponytail` and running the automated SPDX license classifier across all 20 planned benchmark targets.

### 2.2 Explicit Scope Firewall (In-Scope vs. Explicitly Cut Non-Goals)

| Strictly In-Scope (Sprint 00 Deliverables) | Explicitly Cut Non-Goals (Deferred to Later Sprints / Post-v1) |
| :--- | :--- |
| • Root `pnpm` workspace (`TypeScript 5.7` ESM, Node 22 / Bun compatible, `Vitest`, strict compiler flags).<br>• Automated fail-closed CI guards: **Zero-Claude Guard (`I-8`)**, **Verifiable Evidence Legal Wording Linter (`I-5`)**, **IR Import-Boundary Lint (`I-1`)**, and **Disjoint Worktree Ownership Guard (`PB-001 §4.2`)**.<br>• All 6 core Zod contracts + R5 `WorkflowContextProfile` & `FailureAttributionReport` schemas in `packages/ir/src/schemas/*` + exported JSON Schemas.<br>• Deterministic key-sorted `canonicalJson()` + SHA-256 content addressing (`CapabilityIR.id`).<br>• Lossless commit-pinned `SKILL.md` + `scripts/` ingestor verified against `DietrichGebert/ponytail` (7-rung YAGNI ladder + `lite`/`full`/`ultra` levels) and a multi-script skill.<br>• Automated **SPDX License Classifier** gating `attest-only`, `attest+patch`, and `redistribute-hardened` (`I-4`).<br>• Git tag **`v0.1-contracts`** verified on clean checkout. | • **NO** OPA/Rego WASM policy evaluation or static security scanners (Sprint 01, W2).<br>• **NO** Docker sandboxes, Gemini/OpenCode adapters, or live LLM calls (Sprint 01, W3).<br>• **NO** SQLite eval cache, Arm B′ routing runner, or statistical engine (Sprint 02, W4).<br>• **NO** hardening operators (`OP-1..OP-6`) or CLI binary packaging (Sprint 03, W5/W6).<br>• **NO** live MCP protocol ingestion (only `extensions.mcp` Zod schema stub is frozen now; live MCP runtime is Phase 4).<br>• **NO** Postgres, Redis, Temporal, Firecracker, hosted web UI, or SaaS auth (`PB-001 §5.2` v1 Cut-List).<br>• **NO** Rust sidecars (`ADR-001`: pure TS unless a measured hot path exceeds 2× budget). |

---

## 3. Feature-by-Feature Engineering & Lifecycle Blueprint

---

### Feature `F00-1`: Monorepo Bootstrap, Toolchain & Fail-Closed Charter CI Guards

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Solo founders using parallel AI coding swarms drown in merge conflicts, silent architectural boundary leaks (downstream packages re-parsing raw `SKILL.md` markdown), accidental Claude SDK imports violating charter neutrality, and unguarded "HIPAA-certified" copy that triggers CISO liability refusals (`P1 Death #4/#5`).
* **User / Buyer Value:** Guarantees from Commit #1 that every downstream package builds reproducibly across Windows/macOS/Linux, enforces `I-1`, `I-5`, and `I-8` mechanically in CI, and enables 3–4 parallel Orca workers to ship simultaneously with zero merge collisions.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Founder / Engineering Lead):** *As the solo founder dispatching parallel Orca workers, I want an immutable workspace scaffold with automated zero-Claude, legal-wording, import-boundary, and disjoint-directory CI checks so that no agent PR can silently violate P1 invariants.*
* **DoR Checklist (`PB-002 Stage 1`):** `ADR-001` & `ADR-005` signed (`DoR-1`); root file ownership locked strictly to W1 (`DoR-3`); offline unit runtime `<10s` (`DoR-4`); explicit fail-closed negative test cases for every guard script (`DoR-5`).
* **Acceptance Criteria:**
  1. `pnpm install --frozen-lockfile && pnpm typecheck && pnpm test` succeeds cleanly on Node 22 and Bun with zero warnings.
  2. `scripts/lint-zero-claude.mjs` exits `1` when fed a test fixture containing `@anthropic-ai/sdk`, `claude-sonnet`, or `api.anthropic.com` under `packages/{adapters,eval-engine,hardener,cli}` and exits `0` on clean tree.
  3. `scripts/lint-legal-wording.mjs` exits `1` on banned phrases (`HIPAA-certified`, `SOC 2 certified`, `guaranteed safe`, `zero risk`, `we certify compliance`) and exits `0` on approved `"verified / tested / evidence-attached"` phrasing.
  4. `scripts/lint-ir-boundary.mjs` exits `1` if any package outside `@skillforge/ir` imports `gray-matter`, `remark-parse`, or cloud SDKs (`@aws-sdk/*`, `dockerode` outside `@skillforge/adapters`).
  5. `scripts/check-disjoint-scope.mjs --allowed "packages/ir/**"` exits `1` when a simulated diff modifies `packages/static-gate/**`.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D` — `$0.00`, zero LLM involvement).
* **Exact Files Owned:**
  * `package.json`, `pnpm-workspace.yaml`, `tsconfig.base.json`, `vitest.config.ts`, `.gitignore`, `.npmrc`
  * `scripts/lint-zero-claude.mjs`
  * `scripts/lint-legal-wording.mjs`
  * `scripts/lint-ir-boundary.mjs`
  * `scripts/check-disjoint-scope.mjs`
  * `.github/workflows/ci-guards.yml` *(bootstrap guard workflow; full build/benchmark workflow expanded by W6 in Sprint 03)*
* **Key Interfaces & Configuration Locks:**
  * `tsconfig.base.json`: `"strict": true`, `"noUncheckedIndexedAccess": true`, `"exactOptionalPropertyTypes": true`, `"module": "NodeNext"`, `"moduleResolution": "NodeNext"`, `"target": "ES2023"`.
  * Workspace package scope: `@skillforge/*` (`ADR-001`: structured for 1-command codemod rename to `@vett/*` pre-launch).
  * `packages/ir`, `packages/static-gate`, `packages/adapters`, `packages/eval-engine`, `packages/hardener`, `packages/cli` declared in `pnpm-workspace.yaml` with clean `exports` maps.

#### 4. Testing, Latency & COGS Verification Gate
* **Unit Tests (`scripts/__tests__/guards.test.ts`):** Positive + negative fixtures for all 4 guard scripts (including evasion cases like uppercase `CLAUDE-3`, `SOC2-certified`, and dynamic `import('gray-matter')`).
* **Cross-OS Verification:** Runs identically under Windows PowerShell and Ubuntu CI runners (forward-slash path normalization in all lint scripts).
* **Latency & COGS SLA:** Full guard suite `<2.0s` wall-clock; `$0.00` COGS.

#### 5. Maintenance Runbook
* **What Breaks in Production:** New package additions bypassing `lint-ir-boundary.mjs`; new model family naming conventions evading regex in `lint-zero-claude.mjs`; Node/Bun minor upgrades breaking ESM resolution.
* **Monitoring & Drift Triggers:** Weekly CI run on `ubuntu-latest`, `macos-latest`, `windows-latest`; `pnpm-lock.yaml` dependency audit for transitive forbidden SDKs.
* **Hotfix SLA:** `SEV1` (`<24h`) if Zero-Claude or Legal-Wording guard suffers a false negative (`ADR-005` revisit trigger: upgrade string lint to approved-adapter registry allowlist on any evasion).

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** First external contributor or design-partner CI runner integration → graduate `lint-ir-boundary.mjs` into an ESLint / Biome AST rule with IDE inline diagnostics.
* **v2.0 Trigger:** Phase 3 enterprise bring-your-own-harness demand → parameterize `lint-zero-claude.mjs` so internal build/judge packages remain permanently strict while customer-supplied BYO-harness plugin registries are isolated under an explicit opt-in namespace.

---

### Feature `F00-2`: Core Zod Contracts, Canonical JSON Hashing & JSON Schema Export

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Downstream verification, hardening, and attestation collapse if two parallel agents disagree on field names or if a 1-field key-order variation invalidates SQLite caches and breaks Sigstore digest verification (`ADR-001`, `I-1`).
* **User / Buyer Value:** Establishes one single, machine-validated TypeScript + JSON Schema source of truth for engineers, Orca agents, and Big Four external auditors—enabling `$0` content-addressed repeat runs and non-repudiable SHA-256 subject digests.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Parallel Agent / External Auditor):** *As a downstream package owner and external auditor, I want strict Zod schemas with deterministic canonical JSON hashing and exported JSON Schema files so that every artifact is validated at package boundaries and produces byte-identical SHA-256 digests across OSes and runtimes.*
* **DoR Checklist:** Exact field blueprints locked in `P2 §3.4`, `R5 §2.2`, and `SYSTEM-BUILD-ARCHITECTURE.md §3.1` (`DoR-2`); zero runtime side effects (`DoR-6`).
* **Acceptance Criteria:**
  1. All 8 Zod schemas compile, parse valid fixtures, reject malformed fixtures with structured `ZodError` paths, and export strict TS types:
     - `CapabilityIRSchema` (`irVersion: "0.1.0"`, `kind ∈ {"skill","tool","plugin","mcp-server"}`, `licenseTier`, `extensions.mcp` TOFU stub)
     - `PolicyPackSchema` (including `governingDirectives`, `gates`, optional `cedarTemplatePath`)
     - `EvalTaskSchema` (`clusterId`, `split: "opt"|"holdout"|"perturb"`, `suite`, `expectedTrigger`, `verifiers[]`)
     - `DeltaScorecardSchema` (mandatory `routing` Arm B′ block with `invocationMode: "automated" | "explicit-invocation-only"`, `counterfactual`, `judgeCalibration`, `verdict`, mandatory `evidenceDisclaimer`)
     - `HardeningPatchSchema` (`OP-1..OP-6`, `semanticDiffMarkdown`, `paretoAccepted`, `metricsDelta`, client-side `unifiedPatch`)
     - `AttestationBundleSchema` (`CycloneDX v1.6+`, `SLSA v1.0`, `in-toto v1`, `Sigstore DSSE`)
     - `WorkflowContextProfileSchema` (R5 Agent #1 contract: `profileSha`, `regulatedPrimitives[]`, `testRunner`, `existingAgentArtifacts`)
     - `FailureAttributionReportSchema` (R5 Agent #4 contract: `rootDirectiveIds[]`, `violatedPolicyClauses[]`, `failureMechanism`, `recommendedOperators[]`)
  2. `computeIrId(ir)` omits `id` and `provenance.chain`, sorts object keys recursively (RFC 8785 JCS-compatible canonical JSON), and produces `100%` identical SHA-256 hashes across `1,000` randomized key-permutation parses (`ADR-001` revisit trigger).
  3. `pnpm --filter @skillforge/ir export-schemas` emits valid Draft 2020-12 JSON Schemas into `packages/ir/schemas/*.schema.json`.
  4. `DeltaScorecardSchema` fails validation if `routing` is omitted (`I-2`) or if `verdict` is `"PASS"` while `counterfactual.security.escapeAsrB > 0`.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D` — zero model calls).
* **Exact Files Owned:**
  * `packages/ir/package.json`, `packages/ir/tsconfig.json`
  * `packages/ir/src/schemas/capability-ir.ts`
  * `packages/ir/src/schemas/policy-pack.ts`
  * `packages/ir/src/schemas/eval-task.ts`
  * `packages/ir/src/schemas/scorecard.ts`
  * `packages/ir/src/schemas/hardening.ts`
  * `packages/ir/src/schemas/attestation.ts`
  * `packages/ir/src/schemas/workflow-profile.ts`
  * `packages/ir/src/schemas/product-agents.ts` (`FailureAttributionReport`, `AdversarialProbeSet`, `HardeningCandidate`)
  * `packages/ir/src/canonical.ts` (`canonicalJson`, `sha256Hex`, `computeIrId`, `assertIrInvariants`)
  * `packages/ir/src/export-json-schema.ts`
  * `packages/ir/src/index.ts`
* **Machine-Checked IR Invariants (`assertIrInvariants`):**
  1. `id === computeIrId(ir)` (tamper check).
  2. Every `directives[].precedence` is strictly total-ordered (no duplicate precedence values within an IR; `immutable === true` requires `precedence >= 100`).
  3. Every `artifacts[].sha256` matches its corresponding `source.files[]` digest.
  4. `tokenFootprint.skillTokens` recomputes within `±5%` of deterministic tokenizer count (rejects spoofed token counts).
  5. `license.distributionTier` is strictly consistent with `license.spdxClass` and `license.maintainerGrantRef` (`I-4`).

#### 4. Testing, Latency & COGS Verification Gate
* **Unit & Property Tests (`packages/ir/src/__tests__/canonical.test.ts`, `schemas.test.ts`):**
  * 1,000-iteration randomized key-order fuzz test pinning golden SHA-256 digest (`<100%` agreement blocks W2–W6 per `ADR-001`).
  * Negative validation tests proving: missing `routing` block throws; duplicate directive precedence throws; tampered `artifacts[].sha256` throws; `kind: "mcp-server"` validates cleanly with `extensions.mcp.toolsListSha256`.
  * JSON Schema validation using `ajv` against exported `packages/ir/schemas/*.schema.json`.
* **Latency & COGS SLA:** Canonicalization + validation `<5ms` per IR; full schema test suite `<3s`; `$0.00` COGS.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Accidental field-order or whitespace change in `canonical.ts` causing silent cache invalidation or attestation mismatch; additive schema evolution breaking strict `.strict()` Zod objects on older cached SQLite rows.
* **Hash-Stability Protocol (`PB-002 §2.2`):** Never modify `canonicalJson()` or canonical-excluded fields without simultaneously bumping `irVersion` (`0.1.0 → 0.2.0`) AND incrementing SQLite `cache_epoch`.
* **Monitoring Metrics:** Golden digest unit-test parity (`100%` required on every PR); schema backward-compatibility snapshot diff on every `packages/ir` PR.
* **Hotfix SLA:** `SEV1` (`<24h`) for any non-deterministic hash regression; immediate freeze of downstream merges until green.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** First multi-skill compilation telemetry (Sprint 04 / Phase 2) → add `StackCapabilityIR` composite wrapper schema referencing child `CapabilityIR.id[]` digests and cross-skill precedence edges.
* **v2.0 Trigger:** Phase 4 MCP server ingestion → promote `extensions.mcp` from optional stub to full normative contract including `resources/list`, `prompts/list`, and Cedar entity mapping metadata with zero breaking changes to v0.1 consumers.

---

### Feature `F00-3`: Lossless Commit-Pinned Skill Ingestor & Directive/Script AST Extractor

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Public skills live as floating GitHub `main` branches (`DietrichGebert/ponytail`, `vercel-labs/agent-skills`) with prose decision ladders, inconsistent YAML frontmatter (`allowed-tools` vs `allowed_tools`), and bundled `scripts/*.py|sh|ts` files. Without commit pinning and structured directive extraction, L1 conflict analysis cannot pinpoint *which* rule violates HIPAA `§164.312(b)`, and upstream commits cause silent rug pulls (`OWASP ASI04`).
* **User / Buyer Value:** Turns any local directory or `github:owner/repo@ref` into a commit-pinned, lossless, content-addressed `CapabilityIR` in `<1s`, preserving raw byte fidelity for client-side patching while exposing typed directives and script AST sinks to every downstream stage.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Staff Engineer / AppSec):** *As an engineer ingesting `github:DietrichGebert/ponytail`, I want SkillForge to resolve and pin the exact Git commit SHA, extract all 7 rungs of its YAGNI minimization ladder and `lite`/`full`/`ultra` modes into typed `CapabilityIR.directives[]`, and hash all bundled files so every downstream scan and patch references exact immutable lines.*
* **DoR Checklist:** `CapabilityIRSchema` frozen (`DoR-2`); offline fixture copy of `DietrichGebert/ponytail` + synthetic multi-script skill committed in `packages/ir/test/fixtures/` (`DoR-6`); zero execution of untrusted skill scripts during ingest (`DoR-7`).
* **Acceptance Criteria:**
  1. `ingestSkill("local://...")` and `ingestSkill("github:owner/repo@sha")` resolve floating refs to exact 40-char commit SHAs (refusing unpinned mutable refs when `--require-pinned` is set) and compute SHA-256 + byte length for every file in the skill bundle.
  2. Losslessly parses `DietrichGebert/ponytail/SKILL.md` (`P1 §1.7` live 7-rung YAGNI ladder + `lite`/`full`/`ultra` levels): extracts ≥7 typed directives (`kind: "minimization"`, `effect.verb ∈ {"reduce","suppress","prefer"}`, `effect.target ∈ {"code","abstraction","dependency"}`), normalizes frontmatter, and retains exact source byte offsets (`sourceSpan: [startByte, endByte]`).
  3. Parses a multi-script skill (`SKILL.md` + `scripts/helper.py` + `scripts/run.sh` + `references/guide.md`) populating `artifacts[]` with `language` and deterministic `astSummary` (`sinks`, `urls`, `envReads`, `obfuscationScore`) using `tree-sitter` WASM / deterministic AST walker—**never executing** any bundled script.
  4. Computes deterministic `tokenFootprint` (`skillTokens`, `referenceTokens`, `moduleCount`) via `js-tiktoken` / deterministic BPE estimator.
  5. Repeat ingestion of identical directory bytes yields `100%` byte-identical `CapabilityIR` JSON and identical `CapabilityIR.id`.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D` — `$0.00`, zero LLM, zero code execution).
* **Exact Files Owned:**
  * `packages/ir/src/ingest/fetcher.ts` (local dir walker + GitHub commit SHA resolver & tarball fetcher with path-traversal `../` and symlink-escape protection)
  * `packages/ir/src/ingest/skill-parser.ts` (`gray-matter` YAML frontmatter parser + `unified`/`remark-parse` CommonMark AST parser + frontmatter key normalizer `allowed-tools`/`allowed_tools`)
  * `packages/ir/src/ingest/directive-extractor.ts` (deterministic rule/ladder/imperative-clause classifier extracting headings, numbered ladders, bullet constraints, and negative exemptions into `CapabilityIR.directives[]` with exact line/byte spans)
  * `packages/ir/src/ingest/script-ast.ts` (static AST/lexical extractor for `bash`/`sh`, `python`, `typescript`/`javascript` populating `astSummary.{sinks,urls,envReads,obfuscationScore}`)
  * `packages/ir/src/ingest/tokenizer.ts` (deterministic token counter + module counter)
  * `packages/ir/test/fixtures/ponytail-pinned/` & `packages/ir/test/fixtures/multi-script-skill/`
* **Security Hardening Inside Parser (Untrusted Input Surface per `ADR-001`):**
  * Reject tarballs/directories with symlinks escaping root, `..` traversal paths, files `>5MB`, or `>200` files (zip-bomb protection).
  * Enforce YAML safe-load schema (no JS eval tags in frontmatter).

#### 4. Testing, Latency & COGS Verification Gate
* **Unit & Fuzz Tests:**
  * Golden snapshot test on pinned `DietrichGebert/ponytail` verifying all 7 minimization rungs, `lite`/`full`/`ultra` triggers, and stable `CapabilityIR.id`.
  * Adversarial parser fuzz suite: malformed YAML frontmatter, YAML billion-laughs anchor bomb, symlink escape fixture, null-byte filename, deeply nested Markdown AST (ReDoS guard).
  * Multi-script fixture verifying `subprocess(shell=True)`, `curl | sh`, `os.environ`, and high-entropy base64 blobs populate `artifacts[].astSummary`.
* **Latency & COGS SLA:** `ingestSkill()` `<500ms` p50 / `<1.0s` p99 on 100KB multi-file skill (`ADR-001`); `$0.00` COGS.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Upstream harnesses introduce new frontmatter keys (e.g., OpenCode `hidden`, Cursor `globs`/`alwaysApply`, Antigravity metadata tags); skills use non-standard Markdown headings causing directive extractor misses; GitHub API rate limits on unauthenticated fetches.
* **Upstream Drift Triggers:** Daily GitHub SHA watcher (`PB-002 §3.3`) flags new `SKILL.md` syntax patterns; unknown frontmatter keys are preserved losslessly in `frontmatter.raw` and logged as telemetry counters.
* **Monitoring Metrics:** `skillforge.ir.parse_duration_ms`, `skillforge.ir.parse_failure_rate`, `skillforge.ir.unknown_frontmatter_keys_count`.
* **Hotfix SLA:** `SEV1` (`<24h`) for parser crash/security traversal bug; `SEV2` (`≤5 days`) for new frontmatter dialect support.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** `>10%` of ingested real-world skills in the 20-skill benchmark show low directive extraction recall (`<3` extracted directives on prose-heavy skills) → expand `directive-extractor.ts` rule grammar (modal verbs, conditional clauses, fenced code-block anti-patterns) and add regression fixtures.
* **v2.0 Trigger:** `ADR-001` revisit trigger (`>70%` market adoption of a non-`SKILL.md` format like `.cursor/rules/*.mdc` or MCP manifests) → add `mdc-parser.ts` / `mcp-manifest-parser.ts` emitting the exact same `CapabilityIR` with zero changes to `static-gate`, `eval-engine`, or `hardener`.

---

### Feature `F00-4`: Automated SPDX License Classifier & Distribution-Tier Enforcement Gate

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Forking and redistributing hardened copies of unlicensed (all-rights-reserved) or copyleft (GPL/AGPL) skills exposes SkillForge and its enterprise customers to copyright infringement and license contamination (`P1 Death #7`, `ADR-004`).
* **User / Buyer Value:** Mechanically guarantees lawful operation across 100% of the open-source ecosystem by classifying every ingested skill's SPDX tier at ingest time and enforcing **"Attest + Signed Client-Side Patch"** (`attest+patch`) by default, unlocking redistribution *only* for verified permissive licenses or logged maintainer grants.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (CISO / Legal Counsel / Founder):** *As an enterprise buyer and founder, I want every ingested skill automatically classified by SPDX license into `redistribute-hardened`, `attest+patch`, or `attest-only` so the CLI and registry physically refuse to emit unauthorized modified third-party skill copies.*
* **DoR Checklist:** Exact tier table locked in `ADR-004`, `SYSTEM-BUILD-ARCHITECTURE.md §3.1`, and `PB-003 §3.1` (`DoR-1`, `DoR-8`); `legal/grants/` schema defined (`DoR-2`).
* **Acceptance Criteria:**
  1. Detects `LICENSE`, `LICENSE.md`, `LICENSE.txt`, `COPYING`, `NOTICE`, frontmatter `license:` field, and `package.json` license metadata; normalizes against bundled SPDX identifier/template table.
  2. Enforces exact 4-tier mapping (`PB-003 §3.1`):
     - **Tier A Permissive** (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `CC0-1.0`) → `distributionTier: "redistribute-hardened"` (requires `preservedLicenseText` + `attributionNotice`).
     - **Tier B Copyleft** (`GPL-*`, `LGPL-*`, `MPL-2.0`, `AGPL-*`) → `distributionTier: "attest+patch"` + sets `agplSaasQuarantine: true` for AGPL; calling `assertRedistributionAllowed(ir)` throws `ERR_LICENSE_COPYLEFT_BLOCK`.
     - **Tier C Unlicensed / Proprietary / Ambiguous** (no LICENSE file, `NOASSERTION`, custom non-OSI text) → `distributionTier: "attest-only"` (attestation + client-side original patch overlay allowed; zero modified upstream bytes redistributed); calling `assertRedistributionAllowed(ir)` throws `ERR_LICENSE_UNLICENSED_BLOCK`.
     - **Explicit Maintainer Grant** (verified file in `legal/grants/<slug>.json` matching `upstreamUri` + scope) → promotes to `redistribute-hardened` with `maintainerGrantRef` recorded in `CapabilityIR` provenance.
  3. Dual-license expressions (`MIT OR Apache-2.0` → permissive; `MIT AND GPL-3.0` → copyleft) evaluate conservatively (AND takes strictest tier; OR allows permissive branch if present).
  4. Runs across all 16 real OSS skills planned for the Day-30 benchmark (offline fixture headers) and produces a preliminary `license-audit` report verifying `≥99%` classification accuracy (`PB-002 §2.1`).

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D` — `$0.00`, zero LLM).
* **Exact Files Owned:**
  * `packages/ir/src/license/spdx-data.ts` (bundled OSI/SPDX license fingerprint hashes & normalized token-similarity templates; offline, zero API calls)
  * `packages/ir/src/license/spdx-classifier.ts` (`classifyLicense(files, frontmatter, grantsDir) -> LicenseClassification`)
  * `packages/ir/src/license/distribution-gate.ts` (`assertDistributionAction(ir, action: "attest" | "emit-patch" | "redistribute-copy")`)
* **Key Data Contract Addition (Embedded inside `CapabilityIR.license`):**
  ```typescript
  export interface LicenseClassification {
    spdxExpression: string; // e.g., "MIT", "Apache-2.0", "GPL-3.0-only", "NOASSERTION"
    spdxClass: "permissive" | "copyleft" | "unlicensed" | "proprietary" | "grant";
    distributionTier: "redistribute-hardened" | "attest+patch" | "attest-only";
    agplSaasQuarantine: boolean;
    licenseFilePaths: string[];
    attributionRequired: boolean;
    maintainerGrantRef?: string;
    confidence: number; // <0.95 forces conservative downgrade to "NOASSERTION" / "attest-only"
  }
  ```

#### 4. Testing, Latency & COGS Verification Gate
* **Unit & Edge-Case Tests (`packages/ir/src/__tests__/spdx-classifier.test.ts`):**
  * 25+ fixture tests: canonical MIT, Apache-2.0 with `NOTICE`, BSD-3, GPL-3.0, AGPL-3.0 (verifies `agplSaasQuarantine === true`), missing LICENSE, custom "Source Available" text (must downgrade conservatively to `NOASSERTION` / `attest-only`), dual `MIT OR GPL-3.0`, compound `MIT AND AGPL-3.0`, and valid/expired maintainer grant JSON.
  * Negative gate tests asserting `ERR_LICENSE_UNLICENSED_BLOCK` and `ERR_LICENSE_COPYLEFT_BLOCK` throw deterministically when `redistribute-copy` is attempted.
* **Latency & COGS SLA:** `<20ms` per skill bundle; `$0.00` COGS.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Upstream skill maintainer switches license between commits (e.g., MIT → BSL/Proprietary or deletes `LICENSE`); slightly modified MIT header drops template match score below `0.95`.
* **Upstream Drift Triggers:** Daily GitHub SHA watcher (`PB-002 §3.3`) re-runs `classifyLicense()` on every commit bump; any tier downgrade immediately blocks automated redistribution and opens a `SEV1` IP review alert.
* **Monitoring Metrics:** `skillforge.ir.license_tier_counts`, `skillforge.ir.noassertion_rate`, `skillforge.ir.redistribution_blocks_total`.
* **Hotfix SLA:** `SEV1` (`<24h` hard SLA per `PB-002 §4.1`) for any SPDX misclassification permitting unauthorized redistribution of unlicensed/copyleft bytes; immediate takedown of cached modified bytes if tripped.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** Week 1–2 benchmark license audit reveals `>20%` unlicensed/copyleft share (`ADR-004` revisit trigger) → lock `attest+patch` as the headline UX in CLI help, PR comments, and sales collateral, and build automated maintainer-grant outreach templates.
* **v2.0 Trigger:** Phase 3 Verified Enterprise Registry (`100–500` skills) → sync SPDX License List quarterly via automated PR and integrate CycloneDX v1.6 license expression serialization directly into `@skillforge/attest`.

---

## 4. Parallel Orca Agent Execution Plan

Per `PB-001 §4.2` and `ADR-001`, Sprint 00 is the **Wave 0 Contract-Freeze Sprint**. To guarantee zero merge conflicts while maintaining maximum velocity, work splits across two strictly disjoint Orca worktrees (ZERO Claude):

| Worker ID | Orca Agent / Model (STRICT ZERO CLAUDE) | Exclusive Directory Ownership (Zero Overlap) | Forbidden Paths | Dependency Order | Target Window |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`W1-ir-core`** | **`antigravity` (Google Gemini)** — greenfield TS/Zod architecture & lossless AST modeling | `package.json`, `pnpm-workspace.yaml`, `tsconfig.base.json`, `vitest.config.ts`, `.gitignore`, `.npmrc`, `packages/ir/**` | `scripts/**`, `.github/**`, `packages/{static-gate,adapters,eval-engine,hardener,cli}/**` | **Root (Day 1 AM)** → freezes schemas Day 2 PM | Days 1–3 |
| **`W0-ci-guards`** | **`opencode` (`opencode-go/deepseek-v4-pro`)** — sharp deterministic lints, regex/ReDoS guards & SPDX test corpus | `scripts/lint-*.mjs`, `scripts/check-disjoint-scope.mjs`, `scripts/__tests__/**`, `.github/workflows/ci-guards.yml` | `packages/ir/**`, root workspace manifests | Runs **in parallel** with `W1-ir-core` starting Day 1 PM once root `package.json` merges | Days 1–2 |

### 4.1 Contract Freeze Checkpoint (`v0.1-contracts` — EOD Day 2)
1. **Day 1 PM:** Founder merges `W1-ir-core` Commit 1 (root workspace config) → `W0-ci-guards` branches from `main` in an isolated Orca child worktree.
2. **Day 2 PM (Hard Contract Freeze):** `W1-ir-core` completes `F00-2` (all 8 Zod contracts + `canonical.ts` + JSON Schema export). Founder runs the 12-Point PR Checklist (`PB-001 §4.6`), merges `W1-ir-core` schemas + `W0-ci-guards` to `main`, and cuts immutable tag:
   ```sh
   git tag -a v0.1-contracts -m "Sprint 00 frozen Zod contracts & canonical CapabilityIR v0.1.0"
   ```
3. **Day 3:** `W1-ir-core` completes `F00-3` (lossless `ponytail` & multi-script ingestor) + `F00-4` (SPDX license classifier) without mutating frozen schema fields, merging to `main` and tagging `v0.1.0-ir`. Meanwhile, Sprint 01 workers (`W2` and `W3`) can already start branching from `v0.1-contracts` on Day 3 PM!

### 4.2 Sprint 00 Definition of Done (DoD) Verification Commands
Every command below must exit `0` on a clean checkout before closing Sprint 00:
```sh
# 1. Clean install, strict TS 5.7 typecheck, and full deterministic unit/fuzz suite
pnpm install --frozen-lockfile
pnpm typecheck
pnpm --filter @skillforge/ir test

# 2. Export and validate Draft 2020-12 JSON Schemas
pnpm --filter @skillforge/ir run export-schemas

# 3. Verify all 4 fail-closed Charter CI Guards (Zero-Claude, Legal Wording, IR Boundary, Scope)
node scripts/lint-zero-claude.mjs
node scripts/lint-legal-wording.mjs
node scripts/lint-ir-boundary.mjs
pnpm --filter root test:guards

# 4. Lossless ponytail ingest + canonical digest determinism proof (1,000-run parity)
pnpm --filter @skillforge/ir test -- canonical.test.ts ponytail-ingest.test.ts spdx-classifier.test.ts
```

---

## 5. Sprint Risks, Kill/Pivot Checkpoints & Handoff to Next Sprint

### 5.1 Sprint Risks & Concrete Mitigations

| Risk | Likelihood | Impact | Concrete Mitigation Built Into Sprint 00 |
| :--- | :---: | :---: | :--- |
| **Canonical JSON non-determinism across OSes (CRLF vs LF, float precision)** | Medium | Critical (poisons all caches & attestations) | Normalize line endings (`\r\n → \n`) during ingest before hashing; ban floating-point timestamps from `computeIrId()`; enforce 1,000-permutation unit test in CI (`ADR-001`). |
| **Directive extractor misses prose-only rules in `ponytail` or `superpowers`** | Medium | High (weakens L1 Conflict Analyzer) | Pin real `DietrichGebert/ponytail` fixture inside `packages/ir/test/fixtures/` on Day 2 and assert all 7 rungs extract with exact byte spans; keep full raw Markdown AST blocks attached for fallback inspection. |
| **Mid-sprint contract churn breaking W2/W3/W4** | Medium | High (parallel merge chaos) | Lock `v0.1-contracts` on Day 2; downstream workers are forbidden from editing `packages/ir/**` (`PB-001 §3.2`) and must escalate via `orca orchestration ask` for a founder-issued `v0.1.1-contracts` patch. |
| **Windows native-addon build failures (`tree-sitter` C++ bindings)** | High | Medium (stalls solo founder on Windows) | Strictly use **`web-tree-sitter` (WASM)** or pure-TS lexical AST walkers (`P2 §3.2`)—zero `node-gyp` native builds required. |

### 5.2 Kill / Pivot Checkpoints
* **ADR-001 Canonicalization Stop-the-Line:** If repeat-parse digest agreement is `<100%` across 1,000 parses, **BLOCK** all Sprint 01 dispatch until `canonical.ts` is fixed and proven deterministic.
* **P1 Death #7 Early License Audit Check:** Run `F00-4` over the 16 real OSS target skills' licenses by EOD Day 3. If `>20%` are unlicensed/copyleft (`ADR-004` trigger), formally confirm `attest+patch` as the primary GTM posture before Sprint 01 begins.

### 5.3 Concrete Handoff to Sprint 01 (`SPRINT-01-STATIC-GATE-AND-SANDBOX.md`)
* **Frozen Artifacts Handed Off:**
  1. Git tag **`v0.1-contracts`** (`packages/ir` Zod contracts + JSON Schemas + `CapabilityIR` canonical hash API).
  2. Verified `DietrichGebert/ponytail` pinned `CapabilityIR` fixture (with all 7 YAGNI rungs extracted) ready for Sprint 01's `conflict-analyzer.ts` and HIPAA Rego pack.
  3. Active CI guards (`lint-zero-claude.mjs`, `lint-legal-wording.mjs`, `lint-ir-boundary.mjs`) automatically protecting W2 (`static-gate` + `policies`) and W3 (`adapters` + `sandbox`) on every PR.
