# Worker Spec: S4-SCOPE (Sprint 4 — Dynamic Client Scope, 3-Valued Applicability & Full-Snapshot Discovery)

- **Epic / Sprint:** Sprint 4 (`v2.2.0`) · Wave 1 (solo IR ADR) → Wave 2 (3 parallel Flash workers) → Wave 3 (solo CLI & CI gate)
- **Status:** COMPILED (2-Way Flash Bake-Off Judged — Contestant A `deepseek-v4.1-flash` winner + 6 grafts from Contestant B `qwen3.8-flash` + judge denominator fix; judged by `architect`)
- **Design Record:** `.factory/research/S4-SCOPE-bakeoff.md`
- **ADR Draft:** `docs/adr/0007-dynamic-scope-ir-contract-freeze.md`
- **Base Ref:** `origin/main`

## Strategic Rationale

Sprint 4 (`v2.2.0`) establishes ARX's deterministic, auditable compliance-scoping and asset-population foundation:
1. Additive frozen IR contracts (`AssetSnapshot`, `ScopeDecision`, `PopulationManifest`, `ObservationRecord`) governed by solo `ADR-0007` and `contract-freeze-v2.2.0`.
2. Pure Node.js 24 signed 3-valued applicability calculus (`IN_SCOPE` / `OUT_OF_SCOPE` / `UNKNOWN`) with exact denominator reconciliation (`D = S ⊎ O ⊎ U`) and **zero unsigned exclusions**.
3. Strict `arx.compliance.yaml` client profile schema and CI-first `arx init --compliance` scaffolding.
4. Full-snapshot asset discovery with dual identity (structured native key + content digest), 2-snapshot tombstone confirmation, and canonical population manifests rehearsed at 10,000 assets.

All deliverables fit cleanly inside the **exact 16 existing `@arx-sec/*` packages (I-1)**, with **zero forbidden SDKs (I-2)**, **verifiable empirical technical evidence wording only (I-3)**, and **frozen CLI exit codes `{0,1,2,3,4,5,10}` (I-4)**.

---

## Wave Breakdown & Strictly File-Disjoint Lock Manifests

> **Queue Fix Applied:** `.factory/QUEUE.md` originally placed `packages/cli/**` in both `S4-APPLICABILITY` and `S4-DISCOVERY`, causing guaranteed contention on `commands/index.ts` and `usage.ts`. This plan keeps **Wave 1 100% pure IR contract freeze**, runs **3 completely file-disjoint Wave 2 Flash workers**, and isolates all CLI + CI wiring into a single clean **Wave 3 (`W3-CLI-GATE`)** worker. *(Note: if Founder prefers a strict 2-wave cadence, Wave 1 can pre-register empty CLI stubs for `scope.ts`/`snapshot.ts` in `commands/index.ts` + `usage.ts`, letting W2-A own `init.ts`+`scope.ts` and W2-B own `snapshot.ts`.)*

### Wave 1 — Solo Barrier: `S4-IR-ADR` (Flash worker: `opencode-go/deepseek-v4.1-flash`)
**Merge & Tag Gate (I-6):** Must merge first and be tagged `contract-freeze-v2.2.0` by Founder before Wave 2 opens.

**Exclusive File Locks (`W1`):**
| File | Action | Responsibility |
| --- | --- | --- |
| `docs/adr/0007-dynamic-scope-ir-contract-freeze.md` | CREATE | ADR-0007 (MADR-lite `0000-template.md` format, full additive IR contract freeze & revisit triggers) |
| `docs/adr/README.md` | MODIFY | Add `ADR-0007` row noting extension of legacy `docs/architecture/adr/001` & planned `ADR-0001` |
| `packages/ir/src/scope-digest.ts` | CREATE | `SCOPE_DOMAINS` + `scopeDigest(domain, value)` using `canonicalJson` + `sha256Hex` |
| `packages/ir/src/contracts/asset-snapshot.ts` | CREATE | Contract 7/10 (`AssetSnapshotSchema`, `NativeAssetIdSchema`, `AssetRecordSchema`, `TombstoneSchema`, `SourceLineageSchema`) |
| `packages/ir/src/contracts/scope-decision.ts` | CREATE | Contract 8/10 (`ScopeDecisionSchema`, `ScopeOutcomeSchema`, `ScopeReasonCodeSchema`, `SignedWaiverSchema`, `Ed25519SignatureSchema`) |
| `packages/ir/src/contracts/population-manifest.ts` | CREATE | Contract 9/10 (`PopulationManifestSchema` with `D = S ⊎ O ⊎ U`, `unsignedExclusions: z.literal(0)`, `EVIDENCE_DISCLAIMER`, recomputed counts/digests) |
| `packages/ir/src/contracts/observation-record.ts` | CREATE | Contract 10/10 (`ObservationRecordSchema`, immutable exception superseding, third-party provenance enforcement, `UNKNOWN` cannot collapse to `PASS`) |
| `packages/ir/src/contracts/index.ts` | MODIFY | Append 4 `export *` lines only |
| `packages/ir/src/index.ts` | MODIFY | Append `scopeDigest` + `SCOPE_DOMAINS` export only |
| `packages/ir/src/export-schemas.ts` | MODIFY | Append 4 entries to `CONTRACT_SCHEMAS` (legacy 6 unchanged) |
| `packages/ir/schemas/asset-snapshot.schema.json` | CREATE | Generated via `npm run schemas:export` |
| `packages/ir/schemas/scope-decision.schema.json` | CREATE | Generated via `npm run schemas:export` |
| `packages/ir/schemas/population-manifest.schema.json` | CREATE | Generated via `npm run schemas:export` |
| `packages/ir/schemas/observation-record.schema.json` | CREATE | Generated via `npm run schemas:export` |
| `packages/ir/test/s4-contracts.test.ts` | CREATE | Contract validation, `superRefine` denominator/waiver/tamper tests, bit-identical digest tests, legacy 6 schema byte-unchanged assertions |
| `scripts/ci-guards.mjs` | MODIFY | Extend `IR_CONTRACT_NAMES` with `AssetSnapshot`, `ScopeDecision`, `PopulationManifest`, `ObservationRecord` |

**Wave 1 Mandatory Verification:**
```sh
npx vitest run packages/ir/test/s4-contracts.test.ts packages/ir/test/contracts.test.ts packages/ir/test/canonical.test.ts packages/ir/test/ci-guards.test.ts
npm run schemas:export && git diff --exit-code packages/ir/schemas/capability-ir.schema.json packages/ir/schemas/policy-pack.schema.json packages/ir/schemas/eval-task.schema.json packages/ir/schemas/delta-scorecard.schema.json packages/ir/schemas/hardening-patch.schema.json packages/ir/schemas/attestation-bundle.schema.json
npm run typecheck --workspace @arx-sec/ir
node scripts/ci-guards.mjs
node .factory/scripts/verify-pr.mjs --base origin/main --allowed-paths "docs/adr/**,packages/ir/src/**,packages/ir/test/s4-contracts.test.ts,packages/ir/schemas/**,scripts/ci-guards.mjs" --allow-ir --quick
```

---

### Wave 2 — 3 Parallel File-Disjoint Flash Workers (Start after `W1` merges & tags)

#### Workstream `W2-A`: `S4-APPLICABILITY` (Flash worker: `opencode-go/qwen3.8-flash`)
**Objective:** Implement signed 3-valued applicability calculus, pure `node:crypto` Ed25519 waiver/exclusion signing & verification, and `arx.compliance.yaml` parser/validator/renderer in `packages/control-registry`.

**Key Implementation Requirements:**
1. **3-Valued Evaluator (`applicability/evaluator.ts`):**
   - Kleene strong 3-valued JSON predicate AST (`and`, `or`, `not`, `exists`, `eq`, `neq`, `in`, `notIn`, `prefix`, `lt`, `lte`, `gt`, `gte`).
   - Absent attribute → `UNKNOWN` (`missingFacts` populated); explicit `null` is a known scalar; same-tier conflicting facts → `UNKNOWN(FACT_CONFLICT)`.
   - Rule conflict (`TRUE` `APPLICABLE` + `TRUE` `NOT_APPLICABLE`) → `UNKNOWN(CONFLICTING_RULES)` (never silent first-match-wins).
   - `default: 'OUT_OF_SCOPE'` rejected at rule-table schema parse (`'IN_SCOPE' | 'UNKNOWN'` only).
   - Expiry/revocation evaluated against injected `now = snapshot.observedAt` (never wall clock).
   - Missing/invalid/expired/revoked waiver or missing human confirmation for high-impact exclusions NEVER yields `OUT_OF_SCOPE` (returns `IN_SCOPE` with `waiver.status` or `UNKNOWN(UNCONFIRMED_EXCLUSION)`).
   - Unconfirmed `missing` tombstones in a snapshot receive `ScopeDecision(UNKNOWN, ASSET_MISSING)` unless covered by a valid signed waiver, ensuring `D = S ⊎ O ⊎ U` identically.
2. **Ed25519 Signing (`applicability/waiver.ts`):**
   - Reuse `packages/control-registry/src/signing.ts` Ed25519 + canonical Base64 pattern with `scopeDigest` domain separation (`arx.scope.rule-table.v1`, `arx.scope.waiver.v1`, `arx.scope.exclusion.v1`, `arx.scope.human-confirmation.v1`).
   - Trust store lookup by `keyId = sha256Hex(spkiDer)`; check `revokedAt` against `snapshot.observedAt`; reject TTL > 366d, `expiresAt <= issuedAt`, future skew > 5 min, or `ruleTableDigest` mismatch.
3. **Client Profile (`applicability/profile.ts`):**
   - Parse with workspace-existing `yaml ^2.9.1` (`parseDocument(text, { schema: 'core', uniqueKeys: true, maxAliasCount: 0 })`, 1 MiB cap).
   - Strict Zod schema (`version: 1`, `profileId`, `tenant`, `frameworks`, `declarations`, `assetSelectors` include-only, `ruleTables[]` with pinned `sha256` & repo-root traversal guard, `trust.signingKeys[]`, `waivers[]` signed-only with **no inline `exclude:` key**, mandatory non-empty `limitations[]`).
   - Automated I-3 wording scan across every string field against `FORBIDDEN_PHRASES` + `/\bcertif/i`, `/\bcompliant\b/i`, `/audit[- ]ready/i`.
   - Export both `parseComplianceProfile(yamlText, opts)` and `renderComplianceProfileYaml(input)` (so `packages/cli` needs zero `yaml` dependency!).

**Exclusive File Locks (`W2-A`):**
| File | Action |
| --- | --- |
| `packages/control-registry/package.json` | MODIFY (add `"yaml": "^2.9.1"` — existing workspace version) |
| `packages/control-registry/src/applicability/rule-table.ts` | CREATE |
| `packages/control-registry/src/applicability/waiver.ts` | CREATE |
| `packages/control-registry/src/applicability/evaluator.ts` | CREATE |
| `packages/control-registry/src/applicability/profile.ts` | CREATE |
| `packages/control-registry/src/applicability/index.ts` | CREATE |
| `packages/control-registry/src/index.ts` | MODIFY (append named re-exports only) |
| `packages/control-registry/test/applicability-evaluator.test.ts` | CREATE |
| `packages/control-registry/test/waiver-signing.test.ts` | CREATE |
| `packages/control-registry/test/compliance-profile.test.ts` | CREATE |

---

#### Workstream `W2-B`: `S4-DISCOVERY` (Flash worker: `opencode-go/glm-5.3-flash`)
**Objective:** Implement full-snapshot discovery, dual native/content asset identity, 2-snapshot tombstone reconciliation, canonical `PopulationManifest` assembly, and the 10k-asset rehearsal benchmark in `packages/workflow-scanner` and `benchmarks/discovery-10k/`.

**Key Implementation Requirements:**
1. **Dual Identity (`snapshot/identity.ts`):**
   - `nativeKey = { tenant, sourceType, sourceAccount, nativeId }` (reject bare slugs/tool names/mutable display names) + `assetId = scopeDigest('nativeId', nativeKey)` (`aid1_...`).
   - `contentId = scopeDigest('contentId', normalizedSubject)` (`cid1_...`), UTF-8 LF normalized.
   - Linear O(N) `Map<assetId, AssetRecord>` deduplication: identical `assetId` + identical `contentId` → merge (`occurrences++`, `duplicates++`, deterministic raw winner by sorted `rawRecordDigest`, 0 unresolved). Identical `assetId` + differing `contentId` → reject both (`rejected += 2`, `unresolvedDuplicates += 2`, never silent one-wins).
2. **Tombstones & Reconciliation (`snapshot/reconcile.ts`):**
   - Compare full snapshot `N` against previous committed snapshot `N-1` (chained via `previousSnapshotDigest`).
   - Refuse reconciliation (throw typed `InsufficientEvidenceError` for CLI exit `10`, creating zero tombstones) whenever `complete === false`, any source has `pagesComplete === false`, or `sourceReportedCount !== rawCount`.
   - 1st complete miss → `Tombstone(status: 'missing', consecutiveAbsences: 1, confirmedDeletedAt: null)` (remains in `D`).
   - `>= confirmAfterFullSnapshots` (default `2`, reject `< 2`) consecutive complete misses → `Tombstone(status: 'confirmed_deleted', confirmedDeletedAt: N.observedAt)` (leaves `D`, stays in `tombstoneRegister`).
   - Reappearance restores same `assetId` with `previousConfirmedDeletion` flag; new `assetId` matching a tombstoned `contentId` emits `renameCandidates[]` (never heuristic auto-merge).
3. **Manifest Builder & 10k Rehearsal (`snapshot/manifest.ts`, `benchmarks/discovery-10k/`):**
   - Sort `assets`, `scopeDecisions`, `tombstoneRegister` by UTF-16 code-unit order; compute `digests.{assets,decisions,tombstones}` and `manifestDigest` via `scopeDigest`; derive all counts from embedded arrays and validate through `PopulationManifestSchema.parse` (`D = S ⊎ O ⊎ U`, `unsignedExclusions === 0`, `EVIDENCE_DISCLAIMER`).
   - Pure Node.js 24 10k-asset generator + rehearsal (`benchmarks/discovery-10k/run-rehearsal.mjs`): 4 sources × 2,500 assets + planted identical dupes, conflicting dupes, renames, deletions, resurrection, empty page, shuffled input order, incomplete snapshot failure. Asserts precision `>= 99.5%`, unresolved duplicates `< 0.1%`, `100%` count reconciliation, bit-identical replay across shuffled order, `< 2s` wall-time target & `10k/1k < 12×` linearity; plus a fast 2k scaled test in Vitest.

**Exclusive File Locks (`W2-B`):**
| File | Action |
| --- | --- |
| `packages/workflow-scanner/src/snapshot/identity.ts` | CREATE |
| `packages/workflow-scanner/src/snapshot/reconcile.ts` | CREATE |
| `packages/workflow-scanner/src/snapshot/manifest.ts` | CREATE |
| `packages/workflow-scanner/src/snapshot/selectors.ts` | CREATE |
| `packages/workflow-scanner/src/snapshot/index.ts` | CREATE |
| `packages/workflow-scanner/src/index.ts` | MODIFY (append snapshot re-exports only) |
| `packages/workflow-scanner/test/snapshot-identity.test.ts` | CREATE |
| `packages/workflow-scanner/test/snapshot-reconcile.test.ts` | CREATE |
| `packages/workflow-scanner/test/snapshot-manifest.test.ts` | CREATE |
| `benchmarks/discovery-10k/generate.mjs` | CREATE |
| `benchmarks/discovery-10k/run-rehearsal.mjs` | CREATE |

---

#### Workstream `W2-C`: `S4-CORPUS` (Flash worker: `opencode-go/deepseek-v4.1-flash`)
**Objective:** Build the deterministic 2,000-case applicability corpus (`benchmarks/applicability-corpus/`) covering missing facts, jurisdiction, environment, asset roles, data classes, effective dates, rule conflicts, and unsigned/expired/tampered exclusion attempts, plus a self-contained runner script validating the Sprint 4 exit gate (`100%` explained, `>= 99%` `UNKNOWN` detection, `0` unsigned exclusions, bit-identical replay).

**Exclusive File Locks (`W2-C`):**
| File | Action |
| --- | --- |
| `benchmarks/applicability-corpus/generate-corpus.mjs` | CREATE |
| `benchmarks/applicability-corpus/manifest.json` | CREATE |
| `benchmarks/applicability-corpus/cases/corpus-2000.json` | CREATE |
| `benchmarks/applicability-corpus/run-corpus.mjs` | CREATE |

---

### Wave 3 — Solo Integration: `W3-CLI-GATE` (Start after `W2-A`, `W2-B`, `W2-C` merge)
**Objective:** Wire `arx init --compliance`, `arx scope` (`validate`, `evaluate`), and `arx snapshot` (`build`, `reconcile`) in `packages/cli` (zero new npm deps — consumes `@arx-sec/control-registry` and `@arx-sec/workflow-scanner`), wire root npm scripts & CI jobs, and author the empirical scope guide.

**Frozen Exit-Code Contract (I-4):**
- `0`: valid profile / scaffold written / evaluation & manifest emitted with 0 unsigned exclusions & 0 rejected waivers / complete snapshot built.
- `1`: usage/runtime error, bad flag, overwrite refusal without `--force`, prompt abort, filesystem error.
- `2`: schema/policy gate — invalid `arx.compliance.yaml`, duplicate YAML key, YAML alias, I-3 forbidden wording, rule-table hash/signature mismatch, expired/invalid/revoked waiver, unsigned exclusion, denominator invariant failure.
- `10`: insufficient evidence — incomplete snapshot (`pagesComplete: false` or `complete: false`), `sourceReportedCount !== rawCount`, missing prior snapshot for reconciliation, snapshot digest mismatch (no manifest written, no tombstones created).

**Exclusive File Locks (`W3-CLI-GATE`):**
| File | Action |
| --- | --- |
| `packages/cli/src/io.ts` | MODIFY (additive optional `interactive?`, `prompt?` on `CliIo`) |
| `packages/cli/src/commands/init.ts` | MODIFY (add `--compliance`, `--profile-id`, `--framework`, `--tenant`, `--environment`, `--jurisdiction`, `--data-class`, `--reviewer-key`, `--non-interactive`; CI-first; round-trip validated; never generates private keys) |
| `packages/cli/src/commands/scope.ts` | CREATE (`arx scope validate`, `arx scope evaluate`) |
| `packages/cli/src/commands/snapshot.ts` | CREATE (`arx snapshot build`, `arx snapshot reconcile`) |
| `packages/cli/src/commands/index.ts` | MODIFY (register `scope`, `snapshot`) |
| `packages/cli/src/usage.ts` | MODIFY (document `init --compliance`, `scope`, `snapshot`, frozen exit codes) |
| `packages/cli/test/init-compliance.test.ts` | CREATE |
| `packages/cli/test/scope.test.ts` | CREATE |
| `packages/cli/test/snapshot.test.ts` | CREATE |
| `package.json` | MODIFY (add `scope:corpus`, `scope:discovery` scripts) |
| `.github/workflows/ci.yml` | MODIFY (add Sprint 4 corpus & 10k rehearsal gate checks) |
| `docs/guides/COMPLIANCE-SCOPE.md` | CREATE (empirical wording only, I-3 compliant) |

### Pairwise Disjointness & Package-Count Proof
- `W1` ∩ `W2-A` ∩ `W2-B` ∩ `W2-C` ∩ `W3` = **∅** (zero shared files across any concurrent or sequential lock manifest).
- Exact 16 packages under `packages/` preserved (`I-1`), acyclic workspace graph (`ir` ← `control-registry` ← `workflow-scanner` ← `cli`).
- Zero new external npm packages (`control-registry` adds workspace-existing `yaml ^2.9.1`; `cli` adds zero deps).

---

## Forbidden Paths & Non-Negotiable Constraints

- **NO 17th package under `packages/`** (I-1).
- **NO cloud/DB/OTel/Sentry/Supabase SDKs** (I-2).
- **NO compliance-certification wording** anywhere in schemas, templates, comments, tests, or docs (I-3).
- **NO edits to legacy 6 IR contracts or `.schema.json` files**; **NO edits to `packages/ir/**` outside Wave 1** (I-4).
- **NO changes to frozen CLI exit codes `{0,1,2,3,4,5,10}`** (I-4).
- **NO private key generation or automated signing** in `arx init` (I-6).
- **NO `@`-mentions of bot names** in GitHub text, PRs, commits, or docs (L-008).

---

## Definition of Done (Sprint 4 Exit Gate Verification)

1. **Wave 1 Gate:** All `packages/ir` tests pass; 6 legacy `.schema.json` files byte-identical; 4 new `.schema.json` files generated; `scripts/ci-guards.mjs` passes with extended `IR_CONTRACT_NAMES`; Founder tags `contract-freeze-v2.2.0`.
2. **2,000-Case Applicability Corpus Gate (`node benchmarks/applicability-corpus/run-corpus.mjs`):** `2,000 / 2,000` (`100%`) decisions carry non-empty explanation traces; `>= 99%` detection on deliberately underdetermined cases (`UNKNOWN`); `0` unsigned exclusions; bit-identical replay across two runs.
3. **10k-Asset Discovery Rehearsal Gate (`node benchmarks/discovery-10k/run-rehearsal.mjs`):** `>= 99.5%` native asset precision; `< 0.1%` unresolved duplicates; `100%` count & denominator reconciliation (`D = S ⊎ O ⊎ U`); 2-snapshot tombstone confirmation + resurrection verified; incomplete snapshot aborts with exit `10` and zero tombstones; bit-identical manifest digest across shuffled input order; `< 2s` wall-time & linear scaling (`10k/1k < 12×`).
4. **Full Workspace Gate:**
   ```sh
   npm run build && npm run typecheck && npm test
   node scripts/ci-guards.mjs
   node benchmarks/applicability-corpus/run-corpus.mjs
   node benchmarks/discovery-10k/run-rehearsal.mjs
   ```
5. **Per-PR Mechanical Lock Verification:** Every PR runs `node .factory/scripts/verify-pr.mjs --base origin/main --allowed-paths "<exact-wave-lock>" --quick` (adding `--allow-ir` on Wave 1 only).
