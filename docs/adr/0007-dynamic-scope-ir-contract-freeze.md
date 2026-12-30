# ADR-0007: Additive IR Contract Freeze for Dynamic Client Scope & Full-Snapshot Discovery

- **Status:** Proposed (Draft compiled by `architect`; becomes `Accepted` upon Wave 1 merge and Founder `contract-freeze-v2.2.0` tag)
- **Date:** 2026-12-29
- **Deciders:** Founder (I-6 human gate), `architect` (bake-off judge)
- **PR:** TBD (Sprint 4 Wave 1 — `S4-IR-ADR`)
- **Target Repo Path:** `docs/adr/0007-dynamic-scope-ir-contract-freeze.md`

---

## Context

Sprint 4 (`v2.2.0`) introduces dynamic client scope, a 3-valued applicability calculus (`IN_SCOPE` / `OUT_OF_SCOPE` / `UNKNOWN`), and full-snapshot asset discovery with tombstones and denominator reconciliation (`D = S ⊎ O ⊎ U`).

Per ARX Invariant **I-4**, `packages/ir/**` is a frozen contract boundary (extending legacy `docs/architecture/adr/001` and planned backfill `docs/adr/0001`), and any additive IR change requires a dedicated solo contract-freeze ADR merged and tagged by the Founder (`contract-freeze-v2.2.0`) before downstream packages consume the new types. Existing frozen contracts (`Contract 1..6`: `capability-ir`, `policy-pack`, `eval-task`, `delta-scorecard`, `hardening-patch`, `attestation-bundle`, `IR_VERSION = '0.1.0'`, and all 6 generated files under `packages/ir/schemas/`) MUST remain byte-identical.

A 2-way Flash-only competitive design bake-off (`opencode-go/deepseek-v4.1-flash` vs `opencode-go/qwen3.8-flash`, judged by `architect`; record in `.factory/research/S4-SCOPE-bakeoff.md`) evaluated applicability engines, client profile schemas, asset identity/tombstones, and IR contract shapes.

---

## Decision

### 1. Four Additive IR Contracts (`Contract 7..10 — v0.1`, zero breaking changes)

Add four new strict Zod 4 contracts under `packages/ir/src/contracts/` (using `contractVersion: z.literal('0.1.0')`, reusing `common.ts` primitives and `EVIDENCE_DISCLAIMER` from `attestation-bundle.ts`), plus a shared domain-separated canonical digest helper `packages/ir/src/scope-digest.ts`:

1. **`packages/ir/src/scope-digest.ts`**
   - Defines `SCOPE_DOMAINS` (`nativeId`, `contentId`, `snapshot`, `decision`, `manifest`, `observation`, `waiver`, `exclusion`, `humanConfirmation`, `ruleTable`, plus manifest sub-digest domains `assets`, `decisions`, `tombstones`) with distinct `arx.scope.*.v1` prefixes (`arx.scope.native-id.v1`, `arx.scope.content-id.v1`, `arx.scope.asset-snapshot.v1`, `arx.scope.scope-decision.v1`, `arx.scope.population-manifest.v1`, `arx.scope.observation-record.v1`, `arx.scope.rule-table.v1`, `arx.scope.waiver.v1`, `arx.scope.exclusion.v1`, `arx.scope.human-confirmation.v1`) and `scopeDigest(domain, value) = sha256Hex(SCOPE_DOMAINS[domain] + "\n" + canonicalJson(value))` (bare 64-hex; tagged IDs prepend `aid1_`/`cid1_`).
   - Prevents cross-type digest substitution and cross-protocol signature replay.

2. **`packages/ir/src/contracts/asset-snapshot.ts` (`Contract 7/10 — AssetSnapshot v0.1`)**
   - `SourceTypeSchema`: `z.enum(['git-repo', 'skill-dir', 'mcp-server', 'external-tool', 'database', 'validator', 'openapi', 'iac'])`.
   - `NativeAssetIdSchema` (`.strict()`): `{ tenant: SlugSchema, sourceType: SourceTypeSchema, sourceAccount: SlugSchema, nativeId: z.string().min(1) }`.
   - `AssetNativeIdHashSchema`: `^aid1_[a-f0-9]{64}$` (derived via `scopeDigest('nativeId', nativeKey)`).
   - `AssetContentIdSchema`: `^cid1_[a-f0-9]{64}$` (derived via `scopeDigest('contentId', normalizedSubject)`).
   - `AssetRecordSchema` (`.strict()`): `{ assetId: AssetNativeIdHashSchema, nativeKey: NativeAssetIdSchema, contentId: AssetContentIdSchema, locator: z.string().min(1), facts: FactMapSchema, labels?: Record<string, string>, provenance: { sourceQuery, pageCursor, watermark, rawRecordDigest, observedAt }, occurrences: CountSchema, renamedFrom: AssetNativeIdHashSchema.nullable(), previousConfirmedDeletion: z.boolean() }`.
   - `TombstoneSchema` (`.strict()`): `{ assetId, nativeKey, contentId, locator, status: 'missing' | 'confirmed_deleted', firstMissingAt, lastSeenAt, lastSeenSnapshotDigest, consecutiveAbsences: CountSchema, confirmedDeletedAt: IsoDateTimeSchema.nullable(), reappearedAs: AssetNativeIdHashSchema.nullable() }` with `superRefine` (`confirmedDeletedAt !== null` iff `status === 'confirmed_deleted'`, and `consecutiveAbsences >= 2` when `confirmed_deleted`).
   - `SourceLineageSchema` (`.strict()`): `{ sourceType, sourceAccount, sourceQuery, filters, pageCount, pagesComplete, startCursor, endCursor, watermark, sourceReportedCount, extractionStartedAt, extractionEndedAt }`.
   - `AssetSnapshotSchema` (`.strict()`): `{ contractVersion: '0.1.0', snapshotDigest, tenant, snapshotKind: 'full', observedAt, extractor: { id, version, normalizationVersion }, sources: SourceLineageSchema[], previousSnapshotDigest, complete, incompleteReason, assets: AssetRecordSchema[], tombstones: TombstoneSchema[], renameCandidates: { oldAssetId, newAssetId, contentId }[], counts: { raw, normalized, duplicates, unresolvedDuplicates, rejected, active, missing, confirmedDeleted }, limitations: string[] }`.
   - `superRefine` invariants: `complete === (incompleteReason === null)`; `assets` and `tombstones` strictly ascending & unique by `assetId`; each `asset.assetId === scopeDigest('nativeId', asset.nativeKey)`; `raw === normalized + duplicates + rejected`; `active === assets.length`; `missing`/`confirmedDeleted` match `tombstones`; `snapshotDigest === scopeDigest('snapshot', omit(s, 'snapshotDigest'))`.

3. **`packages/ir/src/contracts/scope-decision.ts` (`Contract 8/10 — ScopeDecision v0.1`)**
   - `ScopeOutcomeSchema`: `z.enum(['IN_SCOPE', 'OUT_OF_SCOPE', 'UNKNOWN'])`.
   - `ScopeReasonCodeSchema`: `z.enum(['MATCHED_APPLICABLE', 'MATCHED_NOT_APPLICABLE', 'APPROVED_EXCLUSION_WAIVER', 'MISSING_FACTS', 'CONFLICTING_RULES', 'NO_MATCHING_RULE', 'UNCONFIRMED_EXCLUSION', 'INVALID_EXCLUSION_SIGNATURE', 'WAIVER_EXPIRED', 'WAIVER_INVALID', 'WAIVER_REVOKED', 'TABLE_INVALID', 'TABLE_EXPIRED', 'FACT_CONFLICT', 'ASSET_MISSING'])`.
   - `Ed25519SignatureSchema` (`.strict()`): `{ algorithm: 'ed25519', keyId: Sha256HexSchema, signatureBase64: z.string().min(1).regex(canonicalBase64), signedAt: IsoDateTimeSchema }` where `canonicalBase64` accepts only padded standard Base64 (`^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`). Cryptographic verification is left to the verifier.
   - `SignedWaiverSchema` (`.strict()`): `{ schemaVersion: 'arx.scope.waiver/1', waiverId: SlugSchema, profileId: SlugSchema, assetIds: AssetNativeIdHashSchema[] (min 1), requirementIds: string[] (min 1), ruleTableDigest: Sha256HexSchema, owner: z.string().min(1), justification: z.string().min(20), issuedAt, expiresAt, signature: Ed25519SignatureSchema.extend({ action: 'arx.scope.waiver.v1' }) }` with `superRefine` (`expiresAt > issuedAt`, TTL ≤ 366 days).
   - `ScopeDecisionSchema` (`.strict()`): `{ contractVersion: '0.1.0', decisionId: Sha256HexSchema, assetId: AssetNativeIdHashSchema, nativeKey: NativeAssetIdSchema, framework: z.string().min(1), requirementId: z.string().min(1), ruleTable: { tableId, version: SemverSchema, digest: Sha256HexSchema }, snapshotDigest: Sha256HexSchema, value: ScopeOutcomeSchema, reasonCode: ScopeReasonCodeSchema, explanation: { matchedRuleIds: string[], missingFacts: string[], evaluatedFacts: FactMapSchema, trace: { ruleId, outcome: 'TRUE'|'FALSE'|'UNKNOWN', detail: string|null }[] (min 1) }, decidedAt: IsoDateTimeSchema, evaluatedAt?: IsoDateTimeSchema, waiver: { waiverId, status: 'valid'|'expired'|'unsigned'|'invalid'|'revoked', record?: SignedWaiverSchema } | null, exclusionSignature: Ed25519SignatureSchema.extend({ action: 'arx.scope.exclusion.v1' }).nullable(), humanConfirmation: { confirmedBy, confirmedAt, signature: Ed25519SignatureSchema.extend({ action: 'arx.scope.human-confirmation.v1' }) }.nullable() }`.
   - `superRefine` invariants: `decisionId === scopeDigest('decision', omit(d, 'decisionId'))`; `value === 'OUT_OF_SCOPE'` REQUIRES `exclusionSignature !== null` AND (`waiver?.status === 'valid'` OR `humanConfirmation !== null`); `value !== 'OUT_OF_SCOPE'` REQUIRES `exclusionSignature === null`; a `waiver.status === 'valid'` decision MUST carry its embedded `SignedWaiver` record with `expiresAt > issuedAt`, `expiresAt > decidedAt`, `issuedAt <= decidedAt`, and (when `evaluatedAt` is present) `expiresAt > evaluatedAt` and `issuedAt <= evaluatedAt`; `explanation.trace.length >= 1` (100% explained by schema).

4. **`packages/ir/src/contracts/population-manifest.ts` (`Contract 9/10 — PopulationManifest v0.1`)**
   - `PopulationManifestSchema` (`.strict()`): `{ contractVersion: '0.1.0', manifestDigest: Sha256HexSchema, manifestId: SlugSchema, tenant: SlugSchema, snapshotDigest: Sha256HexSchema, period: { start, end }, generatedAt, sources: SourceLineageSchema[] (min 1), extractorVersions: Record<string, string>, assets: { assetId, nativeKey, contentId, locator, status: 'active'|'missing' }[], scopeDecisions: ScopeDecisionSchema[], tombstoneRegister: { assetId, nativeKey, status: 'missing'|'confirmed_deleted', firstMissingAt, confirmedDeletedAt }[], signedExclusions: SignedWaiverSchema[], reconciliationSamples: { sourceToReport: string[], reportToSource: string[] }, counts: { raw, normalized, duplicates, unresolvedDuplicates, rejected, active, missing, confirmedDeleted, denominatorAssets, inScope, outOfScope, unknown, unsignedExclusions: z.literal(0) }, scopeCompleteness: ProbabilitySchema, digests: { assets: Sha256HexSchema, decisions: Sha256HexSchema, tombstones: Sha256HexSchema }, evidenceDisclaimer: z.literal(EVIDENCE_DISCLAIMER), limitations: z.array(z.string().min(1)).min(1) }`.
   - `superRefine` invariants (all recomputed from embedded arrays, never trusted blindly):
     - `assets` strictly ascending & unique by `assetId`; `scopeDecisions` strictly ascending & unique by `(assetId, requirementId)`; `tombstoneRegister` strictly ascending & unique by `assetId`.
     - `counts.denominatorAssets === assets.length === active + missing` (distinct active ∪ missing assets `D`; unconfirmed `missing` assets remain in `D` with `ScopeDecision(UNKNOWN, ASSET_MISSING)` unless waived; `confirmed_deleted` assets leave `D` and stay in `tombstoneRegister`).
     - **Per-requirement partitions:** for every distinct `requirementId` present in `scopeDecisions`, each asset in `D` appears in exactly one of `S_r`, `O_r`, or `U_r` (pairwise disjoint per requirement; `|S_r| + |O_r| + |U_r| === |D|`; every active/missing asset has exactly one decision per requirement; duplicate `(assetId, requirementId)` pairs and decisions for assets outside `D` are rejected).
     - **Rolled-up counts:** `counts.inScope`, `counts.outOfScope`, and `counts.unknown` equal `sum_r(perRequirement[r].inScope / outOfScope / unknown)` (total decision counts across all requirements), so `counts.inScope + counts.outOfScope + counts.unknown === scopeDecisions.length === |D| × requirementCount`.
     - `raw === normalized + duplicates + rejected`.
     - `unsignedExclusions === 0` recomputed by counting `scopeDecisions` where `value === 'OUT_OF_SCOPE'` and `exclusionSignature === null` (must be `0`).
     - `scopeCompleteness === (scopeDecisions.length === 0 ? 1 : (inScope + outOfScope) / scopeDecisions.length)` (average per-requirement completeness across `D`).
     - `digests.{assets,decisions,tombstones}` and `manifestDigest` recomputed via `scopeDigest`.

5. **`packages/ir/src/contracts/observation-record.ts` (`Contract 10/10 — ObservationRecord v0.1`)**
   - `ObservationValueSchema`: `z.enum(['PASS', 'FAIL', 'NOT_TESTED', 'INSUFFICIENT_EVIDENCE', 'EXCEPTION', 'STALE'])`.
   - `ObservationRecordSchema` (`.strict()`): `{ contractVersion: '0.1.0', observationId: Sha256HexSchema, assetId: AssetNativeIdHashSchema, nativeKey: NativeAssetIdSchema, contentId: AssetContentIdSchema, requirementId: z.string().min(1).nullable(), checkId: z.string().min(1), checkVersion: SemverSchema, applicability: z.enum(['APPLICABLE', 'NOT_APPLICABLE', 'UNKNOWN']), value: ObservationValueSchema, observedAt, validFrom, validUntil: IsoDateTimeSchema.nullable(), scopeDecisionId: Sha256HexSchema.nullable(), evidenceRefs: { kind, digest: Sha256HexSchema, uri }[], provenance: { kind: 'arx-static'|'arx-behavioral'|'arx-runtime'|'external-validator', tool, version, snapshotDigest, manifestDigest, claim: 'arx-observation'|'third-party-observation', coverageUnknown: z.boolean() }, exception: { exceptionId, owner, rationale (min 20), compensatingEvidenceDigest, issuedAt, expiresAt, signature: Ed25519SignatureSchema.extend({ action: 'arx.scope.waiver.v1' }) }.nullable(), supersedesObservationId: Sha256HexSchema.nullable(), invalidatedByDigest: Sha256HexSchema.nullable(), limitations: string[] }`.
   - `superRefine` invariants: `observationId === scopeDigest('observation', omit(o, 'observationId'))`; `provenance.kind === 'external-validator'` REQUIRES `claim === 'third-party-observation'` AND arx-generated provenance kinds (`arx-static`, `arx-behavioral`, `arx-runtime`) FORBID `claim === 'third-party-observation'`; `value === 'EXCEPTION'` REQUIRES `exception !== null && supersedesObservationId !== null` (exceptions never rewrite prior observations); `value === 'PASS'` FORBIDS `applicability === 'UNKNOWN'` (`UNKNOWN` can never collapse to `PASS`).

### 2. Applicability Engine Decision (Signed 3-Valued Rule Tables)

Adopt Ed25519-signed declarative 3-valued rule tables evaluated by a pure Kleene strong 3-valued engine in `packages/control-registry`.

**Rejected Alternatives:**
- **Cedar WASM (`@cedar-policy/cedar-wasm`)**: Binary permit/forbid semantics convert missing attributes into denials, risking silent `UNKNOWN -> OUT_OF_SCOPE` denominator shrinkage; also leaks WASM runtime version into audit replay digests. Cedar remains ARX's runtime enforcement engine in `packages/cedar-proxy`.
- **Datalog engine**: Non-monotonic negation, fixpoint complexity, and no Sprint 4 requirement for recursive graph reachability.

**Falsifiable Revisit Triggers:**
1. If `>= 2` design partners require transitive/recursive graph applicability queries, open a fresh Datalog bake-off ADR rather than expanding the rule-table AST into a general query language.
2. If unresolved duplicate rates exceed `0.1%` on a real customer fleet, open a dedicated cross-source identity reconciliation ADR.
3. If `UNKNOWN` detection drops below `99%` on the applicability corpus, narrow profile rules rather than defaulting missing facts to `OUT_OF_SCOPE`.

### 3. Export & Guard Updates

- Append 4 `export *` lines to `packages/ir/src/contracts/index.ts` and export `scopeDigest`/`SCOPE_DOMAINS` from `packages/ir/src/index.ts`.
- Append the 4 new schemas to `CONTRACT_SCHEMAS` in `packages/ir/src/export-schemas.ts` and run `npm run schemas:export`, creating 4 new JSON Schema files while leaving the 6 legacy `.schema.json` files byte-identical.
- Extend `IR_CONTRACT_NAMES` in `scripts/ci-guards.mjs` with `AssetSnapshot`, `ScopeDecision`, `PopulationManifest`, and `ObservationRecord` so I-1 prevents redefinition outside `packages/ir`.

---

## Invariants Checked

| Invariant | Verification |
| --- | --- |
| **I-1 (Exact 16 packages & IR boundary)** | Zero new package directories under `packages/`; `IR_CONTRACT_NAMES` in `scripts/ci-guards.mjs` extended to lock all 4 new contract names inside `packages/ir`. |
| **I-2 (Pure Node 24, zero forbidden SDKs)** | Zero new external packages in `packages/ir`; downstream profile parsing reuses workspace-existing `yaml ^2.9.1` and `node:crypto` Ed25519. |
| **I-3 (Empirical evidence only)** | `PopulationManifestSchema` embeds `EVIDENCE_DISCLAIMER` literal + non-empty `limitations[]`; all fields use observed-evidence wording only. |
| **I-4 (Frozen IR & exit codes)** | Strictly additive contracts (`Contract 7..10`); all 6 legacy contract `.ts` and `.schema.json` files verified byte-identical; CLI exit codes `{0,1,2,3,4,5,10}` untouched; gated by Founder `contract-freeze-v2.2.0` tag. |
| **I-5 / I-6 (Human gates)** | Waiver/exclusion signing and `contract-freeze-v2.2.0` tagging remain strictly human-executed actions. |
| **L-007 / L-008** | Designed via 2-way Flash-only bake-off; zero `@`-mentions of bot names. |

---

## Consequences

- **Positive:** Downstream Wave 2 workers (`control-registry`, `workflow-scanner`, `applicability-corpus`) can build and test in parallel against frozen, machine-verified TypeScript + JSON Schema contracts with zero merge conflicts and schema-enforced denominator invariants.
- **Negative / Trade-offs:** `superRefine` recomputation of digests and counts adds minor O(N) serialization overhead during manifest validation (verified `< 2s` at 10k assets in Sprint 4 rehearsal); recursive graph applicability is intentionally out of scope until triggered.

## References

- `docs/architecture/adr/001-*` (Legacy IR & monorepo boundary; planned backfill `docs/adr/0001`)
- `.factory/research/S4-SCOPE-bakeoff.md` (2-way Flash bake-off verdict)
- `docs/sprints/ARX-FRONTIER-MASTER-PLAN.md` (Sprint 4 & invariants I-1..I-6)
- `docs/research/FRONTIER-PRODUCT-STRATEGY-2026-12.md` (§2.2–2.4)
