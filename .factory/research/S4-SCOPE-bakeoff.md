# Design Bake-Off Record: S4-SCOPE (Dynamic Client Scope, 3-Valued Applicability & Full-Snapshot Discovery)

- **Date:** 2026-12-29
- **Sprint / Version:** Sprint 4 (`v2.2.0`)
- **Judge (3rd Family):** `architect` (Antigravity / Gemini Neon)
- **Contestant A (Formal Soundness & Cryptographic Auditability):** `opencode-go/deepseek-v4.1-flash` (`dispatch:ctx_c90e77ffcbe0`)
- **Contestant B (Package Ergonomics, 10k Linearity & Wave Parallelism):** `opencode-go/qwen3.8-flash` (`dispatch:ctx_df27b3358bfa`)
- **Rule Compliance:** L-007 (Flash-only OpenCode models), L-008 (no `@`-mentions), I-1 (exact 16 packages), I-2 (pure Node.js 24 + existing repo deps), I-3 (empirical observation wording only), I-4 (frozen exit codes `0,1,2,3,4,5,10` + solo ADR-0007), strictly read-only on `main`.
- **Target Repo Path:** `.factory/research/S4-SCOPE-bakeoff.md`

---

## 1. Executive Verdict

**Winner: Contestant A (`opencode-go/deepseek-v4.1-flash`)** on formal 3-valued soundness, cryptographic domain separation, frozen exit-code fidelity, and denominator/tamper rigor — **with 6 critical architectural grafts from Contestant B (`opencode-go/qwen3.8-flash`)** and **1 judge-level mathematical fix** closing a denominator-vs-tombstone contradiction.

Both contestants inspected `docs/sprints/ARX-FRONTIER-MASTER-PLAN.md`, `docs/research/FRONTIER-PRODUCT-STRATEGY-2026-12.md`, `packages/ir/src/`, `packages/control-registry/src/`, `packages/workflow-scanner/src/`, `packages/cli/src/`, `docs/adr/`, and `scripts/ci-guards.mjs` strictly read-only on `main`.

---

## 2. Head-to-Head Evaluation Matrix

| Axis | Contestant A (`deepseek-v4.1-flash`) | Contestant B (`qwen3.8-flash`) | Judge Verdict |
| --- | --- | --- | --- |
| **1. Applicability Calculus (Q1)** | Signed 3-valued rule tables in `control-registry`; **conflict → `UNKNOWN(CONFLICTING_RULES)`**; rejects `default: OUT_OF_SCOPE`; provenance-tiered fact conflicts → `UNKNOWN`; domain-separated Ed25519 signatures; waiver bound to `ruleTableDigest`; `unsignedExclusions: z.literal(0)`. Flat `AND`-only conditions. | Signed 3-valued rule tables in `control-registry`; Kleene strong 3-valued JSON AST (`and/or/not` + ops); explicit `null` vs absent attribute; `snapshot.observedAt` deterministic expiry clock; `revokedAt?` trust keys. Uses first-match-wins (hides conflicting rules). | **A wins soundness; graft B's AST, `null`-vs-absent, `snapshot.observedAt` clock, and key revocation.** Conflict → `UNKNOWN` is strictly safer than first-match-wins. |
| **2. Client Profile & `arx init --compliance` (Q2)** | Strict `yaml` parser + Zod `strictObject`; pinned `ruleTables[].sha256` with repo-root path guard; `--reviewer-key` public SPKI flag; **exact frozen exit-code mapping (`0/1/2/10`)**. Allows `maxAliasCount: 20`. | `maxAliasCount: 0` (eliminates YAML alias bombs); **zero inline `exclude:` key** (only signed `waivers[]` exist); mandatory non-empty `limitations[]`; scans every string value against I-3 `FORBIDDEN_PHRASES`; CI-first non-interactive `init` with round-trip schema validation. Mis-maps incomplete snapshot & unsigned exclusion to exit `1` instead of `10`/`2`. | **Hybrid — B wins YAML hardening & CI UX; A wins exit-code fidelity (`0/1/2/10`) and pinned `ruleTables[]`.** |
| **3. Discovery, Identity & 10k Manifest (Q3)** | Domain-separated `aid1_`/`cid1_` IDs; rejects conflicting same-native/different-content duplicates (`rejectedCount += 2`, never silent one-wins); 2-snapshot tombstone confirmation; exit `10` on incomplete snapshot; canonical sorted SHA-256 digest (rejects Merkle). **Flaw caught by judge:** `active = S+O+U` while `denominator = active + missing` breaks `D = S ∪ O ∪ U` when `missing > 0`. | Structured `NativeAssetId {tenant, sourceType, sourceAccount, nativeId}`; conservative `renameCandidates[]` (no heuristic auto-merge that confuses forks with renames); `EVIDENCE_DISCLAIMER` literal on manifest; `< 2s` + `10k/1k < 12×` linearity bench + 2k Vitest PR test. Keeps watermark-winner on conflicting duplicate. | **A+B synthesis + judge fix:** Store BOTH structured `NativeAssetId` AND derived `aid1_` ID; reject conflicting duplicates (A); conservative `renameCandidates[]` (B); **Judge fix:** unconfirmed `missing` assets stay in `D` AND carry a `ScopeDecision` (`UNKNOWN / ASSET_MISSING` unless waived), guaranteeing `D = S ⊎ O ⊎ U` identically! |
| **4. ADR-0007 & Wave Disjointness (Q4)** | Pure Wave 1 IR freeze (`docs/adr/**`, `packages/ir/**`); clean 3-worker Wave 2 (`W2-ENGINE`, `W2-DISCOVERY`, `W2-CORPUS`) + Wave 3 (`W3-CLI`, `W3-INTEG`). Missed `scripts/ci-guards.mjs` `IR_CONTRACT_NAMES` in Wave 1 and split `export-scope-schemas.ts` from `CONTRACT_SCHEMAS`. | Discovered `.factory/QUEUE.md` `packages/cli/**` collision between W2 nodes AND `scripts/ci-guards.mjs` `IR_CONTRACT_NAMES` + `contract-freeze-*` tag gate in `verify-pr.mjs`. Unified `export-schemas.ts` (`contractVersion: '0.1.0'`). Put CLI stubs inside Wave 1 IR freeze PR. | **A's pure Wave 1 IR freeze + B's `ci-guards.mjs` & unified `export-schemas.ts`!** Resolve the `.factory/QUEUE.md` CLI collision cleanly by placing `packages/cli/**` in a solo post-Wave-2 `W3-CLI` lane (zero CLI stubs polluting the `contract-freeze-v2.2.0` IR PR; note B's stub-first option if a strict 2-wave cadence is forced). |

---

## 3. Binding Architectural Decisions Resolved

### Q1 — Applicability Engine: Signed 3-Valued Rule Tables (Not Cedar / Not Datalog)
- **Choice:** Pure Node.js 24 deterministic Kleene strong 3-valued evaluator over Ed25519-signed declarative rule tables in `packages/control-registry`.
- **Why Cedar was rejected:** Binary permit/forbid semantics collapse missing attributes into deny/out-of-scope (violating first-class `UNKNOWN` and denominator conservation) and couple offline scope auditability to `@cedar-policy/cedar-wasm` runtime versions.
- **Why Datalog was rejected:** Non-monotonic negation, fixpoint stratification cost, and zero current requirement for recursive graph reachability. **Falsifiable revisit trigger in ADR-0007:** if `>= 2` design partners require transitive/recursive graph applicability, open a fresh Datalog bake-off rather than mutating the rule-table AST into a Turing-complete DSL.
- **Closed calculus invariants:**
  1. Conflict (`TRUE` `APPLICABLE` + `TRUE` `NOT_APPLICABLE`) → `UNKNOWN(CONFLICTING_RULES)` (never silent first-match-wins).
  2. Absent fact → `UNKNOWN` (`missingFacts` recorded); explicit `null` is a known scalar value; same-tier conflicting facts → `UNKNOWN(FACT_CONFLICT)`.
  3. `default: 'OUT_OF_SCOPE'` forbidden at schema parse (`'IN_SCOPE' | 'UNKNOWN'` only).
  4. Zero unsigned exclusions: `OUT_OF_SCOPE` requires verified domain-separated Ed25519 `exclusionSignature` + verified unexpired waiver (bound to `ruleTableDigest`, TTL ≤ 366d, evaluated against `snapshot.observedAt`) and/or human confirmation for high-impact exclusions; `unsignedExclusions: z.literal(0)` enforced structurally.

### Q2 — Client Profile (`arx.compliance.yaml`) & `arx init --compliance`
- Parsed with workspace-existing `yaml ^2.9.1` (`maxAliasCount: 0`, `uniqueKeys: true`, `schema: 'core'`, 1 MiB cap) in `packages/control-registry` (so `packages/cli` needs **zero** new dependencies!).
- Strict Zod validation, **no inline `exclude:` key** (only signed `waivers[]`), mandatory non-empty `limitations[]`, pinned `ruleTables[].sha256` with repo-root path guard, and automated I-3 wording scan against `FORBIDDEN_PHRASES` + certification regexes.
- `arx init --compliance` is CI-first (non-interactive when `--non-interactive`, `!isTTY`, or `env.CI`), round-trip validates generated YAML before writing, refuses overwrite without `--force`, never generates private keys (I-6), and honors frozen exit codes (`0` pass, `1` usage/runtime/overwrite, `2` schema/policy/unsigned-exclusion failure, `10` incomplete snapshot / insufficient evidence).

### Q3 — Full-Snapshot Discovery, Identity & 10k Manifest
- **Dual identity:** Structured `NativeAssetId { tenant, sourceType, sourceAccount, nativeId }` + canonical domain-separated `assetId = aid1_<sha256>` for reconciliation; `contentId = cid1_<sha256>` for evidence/invalidation.
- **Deduplication & renames:** Same native key + same content → deduplicated (`duplicates++`, `occurrences++`, 0 unresolved). Same native key + differing content within one snapshot → both rejected (`rejectedCount += 2`, tracked in `unresolvedDuplicates`; gate `< 0.1%`). Renames emitted only as `renameCandidates[]` (never heuristic auto-merge).
- **Tombstones & airtight denominator:** Incomplete snapshots (`pagesComplete: false` or `sourceReportedCount !== rawCount`) abort with exit `10` and create zero tombstones. Missing assets require `>= 2` consecutive complete full snapshots to transition `missing` → `confirmed_deleted`. Unconfirmed `missing` assets remain in `D` with `ScopeDecision(UNKNOWN, ASSET_MISSING)` so **`D = active ∪ missing` AND `D = S ⊎ O ⊎ U` (`|D| === |S| + |O| + |U|`) holds identically**.
- **Manifest digesting:** Canonical UTF-16 sorted arrays + domain-separated SHA-256 (`scopeDigest`); no Merkle tree needed for Sprint 4; 1-byte tamper fails offline verification 100%.

### Q4 — Wave Disjointness & Exact 16-Package Preservation (I-1)
- **Zero new packages under `packages/`** (exact 16 verified against `CORE_PACKAGES` in `scripts/ci-guards.mjs`).
- **Wave 1 (`S4-IR-ADR`, solo):** Pure IR contract-freeze PR (`docs/adr/0007-dynamic-scope-ir-contract-freeze.md`, `docs/adr/README.md`, `packages/ir/**` additive contracts + 4 new JSON Schemas + `scope-digest.ts`, `scripts/ci-guards.mjs` `IR_CONTRACT_NAMES`). Founder (I-6) pushes `contract-freeze-v2.2.0` tag upon merge.
- **Wave 2 (3 strictly file-disjoint parallel Flash workers):**
  - `W2-A (S4-APPLICABILITY)`: `packages/control-registry/**`
  - `W2-B (S4-DISCOVERY)`: `packages/workflow-scanner/**`, `benchmarks/discovery-10k/**`
  - `W2-C (S4-CORPUS)`: `benchmarks/applicability-corpus/**` (2,000-case deterministic corpus + verification runner)
- **Wave 3 (`W3-CLI-GATE`, solo integration after W2 merges):** `packages/cli/**` (`init.ts`, `scope.ts`, `snapshot.ts`, `commands/index.ts`, `io.ts`, `usage.ts`, tests), root `package.json` scripts, `.github/workflows/ci.yml`, `docs/guides/COMPLIANCE-SCOPE.md`. (Resolves the `.factory/QUEUE.md` `packages/cli/**` Wave 2 collision cleanly with zero stubs in Wave 1.)
