# Sprint 4 Development Review — Dynamic Client Scope, 3-Valued Applicability & Full-Snapshot Discovery (`v2.2.0`)

**Period:** 2026-12-29 to 2026-12-30 · **Release Shipped:** **[`ARX v2.2.0`](https://github.com/Pranavk098/arx/releases/tag/v2.2.0)** · **IR Freeze Tag:** `contract-freeze-v2.2.0`  
**Status:** **DONE (100% — 7 PRs merged: `#72–#78` + stability PRs `#79`, `#81`, `#82`)**  
**Compiled Spec:** `.factory/specs/S4-SCOPE.md` · **ADR:** `docs/adr/0007-dynamic-scope-ir-contract-freeze.md`

---

## Executive Summary

Sprint 4 built ARX's deterministic, auditable compliance-scoping and asset-population foundation — proving mathematically *what assets exist in scope*, *why every single asset is `IN_SCOPE`, `OUT_OF_SCOPE`, or `UNKNOWN`*, and *making silent exclusions or silent asset deletions structurally impossible*.

All 7 PRs were built using **100% L-007 Flash-First models** (`deepseek-v4.1-flash`, `qwen3.8-flash`, `glm-5.3-flash`) across 3 parallel file-disjoint waves, independently verified by `uno` with adversarial probes, and merged with zero package bloat (exact 16 `@arx-sec/*` packages preserved).

---

## Deliverables Shipped

| Wave | PR | Deliverable | Key Engineering Outcome |
| :---: | :---: | :--- | :--- |
| **W1** | `#72` | `S4-IR-ADR` (`ADR-0007` + 4 additive IR contracts) | Added `AssetSnapshot`, `ScopeDecision`, `PopulationManifest`, `ObservationRecord`, `scopeDigest`, and 4 JSON Schemas (`contract-freeze-v2.2.0`). All 6 legacy IR contracts & schemas remained byte-identical; per-`requirementId` partitioning enforced (`D = S_r ⊎ O_r ⊎ U_r`). |
| **Side** | `#73` | `README-REFRESH` | Rewrote `README.md` with honest empirical evidence tables verified against `arx 2.2.0` CLI flags and `dx-phase2.test.ts` (40/40). |
| **W2A** | `#75` | `S4-APPLICABILITY` (`@arx-sec/control-registry`) | Kleene strong 3-valued predicate evaluator (`and/or/not/exists/eq/neq/in/notIn/prefix/lt/lte/gt/gte`), `FACT_CONFLICT` & `CONFLICTING_RULES`, `defaultOutcome: OUT_OF_SCOPE` rejected at parse, pure `node:crypto` Ed25519 waivers/exclusions/confirmations (zero unsigned exclusions), strict `arx.compliance.yaml` parser/renderer (1 MiB cap, `uniqueKeys`, `maxAliasCount: 0`, path-traversal & SPKI `keyId` checks, I-3 wording scan). |
| **W2B** | `#76` | `S4-DISCOVERY` (`@arx-sec/workflow-scanner`) | Dual `aid1_`/`cid1_` identity, linear `O(N)` shuffle-invariant dedup, 2-snapshot tombstone confirmation (`missing` → `confirmed_deleted`), resurrection tracking (`previousConfirmedDeletion`), non-heuristic `renameCandidates[]`, canonical `PopulationManifest` assembly, and 10k-asset rehearsal benchmark. |
| **W2C** | `#74` | `S4-CORPUS` (`benchmarks/applicability-corpus/`) | Deterministic seeded 2,000-case stratified corpus across 10 categories & 6 frameworks (matched PR `#75` **2,000/2,000** on the very first cross-test!). |
| **W3-Fix** | `#78` | `S4-B2-REJECTED-GUARD` (`L-023`) | Closed `uno`'s cross-wave adversarial finding: `counts.rejected > 0` (malformed/cross-tenant records) now marks snapshots incomplete and causes `reconcileSnapshots` to fail closed with exit `10` and zero tombstones, backed by a 9th rehearsal gate. |
| **W3** | `#77` | `W3-CLI-GATE` (`@arx-sec/cli` + CI + Guide) | Added `arx init --compliance` (CI-first, public-key-only, never generates private keys), `arx scope validate/evaluate`, `arx snapshot build/reconcile` (frozen exit codes `0/1/2/10`), `scope:corpus` & `scope:discovery` npm scripts and Ubuntu/Windows CI gates, and `docs/guides/COMPLIANCE-SCOPE.md`. |

---

## Verified Exit-Gate Evidence (`v2.2.0`)

- **Full Test Suite:** `2,980 / 2,980` tests passing across 159 test files
- **2,000-Case Applicability Corpus (`npm run scope:corpus`):** `2,000/2,000` explained, schema-valid, and exact match · `1,120/1,120` (`100%`) `UNKNOWN` detection · `0` unsigned exclusions · bit-identical replay
- **10k Discovery Rehearsal (`npm run scope:discovery`):** `9/9` gates passing · `100%` clean-chain precision (`99.96%` / `0.0399%` on planted conflicts) · `100%` denominator reconciliation (`D = 10,010`, `20,020` decisions) · `1,109ms` reconcile rehearsal (`2.97×` scaling)
- **Watchman v5 (`npm run watchman:verify`):** `35/35` attacks blocked, `720/720` sink mutations, `240/240` forged proofs
- **Deploy & Release Smoke:** `deploy:verify` `113/113` · `release:smoke` `8/8` · `ci:guards` PASS

---

## Key Adversarial Lessons Captured During Sprint 4

1. **Multi-requirement denominator math (`#72`):** Partitioning `D = S ⊎ O ⊎ U` must be enforced *per `requirementId`* (`D = S_r ⊎ O_r ⊎ U_r`), never globally across requirements.
2. **Ambiguity must stay in `D` (`L-021`, `L-023` — `#75`, `#76`, `#78`):** Conflicting duplicate records, malformed/cross-tenant rejected records, and `UNKNOWN` sibling rules alongside `NOT_APPLICABLE` must never silently drop or exclude an asset from `D`.
3. **Zero-backtracking CLI parsing (`L-022` — `#77`):** CodeQL caught `js/redos` on anchored dash-trim regex `.replace(/^-+|-+$/g, '')`; replaced with O(N) two-pointer index trimming.
4. **No scanner allowlist weakenings (`#74`):** Deriving `action` directly from `SCOPE_DOMAINS[domain]` eliminated Gitleaks `generic-api-key` false positives cleanly inside the corpus lock scope.
