# Compliance Scoping & Asset Population Guide (Sprint 4)

This guide explains how ARX wires a dynamic client scope onto full-snapshot asset discovery:
what `arx.compliance.yaml` pins, how the 3-valued applicability evaluator decides, and how the
canonical population manifest keeps its denominator exact.

> **Empirical evidence only.** Every artifact below (`arx.compliance.yaml`, rule tables,
> snapshots, population manifests) is verifiable, reproducible technical evidence for human
> auditors. It never asserts, implies, or substitutes any certification, legal position, or
> assurance of any kind. Decisions about regulatory posture remain with the humans who sign
> the waivers.

## Architecture

The chain is: **profile → rule tables → snapshot → scope decisions → population manifest**.

1. `arx.compliance.yaml` is the client profile. It pins, per tenant:
   - `frameworks`, `declarations` (environments, jurisdictions, data classes) — context, not rules;
   - include-only `assetSelectors` (an inline `exclude:` key is schema-invalid everywhere);
   - `ruleTables[]`, each referencing a repo-relative rule-table JSON file and pinning its
     `sha256`;
   - `trust.signingKeys[]` (Ed25519 SPKI public keys, `keyId = sha256(SPKI DER)`), each with
     explicit roles (`reviewer`, `approver`, `rule-author`, `exclusion-signer`);
   - `waivers[]` — signed-only (no unsigned waiver record can parse);
   - mandatory non-empty `limitations[]`.
   The parser is strict: duplicate YAML keys, YAML anchors/aliases, profiles above 1 MiB,
   path traversal in `ruleTables[].path`, `keyId` mismatches, and forbidden wording in any
   string field all fail with `ComplianceProfileError`.

2. A **rule table** (`arx.scope.rule-table/1`) binds one framework requirement and carries a
   Kleene strong 3-valued predicate AST per rule. Every asset/requirement pair is decided by
   evaluating **all** rules — there is no silent first-match-wins:
   - absent attribute → `UNKNOWN` (`MISSING_FACTS`);
   - same-tier conflicting facts → `UNKNOWN` (`FACT_CONFLICT`);
   - `TRUE APPLICABLE` + `TRUE NOT_APPLICABLE` → `UNKNOWN` (`CONFLICTING_RULES`);
   - `defaultOutcome` may only be `IN_SCOPE` or `UNKNOWN` — defaulting out of scope is
     rejected at schema parse.
   Nothing ever fails open: an expired, revoked, or unsigned waiver yields `IN_SCOPE`
   (`WAIVER_EXPIRED` / `WAIVER_REVOKED` / `WAIVER_INVALID`), never `OUT_OF_SCOPE`.

3. **Full-snapshot discovery** builds an `AssetSnapshot` with dual identity:
   `assetId = aid1_<scopeDigest('nativeId', nativeKey)>` (location) and
   `contentId = cid1_<scopeDigest('contentId', subject)>` (line-ending-invariant content).
   Identical identity + identical content merges; identical identity + differing content
   rejects the whole group (`unresolvedDuplicates`, never a silent one-wins merge).

4. **Tombstones** require two consecutive complete snapshots: the first complete miss marks
   a tombstone `missing`; a second miss marks it `confirmed_deleted` (and it then leaves the
   denominator, surviving only in `tombstoneRegister`). Reconciliation refuses anything
   incomplete, tampered, out-of-order, or self-reconciled — creating zero tombstones.

5. The **population manifest** is canonical and digest-stamped:
   `D = active ∪ missing` (`denominatorAssets`), and for every requirement exactly
   `D = S_r ⊎ O_r ⊎ U_r` (pairwise disjoint, exact cardinality). `unsignedExclusions` is the
   literal `0`: an `OUT_OF_SCOPE` decision carries a verified Ed25519 exclusion signature plus
   a valid signed waiver or a verified human confirmation, or it does not exist.

## Scaffold a profile

```sh
# CI-first, non-interactive (the recommended path):
arx init --compliance \
  --profile-id acme-prod --tenant acme \
  --framework SOC2 --framework ISO27001 \
  --environment production --environment staging \
  --jurisdiction us --data-class confidential \
  --reviewer-key keys/reviewer.pub.pem
# writes arx.compliance.yaml + policies/scope-rules.json (starter table, defaultOutcome IN_SCOPE)
```

`--reviewer-key` must point at an existing Ed25519 **public** key PEM. ARX never generates
private keys and never auto-signs waivers or exclusions. Omitting flags in a non-TTY run
applies the documented defaults (`tenant default-tenant`, `SOC2`, `production`, `global`,
`internal`); in a TTY run the CLI prompts instead. Passing `--rule-table <path>` pins an
existing rule-table file instead of scaffolding the starter. The rendered YAML is
re-validated with the strict parser (including the repo-root path guard) **before** any file
is written, so a bad flag costs nothing.

The starter profile pins `sha256` of the rule-table file's **LF-normalized UTF-8 bytes**
(`sha256Hex(text.replace(/\r\n/g, '\n'))`) — CRLF and LF copies hash identically (L-001).

## Validate a profile

```sh
arx scope validate                                # uses ./arx.compliance.yaml
arx scope validate --profile prod/arx.compliance.yaml --now 2026-06-01T00:00:00.000Z
```

Checks, in order: strict profile parse (exit `2` on any schema/wording/path/trust error) →
every rule-table file exists, its LF-byte sha256 equals the pinned digest, its schema parses
(`RuleTableSchema`, or `SignedRuleTableSchema` verified against the profile trust store) →
every waiver in `profile.waivers` verifies as `valid` at `--now` (default: current time).
`--now` exists for deterministic CI runs.

## Evaluate scope

```sh
arx scope evaluate \
  --profile arx.compliance.yaml \
  --snapshot snapshots/full.json \
  --manifest-id manifest-2026-w14 \
  --out manifests/2026-w14.json \
  --decisions-out manifests/2026-w14-decisions.json \
  --now 2026-04-01T00:00:00.000Z
```

The snapshot must be complete: `complete: true`, every source `pagesComplete: true`,
`sum(sourceReportedCount) === counts.raw`, and `counts.unresolvedDuplicates === 0`
(otherwise exit `10` and nothing is written). Snapshot tenant must equal profile tenant
(exit `2` otherwise). Every (asset × requirement) pair gets a `ScopeDecision` with a full
explanation trace; the manifest is assembled only after the profile gate passes, and the
run exits `2` if any matched waiver was rejected or any exclusion lacked its signature.

Optional flags: `--confirmations <file.json>` supplies signed `HumanConfirmationRecord`
entries for `NOT_APPLICABLE` rules that require human confirmation; `--exclusion-key
<priv.pem>` supplies an Ed25519 private key used **only** to sign the `ExclusionSignature`
payload of already-authorized exclusions (it never generates keys and never creates an
authorization on its own).

## Build and reconcile snapshots

```sh
arx snapshot build --input discovery/raw.json --out snapshots/s1.json
arx snapshot reconcile --current snapshots/s2.json --previous snapshots/s1.json --out snapshots/s2-reconciled.json
arx snapshot reconcile --current snapshots/s3.json --previous snapshots/s2-reconciled.json --confirm-after 2
```

`--input` JSON: `{ tenant, observedAt, extractor, sources, rawAssets, previousSnapshotDigest?,
limitations? }`. `--allow-incomplete` writes an explicit `complete: false` snapshot and still
exits `10`. Reconciliation needs both snapshots; a missing prior snapshot, an incomplete
either side, a forged digest, self-reconcile, or out-of-order `observedAt` exits `10` and
writes nothing (no manifest, no tombstones). The first complete miss tombstones as
`missing`; the second (per `--confirm-after`, minimum 2) confirms deletion.

## Frozen exit codes

| Code | Meaning |
| ---- | ------- |
| `0`  | valid profile / scaffold written / manifest emitted with 0 rejected waivers & 0 unsigned exclusions / complete snapshot built or reconciled |
| `1`  | usage or runtime error: bad flag, missing file, invalid JSON, overwrite refusal without `--force`, prompt abort, filesystem error |
| `2`  | schema/policy gate: invalid `arx.compliance.yaml`, duplicate YAML key, YAML alias, >1 MiB, forbidden wording, path traversal, `keyId` mismatch, rule-table schema/hash/signature mismatch, expired/invalid/revoked waiver, unsigned exclusion, denominator invariant failure |
| `10` | insufficient evidence: incomplete snapshot (`complete: false`, `pagesComplete: false`), `sourceReportedCount ≠ rawCount`, unresolved duplicate conflicts, missing/tampered/out-of-order prior snapshot, snapshot digest mismatch — no manifest written, no tombstones created |

## File inventory

| Artifact | Produced by | Verified by |
| -------- | ----------- | ----------- |
| `arx.compliance.yaml` | `arx init --compliance` | `arx scope validate` |
| `policies/scope-rules.json` | `arx init --compliance` | `arx scope validate` (pinned LF-byte sha256) |
| `AssetSnapshot` | `arx snapshot build` / `reconcile` | `arx scope evaluate` (contract + completeness) |
| `ScopeDecision[]` | `arx scope evaluate` | embedded in the manifest, digest-stamped |
| `PopulationManifest` | `arx scope evaluate` | `PopulationManifestSchema` (D = S ⊎ O ⊎ U, `unsignedExclusions = 0`) |
