You are Cryptographic Trust Layer Worker W6a (Claude Coding Worker under Gemini 4 Neon Chief Architect) on Orca Run `run_6fe7b2adddf6`.

## Objective
Build **Sprint 04 Workstream W6a**: `@skillforge/attest` (`packages/attest/**`) — SkillForge's **Offline-Verifiable Cryptographic Trust Layer** emitting **CycloneDX v1.6+ AIBOM + SLSA v1.0 Provenance + in-toto v1 Scorecard + PAE-compliant DSSE v1 Envelope + SARIF 2.1.0 Report**, strictly enforcing `AttestationBundleSchema` and `EVIDENCE_DISCLAIMER` (never emitting forbidden warranty words like "certified" or "guaranteed"!).

## Required Reading (Read First)
- `packages/ir/src/index.ts` & `packages/ir/src/contracts/{attestation-bundle,capability-ir,delta-scorecard,hardening-patch}.ts`
- `packages/static-gate/src/types.ts` (`RunStaticGateResult`, `StaticFinding`)
- `docs/architecture/adr/004-trust-layer-attest-patch-and-ip.md`
- `scripts/ci-guards.mjs` (MUST pass `npm run ci:guards`: zero cloud SDK imports, zero forbidden warranty strings anywhere in `packages/attest/**`!)

## Strict Constraints & Disjoint Ownership
- **ONLY create/edit files inside `packages/attest/**`.**
- Do NOT touch root `package.json`, `package-lock.json`, or any other `packages/*` directory (`W6b` is building `packages/cli/**` concurrently!).
- **Zero new external npm dependencies!** Use ONLY `@skillforge/ir`, `@skillforge/static-gate` (type-only or finding types), and Node 24 built-ins (`node:crypto`, `node:fs`, `node:path`).
- **100% offline cryptographic signing & verification:** Use Node 24 native `node:crypto` Ed25519 (default offline key) AND ECDSA P-256 (`customer-ca` PEM keys/certs) with standard DSSE v1 Pre-Authentication Encoding (`DSSEv1 <typeLen> <type> <bodyLen> <body>`).

## Required Deliverables (`packages/attest/`)
- `package.json` (`"name": "@skillforge/attest"`, `"type": "module"`, exports `./dist/index.js`, scripts `build`, `typecheck`), `tsconfig.json`, `tsconfig.test.json`.
- **`src/aibom.ts` (`generateAibom`):**
  - Emits valid **CycloneDX v1.6** JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`, deterministic `serialNumber` or UUID, `metadata.tools` = SkillForge, `components[]` covering every `CapabilityIR` subject, its artifacts, vendored URLs, declared SPDX license or `null`, and SHA-256 hashes).
- **`src/slsa.ts` (`generateSlsaProvenance`):**
  - Emits valid **SLSA v1.0 Provenance** (`predicateType: "https://slsa.dev/provenance/v1"`) recording `buildDefinition` (policy pack id/sha, harness id/version, model snapshot, clean-room isolation backend, resolved inputs) and `runDetails` (builder id, timestamps, trial validity counts).
- **`src/intoto.ts` (`generateInTotoScorecard`):**
  - Emits valid **in-toto Statement v1** (`_type: "https://in-toto.io/Statement/v1"`, `predicateType: "https://skillforge.dev/attestation/delta-scorecard/v0.1"`) binding `subject[]` (`ir.id` + optional `patchDigestSha256`) to the verified `DeltaScorecard` and exact `EVIDENCE_DISCLAIMER`.
- **`src/dsse.ts` (`generateSigningKeyPair`, `signDsseEnvelope`, `verifyDsseEnvelope`, `dssePreAuthEncoding`):**
  - Implements exact DSSE v1 Pre-Authentication Encoding: `DSSEv1 ${payloadType.length} ${payloadType} ${payloadBytes.length} ${payloadBytes}`.
  - Supports **Ed25519** (`offline-key`) and **ECDSA P-256** (`customer-ca` PEM private/public key or X.509 cert) using `node:crypto` cleanly.
  - Exports `generateSigningKeyPair(algorithm?: 'ed25519' | 'ecdsa-p256')` returning `{ privateKeyPem, publicKeyPem, keyId, algorithm }`.
- **`src/bundle.ts` (`createAttestationBundle`, `verifyAttestationBundle`, `readAttestationBundle`):**
  - `createAttestationBundle(input)` produces all 5 canonical LF-normalized JSON files (`bundle.json`, `aibom.cdx.json`, `provenance.slsa.json`, `scorecard.intoto.json`, `envelope.dsse.json`), validates `bundle.json` strictly with `AttestationBundleSchema.parse(...)`, and optionally writes them to `outputDir`.
  - `verifyAttestationBundle(bundleDirOrFiles, opts: { publicKeyPem: string })` performs **100% offline tamper-evident verification**:
    1. Parses and validates `bundle.json` against `AttestationBundleSchema` (verifies exact `EVIDENCE_DISCLAIMER`!).
    2. Recomputes SHA-256 of every referenced file (`aibom.cdx.json`, `provenance.slsa.json`, `scorecard.intoto.json`, `envelope.dsse.json`, and embedded `scorecard` digest) and checks equality against `bundle.json`.
    3. Verifies DSSE v1 PAE cryptographic signature against `publicKeyPem`.
    4. Decodes DSSE payload and verifies exact byte/digest binding to `scorecard.intoto.json` and `bundle.subject.irId`.
    5. Returns `{ ok: boolean, exitCode: 0 | 5, checks: { name: string, ok: boolean, detail?: string }[], errors: string[], bundle?: AttestationBundle }`. Any 1-byte tamper in ANY file, signature, key, or disclaimer MUST return `ok: false, exitCode: 5`!
- **`src/sarif.ts` (`generateSarifReport`):**
  - Converts `@skillforge/static-gate` `RunStaticGateResult` + `CapabilityIR[]` into valid **SARIF 2.1.0** (`$schema`, `version: "2.1.0"`, `runs[0].tool.driver` with deduplicated rules + OWASP/SOC2/HIPAA/FINRA tags, `results[]` with severity levels `error`/`warning`/`note` and artifact physical locations).
- **`src/index.ts`:** Clean public exports of all types & functions.

## Comprehensive Vitest Suite (`packages/attest/test/`)
1. `dsse.test.ts`: Tests DSSE v1 PAE byte encoding, Ed25519 sign+verify round-trip, ECDSA P-256 sign+verify round-trip, wrong public key rejection, and 1-byte payload/signature tamper rejection.
2. `bundle.test.ts`: Full offline `createAttestationBundle()` + `verifyAttestationBundle()` round-trip on real `deploy-to-vercel` IR + `DeltaScorecard` + `HardeningPatch` (written to a temp dir & verified from disk!), verifying:
   - `AttestationBundleSchema` validity & exact `EVIDENCE_DISCLAIMER`.
   - CycloneDX `1.6`, SLSA `v1`, in-toto `v1` structural assertions.
   - **6 explicit 1-byte tamper attacks** (tamper `aibom.cdx.json`, tamper `provenance.slsa.json`, tamper `scorecard.intoto.json`, tamper `envelope.dsse.json` signature, tamper `bundle.json` disclaimer, swap wrong public key) — ALL return `ok: false, exitCode: 5`!
3. `sarif.test.ts`: Runs `@skillforge/static-gate` on adversarial & real wild fixtures (`deploy-to-vercel`, `web-design-guidelines`) and verifies valid SARIF 2.1.0 output (`version === "2.1.0"`, non-empty rules/results, mapped control tags).

## Acceptance Criteria & Completion Evidence
1. `npm run typecheck`, `npm test` (ALL existing tests + your new `@skillforge/attest` tests), and `npm run ci:guards` ALL exit `0`.
2. Note: `W6b` is concurrently building `packages/cli/**`; if `npm run typecheck` at repo root hits a transient in-progress TS error inside `packages/cli/**`, verify `npm run typecheck --workspace @skillforge/attest` and `npx vitest run packages/attest/` pass cleanly and note it in your report.
3. Do NOT run `git commit` or modify `package-lock.json`.
4. Report back with: exact file list, new test pass counts, Ed25519/ECDSA verification proof, 6/6 tamper rejection proof, and `ci:guards` confirmation.
Placement: this machine (local), the user named it.
