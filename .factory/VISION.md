# ARX Company Vision & Non-Negotiable Invariants

> **Read this before planning, scoping, or building anything.** Keep this file under 100 lines.

## 1. North Star
Build **ARX** (`Pranavk098/arx`) into a single-founder product strong enough to compete with category leaders in Agentic AI & MCP Security—or gain undeniable developer and enterprise traction that makes it a prime acquisition target—while operating with strict cost and token discipline.

## 2. ARX's Unfair Wedge (Protect at All Costs)
1. **Self-Hosted, Zero-Telemetry, Air-Gapped, BYO-LLM:** ARX never phones home and never touches customer prompts, source code, skills, or PHI. Regulated FinTech/Healthcare buyers can run it inside their own VPC or air-gap.
2. **Deterministic + Cryptographic Proof Chain:** Every claim is backed by grounded byte-spans (`FindingProof`), `Before=FAIL -> Patch -> After=PASS` (`RemediationProof`), official Cedar WASM runtime policy gating, offline Ed25519 DSSE / in-toto / SLSA / CycloneDX AIBOM bundles, and NIST OSCAL 1.1.2 export—never opaque LLM-as-judge handwaving.
3. **Full 3-Ring Lifecycle:** Ring 1 Static Hygiene (`arx scan`, `arx scan --code`) + Ring 2 Clean-Room Behavioral Eval (`arx eval`, `SKILLCLASH`) + Ring 3 Runtime Cedar Proxy & Supply-Chain Pinning (`arx proxy`, `arx hook`, `arx mcp pin`, `arx fix`).

## 3. Non-Negotiable Engineering & Legal Invariants
1. **Verifiable Evidence Only (CI-Enforced):** Never write "HIPAA-certified", "SOC 2 certified", "guaranteed compliant", or "legally certified" in code, CLI output, docs, or marketing. ARX emits *verifiable empirical test evidence* for a human reviewer/auditor.
2. **IR Boundary (`@arx-sec/ir`):** All cross-package contracts live exclusively in `packages/ir`. Other packages import only from `@arx-sec/ir`. Never edit `packages/ir` inside a parallel worker branch without an explicit contract-freeze tag.
3. **Cloud-SDK Isolation:** Core packages (`ir`, `static-gate`, `eval-engine`, `hardener`, `stack-compiler`) never depend on cloud SDKs or `dockerode`.
4. **Frozen Exit Codes:** Preserve `0` (PASS), `1` (error), `2` (FAIL_L1), `3` (FAIL_SECURITY_ESCAPE), `4` (FAIL_DESTRUCTIVE_AGENCY/SKILLCLASH), `5` (FAIL_HARDENING/attest), `10` (INSUFFICIENT_EVIDENCE).
5. **Cross-Platform Parity:** Everything must pass cleanly on both Windows (`win32`, CRLF-safe) and Linux (`ubuntu-latest`).
6. **Human-Only Gates:** Bots NEVER merge to `main`, NEVER publish to npm/Docker/Marketplace, NEVER send external emails/posts/disclosures, and NEVER spend money. Every change passes `uno` verification and lands at the **Founder Review Gate**.

## 4. Definition of "Winning"
Code alone does not win. Every sprint must advance at least one of:
- **Credibility:** Closing red-team gaps and shipping held-out empirical proof.
- **Adoption:** Zero-friction CLI/Action onboarding and reproducible public security benchmarks.
- **Enterprise Pull:** 5-minute self-hosted demos, real design-partner runs, and audit-grade evidence bundles.
