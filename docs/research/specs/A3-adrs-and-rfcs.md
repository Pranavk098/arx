You are Staff Architecture & RFC Author Worker A3 (OpenCode — DeepSeek V4 Pro) on Orca Run `run_6c269290e8ae`.

## Objective
Create the company's foundational **Architecture Decision Records (ADRs)**, reusable **ADR/RFC Templates**, and flagship engineering proposal **RFC-001** so every future feature, human contributor, and Orca coding agent builds from formal, unambiguous, company-grade design proposals.

## Required Reading (Read First)
- `docs/research/00-EXECUTIVE-SUMMARY.md`
- `docs/research/R1-literature-review-skill-evals.md` (Executive Takeaways)
- `docs/research/R2-security-compliance-landscape.md` (Executive Thesis & §5)
- `docs/research/P1-premortem-and-100x-stress-test.md`
- `docs/research/P2-zero-to-one-build-plan.md` (§§1–3)

## Strict Constraints
- Only write/edit the exact 8 files listed below. Do NOT touch any other files:
  1. `docs/architecture/adr/000-ADR-TEMPLATE.md`
  2. `docs/architecture/adr/001-capability-ir-and-monorepo.md`
  3. `docs/architecture/adr/002-fast-proof-and-epistemic-regimes.md`
  4. `docs/architecture/adr/003-agentic-hardening-and-stack-compiler.md`
  5. `docs/architecture/adr/004-trust-layer-attest-patch-and-ip.md`
  6. `docs/architecture/adr/005-multi-harness-and-mcp-extension.md`
  7. `docs/rfcs/000-RFC-TEMPLATE.md`
  8. `docs/rfcs/RFC-001-workflow-aware-fast-verification.md`
- Every ADR must be crisp, rigorous, opinionated, and falsifiable (Status, Date, Owners, Context, Decision Drivers, Considered Options with pros/cons table, Decision, Positive & Negative Consequences, Falsifiable Revisit Triggers, Traceability).
- Honor the strict zero-Claude policy for all internal adapters/builders/judges in Phase 0–2.

## Detailed Scope of Each File
1. `000-ADR-TEMPLATE.md`: Reusable company ADR template (including mandatory sections for Epistemic Impact, Cost/Latency Impact, Security/Compliance Impact, and Revisit Triggers).
2. `001-capability-ir-and-monorepo.md`: Locks TypeScript 5.7 (`pnpm` monorepo, Node 22 / Bun), Zod-first content-addressed `CapabilityIR` (`skill | tool | plugin | mcp-server`), zero-infra Phase 0–1 (SQLite + embedded OPA/Rego WASM + rootless Docker behind `SandboxProvider`), and strict disjoint package boundaries for parallel Orca coding swarms.
3. `002-fast-proof-and-epistemic-regimes.md`: Locks the 3 Epistemic Regimes (`Deterministic` / `Sandboxed` / `Calibrated Model-Evaluated`), Verifier-First grading, Shared Arm A Control Cache, mandatory **Arm B′ Natural Triggering**, exact McNemar + paired cluster bootstrap + `pass^3` + AIPW judge de-biasing, and **Sequential Early-Stopping / Tiered PR SLA (`<120s`, `<$0.20/PR`)**.
4. `003-agentic-hardening-and-stack-compiler.md`: Locks **Deterministic-First IR Patch Operators (`OP-1..OP-5`)** before reflective rewriting, **`SKILLCLASH` Cross-Boundary Worked Examples**, **Multi-Skill Stack Compilation**, blind `D_holdout` + `≥90%` Character Preservation + `≤1.25×` token cap anti-overfitting gates, and clean fallback to *"Verified + Manual Patch Required."*
5. `004-trust-layer-attest-patch-and-ip.md`: Locks the **License-Aware Distribution Model** (`Attest + Signed Client-Side Patch/Overlay` default; full hardened copy redistribution strictly limited to MIT/Apache/BSD or explicit maintainer grants), **"Verifiable Evidence" legal framing** (never "HIPAA-certified"), and **CycloneDX v1.6+ AIBOM + SLSA v1.0 + in-toto v1 + Sigstore DSSE** offline-verifiable attestation bundles.
6. `005-multi-harness-and-mcp-extension.md`: Locks the pluggable `HarnessAdapter` seam (native Gemini/Antigravity + OpenCode DeepSeek/Muse in Phase 0–1; Cursor/Codex/HTTP in Phase 3), strict Zero-Claude internal build/eval CI guard, and the exact Phase 4 MCP/Tool extension contract (TOFU `tools/list` pinning, Line-Jumping/Sampling defense, Cedar runtime PDP).
7. `000-RFC-TEMPLATE.md`: Reusable startup RFC / Feature Proposal template (Problem & Buyer Pain, Non-Goals, Proposed Design, Agentic vs. Deterministic Split, Time/Cost Budget, Security & Compliance Review, Rollout/Testing/Telemetry, Maintenance & Ownership Plan, Open Questions).
8. `RFC-001-workflow-aware-fast-verification.md`: Complete flagship engineering proposal detailing how SkillForge takes an engineer's real workflow repo (or example workflow) + an unvetted skill (`DietrichGebert/ponytail`), profiles the workflow, synthesizes deterministic verifier tasks, executes fast sequential counterfactual verification + deterministic hardening + client-side patch generation, and emits an offline-verifiable trust bundle in **<3 minutes** (and **<45–120s** on incremental PRs).

## Deliverable & Completion Evidence
- Save all 8 files cleanly.
- Report back with: list of all 8 files created, total word count, and confirmation that all P1 pre-mortem invariants are codified in ADRs 001–005.
Placement: this machine (local), the user named it.
