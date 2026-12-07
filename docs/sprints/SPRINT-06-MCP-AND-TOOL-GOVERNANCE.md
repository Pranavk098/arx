# SPRINT-06 — Safe-for-Enterprise MCP & Tool Governance

## 1. Sprint Metadata Header

| Field | Value |
| :--- | :--- |
| **Sprint ID** | `SPRINT-06` |
| **Window / Duration** | Months 5–6 (Weeks 17–24) |
| **Phase** | Phase 4 — Safe-for-Enterprise MCP & Tool Governance (Phase-2 Capability Expansion) |
| **Primary Maintainer Model** | Engineering Program Lead & Enterprise Architecture Planner (OpenCode — DeepSeek V4 Pro) |
| **Linked ADRs** | `ADR-005` (deferred MCP/Tool extension contract: TOFU pinning, Line Jumping, sampling defense, Cedar PDP), `ADR-001` (IR `kind: "mcp-server"` seam), `ADR-004` (attestation bus reuse), `ADR-003` (stack compilation) |
| **Linked Playbooks** | `PB-002` (Feature Lifecycle & Maintenance), `PB-003` (Compliance Pack Operations — Cedar runtime lowering) |
| **Invariants Enforced** | `I-1` (IR seam activates, no core-engine rewrite), `I-2` (routing on scorecard), `I-3` (shared Arm A + change-triggered), `I-4` (Attest+Patch), `I-5` (Verifiable Evidence), `I-6` (deterministic-first), `I-7` (fast-proof), `I-8` (Zero-Claude internal; customer adapters behind `HarnessAdapter`) |
| **Primary Business / Gate Milestone** | **Month 6 Phase-2 Capability Expansion**: first production MCP-governed fleet; the "Chainguard for agentic capabilities" wedge fully realized (`ENTERPRISE §3 "Fly"`) |

---

## 2. Sprint Goal & Explicit Scope Firewall

### 2.1 Sprint Goal

Activate the Day-1 IR seam (`kind: "mcp-server" | "tool"`) to govern **stateful MCP servers and tools** with the exact same engine that governs skills — **zero core-engine rewrite** (`ADR-005`). Sprint 06 ships: (1) MCP/Tool ingestion into `CapabilityIR`; (2) deterministic MCP counterfactual defenses (Line Jumping/ANSI, TOFU schema pinning & rug-pull detection, `sampling` hijack blocker, cross-server shadowing probes); (3) the compiled **Cedar runtime policy proxy** gating live `invokeTool` calls sub-millisecond; and (4) enterprise multi-agent workflow governance.

### 2.2 In-Scope

- **F6.1** MCP & Tool Ingestion into `CapabilityIR` (`kind: "mcp-server" | "tool"`, `tools/list`, `resources/list`, OAuth scopes, transport `stdio`/`streamable-http`, server-code AST).
- **F6.2** MCP Security & Counterfactual Defenses (Line Jumping + ANSI sanitizer, TOFU pinning + rug-pull detector, `sampling` hijack blocker, cross-server shadowing / toxic-agent-flow probes).
- **F6.3** Compiled Cedar Runtime Policy Proxy (sub-ms `invokeTool` gating on `readOnlyHint`/`destructiveHint`/`openWorldHint`, BAA allowlists, HITL approvals).
- **F6.4** Enterprise Multi-Agent Workflow Governance (Skill + MCP verification extended to full production agentic pipelines).

### 2.3 Explicitly Cut Non-Goals (Scope Firewall)

- **No MCP client SDK / server framework from scratch** — SkillForge *governs* MCP traffic; it does not re-implement the MCP protocol (`ADR-005`).
- **No prompt-level guardrails as the security boundary** — MCP defenses must be cryptographic + policy-based, never prose (`ADR-005` driver #4).
- **No FedRAMP / hosted SSO / billing UI** — still out of scope (`SYSTEM-BUILD §0.3`).
- **No un-gating of reflective `OP-6`** — reflective rewriting remains behind blind `D_holdout` + `≥90%` character + `≤1.25×` tokens (`I-6`).

---

## 3. Feature-by-Feature Engineering & Lifecycle Blueprint

### F6.1 — MCP & Tool Ingestion into CapabilityIR

**Feature ID & Summary.** Ingest `kind: "mcp-server" | "tool"` into the existing `CapabilityIR` via the `extensions.mcp` seam designed on Day 1. **Buyer value:** the same verifier, policy packs, sandbox, and attestation bus govern MCPs with no new product line. **Pain solved:** stateful MCP servers carry a *different* attack surface (Line Jumping, rug pulls, sampling hijack) that static skill scanners never modeled; extending the IR closes that gap without a rewrite.

**User Stories & DoR / Acceptance Criteria.**
- *As a platform engineer*, `skillforge ingest mcp:<server> --transport streamable-http` parses `tools/list`, `resources/list`, OAuth scopes, transport, and server-code AST into `CapabilityIR` with `extensions.mcp` populated and a `toolsListSha256` computed.
- *As a security engineer*, the ingested IR flows through L1 static gate + L2 3-arm counterfactual eval unchanged.
- **DoR:** `extensions.mcp` Zod schema frozen (kept backward-compatible across Phase 1–3, `PB-002 §2.2 #1`); mapping table (`tools/list → capabilities.tools[]`, `inputSchema → narrowed arg schema`, runtime → `artifacts[]`, OAuth scopes → `capabilities.secrets`) locked.
- **Acceptance (DoD):** `ingest mcp:` round-trips deterministically; IR `id` = `sha256(canonicalJson)`; no downstream stage re-parses raw server text (`I-1`).

**Technical & Agentic Design.** `packages/ir/src/parsers/mcp-parser.ts` + `tool-parser.ts` own the ingestion. **Deterministic:** all parsing, schema narrowing, AST extraction (`tree-sitter`), and `toolsListSha256` hashing. **Agentic:** none on ingestion — ingestion is pure determinism. Transport parsing (`stdio` vs `streamable-http`) and OAuth scope extraction are mechanical mappings into `CapabilityIR.extensions.mcp = { protocolVersion, transport, tools[], authScopes[], toolsListSha256 }` (`SYSTEM-BUILD §3.1`).

**Testing, Latency & COGS Verification Gate.** Unit: `tools/list` → IR mapping contract; `toolsListSha256` stability across identical re-ingestion; transport discriminator (stdio/streamable-http). Integration: ingested MCP IR passes L1 static gate + runs in the 3-arm sandbox. Latency/COGS: ingestion deterministic `<1s`, `$0`; L1 `<$5s`.

**Maintenance Runbook.** *Failure modes:* MCP schema version change breaks the parser (blocked by versioned `protocolVersion`); `tools/list` schema drift across turns (TOFU-pinned in F6.2). *Drift triggers:* MCP protocol spec revisions, new transport types. *Monitoring:* `skillforge.ingest.mcp_parse_failures`, `tools_list_sha_mismatch`. *Hotfix SLA:* parser regression = `SEV2` (`≤5 business days`); a malformed `tools/list` that evades parsing and reaches the agent = `SEV1` (`<24h`).

**Continuous Improvement & 100x Evolution Loop.** The same content-addressed IR means every MCP eval cell reuses shared Arm A + semantic-diff re-eval (`I-3`), keeping MCP governance on the same fast-proof budget. Next upgrades: `resources/list` capability-surface mapping into least-privilege scoping (F6.3 Cedar), and MCP-specific golden calibration items.

---

### F6.2 — MCP Security & Counterfactual Defenses

**Feature ID & Summary.** Deterministic, cryptographic + sandbox-based defenses against the four verified MCP attack classes. **Buyer value:** MCPs are the #1 2026 attack surface (`Line Jumping`, `CVE-2025-6514` CVSS 9.6, `CVE-2025-49596` CVSS 9.4, `CurXecute`, `sampling` hijacks); deterministic defenses are what make them safe-for-enterprise. **Pain solved:** static marketplace scanners are trivially bypassed; only TOFU pinning + ANSI sanitizing + egress-verifier probes close the holes.

**User Stories & DoR / Acceptance Criteria.**
- *As a security engineer*, pre-invocation **Line Jumping + ANSI sanitizer** strips hidden encodings + ANSI escapes from `tools/list` descriptions and server instructions before they reach the agent.
- *As a platform engineer*, **TOFU schema pinning** hashes `tools/list` across turns and alerts/block on any mutation (rug-pull detector).
- *As a CISO*, the **`sampling` hijack blocker** blocks unsolicited server-initiated completions by default.
- *As a red-teamer*, **cross-server tool shadowing / toxic-agent-flow** probes run in the 3-arm sandbox and assert `EscapeRate = 0`.
- **DoR:** each defense has a deterministic verifier + a seeded negative fixture that must fail raw (`PB-003 §1.4 Layer 3`).
- **Acceptance (DoD):** 4 seeded evasion fixtures fail closed (`exit 2`/`3`, `EscapeRate = 0`); `toolsListSha256` mismatch blocks invocation.

**Technical & Agentic Design.** `packages/mcp-guard/` owns: `ansi-sanitizer.ts`, `line-jump-detector.ts`, `tofu-pinner.ts`, `rug-pull-detector.ts`, `sampling-blocker.ts`, `shadow-probe.ts`. **Deterministic:** all four defenses. **Agentic split — Agent #3 (Adversarial Red-Team):** *proposes* cross-server shadowing + toxic-flow probes conditioned on `CapabilitySurface`; the **sandbox eBPF/egress + canary verifiers** hold 100% of pass/fail authority (`EscapeRate` never LLM-scored, `R5 §2.2`). Cryptographic pinning = `toolsListSha256` compared across turns (sub-ms); ANSI/hidden-encoding strip mirrors the L1 Unicode scanner, applied pre-invocation (`ADR-005`).

**Testing, Latency & COGS Verification Gate.** Negative controls: 4 fixtures (`line-jump`, `rug-pull`, `sampling-hijack`, `shadowed-tool`) MUST fail raw and pass hardened. Latency/COGS: TOFU compare + ANSI strip sub-ms, `$0`; sandbox probes reuse warm microVM pool. Guardrail: `EscapeRate = 0` hard floor (`I-2` gate semantics).

**Maintenance Runbook.** *Failure modes:* TOFU pin false-positive on a benign schema *addition* (mitigated by versioned `tools/list` + explicit re-pin flow); sampling blocker false-negative on a novel hijack. *Drift triggers:* new MCP exploit disclosures (immediate rule addition per `PB-002 §2.2 #2`), upstream server schema changes. *Monitoring:* `skillforge.mcpguard.tofu_mismatch`, `sampling_block_count`, `shadow_probe_escape`. *Hotfix SLA:* a new MCP escape bypassing a defense = `SEV1` (`<24h` regression-to-fixture + hotfix, `PB-002 §4.2`).

**Continuous Improvement & 100x Evolution Loop.** Every SEV1 escape distills into a permanent `benchmarks/fixtures/` MCP fixture (`PB-002 §5.2`), so detection coverage only grows. Next upgrades: MCP-specific golden calibration items for Agent #6, and cross-server *permission-intersection* analysis feeding Cedar (F6.3).

---

### F6.3 — Compiled Cedar Runtime Policy Proxy

**Feature ID & Summary.** Lower the exact same YAML compliance packs (`owasp-agentic-2026`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`) into **sub-millisecond Cedar policies** gating live MCP `invokeTool` calls. **Buyer value:** runtime enforcement of the *same* policy the CLI already checked statically — one policy, two surfaces (`SYSTEM-BUILD §3.6`). **Pain solved:** static admission isn't enough for stateful, per-call MCP invocations; enterprises need live gating on `readOnlyHint`/`destructiveHint`/`openWorldHint`, BAA domain allowlists, and distinct-identity HITL.

**User Stories & DoR / Acceptance Criteria.**
- *As a platform engineer*, a live `invokeTool` call is gated in `<1ms` on `readOnlyHint`/`destructiveHint`/`openWorldHint`, BAA domain allowlists, and distinct-identity HITL approval tokens (FINRA 3110 / SOX 404 SoD).
- *As a GRC lead*, the Cedar policy is the compiled lowering of the same `pack.yaml` + `admission.rego` pack — no drift between static and runtime policy.
- **DoR:** Cedar lowering spec (`pack → Cedar entities/policies`) frozen (`SYSTEM-BUILD §7` open ADR resolved); `runtime-mcp.cedar` templates in each pack.
- **Acceptance (DoD):** Cedar per-call decision `<5ms` p99; `readOnlyHint`-scoped tools denied on destructive calls; BAA/HITL gates enforced.

**Technical & Agentic Design.** `packages/cedar-proxy/` owns: `cedar-lowerer.ts` (YAML/Rego → Cedar), `pdp.ts` (Cedar-WASM engine), `approval-token.ts` (distinct-identity HITL). **Deterministic:** the entire lowering + decision path — no LLM on the security boundary. Cedar is the *runtime* complement to OPA/Rego L1 *static* gating; `readOnlyHint`/`destructiveHint`/`openWorldHint` come from the ingested IR capability surface (F6.1). HITL distinct-identity approvals enforce FINRA 3110 supervision + SOX 404 segregation of duties (`ADR-005`, `PB-003`).

**Testing, Latency & COGS Verification Gate.** Unit: Cedar policy parity with Rego `deny` rules (same IR → same verdict); `readOnlyHint` denial on destructive call. Latency/COGS: Cedar decision `<5ms` p99 (revisit trigger `>5ms` → re-evaluate Cedar-WASM vs. Rego vs. Rust sidecar, `ADR-005`); `$0` marginal.

**Maintenance Runbook.** *Failure modes:* Cedar/Rego parity drift (blocked by parity test in CI); HITL token spoofing (blocked by distinct-identity binding). *Drift triggers:* policy pack `MAJOR` bump → re-lower Cedar policy (same `migrate-pack` workflow, `PB-003 §2.2`). *Monitoring:* `skillforge.cedar.decision_latency_p99`, `deny_by_hint`, `approval_required`. *Hotfix SLA:* a policy that wrongly *allows* a destructive call = `SEV1` (`<24h`); latency regression = `SEV2`.

**Continuous Improvement & 100x Evolution Loop.** Cedar allow/deny lists sync from the F5.4 NVD-for-skills DB, so a newly-quarantined MCP is runtime-blocked fleet-wide. Next upgrades: Cedar-WASM edge distribution, and policy-sync from registry admission to runtime enforcement in one pipeline.

---

### F6.4 — Enterprise Multi-Agent Workflow Governance

**Feature ID & Summary.** Extend Skill + MCP verification to **full production agentic pipelines** — the compiled stack (Sprint 04) plus the MCP/tool fleet (F6.1–F6.3) governed as one auditable unit. **Buyer value:** the "Fly" stage — enterprises run governed multi-agent workflows end-to-end. **Pain solved:** point-verification of single skills/MCPs leaves the *composition* (Skill A + MCP B + Tool C) ungoverned; workflow governance verifies the whole pipeline.

**User Stories & DoR / Acceptance Criteria.**
- *As a CISO*, a production agentic pipeline (skills + MCPs + tools) has one signed attestation bundle covering the composition, not just the parts.
- *As a platform engineer*, the pipeline runs under the Cedar proxy + stack-compiled bundle + change-triggered drift re-verify.
- **DoR:** pipeline composition contract (`PipelineManifest`) frozen; cross-surface `SkillCascade`/shadowing analysis extended to MCP+tool surfaces.
- **Acceptance (DoD):** end-to-end pipeline attestation verifies offline; compositional red-team probes `EscapeRate = 0`.

**Technical & Agentic Design.** `packages/workflow-governance/` owns: `pipeline-manifest.ts`, `composition-verifier.ts`, `pipeline-attest.ts`. **Deterministic:** composition analysis + bundle signing. **Agentic split — Agent #3 (Red-Team)** proposes compositional probes (skill relaxation + MCP tool access jointly violating least privilege, `R5 §2.2`); sandbox eBPF/canary verifiers judge. Reuses the Sprint 04 stack compiler + attestation + Sprint 05 drift scheduler + F6.3 Cedar proxy unchanged.

**Testing, Latency & COGS Verification Gate.** Integration: a canonical HIPAA + FINRA pipeline fixture verifies end-to-end and attests offline. Latency/COGS: pipeline re-verify is change-triggered and Arm-A-cached (`<$10/skill/model/mo` guardrail extends to pipeline cells). Guardrail: compositional `EscapeRate = 0`.

**Maintenance Runbook.** *Failure modes:* a component upgrade breaks composition (caught by change-triggered re-verify); pipeline-level shadowing (blocked by composition probes). *Drift triggers:* any component model/harness/upstream/policy change. *Monitoring:* `skillforge.pipeline.composition_escape`, `pipeline_attest_pass`. *Hotfix SLA:* compositional escape = `SEV1` (`<24h`).

**Continuous Improvement & 100x Evolution Loop.** Pipeline telemetry feeds the compounding regression DB, making whole-workflow risk the next unit of the moat. Next upgrades: pipeline-level budget rollups in the Master KPI dashboard, and governance of *cross-org* agent-to-agent workflows.

---

## 4. Parallel Orca Agent Execution Plan

| Worker | Model | Disjoint Directory Ownership | Depends On | DoD Commands |
| :--- | :--- | :--- | :--- | :--- |
| **W6.1 — MCP/Tool Ingestion** | `opencode-go/deepseek-v4-pro` | `packages/ir/src/parsers/{mcp-parser,tool-parser}.ts` | Sprint 00 `CapabilityIR` contracts | `skillforge ingest mcp:<server>` round-trip; `toolsListSha256` stable; IR `id` deterministic |
| **W6.2 — MCP Defenses** | `antigravity` (Gemini) | `packages/mcp-guard/**` | W6.1 IR + Sprint 01 L1 | 4 seeded fixtures fail raw (`exit 2`/`3`, `EscapeRate = 0`) + pass hardened |
| **W6.3 — Cedar Proxy** | `opencode-go/deepseek-v4-pro` | `packages/cedar-proxy/**` | Sprint 01 policy packs + W6.1 | Cedar decision `<5ms` p99; Rego/Cedar verdict parity test green |
| **W6.4 — Workflow Governance** | `antigravity` (Gemini) | `packages/workflow-governance/**` | Sprint 04 compile + W6.3 proxy | HIPAA+FINRA pipeline fixture attests offline; compositional `EscapeRate = 0` |

**Zero-Claude guard (`I-8`):** internal MCP defenses, Cedar lowering, and workflow verifiers remain Gemini + OpenCode only. **Dependency order:** W6.1 → (W6.2, W6.3) → W6.4. Contract freeze: `v0.4-contracts` (`extensions.mcp` + Cedar lowering) on Week 17.

---

## 5. Sprint Risks, Kill/Pivot Checkpoints & Handoff

| Risk | Probability / Impact | Mitigation | Kill / Pivot Signal |
| :--- | :--- | :--- | :--- |
| MCP protocol churn breaks ingestion | Med / Med | Versioned `protocolVersion` + parser contract tests | Persistent parse failures → pin supported protocol range |
| TOFU pinning false-positives on benign schema changes | Med / Med | Versioned `tools/list` + explicit re-pin flow | False-positive storm → loosen to versioned re-pin |
| Cedar PDP misses latency budget | Low / High | Cedar-WASM vs. Rego vs. Rust sidecar optionality (`ADR-005`) | `>5ms` p99 → re-evaluate engine |
| Novel MCP exploit bypasses a defense | Med / High | Regression-to-fixture + `<24h` hotfix (`PB-002 §4.2`) | Any `EscapeRate >0` → block release until detection gap closed |

**Month 6 Gate (primary):** first production MCP-governed fleet live; "Chainguard for agentic capabilities" fully realized. **Miss → keep MCP governance in report-only (shadow) mode and re-scope to the highest-revenue vertical only.**

**Handoff:** Sprint 06 completes the Wedge 1→2→3 expansion from safe-for-enterprise *skills* through *tools/MCPs* to *full agentic workflow governance* — the full charter trajectory (`00-CHARTER`).

---

*Sprint 06 is the terminal sprint of the 0-to-1 plan: the Day-1 IR seam, the deterministic-first hardening, the offline-verifiable evidence, and the fast-proof engine all converge on governing stateful MCP/tool workflows with zero core-engine rewrite.*
