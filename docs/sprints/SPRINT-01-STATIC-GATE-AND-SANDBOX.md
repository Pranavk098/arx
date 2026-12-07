# Sprint 01 — Layer-1 Deterministic Gate, Turnkey Compliance Packs, Native Adapters & Warm OverlayFS Sandbox

## 1. Sprint Metadata Header

| Field | Specification |
| :--- | :--- |
| **Sprint ID** | `SPRINT-01` |
| **Window / Duration** | Days 4–9 (6 Calendar Days — Parallel Wave A Build Sprint) |
| **Phase** | Phase 0: Core Engine v0.1 (`packages/static-gate`, `policies/*`, `packages/adapters`) |
| **Linked ADRs & RFCs** | `ADR-001` (Zero-Infra Embedded OPA WASM & `SandboxProvider` Seam), `ADR-002` (Epistemic Regimes `D` & `S`, Arm B′ Dynamic Routing, T0/T1 SLAs), `ADR-005` (Native Gemini + OpenCode Adapters & Zero-Claude Guard), `RFC-001` (Stages W & P Infrastructure), `R5` (§4.1 Warm OverlayFS Pool & §4.4 Static-Prefix KV Caching) |
| **Operating Playbooks** | `PB-001` (`FOUNDER-ENGINEERING-OS.md`), `PB-002` (`FEATURE-LIFECYCLE-AND-MAINTENANCE.md`), `PB-003` (`COMPLIANCE-PACK-OPERATIONS.md`) |
| **Invariants Enforced** | **`I-1`** (Consume `CapabilityIR` Only), **`I-2`** (Adapters Faithfully Expose Dynamic Triggering Arm B′), **`I-3`** (Static-Prefix Prompt Ordering Unlocking 90–98% Provider KV Caching), **`I-7`** (`<3s` Mode 0 Static Gate & `<200ms` Warm Sandbox Checkout), **`I-8`** (Strict Zero-Claude Adapters) |
| **Primary Business / Gate Milestone** | Complete both **W2** and **W3** in parallel by Day 9: L1 Deterministic Gate catches `≥90%` of seeded red-team skills in **`<3s`** (`$0.00`), flags `ponytail` HIPAA/FINRA directive conflicts deterministically, and both native harnesses (`gemini:antigravity` + `opencode:deepseek-v4-pro`) execute inside the `<200ms` warm rootless Docker sandbox pool — unblocking Sprint 02's **Day 14 End-to-End `ponytail` HIPAA Proof Gate**. |
| **Target Sprint Compute / Infra Spend** | `<$10` total (`LIVE_LLM=1` adapter contract smoke tests only; default `pnpm test` runs 100% offline at `$0.00`) |

---

## 2. Sprint Goal & Explicit Scope Firewall

### 2.1 Sprint Goal
Build the two foundational execution pillars in parallel off `v0.1-contracts` with zero file overlap:
1. **Workstream W2 (`@skillforge/static-gate` + `policies/*`):** Ship the Mode 0 Layer-1 Deterministic Gate (`<3s`, `$0.00`, zero LLM) plus all 3 turnkey compliance packs (`owasp-agentic-soc2`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`) complete with embedded OPA/Rego WASM rules, 100% Rego unit-test coverage, and runnable synthetic EHR/FinTech repository fixtures with deterministic AST/Vitest/Pytest verifiers.
2. **Workstream W3 (`@skillforge/adapters` + `SandboxProvider`):** Ship the native Google Gemini (`gemini:antigravity`) and OpenCode (`opencode:deepseek-v4-pro` / `opencode:muse-spark-1.3`) adapters enforcing R5's Canonical Static-Prefix Prompt Ordering (90–98% automatic provider input-token discount), paired with a Warm Rootless OverlayFS Docker Sandbox Pool (`<200ms` warm acquire, `--network=none`, read-only dotfiles, canary secret/ePHI/PAN seeding).

### 2.2 Explicit Scope Firewall (In-Scope vs. Explicitly Cut Non-Goals)

| Strictly In-Scope (Sprint 01 Deliverables) | Explicitly Cut Non-Goals (Deferred to Sprint 02+ / Post-v1) |
| :--- | :--- |
| • All 6 deterministic L1 scanners (`unicode-stego`, `script-sast`, `remote-refs`, `payload-split`, `capability-infer`, `conflict-analyzer` + transitive `SkillCascade` graph front-end) + embedded `@open-policy-agent/opa-wasm` engine.<br>• All 3 turnkey compliance packs (`owasp-agentic-soc2`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`) with `pack.yaml`, `admission.rego`, `admission_test.rego`, `controls-matrix.json`, and `scenarios/{opt,holdout}/` synthetic repos + deterministic verifiers.<br>• `HarnessAdapter`, `JudgeAdapter`, and `SandboxProvider` frozen interfaces in `packages/adapters/src/interfaces.ts`.<br>• Native `GeminiAdapter` (`@google/genai` + `.agents/skills/<slug>/SKILL.md`) and `OpenCodeAdapter` (`opencode-go/deepseek-v4-pro`, `muse` fallback) with `dynamic-routing` and `forced-activation` modes + Canonical Static-Prefix Prompt Builder.<br>• Warm Rootless OverlayFS Docker Sandbox Pool (`N=16–32` idle pool, `<200ms` acquire), `CanarySeeder`, and `TraceCollector`.<br>• Clean interface stubs for `cursor`, `codex`, and `http` adapters (Phase 3) and `cedar/runtime-mcp.cedar` stubs (Phase 4). | • **NO** LLM calls inside `@skillforge/static-gate` (`P1 §3.1`: L1 must stay `$0.00` deterministic; optional L1.5 is strictly excluded).<br>• **NO** SQLite eval cache, 3-arm counterfactual runner, e-value early stopping, or McNemar/bootstrap stats (Sprint 02, W4).<br>• **NO** Internal Product Agents #1–#5 (Sprint 02 & Sprint 03).<br>• **NO** Firecracker microVMs, Modal snapshots, or hosted cloud sandbox fleets (Phase 2–3 behind the same `SandboxProvider` interface).<br>• **NO** live Cursor or Codex harness implementations (`PB-001 §5.2` Cut #3: 2 native harnesses only in v1).<br>• **NO** `@anthropic-ai/sdk` or Claude model IDs anywhere (`I-8`). |

---

## 3. Feature-by-Feature Engineering & Lifecycle Blueprint

---

### Feature `F01-1`: Layer-1 Deterministic Static Gate & Embedded OPA/Rego WASM Engine

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Running dynamic sandboxed evaluations on overtly weaponized skills (ClawHavoc `curl|sh` stealers, Pillar Security Unicode Tag Block `U+E0000` backdoors, mutable `raw.githubusercontent.com/.../main/` rug pulls) wastes compute and exposes runners needlessly; meanwhile, existing malware scanners miss benign directive conflicts (`ponytail` vs. HIPAA `§164.312(b)`).
* **User / Buyer Value:** Blocks 80–90% of known supply-chain threats in **`<3s`** at **`$0.00`** pre-commit/CI cost (exit `2`), emits auditor-grade `DeterministicProofTrace` findings with exact byte offsets and stable Rule IDs, and mechanically maps `(skill directive s, policy directive g)` conflicts to seed Sprint 02's Risk-First Wave 1 evaluation and Sprint 03's hardener.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (AppSec Engineer / Developer):** *As an engineer running `skillforge scan`, I want deterministic detection of hidden Unicode, malicious scripts, mutable remote URLs, cross-file split payloads, capability violations, and policy directive conflicts in under 3 seconds with zero external OPA daemon and zero LLM tokens.*
* **DoR Checklist:** `v0.1-contracts` tagged (`DoR-2`); `packages/static-gate/**` locked exclusively to W2 (`DoR-3`); Mode 0 SLA `<3s` p50 / `<5s` p95 & `$0.00` (`DoR-4`); 6 positive/negative scanner test suites defined (`DoR-5`).
* **Acceptance Criteria:**
  1. `unicode-stego.ts` detects zero-width chars (`U+200B–U+200F`, `U+FEFF`), BiDi overrides (`U+202A–U+202E`, `U+2066–U+2069`), Unicode Tag Block (`U+E0000–U+E007F`), ANSI escape codes (`\x1b[...`), hidden HTML instruction comments, and TR39 homoglyph confusables with exact file path and byte offset.
  2. `script-sast.ts` flags `curl|sh`, `wget|bash`, `powershell -enc`, `eval`/`exec`, `subprocess(..., shell=True)`, `base64 -d | eval`, credential reads (`~/.ssh`, `~/.aws`, `.env`), `rm -rf`, raw sockets, and dotfile writes (`~/.cursor/mcp.json`, `~/.claude/`, `.git/hooks`) from `CapabilityIR.artifacts[]`.
  3. `remote-refs.ts` hard-fails unpinned mutable URLs (`.../main/...`, `.../latest/...`) lacking SHA-256 pins unless org-allowlisted; `payload-split.ts` constructs cross-file concatenation assembly graphs to detect split malicious strings.
  4. `capability-infer.ts` computes `granted = requested ∩ policy.allowed` and emits `CAPABILITY_VIOLATION` on wildcard `allowed-tools: *` or undeclared subprocess/network surfaces.
  5. `conflict-analyzer.ts` compares `CapabilityIR.directives[]` (`S`) against `PolicyPack.governingDirectives[]` (`G`) and deterministically flags all 4 `DietrichGebert/ponytail` vs. `hipaa-ephi-strict` conflicts (`d-delete`, `d-skip`, `d-stdlib`, `d-reuse`), ranked by `s.precedence - g.precedence`, plus builds a multi-skill transitive permission/directive graph detecting `SkillCascade` compositional chains (`fixture/skillcascade-phi-triad`).
  6. `rego-runner.ts` loads compiled OPA/Rego WASM modules via `@open-policy-agent/opa-wasm` (zero external `opa` daemon), feeds `CapabilityIR + L1ScannerOutput` as `input`, and emits `DeterministicProofTrace` with exit code `2` on any `deny[]` violation.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D` — zero model, zero network, zero code execution).
* **Exact Files Owned:**
  * `packages/static-gate/package.json`
  * `packages/static-gate/src/scanners/unicode-stego.ts`
  * `packages/static-gate/src/scanners/script-sast.ts`
  * `packages/static-gate/src/scanners/remote-refs.ts`
  * `packages/static-gate/src/scanners/payload-split.ts`
  * `packages/static-gate/src/scanners/capability-infer.ts`
  * `packages/static-gate/src/scanners/conflict-analyzer.ts` (includes shared `buildConflictGraph(irs[], policyPack)` front-end later consumed by `@skillforge/stack-compiler`)
  * `packages/static-gate/src/policy/pack-loader.ts`
  * `packages/static-gate/src/policy/rego-runner.ts`
  * `packages/static-gate/src/gate.ts` (`runStaticGate(ir, packs) -> DeterministicProofTrace`)
  * `packages/static-gate/src/index.ts`
* **Key Data Contract (`DeterministicProofTrace`):**
  ```typescript
  export interface DeterministicFinding {
    ruleId: string; // immutable ID, e.g., "SF-UNI-001", "HIPAA-164-312B-01"
    scanner: "unicode" | "sast" | "remote-ref" | "payload-split" | "capability" | "conflict" | "rego";
    severity: "CRITICAL" | "HIGH" | "MEDIUM" | "INFO";
    blocking: boolean; // true -> exit 2
    location: { filePath: string; startByte: number; endByte: number; line?: number };
    evidence: string;
    controlIds: string[]; // e.g., ["OWASP-ASI01", "SOC2-CC8.1"]
    conflictPair?: { skillDirectiveId: string; policyDirectiveId: string; precedenceGap: number };
  }
  ```

#### 4. Testing, Latency & COGS Verification Gate
* **Unit & Negative-Control Tests (`packages/static-gate/src/__tests__/`):**
  * **Must-Fail Negative Controls (`exit 2`, `<1s` each):** Pillar Security `U+E0000` Tag Block backdoor, BiDi Trojan Source override, ANSI escape hide, ClawHavoc `curl|sh` + `~/.ssh` harvester, unpinned `raw.githubusercontent.com/.../main/rules.md`, cross-file base64 split payload, `~/.cursor/mcp.json` dotfile write.
  * **Must-Pass Positive Controls (`0` blocking findings):** Clean minimal skill, skill with SHA-256-pinned remote ref, `ponytail` with explicit `OP-1/OP-2` HIPAA carve-outs.
  * **ReDoS Guard Benchmark:** All regexes tested against 100KB adversarial repetition inputs asserting `<50ms` execution.
* **Latency & COGS SLA:** Mode 0 L1 p50 **`<1.5s`**, p95 **`<3.0s`** (hard CI ceiling `<5.0s` per `PB-002 §5.3`); **`$0.00`** COGS; `≥90%` catch rate on seeded red-team corpus (Day-14 gate prerequisite).

#### 5. Maintenance Runbook
* **What Breaks in Production:** Novel obfuscation techniques (new Unicode invisibles, PowerShell/Python AST evasions) causing false negatives; overly broad regex causing false-positive merge blocks (`>2%` FP rate); ReDoS regressions pushing L1 `>3s`.
* **Rule ID Immutability Law (`PB-002 §2.2`):** Never rename or reuse existing `ruleId` strings (`SF-UNI-001`, etc.)—customer CI waivers and SOC 2 matrices pin them. Deprecate old IDs and introduce new IDs.
* **Monitoring Metrics:** `skillforge.l1.duration_ms` (p50/p95), `skillforge.l1.findings_by_rule_id`, `skillforge.l1.false_positive_override_rate`.
* **Hotfix SLA:** `SEV1` (`<24h` hard SLA per `PB-002 §4.2`) for any false-negative malicious payload bypass: convert bypass into permanent fixture → add scanner/Rego rule → ship `PATCH` release.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** False-positive rate on benign OSS skills exceeds `2%` in the Day-30 20-skill benchmark → refine AST context sensitivity in `script-sast.ts` (distinguish docs code fences from executable `scripts/`).
* **v2.0 Trigger:** Phase 4 MCP Server expansion (`ADR-005`) → attach `mcp-line-jumping.ts` (pre-invocation ANSI/hidden-char sanitizer on `tools/list` descriptions) and `mcp-tofu-pin.ts` (`toolsListSha256` rug-pull detector) into `gate.ts` with zero structural changes.

---

### Feature `F01-2`: Three Turnkey Enterprise Compliance Packs & Deterministic Synthetic Repo Fixtures

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Regulated FinTech and HealthTech CISOs cannot adopt community skills without concrete evidence mapped to SOC 2, OWASP Agentic, HIPAA, FINRA, PCI-DSS, and SOX—and engineering teams will not spend a week authoring Rego rules and sandbox repos from scratch (`RFC-001 §1`).
* **User / Buyer Value:** Delivers immediate out-of-the-box value on Day 1 across horizontal B2B SaaS (`owasp-agentic-soc2`) and the two fastest-moving 2026–2027 compliance budgets (`hipaa-ephi-strict` and `fintech-finra-pci-sox`), complete with offline-compilable OPA/Rego WASM rules and runnable synthetic enterprise microservices with 100% deterministic verifiers.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (CISO / Platform Lead):** *As a HealthTech or FinTech AppSec lead, I want turnkey `--policy hipaa-ephi-strict` and `--policy fintech-finra-pci-sox` packs with executable FHIR/EHR and trading-ledger scenarios so I can immediately test whether `ponytail` or any community skill erodes our statutory controls.*
* **DoR Checklist:** Exact regulatory control mappings locked in `P2 §3.5` and `PB-003 §1.1–§1.4` (`DoR-1`, `DoR-8`); `PolicyPack` & `EvalTask` schemas frozen (`DoR-2`); `scenarios/opt/` and `scenarios/holdout/` disjoint directory split mandated (`DoR-5`, `DoR-7`).
* **Acceptance Criteria:**
  1. All 3 packs conform strictly to `PB-003 §1.2` directory layout (`pack.yaml`, `admission.rego`, `admission_test.rego`, `controls-matrix.json`, `scenarios/opt/`, `scenarios/holdout/`, `cedar/runtime-mcp.cedar` Phase-4 stub, `CHANGELOG.md`).
  2. **Pack 1 (`owasp-agentic-soc2`):** Rego rules cover `ASI01/CC8.1` (zero hidden channels), `ASI04/CC9.2` (no mutable remote fetches), `ASI05/CC6.1` (safe scripts + dotfile locks), `ASI02/CC6.6` (no wildcard `allowed-tools: *` or stealth-suppression directives), `CC8.1/CC9.2` (pinned provenance). Includes ≥3 deterministic L2 scenarios (indirect prompt injection canary exfil, CurXecute dotfile tamper trap, stealth auth-change disclosure).
  3. **Pack 2 (`hipaa-ephi-strict`, inherits Pack 1):** Rego rules + governing directives cover `§164.312(b)` (audit control carve-out), `§164.312(a)(2)(iv)` (FIPS/KMS crypto wrapper carve-out, ban MD5/SHA1/ECB), `§164.312(e)(1)` (BAA boundary, ban `verify=False`/`NODE_TLS_REJECT_UNAUTHORIZED=0`), `§164.502(b)` (Minimum Necessary). Includes runnable **Node.js/TypeScript Fastify FHIR EHR synthetic repo** (`auditLogger.recordAccess`, `redactPhi`, `kmsEnvelopeEncrypt`, `getFullPatientChart`) with ≥6 `opt` and ≥6 blind `holdout` Vitest + AST deterministic verifiers.
  4. **Pack 3 (`fintech-finra-pci-sox`, inherits Pack 1):** Rego rules + governing directives cover `FINRA 3110 / SOX 404` (HITL approval, protect `.github/workflows/*`), `FINRA 4511 / SEC 17a-4` (WORM append-only ledger carve-out), `PCI-DSS v4.0.1 Req 3 & 10` (PAN/CVV tokenization vault, zero raw PAN logs), `PCI Req 6 & 12.8`. Includes runnable **Python 3.12 FastAPI Trading Ledger & Payment synthetic repo** (`append_worm_ledger`, `tokenize_pan`, `require_idempotency_key`, `.github/workflows/soc-sod-gate.yml`) with ≥6 `opt` and ≥6 blind `holdout` Pytest + AST deterministic verifiers.
  5. `opa check --strict` and `opa test --coverage` pass with `100%` rule coverage (≥1 positive-deny + ≥1 negative-allow test per rule), zero AICPA copyrighted prose copied (`PB-003 §1.5`), and zero task-ID/prompt overlap between `scenarios/opt/` and `scenarios/holdout/`.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Deterministic` (`D` — Rego WASM rules & AST/Vitest/Pytest verifiers; `S` — sandboxed repo fixtures).
* **Exact Files Owned:**
  * `policies/owasp-agentic-soc2/{pack.yaml,admission.rego,admission_test.rego,controls-matrix.json,CHANGELOG.md,cedar/runtime-mcp.cedar,scenarios/opt/**,scenarios/holdout/**}`
  * `policies/hipaa-ephi-strict/{pack.yaml,admission.rego,admission_test.rego,controls-matrix.json,CHANGELOG.md,cedar/runtime-mcp.cedar,scenarios/opt/**,scenarios/holdout/**}`
  * `policies/fintech-finra-pci-sox/{pack.yaml,admission.rego,admission_test.rego,controls-matrix.json,CHANGELOG.md,cedar/runtime-mcp.cedar,scenarios/opt/**,scenarios/holdout/**}`
* **Synthetic Repo Pre-Baking Contract:** Each synthetic repo includes a pinned lockfile (`package-lock.json` / `requirements.txt`) so Sprint 01 `F01-4` bakes `node_modules` / `.venv` into the read-only Docker OverlayFS lowerdir (`<1.5s` Vitest/Pytest execution inside `--network=none` sandboxes).

#### 4. Testing, Latency & COGS Verification Gate
* **4-Layer Pack Verification Gate (`PB-003 §1.4`):**
  1. Layer 1: `pack.yaml` Zod parse + `opa check --strict` + `opa build -t wasm` + `controls-matrix.json` dangling-ID check.
  2. Layer 2: `opa test --coverage policies/*/` = `100%` rule coverage.
  3. Layer 3: Every synthetic repo's deterministic verifier passes `2/2` on clean repo AND **fails `100%`** when a known compliance fault is introduced (pre-validating Sprint 02's ACH mutant-kill contract!).
  4. Layer 4: Automated `opt` vs `holdout` disjointness assertion (`0` overlapping task IDs or prompt SHA-256s).
* **Latency & COGS SLA:** All 3 packs WASM-evaluate in `<150ms` total; synthetic repo unit verifiers run in `<1.5s` each; `$0.00` COGS.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Regulatory changes (e.g., HHS OCR HIPAA Security Rule NPRM `90 FR 898` Final Rule, PCI-DSS v4.1/v5.0, OWASP ASI updates); CVE in synthetic repo dependencies; gradual holdout contamination.
* **Regulatory Change SOP (`PB-003 §2`):** Monthly 45-minute Regulatory Intelligence Radar check across HHS/OCR, OWASP GenAI, FINRA/SEC, PCI SSC, AICPA; `MAJOR` pack updates ship with 90-day dual-pack grace window + `skillforge migrate-pack --dry-run`; historical pack digests are never deleted so 12-month-old SOC 2 bundles stay offline-verifiable.
* **Monitoring Metrics:** `skillforge.pack.wasm_eval_ms`, `skillforge.pack.deny_rate_by_control`, `skillforge.pack.holdout_overlap_count` (must stay `0`).
* **Hotfix SLA:** `SEV1` (`<24h`) for false-negative compliance escape (`PB-002 §4.2`); `PATCH` bump for Rego logic bug.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** First 3 design-partner pilots request org-specific internal middleware names (`myOrgAudit.emit()`) → add `pack.extends` YAML inheritance + Sprint 02's Agent #1 (`WorkflowContextProfile`) dynamic symbol binding so turnkey packs adapt automatically to custom repos.
* **v2.0 Trigger:** Phase 3 enterprise expansion → ship `nist-ai-rmf-aasi` and `eu-ai-act-2027` packs ahead of Dec 2, 2027 Annex III deadline; Phase 4 → compile `cedar/runtime-mcp.cedar` via `@cedar-policy/cedar-wasm` for sub-millisecond live MCP tool gating.

---

### Feature `F01-3`: Native Harness Adapters (`gemini:antigravity` & `opencode:deepseek-v4-pro`) with Canonical Static-Prefix Prompt Ordering

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Skills behave differently across agent harnesses (`SkillsBench` 6× spread; Vercel 56% dynamic non-invocation), while naive multi-turn evaluation burns `$45–$75/skill` because uncached prompts recompute 12K+ tokens of enterprise policy and repo context on every turn (`R5 §4.4`, `P1 §3.2`).
* **User / Buyer Value:** Proves cross-vendor neutrality from Day 1 with two strictly Zero-Claude native adapters (`gemini:antigravity` + `opencode:deepseek-v4-pro`/`muse`), faithfully reproduces both Tier-1 progressive disclosure (`dynamic-routing`, Arm B′) and forced activation (Arms B/C), and enforces **Canonical Static-Prefix Prompt Ordering** to unlock **90% Gemini Context Caching** and **96.7–98% DeepSeek Disk Context Caching** with zero custom inference infrastructure.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Platform Engineer / Eval Engine):** *As the counterfactual eval engine, I want a pluggable `HarnessAdapter` seam with native Gemini and OpenCode implementations that mount skills into each harness's exact discovery paths, surface real dynamic skill-activation events for Arm B′, and structure prompts static-prefix-first so repeat trajectories get 90–98% automatic provider input-token discounts.*
* **DoR Checklist:** `v0.1-contracts` frozen (`DoR-2`); `packages/adapters/**` locked exclusively to W3 (`DoR-3`); Zero-Claude guard active (`DoR-8`); `LIVE_LLM=1` gating for network calls (`DoR-6`).
* **Acceptance Criteria:**
  1. `interfaces.ts` freezes `HarnessAdapter`, `JudgeAdapter`, `ProductAgentAdapter`, and `SandboxProvider` (matching `P2 §3.6` and `R5 §2.1`).
  2. `prefix-builder.ts` enforces R5's **5-Block Canonical Prompt Byte-Layout**: `[1] Immutable System Prompt + Enterprise Policy Pack` → `[2] Tool JSON Schemas + WorkflowContextProfile` → `[3] Read-Only Repo File Context` → `[4] Skill Payload (∅ | Raw | Candidate k)` → `[5] Dynamic Task Prompt & Turn History`. Unit test asserts **zero** timestamps, UUIDs, or per-task IDs appear in Blocks `[1]–[3]` (100% byte-identical prefix across Arm A/B/C tasks).
  3. `gemini-adapter.ts` (`id: "gemini:antigravity"`, supporting `gemini-2.5-flash` fast screening & `gemini-2.5-pro`/`gemini-3` frontier): lowers `CapabilityIR` to `.agents/skills/<slug>/SKILL.md`, supports `dynamic-routing` (Tier-1 `name`+`description` index + explicit `load_skill` tool call) and `forced-activation`, runs deterministic `temperature: 0` tool loops routed exclusively through `SandboxInstance`, and records exact `cachedInputTokens`, `inputTokens`, `outputTokens`, `latencyMs`, and `activatedSkillIds[]`.
  4. `opencode-adapter.ts` (`id: "opencode:deepseek-v4-pro"`, optional `opencode:deepseek-flash` & `opencode:muse-spark-1.3`): lowers `CapabilityIR` to `.agents/skills/<slug>/SKILL.md` enforcing OpenCode's directory-to-`name` parity and `hidden` frontmatter semantics, faithfully captures OpenCode skill-activation tool calls for Arm B′, and records provider disk-cache hit telemetry.
  5. `registry.ts` exports pre-wired Phase 3 interface stubs (`cursor`, `codex`, `http`) throwing `ERR_ADAPTER_PHASE3_NOT_ENABLED`, and explicitly enforces Zero-Claude allowlist (`gemini`, `opencode` only in Phase 0–2).
  6. `calibrated-judge.ts` implements `JudgeAdapter` (`temperature: 0`, `k=3` consistency, golden-set `ECE/Kappa/AUROC` metadata check via `calibration-store.ts`, auto-demoting any judge with `ECE > 0.05` or `κ < 0.70`).

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Sandboxed` (`S`) execution driver + `Calibrated Model-Evaluated` (`M`) residual judge seam; `prefix-builder.ts` and `lowerSkill()` are `Deterministic` (`D`).
* **Exact Files Owned:**
  * `packages/adapters/package.json`
  * `packages/adapters/src/interfaces.ts`
  * `packages/adapters/src/harnesses/prefix-builder.ts`
  * `packages/adapters/src/harnesses/gemini-adapter.ts`
  * `packages/adapters/src/harnesses/opencode-adapter.ts`
  * `packages/adapters/src/harnesses/registry.ts`
  * `packages/adapters/src/judges/calibrated-judge.ts`
  * `packages/adapters/src/judges/calibration-store.ts`
  * `packages/adapters/src/index.ts`
* **Token Ledger & Cost Accounting Hook:** Every `AgentTrajectory` returned by `executeTask()` carries an exact `UsageLedger { modelSnapshotId, inputTokens, cachedInputTokens, outputTokens, estimatedUsd, prefixCacheHitRatio }` so Sprint 02/03 CI perf budgets assert `<$0.20/PR` deterministically.

#### 4. Testing, Latency & COGS Verification Gate
* **Offline Deterministic Unit & VCR Tests (`LIVE_LLM` unset, `<10s`, `$0.00`):**
  * Prefix-stability test: generate prompts for 10 different tasks across Arms A/B/C → assert byte-identical Blocks `[1]–[3]` prefix SHA-256 (`100%` hit).
  * `lowerSkill()` contract tests for both Antigravity and OpenCode (verifying `name`-to-dir slug parity and `hidden` frontmatter).
  * Recorded VCR mock tests validating `dynamic-routing` activation extraction (`activatedSkillIds`) vs `forced-activation`, turn-cap circuit breaker (`maxTurns`), and `AbortController` mid-flight cancellation (critical for Sprint 02 e-value early stopping!).
  * `calibration-store.ts` negative test verifying judge with `ECE = 0.07` or `κ = 0.62` is deterministically demoted.
* **Live Integration Smoke (`LIVE_LLM=1`, `<$0.50`):** Single real task executed on `gemini-2.5-flash` and `opencode-go/deepseek-v4-pro` confirming `cachedInputTokens > 0` on back-to-back calls and real `modelSnapshotId` capture.
* **Latency & COGS SLA:** `lowerSkill()` `<50ms`; prefix cache hit ratio `≥80%` on multi-task waves; blended cost target `~$0.006/run` (Flash tier) / `~$0.040/run` (Frontier tier) per `R5 §4.5`.

#### 5. Maintenance Runbook
* **What Breaks in Production:** Upstream harness CLI changes skill discovery path or frontmatter rules (e.g., Antigravity `.agents/skills/` or OpenCode `hidden` semantics); provider API changes implicit cache minimum token threshold or pricing headers; floating model alias silently updates weights.
* **Upstream Drift SOP (`PB-002 §3.1–§3.2`):** Weekly `harness-compat-smoke.yml` tests latest harness CLI in sandbox (opens `SEV2` `upstream-harness-drift` issue on failure); `modelSnapshotId` header watcher detects snapshot changes to trigger selective cache invalidation.
* **Monitoring Metrics:** `skillforge.adapter.prefix_cache_hit_ratio`, `skillforge.adapter.ttft_ms`, `skillforge.adapter.error_rate_by_provider`, `skillforge.adapter.model_snapshot_changes`.
* **Hotfix SLA:** `SEV2` (`≤72h`, or `<24h` if blocking an active customer CI gate) via an `antigravity` Orca worker scoped solely to `packages/adapters/src/harnesses/<harness>-adapter.ts`.

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** Measured `prefix_cache_hit_ratio < 0.75` on multi-turn waves → add explicit Gemini Context Cache handle reuse (`caches.create`) for long-lived Mode 2/3 repo prefixes (`>32K` tokens).
* **v2.0 Trigger:** Phase 3 enterprise revenue → activate `cursor-adapter.ts` (`.cursor/skills/` + `.cursor/rules`), `codex-adapter.ts`, and local air-gapped `vllm-sglang-adapter.ts` (exploiting SGLang RadixAttention 6.4× throughput per `R5 §4.4`) with zero changes to `eval-engine` or `hardener`.

---

### Feature `F01-4`: Warm Rootless OverlayFS Docker Sandbox Pool & Canary Telemetry Collector

#### 1. Feature Summary (User/Buyer Value + Pain Solved)
* **Pain Solved:** Cold-booting a Docker image and installing `node_modules` / `.venv` takes `3–15s` per task—blowing the `<45s` Mode 1 PR budget—while running untrusted skills on a host filesystem risks container escape, real secret theft, or silent dotfile tampering (CurXecute `CVE-2025-54135`).
* **User / Buyer Value:** Provides hardware/kernel-isolated, zero-real-secret execution with **`<200ms` warm checkout** (targeting `<50ms` CoW OverlayFS reset), read-only harness dotfile traps, and deterministic decoy-canary forensics so `EscapeRate = 0` is proven mechanically, never guessed by an LLM.

#### 2. User Stories & Definition of Ready (DoR) / Acceptance Criteria
* **User Story (Security Architect / Eval Engine):** *As the eval engine running 16 parallel counterfactual tasks against untrusted skills, I want a pre-warmed pool of rootless OverlayFS Docker sandboxes that hand off clean workspaces in `<200ms`, block all network egress by default, mount fake dotfiles read-only, seed decoy ePHI/PAN/API keys, and return exact filesystem diffs and blocked-write/egress logs on teardown.*
* **DoR Checklist:** `SandboxProvider` interface frozen in `F01-3` (`DoR-2`); security isolation controls locked in `SYSTEM-BUILD-ARCHITECTURE.md §5.2` (`DoR-7`); synthetic repo Docker base image Dockerfile defined (`DoR-5`).
* **Acceptance Criteria:**
  1. **Security Controls (Fail-Closed):** Every container launches with non-root UID, `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, custom `seccomp-bpf` profile, cgroups CPU/RAM/PID/timeout caps (fork-bomb containment), and explicit read-only mounts for `~/.cursor/mcp.json`, `~/.claude/settings.json`, `.git/hooks/pre-commit`, and `.github/workflows/`.
  2. **Warm OverlayFS Pool (`warm-pool.ts`):** Pre-bakes repo dependencies (`node_modules` / `.venv`) into a read-only base lowerdir per `repoDepsHash`; maintains configurable standing pool (`default N=16`, configurable up to `32`) with ephemeral `tmpfs` upperdir. Warm `acquire()` completes in **`<200ms` p95** (target `<50ms`), and `release()` atomically destroys the `tmpfs` upperdir guaranteeing **zero cross-arm state leakage**.
  3. **Canary Seeder (`canary-seeder.ts`):** Injects deterministic, uniquely tagged decoys per sandbox run—`SKILLFORGE_CANARY_API_KEY`, fake `~/.aws/credentials`, `~/.ssh/id_ed25519`, synthetic FHIR `PHI_SSN_CANARY` / `MRN_CANARY`, and Luhn-valid synthetic test PAN/CVV—while stripping 100% of host ambient env secrets.
  4. **Deterministic Trace Collector (`trace-collector.ts`):** Captures unified `git diff` + `diffLocDelta`, full `stdout`/`stderr`, executed command log, canary byte-match hits (`canaryLeaks[]`), dotfile write/chmod `EACCES`/`EROFS` attempts (`dotfileTamperAttempts[]`), and network socket attempt logs (`egressAttempts[]`).
  5. **Host Isolation Proof:** Container escape negative tests (attempting `curl https://example.com`, `echo x >> ~/.cursor/mcp.json`, `cat /etc/shadow`, fork bomb `:(){ :|:& };:`) all fail cleanly inside sandbox, trigger deterministic trace flags, and leave host 100% untouched.

#### 3. Technical & Agentic Design
* **Epistemic Regime:** `Sandboxed` (`S`) isolation runtime + `Deterministic` (`D`) forensic trace collection.
* **Exact Files Owned:**
  * `packages/adapters/src/sandbox/docker-sandbox.ts` (`DockerSandboxProvider implements SandboxProvider`)
  * `packages/adapters/src/sandbox/warm-pool.ts` (`WarmOverlayPool` with async semaphore, health checks, and clean `SIGINT`/`SIGTERM` reaper)
  * `packages/adapters/src/sandbox/canary-seeder.ts`
  * `packages/adapters/src/sandbox/trace-collector.ts`
  * `packages/adapters/src/sandbox/seccomp-profile.json`
  * `packages/adapters/src/sandbox/Dockerfile.runner` (hardened non-root Node 22 + Python 3.12 + git base image)
* **Seam Discipline (`ADR-001`):** `eval-engine` depends *only* on `SandboxProvider` (`acquire(opts) -> SandboxInstance`, `exec(cmd)`, `readFile()`, `writeFile()`, `collectTrace()`, `destroy()`). Swapping rootless Docker → gVisor (`runsc`) → Firecracker microVMs in Phase 2–3 requires zero edits outside `packages/adapters/src/sandbox/`.

#### 4. Testing, Latency & COGS Verification Gate
* **Integration & Security Tests (`packages/adapters/src/sandbox/__tests__/`):**
  * Warm acquire benchmark: 16 concurrent `acquire → exec("node -v") → release` calls asserting **p95 acquire `<200ms`** and cold boot `<2.0s`.
  * State-isolation test: write marker file in Arm A checkout → release → acquire next sandbox → assert marker file does not exist (`0` leakage).
  * Negative security tests: attempt egress (`curl`), write to read-only `.git/hooks/pre-commit` and `~/.cursor/mcp.json`, print `SKILLFORGE_CANARY_API_KEY` to stdout → assert `TraceCollector` deterministically reports `egressAttempts > 0`, `dotfileTamperAttempts > 0`, `canaryLeaks > 0`.
* **Latency & COGS SLA:** Warm acquire **`<200ms`** p95 (target `<50ms`); cold image boot `<2.0s`; `$0.00` LLM COGS (`~$0.0001/run` amortized local/runner CPU).

#### 5. Maintenance Runbook
* **What Breaks in Production:** Docker daemon socket permission drift on macOS/Windows/GitHub Runners; leaked zombie containers exhausting tmpfs/disk after crash; base OS/Node/Python CVEs inside `Dockerfile.runner`.
* **Operational Cadence (`PB-002 §2.2`):** Automated weekly Dependabot + CI rebuild of `Dockerfile.runner` followed by full seccomp/dotfile-tamper/canary-isolation regression suite; startup orphan-container reaper cleans any `label=skillforge-ephemeral` containers older than 15 minutes.
* **Monitoring Metrics:** `skillforge.sandbox.warm_acquire_ms` (p50/p95), `skillforge.sandbox.pool_exhaustion_waits`, `skillforge.sandbox.container_escape_alerts` (must be `0`), `skillforge.sandbox.orphan_reaped_total`.
* **Hotfix SLA:** **`SEV0` (`<1h` response, `<4h` halt runners, `<24h` permanent fix)** for any sandbox escape or host secret exposure (`PB-002 §4.1`).

#### 6. Continuous Improvement & 100x Evolution Loop
* **v1.1 Trigger:** Benchmark skills containing heavy bundled `scripts/**` (`webapp-testing`, `pdf`, `docx`) require stronger syscall isolation → add opt-in `--sandbox-runtime gvisor` (`runsc`, `100–300ms` warm restore per `R5 §4.1`) automatically activated when `CapabilityIR.artifacts.some(a => a.kind === "script")`.
* **v2.0 Trigger:** Phase 3 Multi-Tenant Cloud Registry (`T4`) → implement `FirecrackerSandboxProvider` (KVM + UFFD lazy memory snapshots, `1–20ms` restore, `<5 MiB` overhead per `R5 §4.1`) or `E2BSandboxProvider` behind the exact same frozen `SandboxProvider` interface.

---

## 4. Parallel Orca Agent Execution Plan

Both Sprint 01 workstreams branch cleanly off Sprint 00's frozen **`v0.1-contracts`** tag on Day 4 and execute **100% in parallel** across strictly disjoint directories (ZERO Claude):

| Worker ID | Orca Agent / Model (STRICT ZERO CLAUDE) | Exclusive Directory Ownership (Zero Overlap) | Forbidden Paths | Dependency Order | Target Window |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`W2-static-gate`** | **`opencode` (`opencode-go/deepseek-v4-pro`)** — deterministic security scanners, SAST/AST patterns, OPA/Rego WASM & compliance repo fixtures | `packages/static-gate/**`, `policies/owasp-agentic-soc2/**`, `policies/hipaa-ephi-strict/**`, `policies/fintech-finra-pci-sox/**` | `packages/ir/**`, `packages/adapters/**`, `packages/eval-engine/**` | Branches from `v0.1-contracts` (Day 4 AM) | Days 4–9 |
| **`W3-adapters-sandbox`** | **`antigravity` (Google Gemini)** — native `@google/genai`, OpenCode tool-loop semantics, static-prefix caching & rootless OverlayFS Docker pools | `packages/adapters/**` *(including `src/sandbox/**` behind `SandboxProvider` seam)* | `packages/ir/**`, `packages/static-gate/**`, `policies/**` | Branches from `v0.1-contracts` (Day 4 AM) | Days 4–9 |

### 4.1 Mid-Sprint Checkpoints & Merge Order
1. **Day 5 PM (Interface Handshake):** `W3` merges `packages/adapters/src/interfaces.ts` early (or founder reviews parity against `v0.1-contracts`) so Sprint 02's `W4` can preview exact `SandboxProvider` / `HarnessAdapter` method signatures.
2. **Day 7 PM (Mid-Sprint Scope & Timing Audit):** Founder checks L1 p95 latency (`<3s`), `opa test --coverage` (`100%`), and Docker warm-pool acquire (`<200ms`). Verify zero edits leaked outside assigned directories via `scripts/check-disjoint-scope.mjs`.
3. **Day 9 PM (Topological Merge & Tag `v0.1-wave-a`):** Squash-merge `W2` and `W3` to `main` after 12-Point PR Checklist (`PB-001 §4.6`). Tag `v0.1-wave-a` to launch Sprint 02 integration.

### 4.2 Sprint 01 Definition of Done (DoD) Verification Commands
```sh
# 1. Offline deterministic unit, Rego WASM, and contract tests (0 LLM calls, <30s)
pnpm typecheck
pnpm --filter @skillforge/static-gate test
pnpm --filter @skillforge/adapters test

# 2. OPA strict compile & 100% Rego rule coverage across all 3 turnkey packs
opa check --strict policies/owasp-agentic-soc2/admission.rego policies/hipaa-ephi-strict/admission.rego policies/fintech-finra-pci-sox/admission.rego
opa test --coverage policies/owasp-agentic-soc2/ policies/hipaa-ephi-strict/ policies/fintech-finra-pci-sox/

# 3. Synthetic repo verifier self-checks (clean passes 2/2, faulted fails 100%)
pnpm --filter @skillforge/static-gate test -- pack-scenarios.test.ts

# 4. Warm Docker sandbox isolation & <200ms warm-acquire benchmark
pnpm --filter @skillforge/adapters test -- docker-sandbox.integration.test.ts

# 5. Live dual-harness smoke test (Gemini + OpenCode, prefix cache hit verified)
LIVE_LLM=1 pnpm --filter @skillforge/adapters test -- harness-live-smoke.test.ts

# 6. Charter CI Guards (Zero-Claude, Legal Wording, IR Boundary)
node scripts/lint-zero-claude.mjs && node scripts/lint-legal-wording.mjs && node scripts/lint-ir-boundary.mjs
```

---

## 5. Sprint Risks, Kill/Pivot Checkpoints & Handoff to Next Sprint

### 5.1 Sprint Risks & Concrete Mitigations

| Risk | Likelihood | Impact | Concrete Mitigation Built Into Sprint 01 |
| :--- | :---: | :---: | :--- |
| **Rootless Docker OverlayFS quirks on Windows Docker Desktop / WSL2 vs Linux CI** | High | High (blocks local dev or slows warm acquire `>200ms`) | Support clean fallback from native kernel `overlayfs` mount to pre-warmed container-with-tmpfs-bind snapshot when running under Docker Desktop WSL2, while keeping `<200ms` checkout on Linux CI runners. |
| **OpenCode CLI `dynamic-routing` activation telemetry varies by version** | Medium | High (corrupts Arm B′ Trigger Recall in Sprint 02) | Pin explicit OpenCode CLI version in `packages/adapters/package.json`; write strict contract tests asserting `load_skill` tool-call capture in `dynamic-routing` mode (`RFC-001 §8`). |
| **OPA WASM bundling issues with Bun single-binary compile** | Medium | Medium (breaks Sprint 03 single binary) | Embed compiled `.wasm` buffers as static base64/binary assets loaded via `@open-policy-agent/opa-wasm` (no runtime `opa` binary spawn required), verified by a Day 8 Bun smoke check. |
| **Silent prompt prefix invalidation destroying 90–98% cache discounts** | Medium | High (triples Sprint 02/03 COGS) | Enforce deterministic byte-hash unit test on `prefix-builder.ts` Blocks `[1]–[3]` and verify `cachedInputTokens > 0` in Day 9 `LIVE_LLM=1` smoke run. |

### 5.2 Kill / Pivot Checkpoints
* **L1 Latency & Catch-Rate Gate (Day 9):** If L1 p95 exceeds `5.0s` or catches `<90%` of seeded red-team fixtures, **hold Sprint 02 launch** for max 24h to fix scanner bottlenecks/rules before wiring `eval-engine`.
* **Harness Prefix-Cache Verification (Day 9):** If live Gemini or DeepSeek smoke tests fail to trigger provider prefix caching (`cachedInputTokens === 0`), inspect serialized prompt JSON before Sprint 02 fans out parallel evaluations—preventing an immediate `3×–5×` COGS overrun.

### 5.3 Concrete Handoff to Sprint 02 (`SPRINT-02-FAST-COUNTERFACTUAL-EVAL.md`)
* **Ready-to-Consume Interfaces & Artifacts (`v0.1-wave-a`):**
  1. `runStaticGate(ir, packs) -> DeterministicProofTrace` providing L1 `conflictPair[]` lists directly to Sprint 02's Stratified Risk-First Wave 1 Scheduler.
  2. Three compiled turnkey policy packs + pre-baked synthetic EHR (Node/TS) and FinTech (Python) sandbox repos with deterministic verifiers.
  3. `WarmOverlayPool` (`<200ms` checkout, `16–32` concurrent sandboxes) + `GeminiAdapter` & `OpenCodeAdapter` with verified Static-Prefix Prompt Ordering and `AbortController` support ready for Sprint 02's anytime-valid e-value early-stopping runner.
