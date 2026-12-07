# ADR-005 — Adopt Vendor-Neutral Real Headless Harness Adapters, Dynamic Model-Snapshot Lockfiles, and Deferred MCP Governance (v2)

| Field | Value |
| :--- | :--- |
| **ADR** | `005` |
| **Title** | Adopt vendor-neutral real headless CLI `HarnessAdapter`s (`agy`, `opencode`, `codex`, Cursor, customer-BYO `claude`), dynamic model-snapshot pinning in `skillforge.lock.json`, and deferred MCP/Tool defenses |
| **Status** | `Accepted` (v2 Amended — Founder Option A Locked) |
| **Date** | `2026-11-30` |
| **Deciders** | Principal Architecture V2-ARCH (Gemini 4 Neon / Antigravity), implementing Founder Option A Decision |
| **Last Amended** | `2026-12-04` |
| **Obsoletes / Extends** | Extends ADR-001 (seams) & ADR-002 (real headless Arm B′); pairs with ADR-006 (`I-9` BAA/ZDR BYO-Inference) |

---

## Context

A skill's behavior is not portable across runtimes — the same `SKILL.md` triggers, loads, and drifts differently across Antigravity, OpenCode, Codex, Cursor, and Claude Code (`SkillsBench` observed up to a 6× utility-lift spread across harness × model pairings). The Red-Team Review uncovered three defects in v1 `ADR-005` (`F2`, `F3`, `Minor #4`):

1. **Fake wrapper loops cannot measure real harnesses (`F2`):** v1 drove Arm B′ inside a custom `@google/genai` loop, measuring *our own prompt wrapper* instead of real harness Tier-1 discovery, skill indexing, and tool routing.
2. **The v1 "Zero-Claude everywhere" ban broke vendor neutrality (`F3`):** Claiming drift is a property of `skill × model × harness` while refusing to test enterprise Claude Code fleets or Claude-native skills (`obra/superpowers`, `anthropics/skills`) undermined SkillForge's core neutrality moat and invited immediate maintainer rebuttal. **Founder Decision (Option A — LOCKED):**
   - **Planning, Architecture & Chief Orchestrator:** Google Gemini (**Gemini 4 Neon / Antigravity**) remains the primary architectural head.
   - **Internal SkillForge Product Reasoning & Enterprise Engines:** Customer-BYO BAA/ZDR enterprise inference (Google Cloud Vertex AI w/ BAA+ZDR, AWS Bedrock, Azure AI Foundry, or customer-VPC US/EU-origin open models Llama/Mistral/Gemma via vLLM/SGLang — governed by ADR-006 `I-9`).
   - **Target Subject Under Test (SUT):** SkillForge is **100% vendor-neutral** across real headless target harnesses — supporting **Antigravity (`agy`)**, **OpenCode (`opencode`)**, **Codex (`codex`)**, **Cursor**, AND **customer-BYO Claude Code (`claude`)** as opaque SUTs via `HarnessAdapter`.
   - **Internal Development Coding Workers:** The founder explicitly permits spawning Claude Haiku/Opus coding workers alongside Gemini and OpenCode under Gemini 4 Neon's architectural supervision. The obsolete v1 "Zero-Claude SUT / builder ban" in `I-8` is therefore removed and replaced with **`I-8` Vendor-Neutral Real Headless SUTs** (paired with **`I-9` Zero Customer Code on Unapproved Endpoints** in ADR-006).
3. **Hardcoded stale model IDs (`Minor #4`):** Hardcoding strings like `gemini-2.5-*` or floating aliases breaks cache reproducibility (`M3`) and rots within weeks.

## Decision Drivers

1. **Authentic harness fidelity (`F2`)** — measure real headless harness CLIs, never substitute a custom API wrapper and call it native triggering.
2. **True cross-vendor neutrality (`F3`, Founder Option A)** — any enterprise must be able to evaluate its actual production harness fleet (`agy`, `opencode`, `codex`, Cursor, or customer-BYO `claude`) behind one opaque `HarnessAdapter` contract.
3. **Reproducible lockfile pinning (`M3`, `Minor #4`)** — discover live provider model snapshots dynamically at lock time and pin immutable snapshot IDs in `skillforge.lock.json`.
4. **Solo-founder scope discipline & deterministic MCP defense** — ship real headless `agy` + `opencode` first (Sprint -1 / Sprint 01), add `codex` / BYO `claude` / Cursor behind the same contract without rewriting core packages, and keep Phase 4 MCP defenses cryptographic/policy-based (TOFU, ANSI strip, sampling block, Cedar).

## Considered Options

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **A (v2 — Founder Option A Locked) — Vendor-neutral real headless CLI `HarnessAdapter`s (`agy`, `opencode`, `codex`, Cursor, customer-BYO `claude`), explicit `emulated-loop` tag for GUI-only harnesses, dynamic snapshot discovery pinned in `skillforge.lock.json`** | 100% credible cross-vendor neutrality; authentic Arm B′ triggering telemetry; zero stale model strings; supports real enterprise fleets without compromising Gemini 4 Neon architectural leadership or `I-9` BAA/ZDR rules | Must maintain structured JSON stdout parsers for each headless CLI (`agy`, `opencode`, `codex`, `claude`); GUI-only harnesses require explicit `emulated-loop` caveat |
| **B (v1 — Rejected) — Custom `@google/genai` wrapper loop + strict Zero-Claude SUT/builder ban + hardcoded model IDs** | Simpler initial SDK call | Measures our wrapper instead of real harnesses (`F2`); breaks neutrality against Claude Code fleets (`F3`); hardcoded model strings go stale (`Minor #4`) — **rejected** |
| **C — Build all 6 harnesses + MCP proxy on Day 1** | Maximum day-one coverage | Scope explosion and matrix cost bomb (`>$1,000/skill` across full matrix) — **rejected** |

## Decision

**We adopt Option A (v2 — Founder Option A Locked).**

- **MUST — Real Headless CLI Driving via Vendor-Neutral `HarnessAdapter` (`I-8`, `F2`, `F3`):**
  - Every supported SUT harness implements `HarnessAdapter` (`lowerSkill`, `executeTask`, `parseTelemetry`, `discoverVersion`) as an **opaque target runtime** whose tool execution runs inside the `--network=none` container boundary (Split-Process Sandbox, ADR-006):
    - **Phase -1 / 0–1 Native Real Headless CLIs:**
      - **Antigravity (`agy`):** `agy -p --output-format stream-json` (lowers to `.agents/skills/<slug>/SKILL.md`), parsing native stream-JSON tool calls & skill file reads.
      - **OpenCode (`opencode`):** `opencode run --format json` (respects directory-to-`name` parity and frontmatter semantics), parsing native JSON event telemetry.
    - **Vendor-Neutral Expansion (same `HarnessAdapter` contract, zero core-engine changes):**
      - **Codex (`codex`):** `codex exec --json` (`.agents/skills/`).
      - **Customer-BYO Claude Code (`claude`):** headless CLI execution (e.g., `claude -p --output-format stream-json`) supplied via customer's own credentials / BAA/ZDR enterprise endpoint (Vertex AI / Bedrock / Anthropic ZDR) — strictly an opaque SUT, never hard-coupled into SkillForge's core packages.
      - **Cursor & GUI-Only Harnesses:** Any harness lacking a deterministic headless CLI MUST be explicitly tagged **`emulated-loop (explicit-invocation-only)`** in `HarnessAdapter.mode` and on every emitted `DeltaScorecard` / attestation bundle — **never** misrepresented as native Arm B′ dynamic triggering (`F2`).
- **MUST — Replace Obsolete v1 Zero-Claude Ban with `I-8` + `I-9` Governance (`F3`):**
  - **Architectural Leadership:** Google Gemini (Gemini 4 Neon / Antigravity) leads planning, architecture, and orchestration. Internal development coding workers may include Gemini, OpenCode, and founder-approved Claude Haiku/Opus workers under Gemini 4 Neon supervision.
  - **SUT Neutrality (`I-8`):** CI enforces that `@skillforge/{ir,static-gate,eval-engine,hardener,stack-compiler,attest}` contain **zero** direct vendor SDK imports; all harness and inference calls flow exclusively through `HarnessAdapter` and `InferenceProvider`.
  - **Endpoint Compliance (`I-9`, ADR-006):** Replaces the obsolete v1 vendor ban with an enterprise **data-residency & BAA/ZDR endpoint guard** ensuring no private/regulated repo code ever leaves approved customer-BYO endpoints.
- **MUST — Dynamic Provider Model-Snapshot Discovery & `skillforge.lock.json` Pinning (`M3`, `Minor #4`):**
  - **Zero hardcoded model strings** (such as `gemini-2.5-*` or unversioned floating aliases) in core packages, adapters, or policy packs.
  - At `skillforge lock` / init time, adapters query live provider model lists (`opencode models`, `@google/genai` / Vertex AI model discovery, Bedrock/Foundry/provider catalogs) and write exact immutable `modelSnapshot`, `providerEndpoint`, `harnessVersion`, and `harnessCliDigest` into **`skillforge.lock.json`**.
  - Eval execution fails closed if the active runtime does not match `skillforge.lock.json` unless `--update-lock` is explicitly passed.
- **MUST — Phase 4 MCP/Tool Extension Contract (Seam Locked Now, Deferred to Month 5–6):**
  - **TOFU `tools/list` pinning:** hash `tools/list` schemas on first use (`toolsListSha256`, ADR-001) and hard-fail on silent cross-turn mutation (Rug Pull).
  - **Line-Jumping & Sampling defense:** strip ANSI and hidden Unicode from `tools/list` descriptions and server instructions before agent ingestion (Trail of Bits); **block unsolicited MCP `sampling`** by default (Unit 42).
  - **Cedar runtime PDP:** lower the same YAML compliance packs into sub-millisecond AWS/CNCF **Cedar** policies gating live `invokeTool` on `readOnlyHint`/`destructiveHint`/`openWorldHint`, BAA domain allowlists, and distinct-identity HITL approval tokens (FINRA 3110 / SOX SoD).
- **SHOULD:** Ship contract conformance tests for every `HarnessAdapter` verifying both `dynamic-routing` (Arm B′) and `forced-activation` (Arm B/C) telemetry extraction against real headless CLI output fixtures.
- **MAY:** Publish cross-harness comparative benchmark rows (e.g., `agy` vs. `opencode` vs. `codex` vs. `claude`) once Sprint -1 validates the core behavioral drift thesis.

## Consequences

### Positive
- Authentic Arm B′ Trigger Recall measured on real `agy`, `opencode`, `codex`, and customer-BYO `claude` CLIs — eliminates the wrapper-eval fallacy (`F2`, driver #1).
- True cross-vendor neutrality unlocks enterprise fleets running Claude Code, Codex, Antigravity, OpenCode, or Cursor while keeping Gemini 4 Neon as architectural head (`F3`, driver #2).
- `skillforge.lock.json` with dynamic provider snapshot discovery prevents silent cache invalidation and eliminates brittle hardcoded model strings (`M3`, `Minor #4`, driver #3).
- GUI-only harnesses are honestly labeled `emulated-loop (explicit-invocation-only)`, preserving epistemic integrity (`F2`).

### Negative
- Headless CLI flags and JSON stream formats across `agy`, `opencode`, `codex`, and `claude` can change across upstream releases — **mitigated** by pinning `harnessVersion` in `skillforge.lock.json` and running adapter parser contract tests in CI.
- Supporting customer-BYO `claude` as a SUT adds one adapter surface — **mitigated** by keeping it strictly behind the opaque `HarnessAdapter` interface (zero impact on core packages) and funding execution via customer BYO credentials.

## Epistemic Impact
- **Regime(s) affected:** `Deterministic` (TOFU pinning, ANSI strip, lockfile digest verification, Cedar PDP), `Sandboxed` (real headless CLI cross-harness behavioral measurement).
- **Evidence strength:** `SkillsBench` cross-harness spread (R1 §2.2), MCP Line-Jumping / Rug Pull / sampling attacks (R2 §2.1), Red-Team Review `F2`, `F3`, `M3`, `Minor #4`, Founder Option A Decision.
- **Residual uncertainty:** Exact real-harness Arm B′ trigger recall and `SKILLCLASH` rates on `agy` and `opencode` are not assumed from literature — they are measured empirically in **Sprint -1** (`F3`, `F5`).
- **Claim discipline:** Every scorecard names the exact pinned `(harness, harnessVersion, modelSnapshot, mode ∈ {native-headless, emulated-loop})` tuple; never claim "harness-independent" or call an `emulated-loop` run "native triggering."

## Cost / Latency Impact
- **COGS effect:** Customer-BYO credentials fund all SUT harness executions in self-hosted T1–T3 (ADR-006); SkillForge builds `agy` + `opencode` first in Sprint -1 / Sprint 01 and adds `codex` / BYO `claude` / Cursor incrementally without running an uncached 6×3 matrix by default.
- **Latency effect:** Headless CLI startup overhead (`~1–3s/task`) is explicitly budgeted inside Mode 1 (`1–3 min`) / Mode 2 (`3–8 min`) / Mode 3 (`10–25 min`) SLAs (ADR-002); Cedar PDP `<5ms` p99 (Phase 4).
- **Cache interaction:** `harnessVersion` + `modelSnapshot` from `skillforge.lock.json` are mandatory leading dimensions of every Arm A / B / B′ / C cache key (ADR-002).
- **Budget owner:** Adapter workstream (Sprint -1 / S01 / S05); customer BYO-LLM for self-hosted runs.

## Security / Compliance Impact
- **Trust boundary affected:** Yes — `HarnessAdapter` drives the untrusted agent controller *outside* the `--network=none` tool container in the Split-Process Sandbox (ADR-006), and Cedar PDP enforces runtime MCP boundaries in Phase 4.
- **Data classes touched:** Zero customer production data leaves customer-approved endpoints (`I-9`, ADR-006); synthetic ePHI/PAN and out-of-scope canaries only inside tool containers.
- **Frameworks implicated:** OWASP Agentic `ASI02/03/04/05`, SOC 2 `CC6.1` / `CC6.6` / `CC9.2`, HIPAA BAA / `§164.312(e)`, FINRA 3110 / SOX 404, PCI Req 12.8.
- **Threat model delta:** Real headless CLI driving eliminates blind spots in harness-specific dotfile/tool invocation paths; `I-9` endpoint allowlisting replaces the obsolete v1 vendor ban with a real enterprise compliance control.
- **Distribution/IP posture:** Adapters are open/pluggable tooling and do not redistribute upstream skill bytes (ADR-004).

## Falsifiable Revisit Triggers

| Trigger | Measurement | Threshold | If tripped |
| :--- | :--- | :--- | :--- |
| Headless CLI telemetry breaks across upstream versions | Adapter JSON parser contract tests on latest CLI | `>2` breaking parser changes/quarter per harness | Co-define a minimal OpenTelemetry / JSONL skill-activation hook with harness maintainers or pin supported CLI version ranges |
| GUI-only harness demand dominates enterprise buyers | Design-partner requests for Cursor/IDE-only native triggering | `≥3` paying accounts require native GUI triggering | Evaluate official IDE extension / MCP instrumentation bridge rather than loosening the `emulated-loop` label |
| Dynamic model-snapshot discovery fails on a private endpoint | `skillforge lock` against customer Vertex/Bedrock/vLLM endpoint | Discovery API unavailable | Allow explicit manual `modelSnapshot` declaration in `skillforge.lock.json` with `verified: manual-pin` metadata |
| MCP PDP fails latency budget | Cedar per-call decision p99 (Phase 4) | `>5ms` p99 | Evaluate Rust sidecar vs. Cedar-WASM |

## Traceability
| Decision element | Source of truth |
| :--- | :--- |
| Real headless CLI driving (`agy`, `opencode`, `codex`, BYO `claude`) + `emulated-loop` tag | `RED-TEAM-RESOLUTION-PLAN.md` `F2`, `F3`; Founder Option A Decision |
| Removal of obsolete Zero-Claude SUT/builder ban; replacement with `I-8` + `I-9` | Founder Option A Decision; `RED-TEAM-RESOLUTION-PLAN.md` `F3`, `F4`; ADR-006 |
| Dynamic provider model-snapshot discovery & `skillforge.lock.json` pinning (zero hardcoded `gemini-2.5-*`) | `RED-TEAM-RESOLUTION-PLAN.md` `M3`, Minor #4 |
| Phase 4 MCP deterministic defenses (TOFU, ANSI strip, sampling block, Cedar PDP) | R2 §2.1, §5.1; P2 §2 (Phase 4) |
