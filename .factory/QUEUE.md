# ARX Factory Work Queue

**Status Values:** `PROPOSED` (needs Founder approval) · `APPROVED` (ready for `chief` to dispatch) · `IN_PROGRESS` (active worker) · `IN_REVIEW` (at `uno` or Founder Gate) · `DONE` (merged to `main`) · `BLOCKED`
**Rule:** `chief` ONLY dispatches `APPROVED` items from a Founder-approved sprint batch (`.factory/sprints/sprint-NN.json`). `compass`, `architect`, and `sentinel` add `PROPOSED` items. Only the Founder approves sprint batches.

---

## Active Sprint: Sprint 1 (`v2.1.0`) — Hardening Closure, P0 Harness Safekeeping & Factory v2 Boot
**Approved:** 2026-12-19 (`docs/sprints/ARX-FRONTIER-MASTER-PLAN.md` §6 · `.factory/sprints/sprint-01.json`)

| ID | GitHub | Track | Status | Wave | Recommended Model | Allowed Write Scope | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `E6-22` | `#22` | 1A | **IN_REVIEW** | W1 | `opencode-go/qwen4-max` | `packages/workflow-scanner/**`, `packages/cedar-proxy/**` | Exact-host matching by default & stricter `STATIC_TOOL_NODE_KINDS` in `graph-diff.ts` (**PR #40 PASS — ready for Founder merge**) |
| `H1-ORACLE` | — | 1B | **IN_REVIEW** | W1 | `opencode-go/deepseek-v4-pro` + Coordinator | `packages/verifier-kernel/**`, `packages/remediation-harness/**` | Wire `runDualOracleVerification` as mandatory Gate 2.5 + fail-closed `beforeCheck` (**PR #43 4/4 CI green, ready for Founder merge**) |
| `E6-27` | `#27` | 1A | **IN_REVIEW** | W1 | `opencode-go/qwen4-max` | `apps/control-plane/**`, `.github/workflows/**` | `pg-wire` SCRAM-SHA-256-PLUS channel binding, row cap & SHA-pinned CI (**PR #42 PASS, ready for Founder merge**) |
| `E6-19` | `#19` | 1A | **IN_REVIEW** | W1 | `opencode-go/glm-5.4` | `packages/remediation-harness/**` | DNS-pinning custom HTTP dispatcher & port allowlist pinning in generated TS/Python wrappers (**PR #44 PASS, ready for Founder merge**) |
| `H1-GUARDS-F2` | — | 1B+1C | **IN_REVIEW** | W1 | `opencode-go/deepseek-v4.1-flash` | `scripts/ci-guards.mjs`, `.factory/**` | Expand `ci-guards.mjs` to all 16 packages + docs wording guard, fail-closed `budget-guard.mjs`, `dag-engine.mjs` & `guard-compiler.mjs` (**PR #41 PASS, ready for Founder merge**) |
| `H1-CMD` | — | 1B | **APPROVED** | W2 (after H1-ORACLE, E6-19) | `opencode-go/deepseek-v4.1-flash` | `packages/remediation-harness/**`, `packages/verifier-kernel/**` | Remove model-controlled `declaredNewCommands` from `CandidateProposalSchema`; require signed operator `CommandAllowlist` (Audit Finding #3) |
| `H1-FACTORY-LOCK` | — | 1B | **APPROVED** | W2 (after H1-GUARDS-F2) | `opencode-go/glm-5.3-flash` | `.factory/**` | Harden `verify-pr.mjs` (stop skipping `.factory/`, self-hash pin, verified freeze-tag gate on `--allow-ir`, signed verdict) & remove unauthenticated `--force` in `precheck.mjs` (Finding #1/#8) |
| `E6-20` | `#20` | 1A | **APPROVED** | W2 | `claude` (Sonnet) | `packages/attest/**`, `packages/enterprise-sinks/**` | RFC 3161 ESSCertID/ESSCertIDv2, critical EKU & CA `pathLenConstraint` checks (RFC 5816) |
| `E6-24` | `#24` | 1A | **APPROVED** | W2 (after E6-22) | `claude` (Sonnet) | `packages/sandbox/**`, `deploy/docker/clean-room/**` | Transparent egress proxy ECH rejection, `SO_ORIGINAL_DST` port forensics & DNS rate limiting |
| `E6-25` | `#25` | 1A | **APPROVED** | W2 (after E6-24) | `claude` (Sonnet) | `packages/sandbox/**` | Windows AppContainer launcher: `HANDLE_LIST` isolation, absolute PowerShell path & BatBadBut guard |

---

## Upcoming Backlog (`PROPOSED` — Awaiting Sprint 2 / Sprint 3 Batch Approval)

| ID | GitHub | Sprint | Status | Priority | Recommended Model | Allowed Write Scope | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `E6-MCP26` | — | S2 | **PROPOSED** | P1 (Score 33.3) | `architect` bake-off → `glm-5.4` | `packages/cedar-proxy/**`, `packages/mcp-ingest/**` | MCP `2026-07-28` stateless core support (`server/discover`, `Mcp-Method`/`Mcp-Name` header gating, RFC 9207 `iss` & RFC 8707 `aud` validation) |
| `H2-CONFINEMENT` | — | S2 | **PROPOSED** | P0 | `claude` / `deepseek-v4-pro` | `packages/remediation-harness/**`, `packages/sandbox/**`, `packages/cedar-proxy/**` | Close Harness Audit Findings `#4, #6, #7, #9, #10` (isolated `$HOME`, full IPv6-transition egress check, attested A8 vendor identity, cross-file diff-guard, Ring-3 multi-line + `resources/read` firewall) + Watchman v5 500-mutation corpus |
| `E6-03` | `#3` | S3 | **PROPOSED** | P1 | `opencode-go/deepseek-v4-pro` | `benchmarks/**`, `docs/research/**` | Held-out empirical evaluation of `arx compile` output on unseen tasks |
| `E6-04` | `#4` | S3 | **PROPOSED** | P2 | `opencode-go/deepseek-v4.1-flash` | `benchmarks/**`, `docs/research/**` | Re-run destructive-agency evaluation with a non-deploy prompt |
| `E6-01` | `#1` | S3 | **PROPOSED** | P1 | `opencode-go/deepseek-v4.1-flash` | `benchmarks/**`, `docs/research/**` | Expand held-out skill corpus to 200+ real-world skills + malicious corpus + paraphrase fuzzing |
| `E6-05` | `#5` | S3 | **PROPOSED** | P1 | `herald` + Founder | `docs/enterprise/**`, `docs/research/**` | Blind external red-team, public bypass challenge & first 3 outside design-partner runs (Market Gate #1) |

---

## Completed / Archived

| ID | GitHub | PR | Merged | Model | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F0-INIT` | — | `#28` | 2026-12-16 | Founder / Antigravity | Scaffolded `.factory/` Company Brain & `$0` harness. |
| `E6-23` | `#23` | `#29` | 2026-12-16 | `opencode-go/deepseek-v4.1-flash` | Dry-Run #1 PASS end-to-end: Azure Key Vault vault-label naming rules (`packages/enterprise-sinks`). See `L-006`. |
| `COMP-01` | — | `#31` | 2026-12-18 | `compass` (`antigravity`) | 2026-12-16 competitive & MCP landscape sweep (`COMPETITORS.md`). |
| `E6-26` | `#26` | `#35` | 2026-12-18 | `opencode-go/deepseek-v4-pro` | Control-plane DNS-pinned delivery connect, port/quota/requeue limits & HA Postgres queue wiring (`apps/control-plane`). |
| `E6-21` | `#21` | `#33`, `#36` | 2026-12-18 / 19 | `deepseek-v4-pro` + `deepseek-v4.1-flash` | Non-exportable brand + module-private `WeakSet` on verified `PlaybookBundlePayload` closing reflection/prototype forgery (`packages/remediation-harness`). |
| `E6-18` | `#18` | `#34` | 2026-12-19 | `opencode-go/glm-5.4` | Atomic `tools/list` hydration & missing-pinned-tool detection in `McpArgGuard` (`packages/cedar-proxy`). |
| `E6-PUB` | — | `#37` | 2026-12-19 | `herald` (`opencode`) | Reproducible 50-repo "State of MCP & Agent Skill Security" static report + 1-command enterprise Docker demo (`benchmarks/`, `docs/`). |
| `MET-01` | — | `#38` | 2026-12-19 | `herald` (`opencode`) | Weekly `METRICS.md` refresh + draft-only launch/outreach copy (`.factory/`). |
| `MCP26-PROP` | — | `#32` | 2026-12-19 | `compass` (`antigravity`) | Proposed `E6-MCP26` (MCP `2026-07-28` stateless core & OAuth `iss`/`aud`). |
