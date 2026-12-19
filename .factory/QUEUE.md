# ARX Factory Work Queue

**Status Values:** `PROPOSED` (needs Founder approval) · `APPROVED` (ready for `chief` to dispatch) · `IN_PROGRESS` (active worker) · `IN_REVIEW` (at `uno` or Founder Gate) · `DONE` (merged to `main`) · `BLOCKED`
**Rule:** `chief` ONLY dispatches `APPROVED` items. `compass`, `architect`, and `sentinel` add `PROPOSED` items. Only the Founder flips `PROPOSED -> APPROVED` (in Sprint Batches after reviewing `docs/sprints/ARX-FRONTIER-MASTER-PLAN.md`).

---

## Active Backlog (Awaiting Founder Approval of New Frontier Sprint 1)

| ID | GitHub | Wave | Status | Priority | Recommended Model | Allowed Write Scope | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `E6-22` | `#22` | 6A | **PROPOSED** | P1 | `opencode-go/qwen4-max` | `packages/workflow-scanner/**`, `packages/cedar-proxy/**` | Exact-host matching by default & stricter `STATIC_TOOL_NODE_KINDS` in `graph-diff.ts` |
| `E6-19` | `#19` | 6A | **PROPOSED** | P1 | `opencode-go/glm-5.4` | `packages/remediation-harness/**`, `packages/cedar-proxy/**` | DNS-pinning custom dispatcher & port pinning in generated TS/Python client wrappers |
| `E6-20` | `#20` | 6A | **PROPOSED** | P1 | `claude` (Sonnet) | `packages/attest/**`, `packages/enterprise-sinks/**` | RFC 3161 ESSCertID/ESSCertIDv2, critical EKU & CA `pathLenConstraint` checks (RFC 5816) |
| `E6-24` | `#24` | 6A | **PROPOSED** | P1 | `claude` (Sonnet) | `packages/sandbox/**`, `packages/cedar-proxy/**` | Transparent egress proxy ECH rejection, `SO_ORIGINAL_DST` port forensics & DNS rate limiting |
| `E6-25` | `#25` | 6A | **PROPOSED** | P1 | `claude` (Sonnet) | `packages/sandbox/**` | Windows AppContainer launcher: `HANDLE_LIST` isolation, absolute PowerShell path & BatBadBut guard |
| `E6-27` | `#27` | 6A | **PROPOSED** | P1 | `opencode-go/deepseek-v4-pro` | `apps/control-plane/**`, `.github/workflows/**` | `pg-wire` SCRAM-SHA-256-PLUS channel binding, row-accumulator cap & SHA-pinned CI actions |
| `E6-MCP26` | — | 6A | **PROPOSED** | P1 (Score 33.3) | `opencode-go/glm-5.4` | `packages/cedar-proxy/**`, `packages/mcp-ingest/**` | MCP `2026-07-28` stateless core support (`server/discover`, `Mcp-Method`/`Mcp-Name` header gating, RFC 9207 `iss` & RFC 8707 `aud` validation) |
| `E6-03` | `#3` | 6B | **PROPOSED** | P1 | `opencode-go/deepseek-v4-pro` | `benchmarks/**`, `docs/research/**` | Held-out empirical evaluation of `arx compile` output on unseen tasks |
| `E6-04` | `#4` | 6B | **PROPOSED** | P2 | `opencode-go/deepseek-v4.1-flash` | `benchmarks/**`, `docs/research/**` | Re-run destructive-agency evaluation with a non-deploy prompt |
| `E6-01` | `#1` | 6B | **PROPOSED** | P1 | `opencode-go/deepseek-v4.1-flash` | `benchmarks/**`, `docs/research/**` | Expand held-out skill corpus to 200+ real-world skills + malicious corpus + paraphrase fuzzing |
| `E6-05` | `#5` | 6B | **PROPOSED** | P1 | `herald` + Founder | `docs/enterprise/**`, `docs/research/**` | Blind external red-team, public bypass challenge & first 3 outside design-partner runs |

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
