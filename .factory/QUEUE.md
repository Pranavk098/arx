# ARX Factory Work Queue

**Status Values:** `PROPOSED` (needs Founder approval) · `APPROVED` (ready for `chief` to dispatch) · `IN_PROGRESS` (active worker) · `IN_REVIEW` (at `uno` or Founder Gate) · `DONE` (merged to `main`) · `BLOCKED`
**Rule:** `chief` ONLY dispatches `APPROVED` items. `compass` and `sentinel` add `PROPOSED` items. Only the Founder flips `PROPOSED -> APPROVED`.

---

## Active Epic: Epic 6 (`v2.1.0`) — Hardening Closure, Empirical Proof & Public Traction

| ID | GitHub | Wave | Status | Priority | Recommended Model | Allowed Write Scope | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `E6-23` | `#23` | 6A | **APPROVED** | P0 (Dry-Run #1) | `opencode-go/deepseek-v4.1-flash` | `packages/enterprise-sinks/**` | Reject consecutive-hyphen vault labels in `AzureKeyVaultSignerAdapter` URL validation + unit tests |
| `E6-21` | `#21` | 6A | **PROPOSED** | P1 | `opencode-go/deepseek-v4-pro` | `packages/remediation-harness/**`, `packages/verifier-kernel/**` | Non-exportable Symbol brand on verified `PlaybookBundlePayload` instances |
| `E6-18` | `#18` | 6A | **PROPOSED** | P1 | `opencode-go/deepseek-v4-pro` | `packages/cedar-proxy/**`, `packages/mcp-ingest/**` | Atomic `tools/list` hydration & missing-pinned-tool detection in `McpArgGuard` |
| `E6-22` | `#22` | 6A | **PROPOSED** | P1 | `opencode-go/qwen4-max` | `packages/workflow-scanner/**`, `packages/cedar-proxy/**` | Exact-host matching by default & stricter `STATIC_TOOL_NODE_KINDS` in `graph-diff.ts` |
| `E6-19` | `#19` | 6A | **PROPOSED** | P1 | `opencode-go/glm-5.4` | `packages/remediation-harness/**`, `packages/cedar-proxy/**` | DNS-pinning custom dispatcher & port pinning in generated TS/Python client wrappers |
| `E6-20` | `#20` | 6A | **PROPOSED** | P1 | `claude` (Sonnet) | `packages/attest/**`, `packages/enterprise-sinks/**` | RFC 3161 ESSCertID/ESSCertIDv2, critical EKU & CA `pathLenConstraint` checks (RFC 5816) |
| `E6-24` | `#24` | 6A | **PROPOSED** | P1 | `claude` (Sonnet) | `packages/sandbox/**`, `packages/cedar-proxy/**` | Transparent egress proxy ECH rejection, `SO_ORIGINAL_DST` port forensics & DNS rate limiting |
| `E6-25` | `#25` | 6A | **PROPOSED** | P1 | `claude` (Sonnet) | `packages/sandbox/**` | Windows AppContainer launcher: `HANDLE_LIST` isolation, absolute PowerShell path & BatBadBut guard |
| `E6-26` | `#26` | 6A | **PROPOSED** | P1 | `opencode-go/deepseek-v4-pro` | `apps/control-plane/**` | Control-plane evidence delivery: DNS-pinned connect, port allowlist & HA Postgres wiring in `main.ts` |
| `E6-27` | `#27` | 6A | **PROPOSED** | P1 | `opencode-go/qwen4-max` | `apps/control-plane/**`, `.github/workflows/**` | `pg-wire` SCRAM-SHA-256-PLUS channel binding, row-accumulator cap & SHA-pinned CI actions |
| `E6-MCP26` | — | 6A | **PROPOSED** | P1 (Score 33.3) | `opencode-go/glm-5.4` | `packages/cedar-proxy/**`, `packages/mcp-ingest/**` | MCP `2026-07-28` stateless core support (`server/discover`, `Mcp-Method`/`Mcp-Name` header gating, RFC 9207 `iss` & RFC 8707 `aud` validation) — Score: `(5×5×4)/3 = 33.3` |
| `E6-03` | `#3` | 6B | **PROPOSED** | P1 | `opencode-go/deepseek-v4-pro` | `benchmarks/**`, `docs/research/**` | Held-out empirical evaluation of `arx compile` output on unseen tasks |
| `E6-04` | `#4` | 6B | **PROPOSED** | P2 | `opencode-go/deepseek-v4.1-flash` | `benchmarks/**`, `docs/research/**` | Re-run destructive-agency evaluation with a non-deploy prompt |
| `E6-01` | `#1` | 6B | **PROPOSED** | P1 | `opencode-go/deepseek-v4.1-flash` | `benchmarks/**`, `docs/research/**` | Expand held-out skill corpus to 200+ real-world skills + malicious corpus + paraphrase fuzzing |
| `E6-05` | `#5` | 6B | **PROPOSED** | P1 | `herald` + Founder | `docs/enterprise/**`, `docs/research/**` | Blind external red-team, public bypass challenge & first 3 outside design-partner runs |
| `E6-PUB` | — | 6C | **PROPOSED** | P1 | `herald` (`glm-5.4` / `deepseek-v4.1-flash`) | `benchmarks/**`, `docs/**`, `README.md` | Public "State of MCP & Agent Skill Security" benchmark report (top 50 public MCP servers/skills) + 1-command enterprise Docker demo |

---

## Completed / Archived
*(Move `DONE` rows here with PR number, merge date, and lesson ID if any.)*
