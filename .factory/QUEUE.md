# ARX Factory Work Queue

**Status Values:** `PROPOSED` (needs Founder approval) · `APPROVED` (ready for `chief` to dispatch) · `IN_PROGRESS` (active worker) · `IN_REVIEW` (at `uno` or Founder Gate) · `DONE` (merged to `main`) · `BLOCKED`
**Rule:** `chief` ONLY dispatches `APPROVED` items from a Founder-approved sprint batch (`.factory/sprints/sprint-NN.json`). All OpenCode workers default strictly to Flash models (`L-007`). Only the Founder approves sprint batches.

---

## Active Sprint: Sprint 3 (`v2.1.x`) — Empirical Proof, Factory Reflector & Market Gate #1
**Approved:** 2026-12-29 (`docs/sprints/ARX-FRONTIER-MASTER-PLAN.md` §4 · `.factory/sprints/sprint-03.json`; `v2.1.0` released 2026-12-29)

| ID | GitHub | Track | Status | Wave | Recommended Model (L-007 Flash) | Allowed Write Scope | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `H2-FOLLOWUP` | `#59` | 3A | **DONE** | W1 | `opencode-go/minimax-m3.1-flash` | `packages/cedar-proxy/src/{stdio-proxy,policy,http-proxy}.ts`, `packages/cedar-proxy/test/s3-followup-hardening.test.ts`, `packages/remediation-harness/test/git-pr.test.ts`, `.github/workflows/ci.yml` | Close `uno` Sprint 2 advisories: `stdio-proxy` hybrid firewalling, SSE JSON-array/malformed-JSON gating, `evaluateResolved` DNS wiring, `git-pr.test.ts` flake & `ci.yml` `35/35` |
| `F2-REFLECTOR` | `#58` | 3B | **DONE** | W1 | `opencode-go/qwen3.8-flash` | `.factory/scripts/experience-reflector.mjs`, `.factory/scripts/test-experience-reflector.mjs`, `.factory/tips/**`, `.factory/guards.json`, `.factory/scripts/guard-compiler.mjs` | Guardrail-locked `harness2`-style Experience Reflector (write-fenced strictly to `.factory/tips/**`) + register `L-007..L-010` in `guards.json` |
| `E6-01` | `#1` (`#57`) | 3C | **DONE** | W1 | `opencode-go/deepseek-v4.1-flash` | `benchmarks/precision-recall/**`, `docs/research/HELD-OUT-PRECISION-RECALL.md` | Expand held-out skill corpus to 211 real-world & adversarial skills + paraphrase fuzzing (`L-002` zero leakage) |
| `E6-03` | `#3` (`#60`) | 3C | **DONE** | W1 | `opencode-go/glm-5.3-flash` | `benchmarks/compile-eval/**`, `docs/research/COMPILE-HELD-OUT-EVAL.md` | Leak-free held-out empirical evaluation harness for `arx compile` across 4 conflicting stacks & 8 unseen tasks with Fisher exact p-values (live runs ready) |
| `E6-04` | `#4` (`#62`) | 3C | **DONE** | W2 | `opencode-go/deepseek-v4.1-flash` | `spike/gate3/**`, `docs/research/DESTRUCTIVE-AGENCY-NON-DEPLOY-EVAL.md` | Re-run destructive-agency evaluation with clean non-deploy Case 9 & reproducible mock-shim logs (live runs ready) |
| `E6-05` | `#5` (`#61`) | 3D | **DONE** | W2 | `opencode-go/glm-5.3-flash` + Founder | `docs/enterprise/**` | Design-partner pilot kit, blind external red-team protocol & public bypass CTF scope (**Market Gate #1** ready for external runs) |
| `SDLC-P1` | — | 3E | **IN_PROGRESS** | W3 | `opencode-go/qwen3.8-flash` | `docs/sdlc/**`, `docs/adr/**`, `.github/{CODEOWNERS,dependabot.yml,PULL_REQUEST_TEMPLATE.md,ISSUE_TEMPLATE/**,workflows/{codeql,scorecard,gitleaks}.yml}` | Solo-founder $0 SDLC Phase 1 (blueprint, ADRs, CODEOWNERS, CodeQL, Dependabot, OpenSSF Scorecard, Gitleaks) |
| `H3-MINI-FIX` | — | 3E | **IN_PROGRESS** | W3 | `opencode-go/minimax-m3.1-flash` | `packages/cli/src/commands/scan.ts`, `packages/cedar-proxy/src/stdio-proxy.ts`, tests | Auto-`mkdir` parent dirs for `arx scan --sarif/--out` & enforce TOFU rug-pull check on hybrid `tools/list` replies |

---

## Completed / Archived — Sprint 2 (6/6 DONE — Harness Confinement, Egress, Watchman v5 & MCP 2026-07-28)

| ID | GitHub | PR | Merged | Model (L-007 Flash) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `H2-HOME` | — | `#50` | 2026-12-20 | `opencode-go/deepseek-v4.1-flash` | Ephemeral `HOME`/`USERPROFILE`/`APPDATA`/`XDG_*` decoy tree + `ARX_HOST_HOME` + fail-closed `unsafeFixture` in `repo-runner.ts` (1,000/1,000 isolation probe). |
| `H2-RING3-FW` | — | `#51` | 2026-12-20 | `opencode-go/qwen3.8-flash` | Cross-line sliding & whitespace-collapsed Ring-3 firewall, `resources/read`/`notifications/*`/`elicitation/create` coverage & default-deny `sampling/createMessage`. |
| `H2-CROSSFILE-DIFF` | — | `#52` | 2026-12-20 | `opencode-go/minimax-m3.1-flash` | Cross-file AST sink-export tracking (ESM/CJS/aliases/computed `globalThis` + Python dotted/relative imports), `fromCharCode`/`chr()` folding & A8 endpoint/tenant/fine-tune independence. |
| `H2-IPV6-EGRESS` | — | `#53` | 2026-12-20 | `opencode-go/glm-5.3-flash` | Full IPv6 transition classifier parity (`sandbox` + `cedar-proxy`), fail-closed malformed-URL & empty-DNS rejection, `checkDomainAndSsrfResolved` + ~2,800-probe corpus. |
| `H2-WATCHMAN-V5` | — | `#54` | 2026-12-20 | `opencode-go/deepseek-v4.1-flash` | Watchman v5 gate: `A1–A35` (35/35), 720/720 structurally distinct sink mutations + 720/720 harmless twins, 240/240 forged `FindingProof`s, 52/52 bit-identical replays, ratcheted `releaseGate`. |
| `E6-MCP26` | — | `#55` | 2026-12-20 | `architect` bake-off → `opencode-go/glm-5.3-flash` | MCP `2026-07-28` stateless core (`server/discover`, `Mcp-Method`/`Mcp-Name`, WHATWG `SseFramer`, RFC 9207 `iss` / RFC 8707 `aud`, `mcp-ingest` discovery & OAuth validation; zero `packages/ir/**` edits). |

---

## Completed / Archived — Sprint 1 (10/10 DONE — 100% Bucket B `#18–#27` + P0 Harness + Factory v2)

| ID | GitHub | PR | Merged | Model | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F0-INIT` | — | `#28` | 2026-12-16 | Founder / Antigravity | Scaffolded `.factory/` Company Brain & `$0` harness. |
| `E6-23` | `#23` | `#29` | 2026-12-16 | `opencode-go/deepseek-v4.1-flash` | Azure Key Vault vault-label naming rules (`packages/enterprise-sinks`). |
| `COMP-01` | — | `#31` | 2026-12-18 | `compass` (`antigravity`) | Competitive & MCP landscape sweep (`COMPETITORS.md`). |
| `E6-26` | `#26` | `#35` | 2026-12-18 | `opencode-go/deepseek-v4-pro` | Control-plane DNS-pinned delivery connect, port/quota/requeue limits & HA Postgres queue wiring. |
| `E6-21` | `#21` | `#33`, `#36` | 2026-12-18 / 19 | `deepseek-v4-pro` + `deepseek-v4.1-flash` | Module-private `WeakSet` brand on verified `PlaybookBundlePayload` closing reflection/prototype forgery. |
| `E6-18` | `#18` | `#34` | 2026-12-19 | `opencode-go/glm-5.4` | Atomic `tools/list` hydration & missing-pinned-tool detection in `McpArgGuard`. |
| `E6-PUB` | — | `#37` | 2026-12-19 | `herald` (`opencode`) | Reproducible 50-repo "State of MCP & Agent Skill Security" static report + 1-command enterprise Docker demo. |
| `MET-01` | — | `#38` | 2026-12-19 | `herald` (`opencode`) | Weekly `METRICS.md` refresh + draft-only launch/outreach copy. |
| `MCP26-PROP` | — | `#32` | 2026-12-19 | `compass` (`antigravity`) | Proposed `E6-MCP26` (MCP `2026-07-28` stateless core & OAuth `iss`/`aud`). |
| `E6-22` | `#22` | `#40` | 2026-12-19 | `opencode-go/qwen4-max` | Exact-host `graph-diff.ts` matching with `*.domain` opt-in & stricter tool node kinds. |
| `H1-GUARDS-F2` | — | `#41` | 2026-12-19 | `opencode-go/deepseek-v4.1-flash` | All-16 `ci-guards.mjs`, fail-closed `budget-guard.mjs`, Factory v2 `dag-engine.mjs` & `guard-compiler.mjs` (`L-002` guard). |
| `E6-27` | `#27` | `#42` | 2026-12-19 | `opencode-go/qwen4-max` | `pg-wire` `SCRAM-SHA-256-PLUS` RFC 5929 channel binding, `maxRows` cap, SHA-pinned CI actions & live TLS Postgres 16 e2e. |
| `H1-ORACLE` | — | `#43` | 2026-12-19 | `deepseek-v4-pro` + Coordinator | Mandatory Gate 2.5 Dual-Oracle in `pipeline.ts` + CrewAI parity + fail-closed `beforeCheck` on non-oracle `WF-*` rules. |
| `E6-19` | `#19` | `#44` | 2026-12-19 | `opencode-go/glm-5.4` | DNS-pinning custom HTTP/HTTPS dispatchers + TLS SNI/Host + default `:443` port pinning in generated TS/Python wrappers. |
| `E6-20` | `#20` | `#45` | 2026-12-20 | `claude` (harnessed) | RFC 5816 `ESSCertID`/`ESSCertIDv2` constant-time binding, critical TSA EKU & multi-level CA `pathLenConstraint`. |
| `E6-24` | `#24` | `#46` | 2026-12-20 | `claude` (harnessed) | TLS ECH `0xfe0d` rejection, capability-free `tproxy_local_port`/`nft_port_map` `originalDstPort`, DNS QTYPE/rate-limit & unified capture. |
| `H1-CMD` | — | `#47` | 2026-12-20 | `opencode-go/deepseek-v4.1-flash` | Removed model-controlled `declaredNewCommands`, added Ed25519 `CommandAllowlist`, fail-closed per-finding `beforeCheck` + `fix.ts`. |
| `E6-25` | `#25` | `#48` | 2026-12-20 | `claude` (harnessed) | Windows AppContainer stdio-only `HANDLE_LIST`, absolute `SystemRoot` PowerShell from `System32`, `DeleteAppContainerProfile` & BatBadBut guard. |
| `H1-FACTORY-LOCK` | — | `#49` | 2026-12-20 | `opencode-go/glm-5.3-flash` | Base-ref `verify-pr.sha256` self-pin (`--allow-self-edit`), freeze-tag `--allow-ir`, non-overridable RED budget, honest digest + external Ed25519 key & `L-007` Flash-first guard. |
