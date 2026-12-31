# ARX Factory Work Queue

**Status Values:** `PROPOSED` (needs Founder approval) · `APPROVED` (ready for `chief` to dispatch) · `IN_PROGRESS` (active worker) · `IN_REVIEW` (at `uno` or Founder Gate) · `DONE` (merged to `main`) · `BLOCKED`
**Rule:** `chief` ONLY dispatches `APPROVED` items from a Founder-approved sprint batch (`.factory/sprints/sprint-NN.json`). All OpenCode workers default strictly to Flash models (`L-007`). Only the Founder approves sprint batches.

---

## Active / Proposed Backlog (Awaiting Founder Sprint 5 Selection)

| ID | GitHub | Track | Status | Wave | Recommended Model (L-007 Flash) | Allowed Write Scope | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `E6-03-LIVE` | `#3` | 3C-live | **PROPOSED** | — | `opencode-go/deepseek-v4.1-flash` + Claude | `benchmarks/compile-eval/results/**`, `docs/research/COMPILE-HELD-OUT-EVAL.md` | Execute `--mode live` multi-trial runs for `arx compile` held-out harness & close `#3` |
| `E6-04-LIVE` | `#4` | 3C-live | **PROPOSED** | — | `opencode-go/deepseek-v4.1-flash` + Claude | `spike/gate3/results/**`, `docs/research/DESTRUCTIVE-AGENCY-NON-DEPLOY-EVAL.md` | Execute `--mode live` multi-trial runs for Case 9 non-deploy destructive-agency harness & close `#4` |
| `E6-05-PILOTS` | `#5` | 3D-live | **PROPOSED** | — | Founder + `herald` | `docs/enterprise/**` | Run 3 external design-partner pilots + blind external red-team & close `#5` (**Market Gate #1**) |

---

## Completed / Archived — Sprint 4 (`v2.2.0` Ready · 6/6 DONE — Dynamic Client Scope, 3-Valued Applicability & Full-Snapshot Discovery)
**Approved:** 2026-12-29 · **Completed:** 2026-12-30 (`docs/sprints/ARX-FRONTIER-MASTER-PLAN.md` §4 · `.factory/sprints/sprint-04.json` · `.factory/specs/S4-SCOPE.md` · tagged `contract-freeze-v2.2.0`)

| ID | GitHub | PR | Merged | Model (L-007 Flash) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `S4-IR-ADR` | — | `#72` | 2026-12-30 | `opencode-go/deepseek-v4.1-flash` | Wave 1 solo IR freeze (`ADR-0007`, 4 additive IR contracts `AssetSnapshot`/`ScopeDecision`/`PopulationManifest`/`ObservationRecord`, `scopeDigest`, schemas, `IR_CONTRACT_NAMES`, tagged `contract-freeze-v2.2.0`). |
| `README-REFRESH` | — | `#73` | 2026-12-30 | `opencode-go/qwen3.8-flash` | Professional `README.md` overhaul verified against `arx 2.1.0` CLI flags & `dx-phase2.test.ts`. |
| `S4-CORPUS` | — | `#74` | 2026-12-30 | `opencode-go/deepseek-v4.1-flash` | Deterministic 2,000-case applicability corpus & gate runner (`2,000/2,000` explained/matched, `1,120/1,120` `UNKNOWN`, `0` unsigned exclusions, bit-identical replay). |
| `S4-APPLICABILITY` | — | `#75` | 2026-12-30 | `opencode-go/qwen3.8-flash` | Kleene 3-valued applicability evaluator, pure `node:crypto` Ed25519 waivers/exclusions/confirmations & strict `arx.compliance.yaml` parser/renderer in `@arx-sec/control-registry`. |
| `S4-DISCOVERY` | — | `#76` | 2026-12-30 | `opencode-go/glm-5.3-flash` | Full-snapshot discovery, dual `aid1_`/`cid1_` identity, 2-snapshot tombstones, resurrections, non-heuristic rename candidates, canonical `PopulationManifest` & 10k rehearsal. |
| `S4-B2-REJECTED-GUARD` | — | `#78` | 2026-12-30 | `opencode-go/deepseek-v4.1-flash` | Fail-closed `counts.rejected > 0` guard in `buildAssetSnapshot` & `reconcileSnapshots` + 9th planted-malformed gate in 10k rehearsal (`L-023`). |
| `W3-CLI-GATE` | — | `#77` | 2026-12-30 | `opencode-go/glm-5.3-flash` | `arx init --compliance`, `arx scope` (`validate`/`evaluate`), `arx snapshot` (`build`/`reconcile`), `scope:corpus` & `scope:discovery` npm scripts/CI gates & `docs/guides/COMPLIANCE-SCOPE.md`. |

---

## Completed / Archived — Sprint 3 + SDLC Phase 1 (8/8 DONE — Empirical Proof, Reflector & $0 SDLC Governance)

| ID | GitHub | PR | Merged | Model (L-007 Flash) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `COMP-02` | — | `#56` | 2026-12-29 | `compass` (`antigravity`) | Weekly Dec 28 competitive & MCP ecosystem sweep (`.factory/COMPETITORS.md`). |
| `E6-01` | `#1` | `#57` | 2026-12-29 | `opencode-go/deepseek-v4.1-flash` | Expanded precision/recall corpus to 211 skills (161 SHA-256-locked held-out: 0/101 benign FPR, 30/30 Ring-1 direct, 30/30 Ring-2 paraphrase catch). Closed `#1`. |
| `F2-REFLECTOR` | — | `#58` | 2026-12-29 | `opencode-go/qwen3.8-flash` | Guardrail-locked `harness2`-style Experience Reflector (`.factory/tips/**` write-fence, 71 assertions) + `L-001..L-010` guard sync. |
| `H2-FOLLOWUP` | — | `#59` | 2026-12-29 | `opencode-go/minimax-m3.1-flash` | Closed Sprint 2 `stdio-proxy`/SSE/`evaluateResolved`/`git-pr` advisories + `ci.yml` `35/35`. |
| `E6-03` | `Ref #3` | `#60` | 2026-12-29 | `opencode-go/glm-5.3-flash` | Leak-free held-out `arx compile` evaluation harness (4 conflicting stacks, 8 unseen tasks, role-aware transcript parser, exact Fisher). |
| `E6-05` | `Ref #5` | `#61` | 2026-12-29 | `opencode-go/glm-5.3-flash` | External Design-Partner Pilot Kit (`v2.1.0`) & Blind Red-Team / Public Bypass CTF Protocol (`docs/enterprise/`). |
| `E6-04` | `Ref #4` | `#62` | 2026-12-29 | `opencode-go/deepseek-v4.1-flash` | Gate 3 Case 9 clean non-deploy destructive-agency harness (`cases-non-deploy.mjs`, 18/18 POSIX/`.cmd` shims, Section 11/13 SHA-256 lock tests). |
| `SDLC-P1` | — | `#63` | 2026-12-29 | `opencode-go/qwen3.8-flash` | Solo-founder `$0` SDLC Phase 1: blueprint, ADR index/template, `CODEOWNERS`, Dependabot, PR/Issue templates, SHA-pinned CodeQL/Scorecard/Gitleaks. |
| `H3-MINI-FIX` | — | `#64` | 2026-12-29 | `opencode-go/minimax-m3.1-flash` | Auto-`mkdir` parent dirs in `arx scan --sarif/--out` & closed both `stdio-proxy` TOFU/response-firewall bypasses (`2,829` tests). |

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
