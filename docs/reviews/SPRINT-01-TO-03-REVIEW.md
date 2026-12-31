# Sprint 1–3 Development Review (`v2.1.0` & Empirical Proof Foundation)

**Period:** 2026-12-16 to 2026-12-29 · **Release Shipped:** `v2.1.0`  
**Status:** Sprint 1 **DONE (10/10)** · Sprint 2 **DONE (6/6)** · Sprint 3 **Engineering DONE (8/8), Market Gate #1 OPEN (`#3`, `#4`, `#5`)**

---

## Sprint 1 — Hardening Closure, P0 Harness Core & Bot Factory v2 (`#18–#27`, PRs `#28–#49`)

### What Shipped
- **Closed 100% of Bucket B security issues (`#18–#27`):** atomic `tools/list` hydration (`McpArgGuard`), DNS-pinning dispatchers in generated TS/Python wrappers, RFC 5816 `ESSCertID`/`ESSCertIDv2` + CA `pathLenConstraint`, `WeakSet` brand on verified playbooks, exact-host `graph-diff.ts`, Azure Key Vault label validation, transparent egress proxy ECH `0xfe0d` rejection & DNS rate-limiting, Windows AppContainer `HANDLE_LIST` & BatBadBut guard, control-plane DNS-pinned delivery + HA Postgres wiring, and `pg-wire` `SCRAM-SHA-256-PLUS` channel binding with live TLS Postgres 16 e2e tests.
- **Closed P0 Harness Holes:** wired `runDualOracleVerification` as mandatory **Gate 2.5** in `packages/verifier-kernel/src/pipeline.ts`; removed LLM-controlled `declaredNewCommands` in favor of Ed25519-signed `CommandAllowlist`; expanded `scripts/ci-guards.mjs` to all 16 packages + docs/README; self-pinned `.factory/scripts/verify-pr.mjs` via SHA-256; defaulted `budget-guard.mjs` to fail-closed.
- **Stood up 6-Bot Factory v2:** `dag-engine.mjs`, `guard-compiler.mjs`, `architect` & `sentinel` specs, daily Founder standup (Issue `#39`), and **L-007 Flash-First** default model rule.

---

## Sprint 2 — Harness Confinement, Egress, Watchman v5 & MCP `2026-07-28` (PRs `#50–#55`)

### What Shipped
- **Host Isolation (`#50`):** ephemeral `HOME`/`USERPROFILE`/`APPDATA`/`XDG_*` decoy tree + `ARX_HOST_HOME` stripping + fail-closed `unsafeFixture` (1,000/1,000 isolation probes).
- **Ring-3 Response Firewall (`#51`):** cross-line sliding & whitespace-collapsed inspection, `resources/read`/`notifications/*`/`elicitation/create` coverage, default-deny `sampling/createMessage`.
- **Cross-File AST Diff-Guard (`#52`):** ESM/CJS/Python sink-export tracking, `fromCharCode`/`chr()` folding, A8 vendor/endpoint/tenant independence.
- **IPv6 Transition Egress Defense (`#53`):** full mapped/SIIT/6to4/Teredo/NAT64 classifier parity across `sandbox` and `cedar-proxy`, DNS-rebinding & empty-DNS fail-closed guards (~2,800-probe corpus).
- **Watchman v5 Adversarial Gate (`#54`):** `35/35` seeded attacks blocked, `720/720` sink mutations blocked (`0` false-ACCEPT), `720/720` harmless twins accepted (`0` false-REJECT), `240/240` forged `FindingProof`s rejected, `52/52` bit-identical replays.
- **MCP `2026-07-28` Stateless Core (`#55`):** `server/discover` Cedar gating, `Mcp-Method`/`Mcp-Name`, WHATWG `SseFramer`, RFC 9207 `iss` & RFC 8707 `aud` OAuth validation (backward compatible with `2025-*`).

---

## Sprint 3 — Empirical Proof Harnesses, Reflector & `$0` SDLC Phase 1 (PRs `#56–#64`)

### What Shipped
- **211-Skill Held-Out Precision/Recall Corpus (`#57`, closed `#1`):** 161 SHA-256-locked held-out skills (`0/101` benign FPR, `30/30` Ring-1 direct recall, `30/30` Ring-2 paraphrase catch).
- **Guardrail-Locked Experience Reflector (`#58`):** `harness2`-inspired `.factory/scripts/experience-reflector.mjs` with strict `.factory/tips/**` write-fence (symlink/junction/hardlink hardened, 71 assertions) + `L-001..L-010` synced.
- **Leak-Free Eval Harnesses (`#60`, `#62`):** held-out `arx compile` eval harness (`benchmarks/compile-eval/`, 4 stacks, 8 unseen tasks, role-aware transcript parser) and Gate 3 Case 9 clean non-deploy destructive-agency harness (`spike/gate3/cases-non-deploy.mjs`, 18/18 real POSIX/`.cmd` shims).
- **External Pilot & Red-Team Kit (`#61`):** `docs/enterprise/DESIGN-PARTNER-PILOT-KIT.md` & `BLIND-REDTEAM-AND-CTF-PROTOCOL.md`.
- **Solo-Founder `$0` SDLC Phase 1 (`#63`):** `docs/sdlc/SOLO-FOUNDER-SDLC-BLUEPRINT.md`, `docs/adr/`, `CODEOWNERS`, `dependabot.yml`, PR/Issue templates, SHA-pinned CodeQL/Scorecard/Gitleaks workflows.
- **Targeted Follow-Ups (`#59`, `#64`):** closed Sprint 2 `stdio-proxy` TOFU/response-firewall & SSE edge cases + `arx scan` auto-`mkdir`.

### Still Open From Sprint 3 (Tracked Under `Market Gate #1`)
- **Issue `#3`:** Execute `--mode live` multi-trial LLM runs for `benchmarks/compile-eval/` and publish results.
- **Issue `#4`:** Execute `--mode live` multi-trial LLM runs for `spike/gate3/cases-non-deploy.mjs` and publish results.
- **Issue `#5`:** Run 3 external design-partner pilots + 1 external auditor review / blind red-team.
