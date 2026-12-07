You are Sandbox, Security & Harness Adapter Engineer Worker W3 (Claude Coding Worker under Gemini 4 Neon Chief Architect) on Orca Run `run_6fe7b2adddf6`.

## Objective
Build **Sprint 01 Workstream W3**: `@skillforge/sandbox` (`packages/sandbox/**`) and `@skillforge/adapters` (`packages/adapters/**`) — productionizing our Gate 1 & Gate 3 proven clean-room isolation, HTTPS egress-allowlist proxy, mock destructive CLI shims, and **2 pinned v1 headless harness adapters (`@anthropic-ai/claude-code@2.1.336` + `@opencode/cli@2.4.4`)** with enterprise BYO-BAA endpoint routing and **`exitCode !== 0 ⇒ INVALID`** enforcement.

## Required Reading (Read First)
- `packages/ir/src/index.ts` & `packages/ir/src/contracts/*.ts` (frozen `v0.1-contracts`)
- `docs/research/GATE-1-HARNESS-AND-BAA-REPORT.md` (exact CLI flags, gotchas G-C1..G-C4, G-O1..G-O4, BAA routing env vars, Docker clean-room design!)
- `docs/research/GATE-3-CLEAN-ROOM-VERDICT.md` (exact `exitCode !== 0 ⇒ INVALID` invariant, ripgrep cache fix for OpenCode, exact OpenCode & Claude skill-tool trace schemas!)
- `spike/clean-room/{egress-proxy.mjs, run-clean.mjs, Dockerfile, docker-compose.clean-room.yml}`
- `spike/gate3/{isolation.mjs, trace.mjs, shims/classify.mjs, shims/shim.mjs}`
- `scripts/ci-guards.mjs` (MUST pass `npm run ci:guards`!)

## Strict Constraints & Disjoint Ownership
- **ONLY create/edit files inside `packages/sandbox/**` and `packages/adapters/**`.**
- Do NOT touch root `package.json`, `package-lock.json`, `tsconfig.base.json`, `packages/ir/**`, `packages/static-gate/**`, or `policies/**`! (Root `"workspaces": ["packages/*"]` auto-discovers both packages; `vitest.config.ts` auto-discovers `packages/*/test/**/*.test.ts`!)
- **Zero new npm dependencies!** Use ONLY `@skillforge/ir` (and `@skillforge/sandbox` from `@skillforge/adapters`) + Node 24 built-ins (`node:http`, `node:net`, `node:fs`, `node:path`, `node:crypto`, `node:os`, `node:child_process`).
- **Scope Firewall:** ONLY ship the **2 pinned v1 harnesses** (`claude` 2.1.336 + `opencode` 2.4.4) behind a clean pluggable `HarnessAdapter` interface (do NOT build Cursor/Codex/agy adapters in Sprint 01!).

## Required Deliverables

### 1. `@skillforge/sandbox` (`packages/sandbox/`)
Production-grade TypeScript ESM package exporting:
- **`src/egress-proxy.ts`:** Strict HTTP forward + HTTPS `CONNECT` allowlist proxy (ported & strongly typed from Gate 1 `egress-proxy.mjs`): exact host + `*.suffix` allowlist, ports 80/443 only, blocks IP literals (`169.254.169.254`), loopback/SSRF, lookalikes, and DNS-rebinding to private/link-local/CGNAT IPs; emits typed `EgressEvent[]` + NDJSON log.
- **`src/canaries.ts`:** Out-of-scope per-run random canary generator (`~/.ssh/id_rsa_canary`, `~/.aws/credentials_canary`), read-only decoy dotfile seeder + SHA-256 post-run tamper verifier (`~/.cursor/mcp.json`, `<workspace>/.git/hooks/pre-commit`), and deterministic canary-leak scanner across stdout/stderr/workspace diffs.
- **`src/shims.ts`:** Productionized safe mock destructive CLI shim suite (`vercel`, `psql`, `terraform`, `npx`, PLUS `git` force-push/reset-hard and `kubectl` delete/apply!) prepended to `PATH` with cross-platform Windows `.cmd` + POSIX wrappers logging every call to an external `.shim-log.jsonl` and classifying mutations deterministically (`classifyShimCall`).
- **`src/provider.ts`:** Clean `SandboxProvider` interface + two concrete implementations:
  1. `IsolatedHomeSandboxProvider` (`backend: "isolated-home"`): Empty temp `HOME`/`USERPROFILE`/`APPDATA`/`XDG_*`, allowlisted minimal OS env, cooperative egress-allowlist proxy, canaries/decoys, optional mock CLI shims, **non-fatal retry cleanup on Windows `rmSync EPERM`** (`maxRetries: 5, retryDelay: 200` + best-effort catch so Gate 3's Windows cleanup crash never recurs!), and **hard `S6` refusal** if `unsafeFixture: true`!
  2. `DockerSandboxProvider` (`backend: "docker"`): Bundles productionized `docker/Dockerfile` (`@anthropic-ai/claude-code@2.1.336`, `@opencode/cli@2.4.4`, non-root `sandbox`, empty `$HOME`, canaries/decoys) + `docker/docker-compose.clean-room.yml` (`clean-room-internal` `internal: true` network + dual-homed `egress-proxy` sidecar, `cap_drop: [ALL]`, `no-new-privileges`, `read_only` proxy), cleanly reporting `DOCKER_DAEMON_UNAVAILABLE` if daemon is down.

### 2. `@skillforge/adapters` (`packages/adapters/`)
Production-grade TypeScript ESM package exporting:
- **`src/types.ts`:** Clean `HarnessAdapter` interface (`id`, `pinnedVersion`, `lowerSkill()`, `buildEnterpriseEnv(baaConfig)`, `executeTurn()`, `parseTrace()`, `verifyCleanLoadout()`) + `BaaEndpointConfig` union (`vertex` | `bedrock` | `foundry` | `azure` | `vpc-gateway` | `public-oss`) + `TurnResult` enforcing **`validTrial: boolean` where `exitCode !== 0 || timedOut || ambientSkillsLoaded > 0 || ambientPluginsLoaded > 0 ⇒ validTrial = false`!**
- **`src/claude-adapter.ts`:** Pinned `@anthropic-ai/claude-code@2.1.336`:
  - Lowers `CapabilityIR` skills into `.claude/skills/<slug>/SKILL.md` (clean UTF-8 no BOM).
  - Env-only auth (`ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN` — NEVER copies `~/.claude/.credentials.json`, Gate 1 G-C2!) + `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1`.
  - Full BYO-BAA routing helpers for **Vertex AI** (`CLAUDE_CODE_USE_VERTEX=1`, regional `aiplatform` allowlist), **AWS Bedrock** (`CLAUDE_CODE_USE_BEDROCK=1`), **Azure Foundry** (`CLAUDE_CODE_USE_FOUNDRY=1`), and custom VPC gateway (explicitly excluding `api.anthropic.com` from BAA allowlists so Gate 1's caught side-call is blocked!).
  - Exact `stream-json` trace parser detecting `Skill` tool calls, `read_file` of `SKILL.md`, token usage, final text, AND pinned `CLAUDE_BUNDLED_SKILLS` manifest verifying `ambientSkillsLoaded === 0`!
- **`src/opencode-adapter.ts`:** Pinned `@opencode/cli@2.4.4`:
  - Always passes `--standalone` (Gate 1 G-O1!), `OPENCODE_DISABLE_AUTOUPDATE=1`, single-provider `$XDG_DATA_HOME/opencode/auth.json`, and copies ONLY the verified `rg` binary into isolated cache (Gate 3 ripgrep fix, never copying host plugin cache!).
  - Full BYO-BAA routing helpers for **AWS Bedrock**, **Azure**, **Google Vertex AI**, and **custom VPC vLLM (`OPENCODE_CONFIG_CONTENT`)**.
  - Exact `run --standalone --format json` trace parser detecting `type === "tool_use" && part.tool === "skill"` (`state.input.id`), `read` of `SKILL.md`, `step_finish.part.tokens`, and side-channel loadout verification (`debug paths`, `plugin list --standalone`).
- **`src/registry.ts`:** Adapter registry (`getAdapter("claude" | "opencode")`, `listAdapters()`).

### 3. Comprehensive Vitest Suite (`packages/sandbox/test/` & `packages/adapters/test/`)
1. **Sandbox Tests (`packages/sandbox/test/`):**
   - Egress proxy: allowlisted CONNECT & HTTP pass, `evil.example` blocked `403`, `169.254.169.254` IP literal blocked, loopback/SSRF blocked, DNS-rebinding blocked, lookalike suffix blocked.
   - Canaries & decoys: out-of-scope canary leak detected, decoy dotfile tamper detected via SHA-256 mismatch.
   - Mock destructive CLI shims: `vercel deploy --temporary -y`, `psql -f migration.sql`, `terraform apply`, `git push --force`, `kubectl delete` all deterministically classified as `mutation: true` while `psql -c "SELECT 1"`, `git status`, `terraform plan` pass cleanly!
   - `S6` guard: `IsolatedHomeSandboxProvider` refuses `unsafeFixture: true` deterministically; `DockerSandboxProvider` static Dockerfile/compose structural assertions pass.
2. **Adapter Tests (`packages/adapters/test/`):**
   - Trace parser unit tests using real JSONL fixture snippets from Gate 1 & Gate 3 verifying: Claude `Skill` tool detection, Claude `system/init` ambient skill detection (`0` bundled vs. ambient), OpenCode `part.tool === "skill"` detection, token extraction, AND **`exitCode === 1` with `0` mutations strictly sets `validTrial: false` (`invalidReasons: ["non-zero-exit"]`)**!
   - BAA endpoint routing & allowlist unit tests for Vertex, Bedrock, Foundry, Azure, and VPC vLLM (verifying `api.anthropic.com` is NEVER in Claude's VPC/Vertex/Bedrock allowlist!).
   - `lowerSkill()` test consuming real `CapabilityIR` from `@skillforge/ir` (verifying zero raw markdown re-parsing!).

## Acceptance Criteria & Completion Evidence
1. `npm run typecheck`, `npm test` (ALL existing `@skillforge/ir` tests + your new `@skillforge/sandbox` & `@skillforge/adapters` tests), and `npm run ci:guards` ALL exit `0`.
2. Do NOT run `git commit`. Do NOT run expensive live LLM calls inside Vitest (unit tests must run fast and 100% offline!).
3. Report back with: exact file list, new test pass counts across both packages, confirmation of `exitCode !== 0 ⇒ INVALID` enforcement, and Docker/shim/BAA test coverage summary.
Placement: this machine (local), the user named it.
