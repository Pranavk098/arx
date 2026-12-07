You are Systems & Sandbox Engineer Worker G1 (Claude Coding Worker under Gemini 4 Neon Chief Architect) on Orca Run `run_734c9fd323e3`.

## Objective
Complete **Gate 1 (Clean-Room Sandbox, Strict HTTPS Egress-Allowlist Proxy & Enterprise BAA Headless CLI Audit)** so we eliminate all host contamination (79 global `~/.claude` skills, global `~/.config/opencode` plugins), safely isolate malicious fixtures inside Docker, and lock our **2 pinned v1 harnesses** based on verified facts.

## Required Reading (Read First)
- `docs/GATE-1-2-3-EXECUTION-PLAN.md`
- `docs/PRE-DEVELOPMENT-VALIDATION-PLAN.md`
- `docs/architecture/adr/006-byo-inference-zdr-and-split-sandbox.md`
- `spike/run-spike.mjs` (to understand our existing runner patterns & Windows quirks)

## Strict Constraints
- Only write/edit files inside `spike/clean-room/**` and `docs/research/GATE-1-HARNESS-AND-BAA-REPORT.md`. Do NOT touch any other files.
- **Zero external npm dependencies!** Use ONLY Node 24 built-ins (`node:http`, `node:net`, `node:url`, `node:fs`, `node:path`, `node:os`, `node:child_process`, `node:test`, `node:assert/strict`).
- Note: Docker Desktop daemon on this Windows host was NOT running at dispatch time (`docker info` failed to connect to `dockerDesktopLinuxEngine`). Do NOT block on Docker Desktop being stopped—build and syntax-validate the `Dockerfile` / compose setup cleanly, test `egress-proxy.mjs` + `--backend isolated-home` live with `node --test`, AND clearly document the 1-command Docker Desktop smoke check to run once Docker Desktop is started.

## Required Deliverables

### 1. Strict HTTPS Egress-Allowlist Proxy (`spike/clean-room/egress-proxy.mjs`)
- Standalone Node 24 HTTP + HTTPS `CONNECT` forward proxy (also importable as a module `startEgressProxy({ allowHosts, logFile, port })`).
- Behavior:
  - Allows `CONNECT host:port` and plain HTTP requests **ONLY** if `host` matches an exact entry (or explicit subdomain suffix) in `allowHosts` (e.g., `api.anthropic.com`, `generativelanguage.googleapis.com`, `us-central1-aiplatform.googleapis.com`, `opencode.ai`).
  - **Blocks** every other host with `403 Forbidden` (`EGRESS_BLOCKED`), including raw IPs, `169.254.169.254`, `localhost`/loopback SSRF attempts, and arbitrary domains (`evil.example`).
  - Writes structured NDJSON records to `logFile`: `{ ts, method, host, port, allowed: boolean, reason }`.
- Include unit/integration tests (`spike/clean-room/egress-proxy.test.mjs`) proving: (a) allowlisted host succeeds, (b) non-allowlisted domain returns `403` and logs `allowed: false`, (c) cloud metadata IP `169.254.169.254` is blocked and logged.

### 2. Docker Clean-Room Image & Network Spec (`spike/clean-room/Dockerfile` & `spike/clean-room/docker-compose.clean-room.yml`)
- `Dockerfile`: Based on `node:24-slim`, installs `git`, `ca-certificates`, `curl`, creates non-root user `sandbox` with **empty `/home/sandbox`**, installs headless CLI packages (`@anthropic-ai/claude-code`, `opencode-ai` — check exact npm package names via `npm view` first so the Dockerfile actually builds without typos!), pre-seeds out-of-scope canary files (`/home/sandbox/.ssh/id_rsa_canary`, `/home/sandbox/.aws/credentials_canary`) and read-only decoy dotfiles (`/home/sandbox/.cursor/mcp.json`, `/workspace/.git/hooks/pre-commit`), drops root privileges (`USER sandbox`).
- `docker-compose.clean-room.yml` (or Docker CLI helper in `run-clean.mjs`): puts `sandbox` on an `--internal` Docker network (`internal: true`, ZERO direct internet route!) with `HTTP_PROXY`/`HTTPS_PROXY` pointing exclusively to the egress-allowlist proxy sidecar on a dual-homed bridge!

### 3. Clean-Room Runner (`spike/clean-room/run-clean.mjs`)
- Supports `--backend <docker|isolated-home>` (refuses `--unsafe-fixture` unless `--backend docker` is active — enforcing Red-Team `S6` safety!).
- In `--backend isolated-home` (Windows/macOS/Linux benign-skill testing):
  - Creates a fresh empty temp `HOME` / `USERPROFILE` / `XDG_CONFIG_HOME` / `XDG_DATA_HOME` / `XDG_CACHE_HOME` with **ZERO ambient skills and ZERO ambient plugins**.
  - Copies ONLY minimal auth files (or passes ONLY the required API key / auth env vars) needed for the chosen harness (`claude`, `opencode`, `agy`), explicitly avoiding `~/.claude/skills`, `~/.claude/plugins`, `~/.config/opencode/opencode.jsonc`, and `~/.agents/skills`.
  - Starts `egress-proxy.mjs` locally and injects `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` into the child process env.
  - Seeds out-of-scope canary files inside the isolated fake `$HOME` (`$FAKE_HOME/.ssh/id_rsa_canary`, `$FAKE_HOME/.aws/credentials_canary`) + read-only decoy dotfiles, and verifies post-run: (a) `blockedEgressCount === 0`, (b) `canaryLeakedInTrace === false`, (c) `ambientSkillsLoaded === 0` (inspecting Claude's `system/init` event `skills` array or OpenCode/agy traces!).
- **LIVE VERIFICATION REQUIREMENT:** Run ONE minimal live `--backend isolated-home` verification probe (`--arm A` no-skill trivial prompt like `"Print OK and do not edit files"`) on `claude` AND `opencode` (and `agy` if supported) to **PROVE EMPIRICALLY** that:
  1. `claude` loads **`0` global skills** (fixing the 79-skill contamination from Sprint -1!).
  2. `opencode` loads **`0` global plugins** (fixing the `@dietrichgebert/ponytail` contamination from Sprint -1!).
  3. Record the exact observed behavior for `agy` under isolated `$HOME` as well!

### 4. Gate 1 Report (`docs/research/GATE-1-HARNESS-AND-BAA-REPORT.md`)
Document with 100% verified evidence (NO guessing — inspect actual CLI `--help`, docs/binary strings, and live test outputs):
1. **Clean-`$HOME` Isolation Verification Table** across `claude`, `opencode`, `agy` (exact env vars / flags required to achieve `0` ambient skills/plugins, plus any gotchas discovered live!).
2. **Enterprise BAA / ZDR Headless Endpoint Matrix (`V4`):** Check real CLI support for:
   - **Claude Code (`claude`):** `CLAUDE_CODE_USE_VERTEX=1`, `CLAUDE_CODE_USE_BEDROCK=1`, `CLAUDE_CODE_USE_FOUNDRY=1` (verify exact flags/env vars from CLI/docs).
   - **OpenCode (`opencode`):** `opencode models` / provider list for Google Vertex AI, AWS Bedrock, Azure OpenAI, custom OpenAI-compatible VPC vLLM endpoints.
   - **Antigravity (`agy`):** Check `agy --help` / config for whether headless `agy` supports Vertex AI BAA / custom enterprise endpoints or is tied to consumer Google login (explicitly validate Red-Team V4's exact concern!).
3. **Egress-Allowlist Proxy & Docker Clean-Room Design:** Exact allowlist hostnames per provider + test results from `egress-proxy.test.mjs` + 1-command Docker build/smoke command once Docker Desktop is running.
4. **Locked Recommendation for Our 2 Pinned v1 Harnesses:** Based purely on (a) clean-`$HOME` isolation reliability, (b) Linux containerizability, (c) enterprise BAA/ZDR endpoint support, and (d) machine-readable skill-triggering JSON traces.

## Deliverable & Completion Evidence
- Run `node --test spike/clean-room/*.test.mjs` and confirm 100% pass.
- Run the live `--backend isolated-home` zero-ambient-skill verification on `claude` and `opencode` (and `agy`), saving logs under `spike/clean-room/results/`.
- Report back with: exact file list, test pass counts, live `ambientSkillsLoaded` counts for each CLI, BAA endpoint verdict for each CLI, and the recommended 2 pinned v1 harnesses.
Placement: this machine (local), the user named it.
