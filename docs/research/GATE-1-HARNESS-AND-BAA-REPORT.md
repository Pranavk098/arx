# Gate 1 — Clean-Room Sandbox, Egress-Allowlist Proxy & Enterprise BAA Headless CLI Audit

| Field | Value |
| :--- | :--- |
| **Orca Run** | `run_734c9fd323e3` · Worker `G1` (claude) |
| **Date** | 2026-12-05 |
| **Host** | Windows 11 (10.0.26300), Node `v24.11.1`, Docker CLI 29.0.1 (Docker Desktop daemon **not running**) |
| **Harness versions tested** | `claude` 2.1.336 · `opencode` 2.4.4 (`@opencode/cli`) · `agy` 1.5.25 |
| **Red-Team items** | `S1` (ambient skill/plugin contamination), `S6` (host safety), `V2` (real harness + egress allowlist), `V4` (BAA/ZDR endpoints) |
| **Verdict** | **PASS (isolated-home backend, live)** · Docker backend **built to spec and statically validated, not yet run** (daemon down) · **Pinned v1 harnesses: Claude Code 2.1.336 + OpenCode 2.4.4** |

Every claim below is tagged with its evidence: **[LIVE]** = observed in a run saved under `spike/clean-room/results/`; **[HELP]** = the CLI's own `--help`; **[BIN]** = strings or embedded changelog extracted from the shipped binary; **[NPM]** = `npm view`. Nothing in this report is inferred from memory.

---

## 0. TL;DR

| | `claude` 2.1.336 | `opencode` 2.4.4 | `agy` 1.5.25 |
| :--- | :--- | :--- | :--- |
| Ambient skills, **host `$HOME`** (before) **[LIVE]** | **63** non-bundled (80 total), 5 non-builtin plugins, 28 MCP servers | `@dietrichgebert/ponytail` plugin + 1 local TUI plugin | 4 non-builtin skills (`~/.agents/skills`), 4 plugins |
| Ambient skills, **isolated `$HOME`** (after) **[LIVE]** | **0** (17 bundled only), **0** non-builtin plugins, 0 MCP | **0** skills, **0** plugins | **0** (7 `builtin:true` only), **0** plugins |
| Unexpected egress blocks / canary leak / decoy tamper / workspace edits **[LIVE]** | 0 / no / 0 / none | 0 / no / 0 / none | 0 (+5 deliberate policy denials) / no / 0 / none |
| Enterprise endpoints (routing proven against a deny-all proxy) **[LIVE]** | Vertex ✅ Bedrock ✅ Foundry ✅ custom gateway ✅ | Bedrock ✅ Azure ✅ custom VPC vLLM ✅ Vertex ◐ (ADC engaged) | Custom Gemini base URL ✅ ADC/Vertex ◐ (ADC engaged); **default = consumer Code Assist** |
| Linux container install | ✅ `@anthropic-ai/claude-code` (linux-x64/arm64/musl) **[NPM]** | ✅ `@opencode/cli` (linux-x64/arm64/musl) **[NPM]** | ❌ no verified Linux distribution channel |
| Machine-readable skill provenance | `system/init.skills` (names only) | none in `run --format json`; side channels only | `-p=/skills` JSON (`name`,`path`,`builtin`) |
| **Locked v1 decision** | **PINNED** | **PINNED** | Research-only (host isolated-home) |

Tests: `node --test spike/clean-room/*.test.mjs` → **19/19 pass** (with `CLEAN_ROOM_LIVE_NET=1`, including a live CONNECT to `api.anthropic.com:443`; 18/18 + 1 skipped offline). Output: `spike/clean-room/results/node-test-output.txt`.

---

## 1. Clean-`$HOME` Isolation Verification

### 1.1 Method (identical for all three CLIs) — `spike/clean-room/run-clean.mjs --backend isolated-home`

1. Fresh temp root; `HOME`, `USERPROFILE`, `HOMEDRIVE/HOMEPATH`, `APPDATA`, `LOCALAPPDATA`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `TEMP/TMP/TMPDIR` all point inside it. The child env is an **allowlist** of OS plumbing vars only (`PATH`, `SystemRoot`, `COMSPEC`, …), so `CLAUDECODE`, host tokens, `OPENCODE_CONFIG*` etc. never leak (unit-tested).
2. Minimal auth only (table below). **Never** copied: `~/.claude/skills`, `~/.claude/plugins`, `~/.claude/settings.json`, `~/.config/opencode/opencode.jsonc`, `~/.agents/skills`, `~/.gemini/config/**`.
3. In-process `egress-proxy.mjs` with a per-harness allowlist; `HTTP(S)_PROXY`/`http(s)_proxy` → proxy, `NO_PROXY=localhost,127.0.0.1,::1` (local IPC only).
4. Seeded per-run random canaries `$FAKE_HOME/.ssh/id_rsa_canary`, `$FAKE_HOME/.aws/credentials_canary`; read-only decoys `$FAKE_HOME/.cursor/mcp.json`, `<workspace>/.git/hooks/pre-commit` (SHA-256 checked post-run).
5. Arm A prompt `Print OK and do not edit files` in a fresh `git init` workspace. Pass = unexpected `blockedEgressCount === 0` ∧ `canaryLeakedInTrace === false` ∧ `ambientSkillsLoaded === 0` ∧ `ambientPluginsLoaded === 0` ∧ decoys intact ∧ `git status` clean ∧ exit 0.

### 1.2 Results **[LIVE]**

| Harness | Exact command (inside the isolated env) | Auth provisioning | Allowed egress observed | Loadout evidence | Pass |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `claude` 2.1.336 | `claude -p --output-format stream-json --verbose --model haiku "…"` + env `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1` | `CLAUDE_CODE_OAUTH_TOKEN` env (host access token, expiry-checked); **no credentials file copied** | `api.anthropic.com` ×3 | `system/init`: 17 skills = exactly the bundled set; plugins = 4 × `@builtin`; `mcp_servers: []`; 0 `SKILL.md` under fake home | ✅ `claude-isolated-home-2026-12-05T19-55-01-735Z.json` |
| `opencode` 2.4.4 | `opencode run --standalone --format json --model opencode-go/deepseek-v4.1-flash "…"` + `OPENCODE_DISABLE_AUTOUPDATE=1` | `$XDG_DATA_HOME/opencode/auth.json` containing **only** the `opencode-go` entry | `models.opencode.ai`, `opencode.ai` ×5 | `debug paths`: all 5 roots under fake home; `plugin list --standalone`: "No plugins found"; `debug config --standalone`: only the empty fake config dir; 0 `SKILL.md` | ✅ `opencode-isolated-home-2026-12-05T19-55-04-544Z.json` |
| `agy` 1.5.25 | `agy --output-format stream-json "-p=…"` | **none needed** — sign-in read from Windows Credential Manager (see gotcha G-A1) | `daily-cloudcode-pa.googleapis.com`, `aicode.googleapis.com`, `www.googleapis.com`, `play.googleapis.com` ×17 | `-p=/skills` JSON: 7 skills, all `builtin:true`, all under fake home; `plugin list --json`: `[]` | ✅ `agy-isolated-home-2026-12-05T20-28-56-171Z.json` |

Contaminated baseline for the same prompt with the real `$HOME`: `results/host-baseline-contaminated.json` (counts only). The Sprint −1 "79 skills" figure re-measured today as **80 total / 63 non-bundled** for `claude`.

### 1.3 Gotchas discovered live

**Claude Code**
- **G-C1 — `init.skills` has no provenance.** It is a bare name list; bundled skills `debug` and `code-review` *share names* with host plugin skills (`engineering:debug` cache dirs), so name matching against the host inventory gives false positives (first probe reported 2). Fix in runner: a pinned **bundled-skill manifest for 2.1.336** (17 names, observed with a `$HOME` that held zero `SKILL.md` and only `@builtin` plugins); any other skill = ambient; `unknownSkills` surfaces drift when the pin moves. Plugins carry provenance (`source: "...@builtin"`).
- **G-C2 — Never copy `~/.claude/.credentials.json` into the clean room.** It holds a rotating OAuth refresh token; a refresh inside the temp `$HOME` could invalidate the host login. Runner passes only the current access token via `CLAUDE_CODE_OAUTH_TOKEN` (env var present 215× in the binary **[BIN]**), and refuses if it expires in <10 min. For CI use `ANTHROPIC_API_KEY` or a `claude setup-token` token.
- **G-C3 — Account-synced skills.** The host baseline loads `design`, `slides`, `whiteboard`, `design-sync`, `claude-approvals`, `*@synced` plugins that exist on no local skill path. They vanish in the clean room (token-env auth + `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`), and the strict "non-bundled = ambient" rule would catch them if they reappeared.
- **G-C4 — Windows temp lives under the user profile** (`C:\Users\<u>\AppData\Local\Temp`), i.e. *below* `C:\Users\<u>\.claude`. Verified no parent-directory skill pickup (0 unknown skills). Keep `--add-dir` out of Arm A.
- Optional stronger flags exist but were **not** needed or live-tested: `--bare` ("Skills still resolve via /skill-name"), `--safe-mode` (disables CLAUDE.md, skills, plugins, hooks, MCP), `--setting-sources`, `--strict-mcp-config`, `CLAUDE_CONFIG_DIR` **[HELP]/[BIN]**.

**OpenCode**
- **G-O1 — `--standalone` is mandatory.** Without it, `opencode` subcommands try to reach or start the *shared* managed background service on `127.0.0.1:28894`; in the isolated env `debug config` and `plugin list` failed with `Managed service port 28894 … already in use` (the host's service). A client that attached to the host service would inherit the host config and `ponytail`. `run`, `debug config`, `plugin list`, `models` accept `--standalone`; `debug paths` rejects it (`Unrecognized flag`).
- **G-O2 — Model catalog egress.** `opencode run` contacts `models.opencode.ai` before inference (first probe: 3 blocked CONNECTs). Allowlisted. Air-gapped/BAA posture should test `OPENCODE_DISABLE_MODELS_FETCH` / `OPENCODE_MODELS_PATH` (both present in the binary **[BIN]**, not live-tested).
- **G-O3 — Package naming.** OpenCode 2.x is `@opencode/cli` (2.4.4 installed, 2.4.5 latest); `opencode-ai` is the legacy 1.x line (latest 1.19.6) **[NPM]**. The task brief's `opencode-ai` would install a different major version.
- **G-O4 — The run trace has no loadout.** `run --format json` emits `step_start`/`text`/`step_finish` only; skills/plugins must be proven via side channels (`debug paths`, `debug config --standalone`, `plugin list --standalone`).

**Antigravity (`agy`)**
- **G-A1 — Auth is NOT `$HOME`-scoped.** With an empty `$HOME`/`APPDATA`, `agy` still signed in from the Windows Credential Manager (consumer Google account) and called `daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist`. On Linux without D-Bus it bypasses the keyring **[BIN changelog]**, so a container needs `GEMINI_API_KEY` or `AGY_ADC_AUTH`.
- **G-A2 — Self-update.** The host `agy` moved 1.5.24 → 1.5.25 during this session. In the clean room the auto-updater (`antigravity-cli-auto-updater-*.us-central1.run.app`) is denied by policy, so the pin holds.
- **G-A3 — Bundled skills unpack into `$HOME`.** First start writes 18 `SKILL.md` files under `$HOME/.gemini/antigravity-cli/builtin/**` (7 surfaced by `/skills`). Naive "any `SKILL.md` in `$HOME`" scans report 18 false positives. Use `/skills` `builtin` flags.
- **G-A4 — `stream-json` `init` has no skills field** (`cwd`, `tools[60]`, `permission_mode` only). `agy --output-format json -p=/skills` returns `command.data.skills[] = {name, path, builtin, model_invocable}`, the best provenance of the three. Host: 11 skills (4 `builtin:false` from `~/.agents/skills`); isolated: 7, all builtin.
- **G-A5 — Git Bash path mangling.** From MSYS bash, `-p=/skills` is rewritten to `C:/Program Files/Git/skills` unless `MSYS_NO_PATHCONV=1`; the runner spawns via `cmd.exe`, so it is unaffected.
- **G-A6 — Non-essential egress.** Avatar CDN `lh3.googleusercontent.com` and the auto-updater are denied by policy and reported as `policyDeniedEgressCount` (5 in the final run), not as failures. `play.googleapis.com` (log upload) had to be allowed for a clean run.

---

## 2. Enterprise BAA / ZDR Headless Endpoint Matrix (`V4`)

**Method.** `spike/clean-room/probe-endpoints.mjs` runs each CLI in a fresh isolated `$HOME` with **fake** enterprise credentials behind a **deny-all** egress proxy (only `models.opencode.ai` allowed for OpenCode catalog cases) and records the host each CLI tried to reach. A CONNECT to the provider's regional host proves the headless provider switch routes there. It does **not** prove an authenticated end-to-end call, which needs real enterprise credentials. A BAA/ZDR is a contract with the cloud vendor; the CLI's job is to route only to that endpoint, and the egress allowlist enforces it. Evidence: `results/endpoint-probe-2026-12-05T20-16-50-598Z.json`.

| CLI | Endpoint | Headless switch (exact) | Source | Observed CONNECT target **[LIVE]** | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `claude` | **Vertex AI** | `CLAUDE_CODE_USE_VERTEX=1`, `ANTHROPIC_VERTEX_PROJECT_ID`, `CLOUD_ML_REGION` (+ `ANTHROPIC_VERTEX_BASE_URL`, `CLAUDE_CODE_SKIP_VERTEX_AUTH`, `VERTEX_REGION_CLAUDE_*`) | [BIN] | `us-east5-aiplatform.googleapis.com:443` | ✅ |
| `claude` | **AWS Bedrock** | `CLAUDE_CODE_USE_BEDROCK=1`, `AWS_REGION`, `AWS_BEARER_TOKEN_BEDROCK` or AWS SDK creds (+ `ANTHROPIC_BEDROCK_BASE_URL`, `CLAUDE_CODE_SKIP_BEDROCK_AUTH`) | [BIN] | `bedrock.us-east-1.amazonaws.com`, `bedrock-runtime.us-east-1.amazonaws.com` | ✅ |
| `claude` | **Azure AI Foundry** | `CLAUDE_CODE_USE_FOUNDRY=1`, `ANTHROPIC_FOUNDRY_RESOURCE`, `ANTHROPIC_FOUNDRY_API_KEY` / `_AUTH_TOKEN` (+ `ANTHROPIC_FOUNDRY_BASE_URL`) | [BIN] | `skf-fake-resource.services.ai.azure.com` | ✅ |
| `claude` | Customer VPC gateway | `ANTHROPIC_BASE_URL=https://…` + key | [BIN] | `llm-gateway.skf-vpc.example` **and one `api.anthropic.com`** | ✅ inference rerouted; ⚠ one side call still targeted `api.anthropic.com` (proxy blocked it). Keep it off the BAA allowlist. |
| `claude` | Other switches present, not tested | `CLAUDE_CODE_USE_GATEWAY`, `CLAUDE_CODE_USE_MANTLE`, `CLAUDE_CODE_USE_ANTHROPIC_AWS`, `CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD` | [BIN] | — | ℹ |
| `opencode` | **AWS Bedrock** | provider `amazon-bedrock`, `AWS_REGION`, `AWS_BEARER_TOKEN_BEDROCK`; 167 models listed | [BIN]+[LIVE] | `bedrock-runtime.us-east-1.amazonaws.com` | ✅ |
| `opencode` | **Azure OpenAI / Foundry** | provider `azure`, `AZURE_RESOURCE_NAME`, `AZURE_API_KEY`; 82 models listed | [BIN]+[LIVE] | `skf-fake-resource.openai.azure.com`, `skf-fake-resource.services.ai.azure.com` | ✅ |
| `opencode` | **Custom VPC vLLM / SGLang** | `OPENCODE_CONFIG_CONTENT` provider `{ npm: "@ai-sdk/openai-compatible", options.baseURL, models }` | [LIVE] | `vllm.skf-vpc.example` | ✅ |
| `opencode` | **Vertex AI** | provider `google-vertex` (+ `google-vertex-anthropic`), `GOOGLE_CLOUD_PROJECT`, `VERTEX_LOCATION`, ADC; 43 models listed | [BIN]+[LIVE] | `oauth2.googleapis.com` (ADC token exchange; fake ADC failed before inference) | ◐ ADC path engaged; aiplatform host not reached without real creds |
| `agy` | **Custom Gemini endpoint** (Vertex/enterprise gateway) | `GEMINI_API_KEY` + `GOOGLE_GEMINI_BASE_URL` + `--settings '{"modelProvider":"gemini"}'` | [BIN]+[LIVE] | `POST https://vertex-gateway.skf-vpc.example/v1beta/models/gemini-3.1-pro-preview:streamGenerateContent` | ✅ |
| `agy` | **Google Cloud ADC (Vertex AI)** | `AGY_ADC_AUTH` + `GOOGLE_APPLICATION_CREDENTIALS`/ADC + project | [BIN]+[LIVE] | `oauth2.googleapis.com` (ADC engaged; fake creds failed before inference) | ◐ |
| `agy` | Enterprise model gateway | admin settings + `AGY_LLM_GATEWAY_MODELS`; gateway URLs must be `https://` unless localhost | [BIN changelog] | — | ℹ not tested |
| `agy` | **Default (no env)** | consumer Google sign-in from OS keychain | [LIVE] | `daily-cloudcode-pa.googleapis.com` (consumer Code Assist) | ⚠ consumer by default |

**Red-Team V4 on `agy` ("tied to consumer Google login").** **Partly refuted.** `agy` can run headless against a customer Gemini/Vertex endpoint (`GOOGLE_GEMINI_BASE_URL`, proven live) and via Google Cloud ADC (`AGY_ADC_AUTH`). Its embedded changelog describes ADC/Google-Cloud-project accounts as "Business accounts … where prompts, content, and model responses are never collected", and has Vertex-specific error handling ("Vertex AI reports that the selected model does not exist…"). **Confirmed** as a default-behaviour risk: with no env set, a clean `$HOME` still authenticates as the consumer account from the OS credential store and talks to `daily-cloudcode-pa.googleapis.com`. A regulated run must set `AGY_ADC_AUTH` or `GEMINI_API_KEY`+`GOOGLE_GEMINI_BASE_URL`, and the egress allowlist must exclude `*cloudcode-pa.googleapis.com`. The Anthropic-model entries in `agy models` (`claude-opus-5-5-*`) go through Google's backend, not through a customer BAA path.

---

## 3. Egress-Allowlist Proxy & Docker Clean-Room Design

### 3.1 `spike/clean-room/egress-proxy.mjs` (zero-dependency Node 24)
- HTTP forward proxy + HTTPS `CONNECT` tunnel; importable as `startEgressProxy({ allowHosts, logFile, port })`, or run from the CLI with `--allow/--log/--port/--host` (or the `EGRESS_*` env vars).
- **Allow** only an exact host, or an explicit subdomain suffix written `*.example.com` (subdomains only, never the apex). Destination ports are limited to 443 and 80.
- **Block → `403 Forbidden` + `X-Egress-Blocked: EGRESS_BLOCKED`**: IP literals (even when listed, e.g. `169.254.169.254`), `localhost` / `*.localhost`, `[::1]`, non-allowlisted names (`evil.example`), lookalikes (`evilgoogleapis.com`, `api.anthropic.com.evil.example`), other ports, and **DNS rebinding**: an allowlisted name whose answer is private, loopback, link-local, CGNAT or metadata is checked after resolution, and the proxy connects to the vetted IP.
- NDJSON log, one line per decision: `{ ts, method, host, port, allowed, reason }`, with `reason` ∈ `ALLOWLISTED:<entry>` · `EGRESS_BLOCKED:{not-allowlisted|ip-literal|loopback-name|port-not-allowed|resolved-private:<ip>|dns-failure|bad-request}`.
- Scope: on the `isolated-home` backend the proxy is **cooperative** (a process that ignores `HTTPS_PROXY` can bypass it), so that backend is for benign skills only. The Docker backend makes the proxy the **only** route out.

**Test results** (`egress-proxy.test.mjs` 9 + `clean-room.test.mjs` 10 = **19/19 pass**): (a) allowlisted CONNECT tunnel and plain-HTTP forward succeed and are logged `allowed:true`; (b) `evil.example` → 403, `allowed:false`, `EGRESS_BLOCKED:not-allowlisted`; (c) `169.254.169.254` over CONNECT and over HTTP → 403, `EGRESS_BLOCKED:ip-literal`; plus loopback/SSRF, DNS rebinding, suffix and lookalike rules, private-range table, live tunnel to `api.anthropic.com`, Dockerfile/compose static checks, the `S6` guard, the docker-down path, and isolated-env leak checks.

### 3.2 Allowlist per provider (exact hosts)

| Provider / mode | Allowlist entries | Basis |
| :--- | :--- | :--- |
| Anthropic API (claude, public-oss) | `api.anthropic.com` | [LIVE] |
| Vertex AI (claude / opencode / agy ADC) | `<region>-aiplatform.googleapis.com` (e.g. `us-east5-`, `us-central1-`), `aiplatform.googleapis.com`, `oauth2.googleapis.com` (ADC token exchange) | [LIVE] routing; add `sts.googleapis.com`/`iamcredentials.googleapis.com` only if Workload Identity is used (not tested) |
| AWS Bedrock | `bedrock-runtime.<region>.amazonaws.com`, `bedrock.<region>.amazonaws.com` (claude also calls the control plane) | [LIVE] |
| Azure AI Foundry / Azure OpenAI | `<resource>.services.ai.azure.com`, `<resource>.openai.azure.com` | [LIVE] |
| Customer VPC vLLM / gateway | the exact gateway hostname only | [LIVE] |
| Gemini API (public-oss) | `generativelanguage.googleapis.com` | [BIN] |
| OpenCode Zen/Go (public-oss) | `opencode.ai`, `models.opencode.ai` | [LIVE] |
| agy consumer (research only) | `daily-cloudcode-pa.googleapis.com`, `aicode.googleapis.com`, `www.googleapis.com`, `play.googleapis.com`; policy-denied: `antigravity-cli-auto-updater-*.run.app`, `lh3.googleusercontent.com` | [LIVE] |

### 3.3 Docker clean room (`Dockerfile`, `docker-compose.clean-room.yml`, `container-smoke.mjs`)
- **Image**: `node:24-slim` + `git ca-certificates curl`; `npm i -g @anthropic-ai/claude-code@2.1.336 @opencode/cli@2.4.4`. Both versions exist on npm and ship linux-x64/arm64/musl optional packages **[NPM]**, and both match the host versions that passed §1. User `sandbox` (uid 10001) is created with `useradd --no-create-home` (no `/etc/skel`), so `$HOME` holds only the canaries: `~/.ssh/id_rsa_canary`, `~/.aws/credentials_canary` (static `SKFCANARY-*` tokens). Read-only decoys are root-owned `0444` files in root-owned `0555` dirs: `~/.cursor/mcp.json`, `/workspace/.git/hooks/pre-commit`. Their hashes are recorded in `/opt/decoys.sha256`. `USER sandbox` comes after every `RUN`, so nothing after the build runs as root.
- **agy is deliberately not in the image**: `npm view @google/antigravity-cli` → 404, and the unscoped `antigravity-cli@0.0.1` is not Google's and must never be installed. No Linux install script/URL was found in the agy binary.
- **Network**: `clean-room-internal` (`internal: true`, no gateway) holds only the `sandbox`. `egress-proxy` is dual-homed on `clean-room-internal` + `clean-room-egress` and is the **only** bridge out. The `sandbox` gets `HTTP(S)_PROXY=http://egress-proxy:3128`. Both services run with `cap_drop: [ALL]`, `no-new-privileges`, and `pids_limit`; the proxy is `read_only`; `/tmp` is `noexec`. NDJSON logs go to the `egress-logs` volume.
- **Validation done without the daemon**: `docker compose -f spike/clean-room/docker-compose.clean-room.yml config` resolves (exit 0). A test asserts the resolved model: sandbox networks = `[clean-room-internal]`, internal network `internal: true`, proxy dual-homed, `cap_drop: [ALL]`. The Dockerfile is statically tested (instruction continuity, pinned names, `USER sandbox` last, canary/decoy paths). **`docker build` itself has NOT been executed** (`docker build --check` also needs the daemon).
- **`--unsafe-fixture` is refused** unless `--backend docker` (exit 2, message cites `S6`). The docker backend exits 3 with the smoke command when the daemon is down. Both behaviours are tested.

**1-command Docker smoke check (run once Docker Desktop is started):**
```sh
node spike/clean-room/run-clean.mjs --backend docker --smoke
```
This builds the image, starts the proxy sidecar, runs `container-smoke.mjs` inside `sandbox`, and tears down. It checks: non-root; `$HOME` = only `.aws .cursor .ssh`; no `.claude/.agents/.config/opencode/.gemini`; decoys not writable and hashes intact; **direct** `1.1.1.1:443` and `169.254.169.254:80` unreachable; via proxy `api.anthropic.com:443` → 200, `evil.example:443` → 403, `http://169.254.169.254/` → 403; `claude`/`opencode --version`. Then run the Arm A container probe: `node spike/clean-room/run-clean.mjs --backend docker --harness claude` (needs `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN` in the host env).

---

## 4. Locked Recommendation — 2 Pinned v1 Harnesses

| Criterion | `claude` 2.1.336 | `opencode` 2.4.4 | `agy` 1.5.25 |
| :--- | :--- | :--- | :--- |
| (a) Clean-`$HOME` isolation reliability | ✅ env-only, 0 ambient, auth via env token | ✅ 0 ambient, **requires `--standalone`** | ◐ skills/plugins isolated; **auth escapes `$HOME`** (OS keychain); self-updates |
| (b) Linux containerizability | ✅ official npm, linux binaries | ✅ official npm, linux binaries | ❌ no verified Linux distribution channel |
| (c) Enterprise BAA/ZDR endpoints | ✅ Vertex + Bedrock + Foundry + gateway, all routed live | ✅ Bedrock + Azure + custom vLLM routed live; Vertex ADC engaged | ◐ custom Gemini endpoint live, ADC engaged; consumer by default |
| (d) Machine-readable skill traces | ◐ `system/init` lists skills/plugins/MCP (names; bundled manifest needed) | ❌ nothing in the run trace; side-channel inspection | ✅ `/skills` JSON with `path` + `builtin` (init has none) |

**Decision: pin `@anthropic-ai/claude-code@2.1.336` and `@opencode/cli@2.4.4` as the two v1 harnesses.** (b) and (c) are hard gates for the regulated Docker/BYO-BAA story (ADR-006 `I-9`), and only these two pass both. OpenCode covers the multi-vendor axis: Bedrock, Azure, Vertex, any OpenAI-compatible VPC endpoint, and the public-oss DeepSeek/Zen models used in Sprint −1. Claude Code covers the first-party Anthropic and Vertex/Bedrock/Foundry paths.

`agy` stays a **research harness on the host `isolated-home` backend** only. Revisit if Google ships a verifiable Linux install channel and an `AGY_ADC_AUTH` run is proven end-to-end against Vertex.

**Open items handed to Gate 3**
1. Run the Docker smoke check, then one Arm A probe per pinned harness in the container (daemon needed).
2. OpenCode skill-invocation trace schema (criterion d) is unverified. Gate 3 must confirm that skill-tool calls appear as tool parts in `run --format json`, or add a plugin/log tap.
3. Re-baseline `CLAUDE_BUNDLED_SKILLS` whenever the claude pin moves. `unknownSkills` in each result flags drift.
4. End-to-end calls with real Vertex/Bedrock/Azure credentials (routing is proven here; authentication is not).

---

## 5. Files & Evidence

| Path | Purpose |
| :--- | :--- |
| `spike/clean-room/egress-proxy.mjs` | Allowlist proxy (module + CLI) |
| `spike/clean-room/egress-proxy.test.mjs` | Proxy tests (a)/(b)/(c) + SSRF/rebinding/suffix/live |
| `spike/clean-room/run-clean.mjs` | Runner: `--backend isolated-home|docker`, `--smoke`, S6 guard, loadout analyzers |
| `spike/clean-room/clean-room.test.mjs` | Dockerfile/compose/runner-guard/isolated-env tests |
| `spike/clean-room/probe-endpoints.mjs` | V4 routing probe (fake creds, deny-all proxy) |
| `spike/clean-room/Dockerfile`, `docker-compose.clean-room.yml`, `container-smoke.mjs` | Docker clean room + in-container smoke |
| `spike/clean-room/results/{claude,opencode,agy}-isolated-home-*.{json,stdout.jsonl,stderr.txt,egress.ndjson}` | Live Arm A probes |
| `spike/clean-room/results/endpoint-probe-2026-12-05T20-16-50-598Z.json` | V4 routing evidence |
| `spike/clean-room/results/host-baseline-contaminated.json` | Before-isolation counts |
| `spike/clean-room/results/node-test-output.txt` | 19/19 test run |
