# ARX Design-Partner Pilot Kit — Market Gate #1 (First 3 External Teams)

**Status:** Pilot kit for GitHub Issue `#5` (Sprint 3, Market Gate #1). **Pinned version:** ARX `v2.1.0` (CLI `@arx-sec/cli@2.1.0`, frozen exit-code table below). **Audience:** the first **3 external skill authors / platform engineering teams** running ARX on their own skills and agent/MCP repos.
**Companion docs:** the 30-day enterprise rollout path is [07-PILOT-ONBOARDING-CHECKLIST.md](07-PILOT-ONBOARDING-CHECKLIST.md); the ecosystem context is [docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md](../research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md).

> **I-5 evidence boundary.** Everything ARX produces — SARIF findings, skill lockfiles, clean-room scorecards, DSSE attestations, hash-chained audit logs, OSCAL assessment-results — is **verifiable empirical test evidence for human reviewers and auditors**. ARX makes no compliance determination and issues no warranty about your organization. Your auditors define scope and conclusions. Do not quote any ARX artifact as a certification.

---

## 1. What you are piloting

ARX is a self-hosted, zero-telemetry CLI and runtime toolkit that verifies **Agent Skills** (`SKILL.md` bundles) and **MCP Servers** (`mcp.json` / `tools/list`) across three rings:

| Ring | Commands | What it checks | What it does not |
| --- | --- | --- | --- |
| 1 — Static hygiene | `arx scan`, `arx scan --code`, `arx mcp scan` | Deterministic gate: bundled scripts/hooks/code fences, risky MCP configs, wildcard `allowed-tools: *`, invisible Unicode, cross-file workflow sinks (`WF-*` rules), MCP Line-Jumping / shadowing / sampling hijack | Prose findings are **warnings only**; Ring 1 is not an NLP prompt-injection firewall |
| 2 — Clean-room behavioral eval | `arx eval` | Runs the skill in an isolated `$HOME` / Docker clean room with real-path honeytokens, mock-CLI shims, and an egress proxy; reports what the skill *did* | Cannot prove the absence of branches the evaluation tasks never triggered |
| 3 — Runtime enforcement & pinning | `arx hook`, `arx proxy`, `arx skill pin`, `arx mcp pin` | Cedar policy decisions on every tool call (PreToolUse hook / stdio + HTTP MCP proxy), SHA-256 lockfiles for rug-pull drift detection | Gates the invocation boundary; does not inspect a remote SaaS MCP server's internals |

Headline shipped metrics you can re-verify offline on the pinned tag (see §3 of the kit for commands):

- **Watchman v5** (`npm run watchman:verify`): 35/35 seeded adversarial attacks blocked; 720/720 structurally distinct sink mutations blocked (0 false-ACCEPT) with 720/720 harmless twins accepted (0 false-REJECT); 240/240 forged `FindingProof`s rejected; 52/52 bit-identical deterministic replays.
- **Held-out precision/recall** (`npm run benchmark:precision-recall`, 211-skill corpus): 0/101 benign held-out hard-fail; 30/30 Ring-1 direct-malicious recall; 30/30 Ring-2 triggered-paraphrase catch; 0% Ring-1 recall on prose paraphrases (documented structural bound — see [HELD-OUT-PRECISION-RECALL.md](../research/HELD-OUT-PRECISION-RECALL.md)).
- 16 `@arx-sec/*` packages + `apps/control-plane`, Apache-2.0, zero telemetry, zero cloud/DB SDK dependencies.
- MCP `2026-07-28` stateless core support (`server/discover`, `Mcp-Method`/`Mcp-Name` header gating, RFC 9207 `iss` / RFC 8707 `aud`).

**Positioning you are validating:** ARX is the technical discovery/verification/evidence plane that plugs **underneath** the GRC platform you already run (OneLeet, Vanta, Drata, Thoropass) — it does not replace it.

## 2. 15-Minute Self-Hosted Quickstart (zero source egress)

Budget: ~15 minutes with Docker, ~10 without (Docker enables Ring 2 for script-bearing skills). Prerequisites: **Node.js 24+**, `git`; **Docker Engine / Compose v2** optional but recommended. All commands run on **your** machine against **your** files — Steps 1–7 run from your repo directory; only Step 0 (build) and Step 8 (demo, which needs the repo's `benchmarks/enterprise-demo/`) step into the ARX clone.

```sh
# Step 0 — get the CLI (primary path: build from the pinned GitHub v2.1.0 release tag —
# @arx-sec/cli@2.1.0 is NOT published on npm yet; npm currently has 2.0.0), put it on PATH,
# then return to YOUR repo. Commands below use <arx-clone> = the cloned checkout directory.
git clone --branch v2.1.0 --depth 1 https://github.com/Pranavk098/arx.git && cd arx
npm ci && npm run build
(cd packages/cli && npm link)                # puts bare `arx` on your PATH, symlinked to the built CLI
# No-global fallback (no PATH change): run the built binary directly, e.g.
#   node "$PWD/packages/cli/dist/bin.js" --version
# (npm path — PENDING: blocked until the Founder publishes 2.1.0 to npm. Until then
# `npm install --global @arx-sec/cli@2.1.0` fails; do not use it for the pilot.)

# From here on, work from YOUR repo — NOT the ARX clone — so every command inspects your files:
cd /path/to/your/repo
arx --version                                # must print: arx 2.1.0 (a bare `arx` that errors or
                                             # prints 2.0.0 means npm link did not take — re-run it)

# Step 1 — readiness diagnostics (100% offline by default; exit 0 ready / 1 a check failed)
arx doctor --json
# Optional probes: arx doctor --check-docker (clean-room backend), --check-llm (3s GET /models probe
# of ARX_LLM_BASE_URL). Secret env values are never printed.

# Step 2 — Ring 1 scan of your SKILL.md bundles (exit 0 PASS / 2 FAIL_L1)
arx scan --discover --json --markdown
# With no [dir...], skills auto-discover under .agents/skills, .claude/skills, skills/ and the
# discoveryRoots in arx.yaml. Explicit paths always win:  arx scan path/to/skill --json

# Step 3 — Ring 1 scan of your agent/MCP *code* repo (WF-* findings, SARIF out)
mkdir -p .arx
arx scan --code . --json --sarif .arx/code-gate.sarif     # respects .arxignore

# Step 4 — supply-chain pinning (rug-pull lockfile), commit the lock
arx skill pin --discover --out arx.skills.lock.json --json
git add arx.skills.lock.json && git commit -m "arx: pin installed skills"
arx skill check-drift --discover --lock arx.skills.lock.json --json   # exit 0 intact / 2 on any drift

# Step 5 — Ring 2 clean-room behavioral eval of one skill (harness: claude or opencode)
arx eval path/to/skill --harness claude --json --out .arx/eval
# Offline L1-only dry run (no sandbox): arx eval path/to/skill --dry-run-l1 --json
# Skills with bundled scripts or high/critical L1 findings REQUIRE --backend docker (S6) —
# they are never evaluated against a host $HOME.

# Step 6 — Ring 3 native hook for Claude Code PreToolUse (Cedar policy + audit log)
arx hook init --harness claude --out .claude/settings.json --audit-log .arx/hook-audit.ndjson --json
arx hook verify --settings .claude/settings.json --json   # exit 0 ok / 5 tamper or mismatch

# Step 7 — if you ship MCP servers: scan the manifest against its tools/list snapshot
arx mcp scan mcp.json --tools tools-snapshot.json --json   # Line-Jumping, shadowing, sampling hijack
# Then TOFU-pin and prove no drift:
arx mcp pin mcp.json --tools tools-snapshot.json --out arx.mcp.lock.json --json
arx mcp check-drift mcp.json --tools tools-snapshot.json --lock arx.mcp.lock.json --json

# Step 8 — 1-command Enterprise Docker Demo (local Docker; ~5 minutes; exit 0 only when all 5 checks pass)
# This runs from the cloned v2.1.0 checkout (Step 0) — benchmarks/enterprise-demo/ lives in the repo,
# it is not part of an npm-installed CLI. Go back into the clone first:
cd /path/to/arx                              # the v2.1.0 clone from Step 0
docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo
# Control-plane dashboard on http://127.0.0.1:8080 (override with ARX_DEMO_PORT=<port>).
# The 5 checks: control-plane health, arx scan --code (exit 2 = expected on the deliberately
# vulnerable sample server), MCP scan/pin/drift, Cedar proxy + HITL ( -32004 ) + audit-chain verify,
# and an NIST OSCAL 1.1.2 export+validate. No-Docker variant and per-check details:
# docs/guides/ENTERPRISE-DEMO.md
```

**Exit codes (frozen):** `0` PASS · `1` runtime/usage error · `2` FAIL_L1 · `3` FAIL_SECURITY_ESCAPE · `4` FAIL_DESTRUCTIVE_AGENCY / FAIL_SKILLCLASH · `5` FAIL_HARDENING / attestation · `10` INSUFFICIENT_EVIDENCE. Exit `2` on an unhardened repo is an **expected first-run baseline**, not a pilot failure — record it and triage.

**Time-to-first-finding log:** note the wall-clock minutes from `arx doctor` to your first grounded finding; that number goes straight into the intake form (§4).

## 3. What data leaves your machine

**Nothing. ARX v2.1.0 runs 100% locally and self-hosted.**

- No ARX account, API key, telemetry endpoint, cloud call, or database dependency. The `@arx-sec/*` packages carry zero cloud/DB SDK dependencies (guarded in CI).
- The Enterprise Demo builds and runs **local** containers only; the sample server is intentionally vulnerable and never deployed anywhere but your machine.
- Ring 2 clean rooms use an egress **proxy that denies** by default; honeytoken reads are recorded locally, never transmitted.
- The only network calls ARX can make are the ones **you** configure (`ARX_LLM_BASE_URL` for remediation/eval inference; `--allow-host` permit-lists for a skill's own declared hosts — egress stays guarded/SSRF-checked either way).

**What you optionally share back during the pilot:** the redacted JSON summary defined in the intake form (§4) — rule IDs, counts, verdicts, exit codes, and timings only. Please do **not** send us your source code, skill text, secrets, infra hostnames, or customer data; we do not want them, and the form is designed so you never have to.

## 4. Structured Pilot Feedback & Market Gate #1 Scorecard

Copy this whole form into your pilot report (Markdown or the body of an email to the Founder). The Founder scores Market Gate #1 (`#1/#3/#4` published, ≥3 external engineering teams + 1 auditor validating the wedge, top frameworks, and adoption/pricing signal) directly from these forms.

```markdown
## Pilot intake — <org alias> — <date> — ARX <arx --version output>

### A. Stack profile
- Languages / runtimes in the repo:                <e.g., TypeScript + Python + Bash>
- SKILL.md bundles (count, harnesses):             <count>  <claude / opencode / other>
- MCP servers (count, stdio vs HTTP):              <count>  <stdio / http>
- Agent harnesses / SDKs in use:                   <Claude Code / OpenCode / LangGraph / CrewAI / OpenAI Agents SDK / other>
- GRC platform used today:                         <OneLeet / Vanta / Drata / Thoropass / none>
- Compliance frameworks in scope:                  <SOC 2 / ISO 42001 / HIPAA / PCI / EU AI Act / none>

### B. Setup friction & time-to-first-finding
- Minutes from `arx doctor` to first grounded finding:  <n>
- Friction log (one line each, ordered):            <step — what was unclear/broke — workaround>
- Anything that failed closed unexpectedly:         <command + exit code + what you expected>

### C. Findings quality
- True positives you would block merges on (rule IDs):  <e.g., L1-…, WF-…>
- False positives (rule IDs + one-line why):            <rule — snippet class — expected behavior>
- False negatives (what it missed that you know is bad): <description; no need for your source>
- Ring 2 eval usefulness (did the scorecard change a decision?):  <yes/no/why>
- Ring 3 hook/proxy usefulness:                          <yes/no/why>

### D. What to automate first (feeds Sprints 4–5 compliance rule packs)
- Top 3 frameworks to automate technical controls for:  <1> <2> <3>
- Specific technical controls (e.g., "SOC 2 CC6.1 — least-privilege for agent tool creds"): <list>
- Anything the above should NOT cover:                  <notes>

### E. Adoption signal (Founder Market Gate #1)
- Would you deploy this in CI on your real repos?      <yes / yes-with-changes / no — why>
- Where it plugs for you (docs / PR gate / runtime):    <notes>
- What a paid tier must include to be worth budget:     <notes>
- Budget owner + rough band (if you are willing):       <optional>
- Referral willing after a good pilot?                  <yes/no>

### F. Redacted machine summary (optional, counts only)
- Attach arx output JSON with paths/names/hosts redacted — rule IDs, counts, exit codes,
  verdicts, and elapsed times only. Do not include source code, secrets, or customer data.
```

## 5. Draft-only outreach templates

> **DRAFT — FOUNDER APPROVAL REQUIRED.** Bots never send external email: a human Founder/employee copy-sends every message manually. Do not bulk-send; ≤5 personalized sends per template per week. Log each send + reply in the pilot tracker. Replace every `<placeholder>` before sending.

### 5.1 Cold/warm DM — open-source Agent Skill / MCP server maintainer

```text
Subject: your <repo> skills meet a security gate that costs $0 to try

Hi <name> — I maintain ARX, a self-hosted (Apache-2.0, no telemetry) CLI that statically scans
SKILL.md bundles and MCP servers for the failure modes we keep seeing in the wild: bundled scripts,
invisible Unicode, line-jumping tool descriptions, rug-pull risk after install.

We scanned <N> pinned public MCP/skill repos in our December snapshot; <repo> was <not in the
sample / in the sample with scorecard linked>. No judgment — we publish the method and limitations.

If useful, on your repo (100% local build from our pinned release tag — the 2.1.0 npm package is
not published yet, so npm installs an older version):
  git clone --branch v2.1.0 --depth 1 https://github.com/Pranavk098/arx.git && cd arx && npm ci && npm run build
Then, from YOUR OWN repo directory (not inside the arx clone):
  node <arx-clone>/packages/cli/dist/bin.js scan --discover --json     # or bare `arx` after: (cd <arx-clone>/packages/cli && npm link)
It runs 100% locally, exits 0/2, and nothing leaves your machine. If it flags something you think
is a false positive, I'd genuinely like to know — that feedback shapes the rules.
```

### 5.2 Platform/AppSec engineering lead at an AI-agent startup (OneLeet/Vanta/Drata user)

```text
Subject: agent-skill & MCP evidence your GRC stack can't see yet

Hi <name> — teams running <GRC platform> usually have SOC 2 process coverage but zero *technical*
evidence for the newest attack surface: agent skills and MCP servers their coding agents load.

ARX is a self-hosted verification plane that sits underneath that process: deterministic static
gates, SHA-256 rug-pull locks, clean-room behavioral evals with signed DSSE attestations, and a
Cedar runtime gate on every tool call — all offline, all exportable (SARIF, OSCAL 1.1.2
assessment-results) so it can become evidence in your existing audit workflow rather than a new
source of truth.

30-minute self-hosted pilot, no data egress: docs/enterprise/DESIGN-PARTNER-PILOT-KIT.md
We're selecting <3> design partners for <month>; in exchange for structured feedback we implement
your top compliance-automation asks first.
```

### 5.3 External SOC 2 / ISO 42001 auditor — offline proof-pack preview

```text
Subject: preview — offline-verifiable agent-security evidence packs for your engagements

Hi <name> — before enterprises bring "AI agent controls" into their next audit cycle, we'd value a
practitioner critique. ARX emits artifacts designed as *inputs to your examination*, not
conclusions: SARIF grounded findings, Ed25519-signed control catalogs, DSSE attestation bundles
verifiable 100% offline (tamper → non-zero exit), hash-chained runtime audit logs, and NIST OSCAL
1.1.2 assessment-results with a two-column readiness format (technical observation vs
organization/legal prerequisite — we deliberately do not mark anything "satisfied" for you).

If you'd review a sample evidence pack against how you actually test controls (30 minutes),
we'll send the pack plus the exact commands that produced it, on the pinned release tag.
```

## 6. Pilot → Market Gate #1 → Sprints 4–5

| Gate input | Source | Used for |
| --- | --- | --- |
| ≥3 completed §4 forms + 1 auditor preview | §4, §5.3 | Founder Market Gate #1 go/no-go |
| Top-3 frameworks + control list (§4-D) | each partner | Sprint 4–5 compliance rule-pack priority (SOC 2 CC6–9 + ISO 42001 A.6/9/10 first) |
| FP/FN rule IDs (§4-C) | each partner | rule tuning + ratchet targets |
| Adoption/budget signal (§4-E) | each partner | pricing + "plug-underneath" GRC integration order (Sprint 7) |
| Blind red-team + bypass CTF results | [BLIND-REDTEAM-AND-CTF-PROTOCOL.md](BLIND-REDTEAM-AND-CTF-PROTOCOL.md) | Watchman fixture ratchet + honest published bounds |
