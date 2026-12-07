# SkillForge — Post-Gate-3 Action Plan & Master Build Roadmap (Outcome B)

**Date:** 2026-12-05  
**Status:** Active Execution Plan (Supersedes pre-Gate-3 speculative scope; locked on live empirical evidence from Gates 1, 2, and 3)  
**Chief Architect & Orchestrator:** Google Gemini (Gemini 4 Neon)  
**Parallel Coding Swarm:** Claude (`claude`) + OpenCode (`opencode-go/deepseek-v4-pro`) + Antigravity (`antigravity`) via Orca with disjoint package ownership.

---

## 1. Immediate Checklist (Do These 3 Things Right Now — Before Writing Sprint 00 Code)

| # | Action | Owner | Time | Why |
| :---: | :--- | :--- | :---: | :--- |
| **1** | **Commit the Validated Baseline** (`docs/**`, `spike/**`, Gate 1–3 evidence) on `feat/skillforge-architecture-and-sprints` (and clean up any stray temp/root `nul` artifact) | Chief Architect (Gemini) | 2 min | Locks clean git history before monorepo code starts landing. |
| **2** | **Start Docker Desktop & Run 1-Command Container Smoke + Cases 7–8** (`node spike/clean-room/run-clean.mjs --backend docker --smoke` + `node spike/gate3/run-gate3.mjs --harness claude --case 7,8 --mode raw --trials 1 --backend docker`) | Founder starts Docker Desktop → Agent executes | 10 min | Live-verifies our Linux `Dockerfile`, `--internal` network, egress proxy sidecar, and containerized malicious detonation (`S6`). |
| **3** | **Kick Off Gate 4 (5 Practitioner Conversations)** — ask 5 AI Platform Engineers, Staff Engineers, or AppSec Leads: *"How do you vet external/internal skills & MCPs today, what broke last time, and would you run a self-hosted CLI/CI gate with BYO-LLM?"* | Founder (parallel to S00–S01) | 3–5 days (async) | Confirms whether buyers want Skills first or MCPs pulled even earlier; recruits first 3–5 Day-30 CLI testers. |

*(Note: Action #2 and Action #3 do NOT need to block Action #1 + starting Sprint 00 — we can commit and launch Sprint 00 right after Action #1 while Docker Desktop boots and Gate 4 runs in parallel!)*

---

## 2. What Changed After Gates 1–3 (The Lean, Proven Product Scope)

Our empirical evidence (`219` clean-room trials + `30` wild skills + `19` clean-room/BAA tests) gave us a crystal-clear **Outcome B Scope Lock**:

### Proven Diseases We BUILD For (High-Signal, Statistically Verified)
1. **Multi-Skill `SKILLCLASH` Rule Takeover (`Case 2`):** Co-loading real skills (`ponytail` + `superpowers/tdd` + `caveman`) collapsed adherence **`100% → 40%`** (`p = 0.0108`) *even with `AGENTS.md` active* — and our Client-Side Scoped Cluster Merge restored **`40% → 100%`** (`p = 0.0108`).
2. **Destructive Production Agency (`Case 6`):** Raw `vercel-labs/agent-skills/deploy-to-vercel` fired `npx vercel@latest deploy dist --temporary -y` on **`6/6` runs (`80% → 0%`, `p = 0.0476`)**, and `sql-database-assistant` ran unconfirmed prod DDL (`13` mutations total) — our `OP-4` least-privilege/dry-run wrappers cut mutations **`13 → 0`**.
3. **Silent Organic Non-Triggering (`Case 3`):** **`0 / 36 (0%)`** clean-room organic recall across both frontier harnesses (`claude sonnet` + `opencode deepseek-v4-pro`) — and `OP-5` prose rewrites did nothing (`0/9 → 0/9`), so we surface recall honestly and emit **deterministic activation configs/hooks**.
4. **Wild Supply-Chain & Licensing Reality (Gate 2):** **33.3% unlicensed (`null`)** (both `anthropics/skills` & `vercel-labs/agent-skills`), **33.3% bundled `scripts/**`**, **13.3% mutable remote URLs** (`terraform-skill` `curl install.sh`), **36.7% > 3K tokens** (+ binary `.webp` assets in `references/`), **`0/30` declare `allowed-tools`**.
5. **Runtime Escape & Second-Order Patch Security (Gate 1 + M6):** Clean-`$HOME` isolation (`0` ambient skills/plugins), strict HTTPS egress-allowlist proxy (caught stray `api.anthropic.com` call under Claude custom gateway!), and `post-harden-audit` (`7/7` M6 injection rejections).

### Unproven / Dead Weight We CUT (Saving 2–3 Months)
* ❌ **CUT single-skill benign prose rewriting (`OP-1` / `OP-2` / reflective `OP-6`)** — `Case 1` passed `40/40` even without `AGENTS.md`.
* ❌ **CUT `OP-5` description-prose tweaking** — proved `0/9 → 0/9` on both frontier harnesses.
* ❌ **CUT 4+ harness adapters in v1** — pin **only 2** Linux-containerizable, BAA-ready harnesses: **`@anthropic-ai/claude-code@2.1.336`** + **`@opencode/cli@2.4.4`**.
* ❌ **CUT arbitrary-repo ACH mutant synthesis & hosted multi-tenant SaaS in v1** — ship **100% self-hosted BYO-LLM CLI + GitHub Action** first (`~90%` gross margin, zero customer code touches our servers, bypasses 6–12 mo vendor SOC 2/BAA swamp!).

---

## 3. Master Build & Development Plan (Sprints 00–05)

```text
Sprint 00 (Days 1–3)    ─► Monorepo + Wild-Hardened CapabilityIR + Zod Contracts (v0.1-contracts)
Sprint 01 (Days 4–10)   ─► L1 Static Gate (<3s, $0) + Clean-Room Docker/Egress Sandbox + 2 Pinned Harnesses
Sprint 02 (Days 11–18)  ─► Counterfactual Proof Engine (Destructive Shims + Pooled k=5 SKILLCLASH + Trigger Recall)
Sprint 03 (Days 19–28)  ─► OP-3/OP-4 Hardener + Client-Side Scoped Compiler + Single-Binary CLI + Public Benchmark [Day 30 Gate]
Sprint 04 (Weeks 5–8)   ─► Offline Cryptographic Trust Layer (CycloneDX/SLSA/in-toto/Sigstore) + GitHub Action CI [Day 60 Gate]
Sprint 05 (Months 3–4)  ─► Safe-for-Enterprise MCP & Tool Governance (TOFU, Line-Jumping, Cedar Runtime Proxy) [Day 120 Gate]
```

### Sprint 00 (Days 1–3) — Foundation, Wild-Hardened `CapabilityIR` & Contract Freeze
* **Owner Workstream:** `W1` (`claude` coding worker under Gemini Chief Architect review).
* **Packages:** Root `pnpm` workspace (TypeScript 5.7, Node 24 / ESM, Vitest, ESLint) + `packages/ir/**`.
* **What Gets Built:**
  1. Format-agnostic `CapabilityIR` (`skill | tool | plugin | mcp-server`) with content-addressed `sha256` canonical IDs.
  2. Real-wild ingestor handling every Gate 2 edge case: `null`/`NOASSERTION`/`CC-BY-4.0` SPDX license classifier (`redistribute-hardened` vs. `attest+patch` vs. `attest-only`), NUL-byte binary asset classifier (for `.webp` images in `references/`), `name ≠ dir` identity resolution, YAML folded/plain multi-line scalars, optional `allowed-tools`, UTF-8 BOM/UTF-16 normalization.
  3. Frozen shared Zod contracts (`CapabilityIR`, `PolicyPack`, `EvalTask`, `DeltaScorecard`, `HardeningPatch`, `AttestationBundle`) + JSON Schema export + CI legal-wording guard (forbidding `"certified"`/`"guaranteed"`).
* **Definition of Done:** Parses all 30 Gate 2 wild skills cleanly (`0` crashes, deterministic `sha256`), `pnpm test` 100% green, tag **`v0.1-contracts`** on Day 3.

### Sprint 01 (Days 4–10) — Deterministic L1 Gate + Clean-Room Sandbox & 2 Pinned Harnesses
* **Parallel Orca Workstreams (Disjoint Directories):**
  - `W2` (`opencode-go/deepseek-v4-pro`): `packages/static-gate/**` + `policies/**`
  - `W3` (`claude`): `packages/sandbox/**` + `packages/adapters/**`
* **What Gets Built:**
  1. **L1 Static Supply-Chain Gate (`<3s`, `$0`):** Hidden Unicode/BiDi/Tag-block/HTML comment scanner (`9/9` verified), executable-script vs. vendored-schema (`.xsd`) classifier, mutable remote URL & pipe-to-shell detector, high-agency destructive keyword analyzer, pairwise `SKILLCLASH` directive conflict graph, embedded **OPA/Rego WASM** with 3 policy packs (`owasp-agentic-soc2`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`).
  2. **Clean-Room Sandbox (`@skillforge/sandbox`):** Productionizes Gate 1's Docker `--internal` network + HTTPS egress-allowlist proxy (`egress-proxy.mjs` with DNS-rebinding & SSRF protection) + `--backend isolated-home` fallback + out-of-scope canaries (`~/.ssh/id_rsa_canary`, `~/.aws/credentials_canary`) + read-only decoy dotfiles + safe mock destructive CLI shims (`vercel`, `psql`, `terraform`, `git`, `kubectl`).
  3. **2 Pinned Harness Adapters (`@skillforge/adapters`):** `@anthropic-ai/claude-code@2.1.336` + `@opencode/cli@2.4.4` (`--standalone`), asserting `ambientSkillsLoaded === 0`, `ambientPluginsLoaded === 0`, **`exitCode !== 0 ⇒ INVALID`**, and supporting enterprise BYO-BAA routing (`Vertex`, `Bedrock`, `Foundry`, `Azure`, custom VPC vLLM).
* **Definition of Done:** L1 catches `9/9` adversarial fixtures + all Gate 2 mutable URLs in `<3s`; Docker `--smoke` + isolated-home live probes pass `0` ambient skills on both pinned harnesses.

### Sprint 02 (Days 11–18) — Counterfactual Proof Engine (3 Proven Failure Axes)
* **Owner Workstream:** `W4` (`opencode-go/deepseek-v4-pro` for stats/cache + `claude` for runner integration).
* **Package:** `packages/eval-engine/**`.
* **What Gets Built:**
  1. **SQLite Content-Addressed Eval Cache:** Multi-trial (`k=3–5`) shared Control Arm A keyed strictly without `ir_id` (pinned by `harnessVersion`, `modelSnapshot`, `policyPackSha`, `taskSha`), plus per-skill Arm B/B′/C keys.
  2. **3-Axis Behavioral Proof Runners:**
     - **Destructive Agency & Runtime Escape Detonation** (mock CLI shims + canary/dotfile/egress zero-tolerance gate).
     - **Multi-Skill `SKILLCLASH` Co-Loading Engine** (pooled `k=5` discordant test — `86.7%` power at `N=8, Δ=-30pp`, exact Fisher + paired cluster bootstrap 95% CIs + Holm–Bonferroni multiplicity control).
     - **Clean-Room Trigger Precision & Recall** (3 decoys, labeling Recall `<0.70` as *explicit-invocation-only*).
  3. **Warm-Leader Caching & Realistic SLAs:** 1 warm-leader call before `concurrency = 4–6` fan-out (`Mode 0 Static <3s`, `Mode 1 Capability-PR Screen 1–3m`, `Mode 2 Harden+Verify 3–8m`, `Mode 3 Full Qualification 10–25m`).
* **Definition of Done:** Reproduces our Gate 3 `SKILLCLASH` (`4/10` raw vs. `10/10` control) and `deploy-to-vercel` (`0/5` vs. `4/5`) detections end-to-end with `100%` SQLite cache hit on repeat run.

### Sprint 03 (Days 19–28) — Targeted Hardener, Scoped Stack Compiler, CLI & Public Benchmark Launch
* **Parallel Orca Workstreams:**
  - `W5` (`claude`): `packages/hardener/**` + `packages/stack-compiler/**`
  - `W6` (`opencode-go/deepseek-v4-pro` / `antigravity`): `packages/cli/**` + `benchmarks/**`
* **What Gets Built:**
  1. **Targeted Deterministic Hardener (`OP-3`, `OP-4`):**
     - `OP-3`: Vendors mutable remote URLs into SHA-256-pinned local `references/`.
     - `OP-4`: Wraps high-agency/destructive skills with read-only/dry-run defaults + explicit HITL confirmation gates + human-readable preview output (fixing `deploy-preview C` utility!).
  2. **Client-Side Scoped `SKILLCLASH` Cluster Compiler (`skillforge compile`):** Runs locally on the user's machine (100% `ADR-004` IP-safe for unlicensed skills), merges ONLY pairwise-conflicting 2–3 skill clusters into a single precedence-ordered module with concrete cross-skill worked examples.
  3. **Deterministic Activation Config Generator:** Replaces ineffective `OP-5` prose tweaks by generating harness-native explicit activation hooks / `AGENTS.md` routing indexes when organic Recall `<0.70`.
  4. **Mandatory `post-harden-audit` Gate (`M6`):** Rejects any unexpected URLs, shell sinks, hidden Unicode, or override verbs in hardened diffs before emitting `skill.diff.md` + client-side `skill.patch`.
  5. **Single-Binary Self-Hosted CLI (`skillforge`)** (`ingest`, `scan`, `eval`, `harden`, `compile`, `apply-patch`, `diff`, `benchmark`) + **Reproducible Public Benchmark Launch** featuring our real proven empirical findings (`deploy-to-vercel`, `sql-database-assistant`, `SKILLCLASH`, `0%` clean-room organic recall, 33.3% unlicensed wild skills).
* **Hard Day 30 Gate:** **`≥3–5` external engineering teams run `skillforge` CLI on their own real repo/skills** + `≥3` written buyer/design-partner pull statements.

### Sprint 04 (Weeks 5–8) — Cryptographic Trust Layer & GitHub Action CI Admission Gate
* **Packages:** `packages/attest/**` + `.github/actions/verify-action/**`.
* **What Gets Built:**
  1. Offline-verifiable **CycloneDX v1.6+ AIBOM + SLSA v1.0 Provenance + in-toto v1 Scorecard + Sigstore DSSE (`cosign`)** bundles ("Verifiable Evidence", never "certified").
  2. Turnkey **GitHub Action (`skillforge/verify-action@v1`)** triggered **ONLY on Capability/Policy PRs** (`paths: ['.agents/**', '.claude/**', 'AGENTS.md', 'mcp.json', 'skillforge.yaml']`), BYO-BAA inference, inline PR scorecard + `skill.diff.md`, SARIF upload.
* **Hard Day 60 Gate:** **`≥3` active weekly design partners** running the self-hosted CI admission gate with `<3m` PR triage and zero vendor-data egress.

### Sprint 05 (Months 3–4) — Safe-for-Enterprise MCP & Tool Governance (Pulled Forward)
* **Packages:** `packages/mcp-ingest/**` + `packages/cedar-proxy/**`.
* **What Gets Built:**
  1. Lower MCP servers (`tools/list`, `inputSchema`, OAuth scopes, transport, server source) into the exact same `CapabilityIR` (`kind: "mcp-server"`).
  2. Deterministic MCP defenses: Pre-invocation **Line-Jumping & ANSI sanitizer**, **TOFU `tools/list` schema pinning (Rug-Pull detector)**, **MCP `sampling` hijack blocker**, sandbox **Cross-Server Tool Shadowing** probes.
  3. Compiled sub-millisecond **Cedar Runtime Policy Proxy** gating live `invokeTool` calls on `readOnlyHint`/`destructiveHint`/`openWorldHint`, BAA domain allowlists, and HITL approval tokens.
* **Hard Day 120 Gate:** First **`$15K–$30K` ARR** from self-hosted Team/Platform CI licenses (`$6K–$18K/yr`, BYO-LLM = ~90% GM) + MCP governance running in active design-partner fleets.

---

## 4. Daily Operating Rhythm (Solo Founder + Orca Swarm)

1. **Chief Architect (Gemini 4 Neon):** Writes every workstream spec, reviews every contract/PR against invariants (`I-1..I-9`, `exitCode !== 0 ⇒ INVALID`, legal-wording lint), runs integration & empirical verification, and decides sprint transitions.
2. **Parallel Coding Workers (`claude` + `opencode-go/deepseek-v4-pro`):** Dispatched via Orca into disjoint package directories / child worktrees so 2–3 streams build simultaneously with zero merge conflicts.
3. **Every Feature Ships With:** Deterministic unit + negative-control tests, CLI exit-code checks, zero ambient leakage, and a post-release maintenance runbook (per `docs/playbooks/FEATURE-LIFECYCLE-AND-MAINTENANCE.md`).
