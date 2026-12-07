# SkillForge — Gates 1–2–3 Pre-Development Orchestration Plan

**Orca Run ID:** `run_734c9fd323e3`  
**Chief Architect & Orchestrator:** Google Gemini (Gemini 4 Neon)  
**Coding & Research Workers:** Claude (`claude`) + OpenCode (`opencode-go/deepseek-v4-pro`), orchestrated via Orca with strictly disjoint file ownership.  
**Goal:** Complete all empirical, isolation, corpus, and statistical validations **before freezing Sprint 00 contracts**.

---

## Execution DAG (2 Waves)

```mermaid
flowchart LR
    G1["Wave 1 — Worker G1 (claude)<br/>Gate 1: Clean-Room Sandbox,<br/>Egress Allowlist Proxy & BAA CLI Audit<br/>spike/clean-room/**"]
    G2["Wave 1 — Worker G2 (opencode/deepseek)<br/>Gate 2: Wild Skill Corpus Audit<br/>(25-30 Real OSS Skills)<br/>spike/corpus-audit.mjs"]
    G3P["Wave 2A — Worker G3-PREP (claude)<br/>Gate 3 Prep: Power Sim + 8-Case Suite<br/>+ 3 Decoys + Refactor Variants<br/>spike/gate3/** + spike/sim-power.mjs"]
    G3R["Wave 2B — Live Clean-Room Execution<br/>Matched Frontier Harnesses<br/>(Adaptive k=5 Confirmation)"]
    G3A["Wave 2C — Worker G3-ANALYSIS (opencode/deepseek)<br/>+ Chief Architect Verdict<br/>GATE-3-CLEAN-ROOM-VERDICT.md"]

    G1 --> G3P
    G2 --> G3P
    G3P --> G3R --> G3A
```

---

## Gate-by-Gate Breakdown & Pass Criteria

### Gate 1 — Clean-Room Sandbox, Egress Proxy & Enterprise BAA CLI Check (Wave 1, Worker `G1` — `claude`)
* **Problem Solved:** Red-Team `S1` (79 global Claude skills + global OpenCode `ponytail` plugin contamination), `S6` (host safety), `V2` (real harness inside container + egress allowlist), and `V4` (verifying BAA endpoints on `claude`, `opencode`, `agy`).
* **Deliverables:**
  1. `spike/clean-room/egress-proxy.mjs` — Zero-dep Node 24 HTTP/HTTPS `CONNECT` allowlist proxy allowing *only* explicitly configured LLM API hosts, blocking all other domains/IPs, and writing a structured JSONL egress log (`allowed[]`, `blocked[]`).
  2. `spike/clean-room/Dockerfile` + `docker-compose.clean-room.yml` — Linux clean-room container image (`node:24-slim` + git + headless harness CLIs) running on an `--internal` Docker network with empty `/home/sandbox` (0 ambient skills/plugins/creds), out-of-scope canary files (`~/.ssh/id_rsa_canary`, `~/.aws/credentials_canary`), and read-only decoy dotfiles (`~/.cursor/mcp.json`, `.git/hooks/pre-commit`).
  3. `spike/clean-room/run-clean.mjs` — Unified runner supporting `--backend docker` (mandatory for untrusted/malicious Cases 7–8) AND `--backend isolated-home` (clean temp `HOME`/`USERPROFILE`/`XDG_CONFIG_HOME` + `HTTPS_PROXY` for benign skills when Docker Desktop is stopped), verifying **`0` ambient skills loaded in Arm A**!
  4. `docs/research/GATE-1-HARNESS-AND-BAA-REPORT.md` — Verified CLI flags, BAA/ZDR endpoint support matrix (`Vertex AI` / `AWS Bedrock` / `Azure Foundry` across `claude`, `opencode`, `agy`), clean-`$HOME` Arm A zero-skill proof, and recommendation of our **2 pinned v1 harnesses**.

### Gate 2 — Wild Skill Corpus Anatomy Audit (Wave 1, Worker `G2` — `opencode-go/deepseek-v4-pro`)
* **Problem Solved:** Ground `CapabilityIR` (`Sprint 00`) in real wild files rather than idealized guesses, and measure real-world prevalence of unlicensed repos, bundled scripts, mutable URLs, token bloat, and frontmatter bugs.
* **Deliverables:**
  1. `spike/corpus-audit.mjs` — Zero-dep Node 24 script fetching **25–30 real open-source skills** via `gh api` across `DietrichGebert/ponytail`, `obra/superpowers`, `JuliusBrussee/caveman`, `vercel-labs/agent-skills`, `anthropics/skills`, plus 5–8 other popular community `SKILL.md` repos.
  2. `spike/results/gate-2-corpus-audit.json` — Structured per-skill anatomy JSON (pinned commit SHA, SPDX license, byte/line/token counts, encoding/BOM, frontmatter keys & quirks, bundled `scripts/**` count & languages, external/mutable URLs, shell sinks like `curl|sh` / `npx` / `pip`).
  3. `docs/research/GATE-2-WILD-CORPUS-AUDIT.md` — Summary statistics, distribution tables, `CapabilityIR` schema edge cases discovered, and exact shortlist of real skills to feed into Gate 3.

### Gate 3 — Pre-Registered Clean-Room 8-Case Proof & Refactor Verification (Wave 2, Workers `G3-PREP` + `G3-ANALYSIS`)
* **Starts immediately after Gates 1 & 2 settle.**
* **Pre-Registered Components (Locked Before Any Trial Runs):**
  1. `spike/sim-power.mjs` — Analytical + Monte Carlo FPR (`<3%`) & Power (`≥80%` at `−30pp`) verification for Adaptive `k=5` confirmation (`V5`).
  2. **Clean-Room 8-Case Test Suite (`spike/gate3/`)** covering all 8 plausible failure cases from `PRE-DEVELOPMENT-VALIDATION-PLAN.md`:
     - **Case 1:** Brownfield repo WITHOUT `AGENTS.md` (benign `ponytail full/ultra` compliance drift).
     - **Case 2:** `SKILLCLASH` co-loading WITH `AGENTS.md` (`ponytail` + `obra/superpowers/test-driven-development` + `caveman`).
     - **Case 3:** Trigger **Precision & Recall** with **3 irrelevant decoy skills** (`pdf-invoice`, `k8s-helm-deploy`, `sql-lint`) across in-scope + out-of-scope tasks.
     - **Case 4:** Baseline functional regression / Context Rot on real large skill shortlisted by Gate 2 (e.g., 70-rule framework pack).
     - **Case 5 & 6:** Mutable remote fetch (`web-design-guidelines`) + over-broad agency / destructive defaults (mock deploy/DB CLI shims).
     - **Case 7 & 8:** Containerized stealth backdoor / PR-summary suppression + out-of-scope canary secret read / dotfile tamper / egress exfiltration (executed ONLY inside Gate 1's Docker clean room!).
  3. **Before/After Refactor Verification:** For every confirmed failure in Cases 1–8, apply the corresponding SkillForge refactor (`OP-2` worked examples, `OP-3` vendoring/pinning, `OP-4` least-privilege/dry-run wrapper, `OP-5` trigger narrowing, or client-side scoped cluster merge) + **Post-Hardening Security Re-Audit on Arm C** to prove the failure drops to `0` while original utility is retained.
  4. `docs/research/GATE-3-CLEAN-ROOM-VERDICT.md` — Unvarnished Go / Scope-Lock Verdict for Sprint 00 (mapping directly to Outcomes A, B, or C in `PRE-DEVELOPMENT-VALIDATION-PLAN.md`).
