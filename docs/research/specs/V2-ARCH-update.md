You are Principal Architecture Worker V2-ARCH (Google Gemini / Antigravity) on Orca Run `run_44477501339a`.

## Objective
Upgrade SkillForge's locked architecture docs, ADRs, and Master Sprint Index from v1 to **v2**, cleanly resolving **ALL 5 FATAL (`F1–F5`), 11 MAJOR (`M1–M11`), and 6 MINOR** findings from the Red-Team Review per `docs/architecture/RED-TEAM-RESOLUTION-PLAN.md` and the founder's Option A decision.

## Required Reading (Read First)
- `docs/architecture/RED-TEAM-RESOLUTION-PLAN.md` (your exact v2 specification — follow EVERY table item!)
- `docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md`
- `docs/architecture/adr/002-fast-proof-and-epistemic-regimes.md`
- `docs/architecture/adr/003-agentic-hardening-and-stack-compiler.md`
- `docs/architecture/adr/004-trust-layer-attest-patch-and-ip.md`
- `docs/architecture/adr/005-multi-harness-and-mcp-extension.md`
- `docs/sprints/SPRINT-MASTER-INDEX.md`

## Founder Decision on F3 (Option A — LOCKED)
- **Planning, Architecture & Chief Orchestrator:** Google Gemini (Gemini 4 Neon / Antigravity) remains the primary architectural head; internal SkillForge product reasoning & BAA/ZDR enterprise engines use customer-BYO enterprise inference (Google Cloud Vertex AI w/ BAA+ZDR, AWS Bedrock, Azure AI Foundry, or customer-VPC US/EU-origin open models like Llama/Mistral/Gemma via vLLM/SGLang).
- **Target Subject Under Test (SUT):** SkillForge is **100% vendor-neutral** across real headless target harnesses — supporting **Antigravity (`agy`)**, **OpenCode (`opencode`)**, **Codex (`codex`)**, **Cursor**, AND **customer-BYO Claude Code (`claude`)** as opaque SUTs via `HarnessAdapter`!
- **Internal Development Coding Workers:** Founder explicitly permits spawning Claude Haiku/Opus coding workers alongside Gemini & OpenCode under Gemini 4 Neon's architectural supervision (so remove the obsolete "Zero-Claude SUT / builder ban" from `I-8` and replace `I-8` with **Vendor-Neutral Real Headless SUTs + BAA/ZDR BYO-Inference (`I-8` & `I-9`)**!).

## Strict Constraints
- Only write/edit these EXACT 7 files (zero edits elsewhere):
  1. `docs/architecture/adr/002-fast-proof-and-epistemic-regimes.md` (amend to v2: paired non-inferiority vs. multi-trial Arm A `k=3–5`, zero reproducible regressions `A=3/3 ∧ B≤1/3`, real headless CLI Arm B′, honest Mode 1 Fast Regression Screening vs. Mode 3 Paired Betting e-Processes with randomized within-stratum order + Holm–Bonferroni / e-value averaging multiplicity control, warm-leader caching, realistic SLAs Mode 1 `1–3m` / Mode 2 `3–8m` / Mode 3 `10–25m`, behavioral runtime spy oracles instead of brittle AST symbol checks, purge broken `E_5=24.8` & `pass^3=1.00` over 234 runs).
  2. `docs/architecture/adr/003-agentic-hardening-and-stack-compiler.md` (amend to v2: enforcement hierarchy Runtime/Tool/Hook `OP-3/OP-4`/Cedar > `OP-2` concrete worked examples > `OP-1` prose metadata measured separately; **Mandatory Post-Hardening Security Re-Audit Gate** on Arm C [Diff-Injection Scanner + L1 + Arm C Red-Team + human review of `skill.diff.md`] closing M6; client-side **scoped conflict-cluster compilation** only [2–3 colliding skills, preserving progressive disclosure & I-4]; updated token cap `max(1.25×, +400 tokens)` with `≤3,000` absolute cap; concrete per-skill-class signature retention metric replacing vague `CharacterPreservation`).
  3. `docs/architecture/adr/004-trust-layer-attest-patch-and-ip.md` (amend to v2: add live verified SPDX proof — `DietrichGebert/ponytail` is MIT at `ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10`, `obra/superpowers` MIT, `JuliusBrussee/caveman` Apache-2.0, **`vercel-labs/agent-skills` is UNLICENSED (`null`)** proving Attest+Patch immediately; clarify anchor-free semantic overlay patches vs. unified diff context quoting for unlicensed skills; drop EU AI Act Annex III from coding-agent pitch; add self-hosted BYO-LLM zero-customer-data-egress posture).
  4. `docs/architecture/adr/005-multi-harness-and-mcp-extension.md` (amend to v2: real headless CLI driving for `agy`, `opencode`, `codex`, and customer-BYO `claude` as vendor-neutral SUTs; tag GUI-only harnesses `emulated-loop (explicit-invocation-only)`; dynamic provider model-snapshot discovery pinned in `skillforge.lock.json` — zero hardcoded `gemini-2.5-*` strings).
  5. `docs/architecture/adr/006-byo-inference-zdr-and-split-sandbox.md` (NEW ADR locking: `I-9` Zero Customer Code on Unapproved Endpoints [Vertex AI BAA+ZDR / Bedrock / Foundry / customer-VPC US/EU open models vs. public-OSS-only DeepSeek/consumer Gemini]; **Split-Process Sandbox** [harness controller outside, tool execution inside `--network=none` container, out-of-scope sensitive canaries `~/.ssh/id_rsa_canary` caught at read/stdout time]; Cross-Platform T1 Docker/Podman + `git worktree` reset on macOS/Windows/Linux, Linux CI OverlayFS+gVisor, Cloud Fly Machines or E2B/bare-metal KVM [no nested Firecracker on Fly]; honest malware-evasion disclaimer; `tenant_id` leading key in T4 multi-tenant cache).
  6. `docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md` (update to v2: update Invariants `I-1..I-9`, Mode 0–3 realistic SLAs, self-hosted BYO-LLM business/margin model, Capability/Policy-PR-only Mode 1 trigger paths, Behavioral Runtime Spy Oracles, Split-Process Sandbox, Post-Hardening Security Gate, `tenant_id` in T4 cache, purge all invalidated v1 assumptions).
  7. `docs/sprints/SPRINT-MASTER-INDEX.md` (update to v2: prepend **Sprint -1: 48-Hour Empirical Hypothesis Spike** before Sprint 00; update Gates to realistic **Day 7 Empirical Spike → Day 30 `≥3–5 external teams ran CLI on real repo` → Day 60 `≥3 active weekly design partners` → Day 120 `$15K–$30K ARR` self-hosted BYO-LLM ~90% GM → Month 6 MCP governance**; update COGS table for BYO-LLM self-hosted vs. managed tiers; update ADR traceability to include `ADR-006`).

## Deliverable & Completion Evidence
- Save all 7 files cleanly with consistent cross-references and zero leftover contradictions.
- Report back with: exact summary of changes across all 7 files and verification that every `F1–F5`, `M1–M11`, and 6 `MINOR` items is resolved.
Placement: this machine (local), the user named it.
