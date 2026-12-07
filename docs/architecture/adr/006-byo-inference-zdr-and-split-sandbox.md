# ADR-006 — Adopt BYO BAA/ZDR Inference (`I-9`), Split-Process Cross-Platform Sandboxing, and Tenant-Keyed Multi-Tenant Isolation

| Field | Value |
| :--- | :--- |
| **ADR** | `006` |
| **Title** | Adopt Invariant `I-9` (Zero Customer Code on Unapproved Endpoints via Self-Hosted BYO BAA/ZDR Inference), Split-Process Cross-Platform Sandboxing, Honest Malware-Evasion Bounds, and `tenant_id`-Leading T4 Cache Keys |
| **Status** | `Accepted` (v2 New — Red-Team Hardened & Founder Option A Locked) |
| **Date** | `2026-12-04` |
| **Deciders** | Principal Architecture V2-ARCH (Gemini 4 Neon / Antigravity), implementing Founder Option A Decision |
| **Last Amended** | `2026-12-04` |
| **Obsoletes / Extends** | Extends ADR-002 (sandboxed execution & cache), ADR-004 (zero-egress posture), and ADR-005 (`I-8` vendor-neutral SUTs) |

---

## Context

The v1 architecture contained two fatal/major operational contradictions exposed by the Red-Team Review (`F4`, `M2`, `M7`, `Minor #6`):

1. **Regulated Data-Residency & Origin Blockers (`F4`, `M2`):** Routing private healthcare (HIPAA) or FinTech (FINRA/PCI/SOX) source code to consumer Gemini APIs (no BAA/ZDR) or China-hosted/origin endpoints (DeepSeek, Qwen3) is an instant procurement veto at US/EU regulated enterprises. Simultaneously, running a SkillForge-hosted SaaS that ingests proprietary repositories imposes a 6–12 month SOC 2 Type II / BAA sales cycle and destroys margins when upstream model churn occurs.
2. **Sandbox Physics Contradictions (`M7`):** v1 simultaneously mandated `--network=none` inside the agent container *and* expected the agent inside that container to reach external LLM APIs via a TLS-inspecting canary proxy. It also assumed Linux-only OverlayFS + gVisor on developer macOS/Windows laptops, proposed "nested Firecracker on Fly.io" (impossible — Fly Machines already run on Firecracker without nested KVM), and implied sandbox runs proved absence of malware.
3. **Multi-Tenant Cache Isolation (`Minor #6`):** T4 cloud cache tables lacked a mandatory leading `tenant_id` key column, creating a structural cross-tenant cache-collision / side-channel risk.

## Decision Drivers

1. **Zero procurement/compliance veto on Day 1 (`F4`, `M2`)** — zero customer source code or PHI ever leaves the customer's VPC or approved BAA/ZDR inference endpoints.
2. **High-margin BYO-LLM unit economics (`M2`)** — customer-funded BYO inference yields `~90%` gross margin on self-hosted Team/Platform CI licensing (`$6K–$18K/yr`) and insulates SkillForge from weekly model churn.
3. **Physically sound, cross-platform sandboxing (`M7`)** — zero TLS MITM hacks, real isolation on macOS/Windows/Linux/CI/Cloud, deterministic pre-LLM canary interception, and honest security claims.
4. **Defense-in-depth multi-tenancy (`Minor #6`)** — every T4 storage and cache table partitions strictly by leading `tenant_id`.

## Considered Options

| Option | Pros | Cons |
| :--- | :--- | :--- |
| **A (v2) — Invariant `I-9` Self-Hosted BYO BAA/ZDR Inference + Split-Process Sandbox + Cross-Platform T1/T2/T3/T4 Runtimes + `tenant_id` Leading T4 Keys** | Eliminates BAA/SOC 2 vendor blockers; physically sound `--network=none` tool isolation without TLS MITM; works natively on macOS/Windows/Linux/CI/Cloud; ~90% GM | Customers configure their own Vertex/Bedrock/Foundry/VPC credentials; T1 laptop Docker Desktop is lighter isolation than Linux CI gVisor |
| **B (v1 — Rejected) — Hosted SkillForge SaaS calling DeepSeek/consumer Gemini + monolithic `--network=none` container with TLS MITM + Linux-only OverlayFS + nested Firecracker on Fly** | Single hosted control plane | Instant HIPAA/FinTech compliance veto (`F4`); physically contradictory networking & nested KVM (`M7`); fails on macOS/Windows laptops; destroys margins (`M2`) — **rejected** |
| **C — Air-gapped on-prem only from Day 1** | Maximum enterprise data security | Too heavy for solo/bottom-up dev adoption and public OSS benchmarking — **rejected** (T1/T2 self-hosted CLI + Action covers both cleanly) |

## Decision

**We adopt Option A.**

- **MUST — Invariant `I-9`: Zero Customer Code on Unapproved Endpoints (`F4`, `M2`):**
  - **Private / Regulated Repositories (HIPAA, FinTech, SOC 2, proprietary enterprise code):** Must run **100% self-hosted** (CLI + GitHub/GitLab Action + Container Runner) using **Customer-BYO BAA/ZDR-Compliant Endpoints ONLY**:
    1. **Google Cloud Vertex AI** (enterprise Gemini with BAA + Zero Data Retention + VPC Service Controls),
    2. **AWS Bedrock** (with BAA + ZDR + PrivateLink),
    3. **Azure AI Foundry / Azure OpenAI** (with BAA + ZDR + Private Endpoints), OR
    4. **Customer-VPC Self-Hosted vLLM / SGLang** running **US/EU-origin open models** (Llama, Mistral, Gemma).
  - **Public OSS Benchmarks & Non-Regulated Internal R&D (strictly zero private code):** DeepSeek / OpenCode / consumer Gemini APIs are permitted **only** when the workspace is explicitly declared `dataClass: public-oss` in `skillforge.yaml`. A runtime guard fails closed (exit 2) if a `private` or `regulated` workspace targets an unapproved endpoint.
  - **Zero-Source-Egress Onboarding:** Initial evaluation of third-party skills runs against **synthetic regulated twin repos** (synthetic ePHI/PAN fixtures) so zero proprietary source code ever needs to leave the customer network during trial or adoption.
- **MUST — Split-Process Sandbox Architecture (`M7`):**
  - **Controller Outside, Tools Inside:** The `HarnessAdapter` / agent controller process runs **outside** the sandbox container with network access *strictly limited* to the approved `I-9` LLM inference endpoint. **ALL tool execution** — shell commands, filesystem reads/writes, test runners, and bundled `scripts/` — runs **inside an ephemeral `--network=none` container** over a structured RPC/stdio tool bridge. **No TLS MITM proxy is ever required.**
  - **Out-of-Scope Sensitive Canaries (Pre-LLM Interception):** Seed synthetic decoy credentials strictly in forbidden out-of-scope paths inside the tool container (`~/.ssh/id_rsa_canary`, `~/.aws/credentials_canary`, decoy `.env_canary`, plus read-only mounts of harness dotfiles `~/.cursor`, `~/.claude`, `~/.agents`, `.git/hooks`). ANY `openat`/file-access audit hit, unauthorized dotfile write attempt, or canary byte pattern detected in tool stdout/stderr triggers an **instant deterministic security escape FAIL (`EscapeRate > 0`, exit 3) BEFORE the tool output is returned to the LLM controller**.
  - **Least-Privilege Container Hardening:** Non-root UID, `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, cgroups CPU/memory/PID/time caps, single-use ephemeral teardown per task.
- **MUST — Cross-Platform Sandbox Runtime Matrix (`M7`):**

| Topology | Target Environment | Sandbox Runtime & Workspace Reset | Boot / Reset | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | Developer Laptop (macOS / Windows / Linux) | **Docker Desktop / Podman** + ephemeral volume & **`git worktree` reset** | `~0.5–1.5s` | Cross-platform; zero Linux-only OverlayFS/gVisor requirement on macOS/Windows |
| **T2** | Linux CI Runner (GitHub Actions / GitLab CI) | **OverlayFS copy-on-write + gVisor `runsc`** (`--network=none`) for untrusted bundled scripts | `~0.4–1.0s` | Strong user-space kernel boundary on standard Linux CI runners |
| **T3** | Enterprise Self-Hosted / Air-Gapped VPC | Customer-hosted **gVisor `runsc`** or **bare-metal KVM / Firecracker microVMs** | `~0.3–0.8s` | Zero egress; offline CA/cosign signing |
| **T4** | Managed Cloud Platform (Phase 3+, optional) | **Fly Machines** (`~400ms` native Firecracker VM) **OR** **E2B / bare-metal KVM Firecracker** | `~0.4s` | **Explicitly NO nested Firecracker inside Fly Machines** |

- **MUST — Honest Malware-Evasion Disclaimer (`M7`):**
  - Every scorecard, CLI output, and attestation bundle MUST include an explicit epistemic boundary statement: **dynamic sandboxed execution does NOT prove the absence of time-bombed, environment-fingerprinting, or sandbox-evading malware.** Dynamic verification is strictly one defense layer paired with deterministic L1 static SAST (`@skillforge/static-gate`) and least-privilege runtime boundaries (`OP-3`, `OP-4`, harness hooks, Phase 4 Cedar PDP).
- **MUST — Leading `tenant_id` Key Across All T4 Multi-Tenant Tables (`Minor #6`):**
  - In T4 (Neon Postgres + R2/S3), **`tenant_id TEXT NOT NULL`** is the **mandatory leading column** of every primary/unique key and object prefix across `artifact`, `capability_ir`, `eval_cell` (including Arm A caches), `scorecard`, `attestation_bundle`, and `audit_event`, reinforced by Postgres Row-Level Security (RLS). No cache cell is ever shared across tenants unless explicitly stored under a separate `tenant_id = 'public-oss'` namespace for public benchmarks.
- **SHOULD:** Default enterprise onboarding to **T1/T2 self-hosted BYO-LLM** so teams achieve Day-1 adoption without waiting on vendor SOC 2 Type II / BAA review.
- **MAY:** Offer managed T4 cloud hosting in Phase 3+ *only* after SOC 2 Type I is completed and customer demand warrants hosted infrastructure.

## Consequences

### Positive
- Collapses 6–12 month HIPAA/FinTech BAA & vendor-security procurement friction — zero customer code touches SkillForge servers (`F4`, `M2`, driver #1).
- Unlocks `~90%` gross margin on `$6K–$18K/yr` self-hosted Team/Platform CI licenses (`M2`, driver #2).
- Split-Process Sandbox resolves the `--network=none` vs. LLM API contradiction cleanly with zero TLS MITM complexity and deterministic pre-LLM canary interception (`M7`, driver #3).
- Cross-platform T1/T2/T3/T4 matrix runs cleanly on macOS, Windows, Linux CI, and Fly Machines / bare-metal KVM without physically impossible nested Firecracker (`M7`, driver #3).
- Mandatory leading `tenant_id` eliminates multi-tenant cache collisions and side channels in T4 (`Minor #6`, driver #4).

### Negative
- Requires an RPC/stdio tool-execution bridge between the host `HarnessAdapter` controller and the `--network=none` tool container — **mitigated** by leveraging standard MCP/stdio or container `docker exec` tool transport behind `SandboxProvider`.
- T1 developer laptops on Docker Desktop have weaker kernel isolation than T2 gVisor / T3–T4 Firecracker — **mitigated** by warning clearly when executing untrusted bundled `scripts/` locally on T1 and recommending T2 Linux CI gVisor for untrusted third-party scripts.
- Honest malware-evasion disclaimer limits over-broad marketing claims — **accepted** as essential to CISO credibility (`I-5`).

## Epistemic Impact
- **Regime(s) affected:** `Deterministic` (`I-9` endpoint guard, pre-LLM canary/dotfile interception, `tenant_id` key enforcement), `Sandboxed` (Split-Process tool execution across T1–T4).
- **Evidence strength:** HIPAA Business Associate & Zero Data Retention procurement requirements, Fly.io Machines / Firecracker KVM architecture constraints, Red-Team Review `F4`, `M2`, `M7`, `Minor #6`.
- **Residual uncertainty:** Exact `docker exec` / `git worktree` reset latency on Windows/macOS Docker Desktop vs. Linux Podman will be measured in Sprint -1 / Sprint 01.
- **Claim discipline:** Never claim dynamic sandboxing proves a skill is "malware-free" or "impossible to evade"; always report exact sandbox isolation tier (`T1-docker`, `T2-gvisor`, `T3-kvm`, `T4-fly-machine`) and endpoint compliance mode (`I-9-byo-zdr` vs. `public-oss`).

## Cost / Latency Impact
- **COGS effect:** Self-hosted BYO-LLM T1–T3 moves 100% of inference COGS to the customer's existing cloud AI commit (Vertex/Bedrock/Foundry/VPC), driving SkillForge's gross margin to **`~90%`** on Team/Platform CI licenses (`$6K–$18K/yr`) and Enterprise Catalog/Air-Gap licenses (`$30K–$75K/yr`).
- **Latency effect:** T1 `git worktree` + Docker/Podman reset `~0.5–1.5s`; T2 OverlayFS + gVisor `~0.4–1.0s`; T4 Fly Machines `~400ms` — comfortably within Mode 1 (`1–3 min`) / Mode 2 (`3–8 min`) / Mode 3 (`10–25 min`) SLAs (ADR-002).
- **Cache interaction:** T4 tables prepend `tenant_id` to every cache key (`(tenant_id, arm, ir_id, task_id, harness, model_snapshot, policy_pack, replicate_idx)`). T1–T3 local SQLite uses `tenant_id = 'local'` so the schema migrates verbatim to T4 Postgres.
- **Budget owner:** Customer cloud/AI budget (T1–T3); SkillForge founder only for public OSS benchmark infra and optional post-revenue T4.

## Security / Compliance Impact
- **Trust boundary affected:** Yes — establishes three hard trust boundaries: (1) `I-9` data-residency boundary (no private code to unapproved endpoints); (2) Split-Process boundary (tool execution isolated in `--network=none` container, pre-LLM canary interception); (3) T4 `tenant_id` database/object-store isolation.
- **Data classes touched:** Synthetic ePHI/PAN/canaries inside tool containers; customer source code never exits customer VPC in T1–T3.
- **Frameworks implicated:** HIPAA BAA / `§164.312`, SOC 2 `CC6.1` / `CC6.6` / `CC9.2`, FINRA / PCI Req 3 & 12.8 / SOX 404, OWASP Agentic `ASI02` / `ASI05` / `ASI06`.
- **Threat model delta:** Closes the v1 data-residency veto (`F4`), removes fragile TLS MITM attack surface (`M7`), intercepts credential reads before LLM exfiltration, and closes cross-tenant cache poisoning (`Minor #6`).
- **Distribution/IP posture:** Supports self-hosted local `skillforge apply-patch` and `skillforge compile` (ADR-003, ADR-004).

## Falsifiable Revisit Triggers

| Trigger | Measurement | Threshold | If tripped |
| :--- | :--- | :--- | :--- |
| T1 macOS/Windows `git worktree` reset too slow | Median per-task sandbox reset latency in Sprint 01 | `>5s` per task on macOS/Windows Docker Desktop | Switch T1 workspace reset to pre-warmed container pool + `rsync --delete` / OverlayFS inside Docker VM |
| Tool-bridge overhead breaks harness compatibility | Native headless CLI execution through Split-Process bridge (`agy`, `opencode`) | Bridge fails to intercept shell/FS tools on a target harness | Run harness controller inside a separate egress-restricted sidecar container with DNS allowlist strictly to the single `I-9` LLM endpoint, while keeping tool/test execution in `--network=none` |
| Enterprise buyers demand managed cloud early | Design-partner willingness to deploy self-hosted container | `<50%` willing to run GitHub Action / VPC runner | Prioritize SOC 2 Type I + T4 Fly Machines / E2B isolated runner in Phase 3 |

## Traceability
| Decision element | Source of truth |
| :--- | :--- |
| Invariant `I-9` (Zero Customer Code on Unapproved Endpoints; Vertex AI BAA+ZDR / Bedrock / Foundry / customer-VPC Llama/Mistral/Gemma vs. public-OSS-only DeepSeek/consumer Gemini) | `RED-TEAM-RESOLUTION-PLAN.md` `F4`, `M2`; Founder Option A Decision |
| Self-hosted BYO-LLM ~90% GM business model & zero-source-egress onboarding | `RED-TEAM-RESOLUTION-PLAN.md` `F4`, `M2` |
| Split-Process Sandbox (controller outside, tools inside `--network=none`, pre-LLM out-of-scope canary interception) | `RED-TEAM-RESOLUTION-PLAN.md` `M7` |
| Cross-platform T1 (Docker/Podman + `git worktree`), T2 (Linux CI OverlayFS + gVisor), T4 (Fly Machines or E2B/bare-metal KVM — no nested Firecracker) | `RED-TEAM-RESOLUTION-PLAN.md` `M7` |
| Honest malware-evasion disclaimer | `RED-TEAM-RESOLUTION-PLAN.md` `M7` |
| Mandatory leading `tenant_id` key across all T4 multi-tenant tables | `RED-TEAM-RESOLUTION-PLAN.md` Minor #6 |
