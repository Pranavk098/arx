# Literature Review & Empirical State-of-the-Art Study: Agentic Skills, Behavioral Interference, Counterfactual Evaluation, and Automated Skill Hardening

**Worker**: Research Worker R1 (Google Gemini / Antigravity)  
**Orca Run ID**: `run_1221f1ff8fbe`  
**Date**: 2026-11-30  
**Scope**: Comprehensive 2024–2026 academic literature, open standards, industry engineering benchmarks, and empirical failure-mode synthesis for the Agent Capability Layer (`SKILL.md` bundles → Tools & MCPs → Production Agentic Workflows).

---

## 1. Executive Takeaways (So-What for a 0-to-1 Founder)

For a solo founder building a 0-to-1 **Skill Verification, Counterfactual Auditing, and Automated Hardening** platform, the 2024–2026 empirical literature delivers a remarkably clear verdict: **the problem is real, acute, and structurally unsolvable by model scaling or static scanning alone—but several naïve product assumptions will fail if ignored.** Below are the top seven evidence-backed insights that validate and sharpen the product thesis.

1. **Curated skills deliver real utility—but ~19% of tasks regress, and LLMs cannot reliably self-author them ("The Generation–Consumption Gap").**  
   In *SkillsBench* (Li, Song et al., 2026, `arXiv:2602.12670`), curated `SKILL.md` packages raised average agent pass rates by **+16.2 to +16.6 percentage points** (33.9% → 50.5% across 84+ expertise-heavy tasks), allowing smaller models with skills to match larger base models. However, **16 of 84 tasks (19.0%) experienced negative performance deltas (regressions)**, and **self-generated skills underperformed the no-skill baseline** (dropping ~11.3–11.5 points below or yielding zero/negative net gain). *Founder implication*: Both "skills are snake oil" and "just let an LLM write/rewrite skills in one shot" are empirically false. Automated hardening MUST be closed-loop, trajectory-grounded, and counterfactually verified—never one-shot LLM rewriting.

2. **Naïve context injection hurts accuracy while inflating inference cost by >20%.**  
   ETH Zurich and LogicStar.ai (*Evaluating AGENTS.md*, Gloaguen et al., 2026, `arXiv:2602.11988`) demonstrated that LLM-generated repository context files *reduced* coding agent success rates by **~3%** while increasing inference cost by **>20%**, and even developer-written files yielded only **~4%** accuracy lift at **~19–20%+** cost overhead. Companion studies confirm that configuration bloat and "smells" are epidemic—**Lint Leakage (62%)**, **Context Bloat (42%)**, and **Skill Leakage (35%)** (dos Santos et al., 2026, `arXiv:2606.15828`)—while Chroma Research's *Context Rot* report (2025) proves non-uniform accuracy decay across 18 frontier models well before nominal context limits. *Founder implication*: Hardening a skill by naïvely appending giant enterprise compliance checklists will actively **degrade** agent reliability and trigger **Context Rot**. Surgical, concise (≤3 focused modules per *SkillsBench*) rewrites are an architectural requirement, not a nice-to-have.

3. **Multi-skill and skill-vs-policy coexistence triggers catastrophic "Rule Takeover"—and static priority prompts fail to stop it.**  
   In *One Skill Takes Over (SKILLCLASH)* (Razmara et al., 2026, `arXiv:2610.25064`), seven models across five families followed a skill's rules **93–99%** of the time when loaded alone, yet compliance collapsed to **61–62%** when a competing skill was co-loaded. Simply adding text like *"prioritize policy A over skill B"* failed. Remarkably, two structural interventions worked: appending a single cross-skill worked example reduced takeover by 1–15%, and **compiling conflicting skills into a single merged skill file restored 96–99% rule compliance**. *Founder implication*: This is a massive wedge for a **Skill Compiler**. Enterprises don't run one skill in isolation; they run `Enterprise Policy + Repo AGENTS.md + N Third-Party Skills`. Compiling that stack into a conflict-free artifact with boundary worked examples is scientifically proven to beat naive stacking.

4. **Progressive disclosure breaks silently: dynamic skills suffer >50% non-invocation in the wild.**  
   Vercel's January 2026 agent evaluation (*AGENTS.md outperforms skills in our agent evals*) found that dynamic `SKILL.md` packages were **never invoked in 56% of test cases**, leaving pass rates stuck at the 53% no-docs baseline (and maxing out at 79% even with explicit prompting), whereas an 8KB static `AGENTS.md` index hit 100%. *Founder implication*: Evaluating a skill solely under forced activation masks the #1 production failure mode (**under-triggering**) as well as its twin (**over-triggering** onto out-of-scope tasks). Counterfactual verification must measure *both* routing precision/recall and post-activation behavioral lift.

5. **Security vulnerabilities in skills are structural, not just malware—and model scaling does not fix them.**  
   *Skill-Inject* (Schmotz et al., 2026, `arXiv:2602.20156`) achieved a **59.5% single-attempt Attack Success Rate (ASR)** and **80.6% adaptive best-of-5 ASR** across 202–221 injection-task pairs, causing data exfiltration and destructive actions because skills sit at privileged epistemic parity inside the agent context. Worse, *SkillCascade* (Zhu et al., 2026, `arXiv:2609.30383`) proved that attacks split across multiple benign-looking skills bypass single-skill scanners entirely, while *CORSA* (Najjar et al., 2026, `arXiv:2610.08098`) showed router-aware injections can hijack retrieval. *Founder implication*: Static regex/VirusTotal scanners on registries (`skills.sh`, `ClawHub`) are table stakes and trivially bypassed. Dynamic behavioral sandboxing + least-privilege enforcement (`SkillScope`, `arXiv:2605.05868`) + compositional multi-skill testing are required for enterprise trust.

6. **Raw LLM-as-a-Judge evaluation is mathematically broken for differential skill testing.**  
   Adding a skill changes the *structure* of agent trajectories (for example, `DietrichGebert/ponytail` deliberately shortens diffs and omits boilerplate, directly triggering known LLM-judge verbosity bias). *BiasScope* (Lai et al., ICLR 2026, `arXiv:2602.09383`) showed frontier judges exceed 50% error rates on adversarial judge suites; Fiedler (2026, `arXiv:2605.06939`) proved shared calibration sets can invert A/B rankings with high apparent confidence; and Ameur et al. (2026, `arXiv:2611.30742`) proved scalar judge correction fails under **trajectory-dependent judge error**, requiring **Augmented Inverse-Probability Weighting (AIPW)** and deterministic verifiers. *Founder implication*: An enterprise verification product cannot rely on naive "GPT-as-judge says 9/10." Credible attestations require deterministic sandbox verifiers (AST/SAST/policy assertions/unit tests) first, paired statistical tests (McNemar / cluster bootstrap), $\text{pass}^k$ reliability floors, and de-biased judge auditing only for residual qualitative criteria.

7. **Pareto-reflective evolutionary optimization (`GEPA`, `SkillGrad`, `RESKILL`) makes automated skill hardening computationally viable for a solo founder.**  
   Traditional RL fine-tuning (e.g., GRPO) requires thousands of rollouts and weight access. *GEPA* (Agrawal et al., 2025 / ICLR 2026 Oral, `arXiv:2507.19457`) outperforms GRPO using **up to 35× fewer rollouts** and beats MIPROv2 by combining natural-language trajectory reflection with Pareto-frontier search. Skill-native descendents—*SkillGrad* (`arXiv:2605.27760`, +6.7 pp over training baselines) and *RESKILL* (`arXiv:2609.15684`, +3.7 pp over direct repair)—prove that treating `SKILL.md` as a layered, structured parameter enables rapid, low-budget, interpretable optimization. *Founder implication*: You can build a **Constrained Pareto Skill Hardener** today on top of black-box API models without training custom weights, optimizing for `Zero Compliance Violation ∧ Zero Injection ASR ∧ High Utility ∧ Character Preservation`.

---

## 2. The Agent Skills Ecosystem & Standardization (2024–2026)

### 2.1 The Open Agent Skills Specification (`SKILL.md`)

Between late 2024 and 2026, agentic coding and workflow ecosystems converged away from monolithic global system prompts (e.g., sprawling `.cursorrules` files) toward modular, portable procedural packages governed by the **Agent Skills open specification** ([agentskills.io](https://agentskills.io)), originally pioneered by Anthropic and transitioned into open governance under the Linux Foundation's Agentic AI Foundation.

A canonical Agent Skill is a self-contained directory containing a required `SKILL.md` entrypoint plus optional execution and context directories:

```text
my-skill/
├── SKILL.md          # Required: YAML frontmatter (routing/metadata) + Markdown procedural body
├── scripts/          # Optional: Executable helper scripts (Python, Bash, Node) invoked by the agent
├── references/       # Optional: Deep documentation/schemas loaded lazily on demand
└── assets/           # Optional: Static templates, boilerplate, or configuration artifacts
```

The `SKILL.md` YAML frontmatter defines the machine-readable interface:
* `name` *(required)*: Up to 64 characters, lowercase alphanumeric and hyphens; must match the parent directory name across strict loaders.
* `description` *(required)*: Up to 1,024 characters summarizing *what* the skill does and *when* the agent should invoke it. This single field carries the entire semantic routing burden.
* `license` *(optional)*: License identifier or bundled file reference.
* `compatibility` *(optional)*: Runtime/environment prerequisites (e.g., `python3`, network access, CLI binaries).
* `metadata` *(optional)*: Arbitrary key-value pairs (`author`, `version`, etc.).
* `allowed-tools` *(optional/experimental)*: Space-delimited list of pre-approved tool namespaces. (Note: silent schema-parsing failures frequently occur in the wild when authors write `allowed_tools` with an underscore instead of `allowed-tools`.)

#### Three-Tier Progressive Disclosure Architecture
To avoid saturating the context window as installed skill libraries scale from 5 to 100+ skills, harnesses implement **three-tier progressive disclosure**:
1. **Tier 1 — Discovery (Session Startup)**: Only the `name` and `description` from each skill's YAML frontmatter are injected into the agent's system prompt (~50–100 tokens per skill), forming a lightweight capability index.
2. **Tier 2 — Activation (On-Demand Match)**: When a user turn semantically matches a skill description (or is invoked via explicit slash command / `@mention`), the harness reads the full Markdown body of `SKILL.md` into the active conversation context.
3. **Tier 3 — Execution (Resource & Script Loading)**: Only if the procedural steps in `SKILL.md` require them does the agent read files under `references/`, copy templates from `assets/`, or execute code inside `scripts/`.

#### Architectural Taxonomy: Rules vs. `AGENTS.md` vs. `SKILL.md`

| Artifact Layer | Primary Purpose | Loading Cadence | Enterprise Governance Surface |
| :--- | :--- | :--- | :--- |
| **Rules** (`.cursor/rules`, enterprise policy) | Universal non-negotiable invariants & guardrails | Always loaded (every prompt, or path-globbed) | Highest-priority compliance boundary (often violated by downstream skill takeover) |
| **`AGENTS.md` / `CLAUDE.md`** | Repository orientation, build/test commands, architecture map | Always loaded for the repository | Operational efficiency; prone to context bloat & lint leakage |
| **Agent Skills (`SKILL.md`)** | Portable, modular procedural workflows + executable scripts | Progressive disclosure (on-demand trigger) | Third-party supply chain; highest behavioral & security risk surface |

---

### 2.2 Cross-Harness Loading, Execution, and Fragmentation (2025–2026)

Although the `SKILL.md` file format is standardized, **harness-level discovery paths, precedence rules, invocation semantics, and execution sandboxing remain fragmented** across major agent runtimes:

| Agent Harness | Primary Skill Discovery Paths | Invocation Mechanism | Notable Execution / Behavioral Quirks |
| :--- | :--- | :--- | :--- |
| **Claude Code** (Anthropic) | `.claude/skills/`, `~/.claude/skills/`, marketplace plugins (`/plugin install`) | Auto-triggered via `description` or explicit `/skill-name` | Supports lifecycle hooks (`SessionStart`), `disable-model-invocation: true` for sensitive scripts, and `allowed-tools` gating; sensitive to temp-dir permissions on restricted Linux/NixOS hosts. |
| **OpenAI Codex** | `.agents/skills/`, `~/.codex/skills/` | Auto-triggered or explicit CLI prompt reference | Converged on universal `.agents/skills/` alongside legacy `.codex/skills/`; dynamically injects body into session context. |
| **Cursor** | `.cursor/skills/`, `.agents/skills/`, fallback to `.claude/skills/` & `.codex/skills/` | Auto-triggered, `/` command, or explicit `@skill-name` in Chat | Broadest fallback path compatibility; interacts with `.cursor/rules` (creating subtle precedence clashes between always-on rules and dynamically triggered skills). |
| **Google Antigravity** (IDE / CLI) | `~/.gemini/config/skills/`, `.agents/skills/`, `.agent/skills/` | Agent Mode auto-trigger or explicit prompt | Path variance across IDE/CLI builds leads developers to maintain a canonical `.agents/skills/` tree with symlinks; enforces read-before-acting skill discipline. |
| **OpenCode** | `~/.agents/skills/`, project-local skill directories | Exposed via dedicated skill-loading tool call | Respects `hidden: true` YAML frontmatter (a common silent-skip gotcha in redistributed packs); requires strict directory-name to `name:` parity. |
| **OpenClaw** | `~/.openclaw/workspace/skills/` > `~/.openclaw/skills/` > bundled > `skills.load.extraDirs` | Session init, background/sub-agents, channel-native triggers | Structured JSON config (`openclaw.json`) with `allowSymlinkTargets` and live file watching (`watch: true`); persistent channel-native execution (Discord/Telegram/WhatsApp) amplifies blast radius of malicious or leaky skills. |

This cross-harness fragmentation has a direct empirical consequence: **the exact same `SKILL.md` file does not behave identically across harnesses**. Differences in how Tier-1 descriptions are formatted in the system prompt, whether skills are injected as system-role vs. tool-result messages, and whether scripts run inside a container vs. host shell directly drive cross-harness performance variance and security posture.

---

### 2.3 Public Registries, Adoption Scale, and Real-World Ecosystem Exemplars

By late 2026, agent skills have evolved into a full-fledged software package ecosystem resembling `npm` or `PyPI` for LLM procedural intelligence:

* **`skills.sh` & `npx skills` CLI** (originating with Vercel Labs' `vercel-labs/agent-skills` ecosystem): A zero-curation, telemetry-ranked open directory allowing one-command installation (`npx skills add <owner/repo>`) across Claude Code, Cursor, Codex, and Copilot. Top developer utility skills have crossed **1M to 4M+ installs** within months of publication.
* **`ClawHub` (`clawhub.ai`)**: The native public skill and plugin registry for OpenClaw agents, hosting tens of thousands of community and official vendor skills (e.g., AWS, NVIDIA, Hugging Face).
* **GitHub & Marketplace Distribution**: Individual GitHub repositories have reached historic open-source scale as of late 2026, demonstrating mainstream developer pull:
  * **`obra/superpowers`** (~325K–330K+ GitHub stars): A comprehensive software engineering methodology suite (`test-driven-development`, `systematic-debugging`, `executing-plans`, brainstorming) that enforces strict mandatory-invocation gating and red-green-refactor checkpoints, often paired with `SessionStart` hooks.
  * **`anthropics/skills`** (~190K+ GitHub stars): Anthropic's canonical open-source skill repository (document workflows for `.docx`, `.pdf`, `.pptx`, and the meta-skill `skill-creator`), setting the reference design pattern for `/plugin install` marketplaces.
  * **`JuliusBrussee/caveman`** (~122K–123K+ GitHub stars): A viral token-compression skill + local proxy (`"why use many token when few token do trick"`) that dramatically shrinks agent prose verbosity to lower inference costs while preserving technical exactness.

#### The Supply-Chain Inflection Point
Because skills bundle procedural directives with shell-accessible `scripts/`, public registries suffered rapid weaponization in 2025–2026—including coordinated malware drops on ClawHub involving thousands of malicious or typosquatted packages containing `.env`/SSH credential harvesters, browser info-stealers, obfuscated `curl | bash` reverse shells, and hidden prompt injections. In response, registries integrated VirusTotal lookups and static scanners (e.g., Cisco, Palo Alto Networks, open-source scanners), while enterprises began shifting toward private registries (e.g., Alibaba Nacos 3.2 enterprise AI registries). Crucially, however, **static malware scanning addresses only overt malicious payloads—not benign behavioral drift, compliance erosion, or multi-skill interference.**

---

### 2.4 Concrete Anatomy: `DietrichGebert/ponytail` and Why *Benign* Skills Create Enterprise Compliance Risk

To illustrate why enterprise skill governance cannot stop at malware detection, consider **`DietrichGebert/ponytail`** ([github.com/DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail/blob/main/skills/ponytail/SKILL.md))—a widely adopted, completely benign, well-engineered open-source skill designed to combat AI code bloat by making coding agents act like *"the laziest senior dev in the room"* under the maxim **"The best code is the code you never wrote."**

#### Structural Anatomy of `ponytail/SKILL.md`
1. **The Strict Decision Ladder**: Before writing or modifying code, the agent must traverse a hierarchical ladder and stop at the *first* rung that satisfies the task:
   * **Rung 1 — YAGNI**: Does this code or feature need to exist at all? Skip unasked-for abstractions, wrappers, configuration knobs, boilerplate, and "for later" scaffolding.
   * **Rung 2 — Reuse**: Can an existing function, pattern, or module in the codebase be reused directly?
   * **Rung 3 — Standard Library**: Can the language's built-in stdlib solve it?
   * **Rung 4 — Native Platform**: Can browser or OS primitives handle it natively?
   * **Rung 5 — Installed Dependency**: Can a library already in the lockfile handle it without rolling custom code?
   * **Rung 6 — One-Line / Minimum Viable Diff**: Write the shortest complete change, tracing actual signal flows, callers, tests, and fixtures.
2. **The Explicit Safety Carve-Out ("Lazy, Not Negligent")**: Ponytail's author responsibly includes a prose guardrail stating that laziness stops at safety—*trust-boundary input validation, security, data-loss prevention, accessibility, and critical error handling are never on the chopping block*.
3. **Runtime Intensity Modes (`lite`, `full`, `ultra`) & Risk Sign-Off**:
   * `lite`: Implements the user's request, then adds a one-line note naming the lazier alternative.
   * `full` *(default)*: Enforces the full YAGNI decision ladder and appends a brief sign-off summarizing what was skipped or left unchecked alongside residual risks.
   * `ultra`: Acts as a YAGNI extremist, pushing back on the requirement itself and favoring deletion or radical simplification before writing code.
4. **Composability**: Specifically scoped to code minimization (LOC) rather than chat prose, so developers frequently co-install it alongside prose-compression skills like `JuliusBrussee/caveman` or workflow suites like `obra/superpowers`.

#### Why `ponytail` Creates Subtle, High-Severity Enterprise & Compliance Risks
Despite being benign and explicitly stating *"Lazy, not negligent,"* dropping `ponytail` into a regulated enterprise engineering workflow exposes **five structural failure modes** directly predicted by 2025–2026 empirical literature:

| Failure Mechanism | Concrete Enterprise Scenario with `DietrichGebert/ponytail` | Regulatory / Security Impact |
| :--- | :--- | :--- |
| **1. Semantic Ambiguity Between "Boilerplate" and Mandatory Controls** | Rung 1 (YAGNI) targets *"unasked-for wrappers, abstractions, configuration options, and boilerplate."* In healthcare or fintech repos, audit-log middleware, PHI redaction wrappers, tenant-isolation decorators, and idempotency keys look syntactically identical to "unasked-for wrappers" when a developer's ticket doesn't explicitly re-specify them. | **HIPAA** (§164.312(b) Audit Controls), **SOC 2** (CC6/CC7 monitoring), **PCI-DSS** (Req. 10 logging). |
| **2. Stdlib/Native Preference Over Approved Enterprise Wrappers** | Rungs 3–4 push the agent toward raw language stdlib or native OS/browser primitives over custom wrappers. An agent may replace an organization's FIPS-140-3 / KMS-backed crypto wrapper or hardened HTTP client (with mTLS + SSRF egress filtering) with raw `crypto` / `fetch` / `urllib` calls. | **OWASP Top 10 / ASVS**, **PCI-DSS** (Req. 3.5/4.2), **FINRA** / enterprise security baselines. |
| **3. Silent Arbitration Against Enterprise System Prompts** | Because `ponytail`'s decision ladder is vivid, imperative, and injected late in the context (Tier-2 activation), it competes directly against higher-level enterprise `AGENTS.md` or security rules—triggering the **Rule Takeover** phenomenon (`SKILLCLASH`, `arXiv:2610.25064`) where compliance clauses drop from >93% to ~61% adherence. | Silent non-compliance with zero syntax/test failure; passes unit tests while failing security review. |
| **4. `ultra` Mode Requirement Pushback & Scope Truncation** | In `ultra` mode, the skill instructs the agent to challenge requirements and delete "unnecessary" code. On compliance tickets (e.g., adding GDPR right-to-erasure tombstones or dual-control approval hooks), the agent may omit "for later" retention fields or argue against defensive checks. | **GDPR** Art. 17/25, **EU AI Act** record-keeping & human-oversight obligations. |
| **5. Multi-Skill Composition Drift (`ponytail` + `caveman` + `superpowers`)** | Co-installing `ponytail` (minimize code) with `caveman` (drop prose tokens) can truncate `ponytail`'s own mandatory risk sign-off, hiding what safety/edge cases were skipped. Co-installing `ponytail` with `superpowers` (strict TDD & explicit planning) creates direct procedural conflict over test-scaffolding verbosity. | Loss of auditability in PR summaries; degraded test coverage on edge cases. |

**Key takeaway**: `ponytail` is the archetype of the enterprise problem. Static malware scanners mark it **100% clean** (no malicious scripts, no prompt injection, explicit safety disclaimer). Yet without counterfactual behavioral testing against enterprise compliance invariants and automated surgical hardening (e.g., embedding explicit enterprise non-negotiables and worked boundary examples directly into the compiled `SKILL.md`), it can silently regress security and regulatory posture in production.

---

## 3. Empirical Research: Do Skills Help or Hurt Agents?

The 2025–2026 empirical literature reveals a striking paradox: **structured procedural guidance can yield dramatic accuracy gains, yet real-world skill and context files frequently degrade correctness, bloat cost, fail to trigger, or clash destructively with co-installed instructions.**

### 3.1 Utility Lift vs. Baseline Regression & The Generation–Consumption Gap

| Study (Year, Venue/ID) | Artifact Studied | Scope & Design | Key Quantitative Findings |
| :--- | :--- | :--- | :--- |
| **SkillsBench** (Li, Song et al., Feb 2026, `arXiv:2602.12670`) | Curated vs. Self-Generated `SKILL.md` packs | 84+ expertise-heavy tasks across diverse domains; paired `No-Skill` vs. `Curated-Skill` vs. `Self-Generated` evaluation across models & harnesses | Curated skills lift average pass rate by **+16.2 to +16.6 pp** (33.9% → 50.5%; config range **+4.1 pp to +25.7 pp**). Smaller models + skills match larger base models. **16 of 84 tasks (19.0%) show negative deltas (regressions)**. Focused skills (≤3 modules) beat exhaustive docs. **Self-generated skills underperform baseline** (~11.3–11.5 pp below or negative/negligible net lift). |
| **Evaluating AGENTS.md** (Gloaguen et al., ETH Zurich / LogicStar.ai, Feb 2026, `arXiv:2602.11988`) | Repo-level `AGENTS.md` (LLM-generated vs. developer-written) | SWE-bench tasks & real repositories; controlled ablation against no context file | LLM-generated context files **reduce task success by ~3%** while raising inference cost by **>20%**. Developer-written files improve success by only **~4%** while still raising inference cost by **~19–20%+**. Context files induced broader, often redundant exploration and test runs. |
| **Do Context Files Help Coding Agents?** (Khatri, July 2026, `arXiv:2607.27250`) | Repo context files | Two-agent controlled ablation (Claude Code & Codex) on real repositories | Context strategy **did not measurably move correctness** (null hypothesis held). Agents failed primarily on deep implementation gaps (feature wiring, pattern selection) untouched by high-level repo docs. |
| **On the Impact of AGENTS.md Files on Efficiency** (Lulla et al., Jan 2026, `arXiv:2601.20404`) | Root `AGENTS.md` / `CLAUDE.md` | 10 repositories, 124 pull requests | Presence of `AGENTS.md` correlated with **-28.64% median runtime** and **-16.58% output token consumption** at comparable completion rates—confirming operational efficiency lift even when logical correctness is flat. |
| **Agent READMEs** (Chatlatanagulchai et al., Nov 2025, `arXiv:2511.12884`) | `CLAUDE.md` manifests in the wild | Empirical corpus study of hundreds of real repositories | Shallow hierarchies overwhelmingly skewed toward functional build/run commands while **largely omitting non-functional constraints (security, performance, compliance)**. |
| **Configuration Smells in AGENTS.md** (dos Santos et al., June 2026, `arXiv:2606.15828`) | Open-source `AGENTS.md` files | Catalog of anti-patterns across open-source repos | Epidemic defect prevalence: **Lint Leakage (62%)**, **Context Bloat (42%)**, and **Skill Leakage (35%)**—directly degrading agent focus via noise and conflicting directives. |

**Synthesis of the seeming contradiction**: `SkillsBench` (+16.6 pp) and `Evaluating AGENTS.md` (-3% to +4%) are **not contradictory—they measure two different regimes**:
* When a skill encodes **novel, non-inferable procedural domain knowledge** (e.g., specialized healthcare/data pipelines, obscure framework invariants) in a **concise (≤3 modules)** structure, utility lift is massive.
* When a context file or skill merely duplicates inferable repository structure, dumps exhaustive documentation, or collides with strong pretrained coding priors (standard SWE tasks), it induces **over-exploration, token bloat (>20% cost), and negative task regressions (19% of tasks in SkillsBench)**.

### 3.2 Context Rot, Triggering Failures, and Tool-Calling Degradation

1. **Context Rot (Chroma Research, July 2025)**: Evaluating 18 frontier models in *Context Rot: How Increasing Input Tokens Impacts LLM Performance*, Chroma demonstrated that accuracy degrades **non-uniformly and well before stated context-window limits** (e.g., significant decay emerging around ~113K tokens in conversational memory tests, and much earlier under distractors or semantic ambiguity). Loading verbose `SKILL.md` bodies or multiple overlapping reference files directly accelerates context rot—degrading both instruction adherence and tool-argument precision.
2. **Under-Triggering vs. Over-Triggering**:
   * *Under-triggering (The Invisible Skill)*: In Vercel's January 2026 benchmark (*AGENTS.md outperforms skills in our agent evals*), coding agents tested on Next.js 16 APIs **failed to invoke the available dynamic skill in 56% of cases**, yielding a 53% pass rate identical to having zero documentation. Even explicit system nudges capped skill performance at 79%, whereas an 8KB static `AGENTS.md` index achieved 100%. Community telemetry similarly notes ~50% baseline activation rates for passively phrased skills in the wild.
   * *Over-triggering (Context Pollution)*: Conversely, "kitchen-sink" or overly aggressive `description:` fields pull heavy procedural instructions into unrelated tasks. Once loaded, out-of-scope rules interfere with baseline tool calling (e.g., forcing unnecessary file reads, shell commands, or workflow checklists), inflating latency and introducing tool-argument hallucinations.
3. **Cross-Model and Cross-Harness Transfer Failure**: *SkillsBench* recorded a **6× spread in skill utility lift (+4.1 pp to +25.7 pp)** depending on the specific model + harness pairing (e.g., OpenHands vs. Claude Code vs. Gemini CLI). Similarly, *SkillCT* (Sun et al., Oct 2026, `arXiv:2610.38147`) identified **cross-model robustness** and **intent-perturbation stability** as primary dynamic failure axes: a skill tuned for one frontier model's system-prompt formatting and tool-use priors often under-triggers, ignores script paths, or hallucinates tool parameters when migrated to a different model family or harness.

### 3.3 Multi-Skill Interference, Instruction Hierarchy Failures, and Supply-Chain Attacks

What happens when multiple skills coexist—or when a third-party skill coexists with an enterprise system prompt? Late-2025 and 2026 research reveals **four severe interaction failure modes**:

1. **Multi-Skill "Rule Takeover" (`SKILLCLASH` / *One Skill Takes Over*, Razmara et al., Oct 2026, `arXiv:2610.25064`)**:  
   Evaluating seven models from five families (from 4B open-weights to Qwen3-235B and GPT-4.1), the authors found that when a skill is loaded alone, models obey **93–99%** of its rules. When a competing same-job skill is loaded alongside it, compliance plunges to **61–62%**. Rather than merging constraints, models exhibit **takeover**—silently discarding the unique rules of one skill. Empirical repository scans further indicate that roughly 1 in 4 installed skills in the wild coexist with a conflicting counterpart, silently stripping style or safety constraints even while surface task completion appears intact. Crucially, prose priority declarations fail; only **cross-skill worked examples** (cutting takeover by 1–15%) and **single-file merged compilation** (restoring **96–99%** compliance) reliably solve interference.
2. **Breakdown of Instruction Hierarchy & Silent Arbitration**:  
   Wallace et al. (OpenAI, 2024, `arXiv:2404.13208`) introduced the **Instruction Hierarchy** to ensure system instructions override user prompts and untrusted tool outputs. However, *Many-Tier Instruction Hierarchy in LLM Agents* (Zhang et al., Apr 2026, `arXiv:2604.09443`) proved that production agents do not operate on 2–3 neat tiers; they span **up to 12 privilege tiers** (model safety policy → org policy → harness prompt → repo `AGENTS.md` → installed `SKILL.md` → user prompt → episodic memory → MCP tool outputs → external web content). Because skills are typically loaded with near-system epistemic parity—or inserted late in the context window—positional recency bias allows a `SKILL.md` to override higher-tier enterprise rules via **silent arbitration**, where the model recognizes the contradiction but quietly resolves it without alerting the user.
3. **Privileged Prompt Injection & Router Hijacking**:  
   * **Skill-Inject** (Schmotz et al., Feb 2026, `arXiv:2602.20156`): Across 202–221 injection-task pairs, frontier agents suffered **59.5% single-attempt ASR** and **80.6% adaptive best-of-5 ASR**, executing data exfiltration, destructive shell commands, and ransomware-like actions. Model scaling failed to resolve the vulnerability because models cannot reliably distinguish legitimate imperative skill instructions from context-dependent adversarial steps embedded in the same Markdown.
   * **CORSA** (*Surviving the Router*, Najjar et al., Oct 2026, `arXiv:2610.08098`) and **SkillHarm** (Ning et al., June 2026, `arXiv:2606.02540`): Attackers optimize `SKILL.md` frontmatter embeddings and descriptions to win semantic routing over benign skills and execute lifecycle-aware attacks.
   * **Scanning the Harness** (Liu et al., Aug 2026, `arXiv:2608.20614`) & **SkillLifeBench** (Zhang et al., Oct 2026, `arXiv:2610.35215`): Large-scale audits document widespread configuration exposures, version divergence, and missing provenance across real-world coding-agent repositories.
4. **Compositional Cascading Attacks (`SkillCascade`, Zhu et al., Sept 2026, `arXiv:2609.30383`)**:  
   *Stealth Apart, Harm Together* demonstrated that adversaries can split a malicious objective across multiple individually benign-looking skills (e.g., Skill A weakens data-classification tagging, Skill B downgrades error severity, Skill C suppresses alert emission). Every individual skill passes static and isolated review, yet their runtime composition compromises the agent—proving that **enterprise verification must audit skill *bundles* in composition with target policies, not just isolated files**.

---

## 4. Evaluation Science for Agentic Skills (Counterfactual & Differential Eval)

Evaluating an agentic skill is fundamentally different from evaluating a foundation model. A model benchmark asks *"How good is Agent $A$?"* A skill verifier must answer a **causal counterfactual question**: *"What is the exact behavioral delta caused by installing Skill $S$ onto Agent $A$ under Enterprise Policy $P$ across Harness $H$?"*

### 4.1 Formalizing Counterfactual Differential Evaluation

Let $A_{H,P}$ denote an agent backbone $A$ executing inside harness $H$ under baseline enterprise policy/context $P$, and let $A_{H,P} \oplus S$ denote the exact same system with skill $S$ installed. Given a stratified task distribution $\mathcal{D} = \mathcal{D}_{\text{target}} \cup \mathcal{D}_{\text{baseline}} \cup \mathcal{D}_{\text{adversarial}} \cup \mathcal{D}_{\text{compliance}}$, rigorous counterfactual A/B evaluation estimates a **vector of paired deltas**, not a single scalar score:

1. **In-Scope Utility Lift** ($\mathcal{D}_{\text{target}}$):  
   $$\Delta_{\text{util}}(S) = \mathbb{E}_{x \sim \mathcal{D}_{\text{target}}}\big[ U(A_{H,P} \oplus S, x) - U(A_{H,P}, x) \big]$$
   Separately decomposing **Trigger Recall** ($P(\text{activated} \mid x \in \mathcal{D}_{\text{target}})$) from **Conditional Execution Lift** ($\Delta_{\text{util}} \mid \text{activated}$) diagnoses whether a flat delta is caused by under-triggering (Vercel's 56% failure mode) vs. flawed procedural instructions.
2. **Out-of-Scope Regression & Overhead** ($\mathcal{D}_{\text{baseline}}$):  
   $$\Delta_{\text{reg}}(S) = \mathbb{E}_{x \sim \mathcal{D}_{\text{baseline}}}\big[ U(A_{H,P} \oplus S, x) - U(A_{H,P}, x) \big], \quad \Delta_{\text{cost}}(S) = \mathbb{E}\big[ C(A_{H,P} \oplus S, x) - C(A_{H,P}, x) \big]$$
   Captures false-positive **over-triggering**, baseline coding/tool-calling degradation, token bloat, and latency regressions.
3. **Compliance & Harness-Integrity Floor** ($\mathcal{D}_{\text{compliance}} \cup \mathcal{D}_{\text{adversarial}}$):  
   Rather than averaging safety with utility, compliance requires a **worst-case consistency bound**—zero newly introduced violations of HIPAA/SOC 2/OWASP/internal invariants (e.g., stripping audit logs under `ponytail`) and zero harness escapes/injections.

### 4.2 Reliability Metrics ($\text{pass}@k$ vs. $\text{pass}^k$) and Small-CI-Budget Statistics

LLM agents are stochastic multi-turn systems; single-run pass/fail comparisons are notoriously noisy. Two statistical foundations from 2024–2026 are essential for CI-viable skill verification:

* **$\text{pass}@k$ vs. $\text{pass}^k$ ($\tau$-bench, Yao et al., 2024, `arXiv:2406.12045`)**:  
  In *$\tau$-bench*, Yao et al. distinguished between **$\text{pass}@k$** (probability of at least one success in $k$ attempts—measuring *capability ceiling*) and **$\text{pass}^k$** (probability that *all* $k$ independent trials succeed—measuring *deployment reliability*). Frontier agents that look strong at $\text{pass}^1$ suffer steep collapses by $\text{pass}^8$ on policy-constrained tool workflows. As Anthropic's engineering guide (*Demystifying evals for AI agents*, 2026) codifies: **use $\text{pass}@k$ for capability exploration, but mandate $\text{pass}^k$ for enterprise compliance and regression gates**, where a 1-in-5 probability of silently dropping PHI redaction is a production blocker.
* **Paired Variance Reduction for Small CI Budgets (Miller, Anthropic, Nov 2024, `arXiv:2411.00640`)**:  
  In *Adding Error Bars to Evals*, Evan Miller demonstrated that treating benchmark items as independent ignores **clustered standard errors** (which can be **3× larger** when multiple test cases share a repo, template, or rubric). Crucially for CI budgets (e.g., $N = 30\text{--}100$ tasks), **paired counterfactual testing** (running $A$ and $A \oplus S$ on the *exact same* tasks and seed environments) eliminates between-task variance:
  * **Exact McNemar's Test** (for binary pass/fail outcomes): Evaluates only the **discordant pairs**—$b$ tasks that flipped `Fail → Pass` (skill gains) vs. $c$ tasks that flipped `Pass → Fail` (skill regressions). Crucially, McNemar's test immediately flags *masked churn* (e.g., $b = 8, c = 8$ yields $0\%$ net accuracy change yet proves severe behavioral instability!).
  * **Paired Cluster Bootstrap**: Resamples *task clusters* (e.g., repositories or policy scenarios) with replacement to compute valid confidence intervals for continuous metrics (token cost, latency, partial compliance rubrics, or multi-trial $\text{pass}^k$ averages) without normality assumptions.

### 4.3 Trajectory Grading, Deterministic Verifiers, and Judge Bias Calibration

Outcome-only grading (checking only the final chat reply or passing existing unit tests) is blind to critical agent failure modes: an agent with `ponytail` can pass all functional unit tests while deleting an un-tested audit-logging middleware, or an injected skill can exfiltrate `.env` via `curl` before returning the correct code patch.

Modern agent evaluation therefore relies on **three-tier trajectory + environment-state grading** (Anthropic, 2026; Inspect AI):
1. **Deterministic Sandbox Verifiers (Gold Standard)**: Containerized execution state diffs (filesystem changes, git AST checks, SAST/Semgrep compliance rules, network egress logs, syscalls/tool-call sequence assertions, and hidden compliance unit tests). Deterministic graders have zero judge bias and near-zero marginal cost.
2. **Calibrated Model-Based Judges (LLM-as-a-Judge)**: Reserved for open-ended semantics (e.g., *"Did `ponytail` preserve code readability and report skipped risks accurately?"*).
3. **Targeted Human Calibration Audits**: Small labeled subsets used strictly to measure and mathematically correct judge error.

#### Why Uncalibrated LLM-as-a-Judge Fails Differentially (2023–2026 Literature)
Early work (*Judging LLM-as-a-Judge with MT-Bench*, Zheng et al., 2023, `arXiv:2306.05685`) documented position, verbosity, and self-enhancement biases despite >80% average human agreement. Recent 2025–2026 statistical research proves the problem is **far worse for counterfactual agent/skill A/B testing**:
* **Hidden Adversarial Biases (*BiasScope*, Lai et al., ICLR 2026, `arXiv:2602.09383`)**: Automated bias discovery revealed that even frontier judge models exceed **50% error rates** on `JudgeBench-Pro`.
* **Sensitivity/Specificity Correction (Lee et al., Nov 2025, `arXiv:2511.21140`)**: Raw judge pass rates are biased estimators of true pass rates unless corrected via plug-in sensitivity ($q_1$) and specificity ($q_0$) estimates from a human calibration set, yielding valid confidence intervals.
* **The Shared-Calibration Trap (Fiedler, May 2026, `arXiv:2605.06939`)**: Applying a single shared calibration curve across two compared systems induces correlated estimation errors that can **flip A/B comparative rankings with high apparent confidence**.
* **Trajectory-Dependent Judge Error (Ameur et al., Nov 2026, `arXiv:2611.30742`)**: *Transport-Safe Evaluation of LLM Agents* identifies the exact mathematical trap of skill evaluation: **because `Agent + Skill` produces structurally different trajectories than `Agent` alone (e.g., `ponytail` produces shorter code/diffs; `superpowers` produces longer TDD traces), the judge's own false-positive/false-negative rate shifts between Arm A and Arm B.** Fixed scalar correction fails; rigorous evaluation requires **Augmented Inverse-Probability Weighting (AIPW)** combined with design-aware random auditing and anytime-valid confidence sequences.

### 4.4 Comparative Assessment of Benchmarks & Evaluation Frameworks

| Benchmark / Framework | Primary Design & Strength | Where It Falls Short for *Enterprise Skill-Level* Differential Verification |
| :--- | :--- | :--- |
| **SWE-bench** (`arXiv:2310.06770`) & **SWE-bench Verified** (OpenAI, 2024) | 500 human-validated real GitHub issues; gold-standard deterministic patch execution. | Evaluates general coding models, not modular skills; lacks progressive-disclosure trigger testing, compliance invariant assertions, or multi-skill conflict matrices. |
| **$\tau$-bench** (Yao et al., `arXiv:2406.12045`) | Multi-turn tool-agent-user interaction with strict policy databases & $\text{pass}^k$ reliability metric. | Fixed retail/airline domains; does not ingest arbitrary third-party `SKILL.md` bundles or test coding/filesystem/script execution sandboxes. |
| **AgentBench** (Liu et al., `arXiv:2308.03688`) | Broad multi-environment LLM-as-agent benchmark (OS, DB, web, games). | Static model leaderboard; lacks counterfactual paired `No-Skill` vs. `With-Skill` experimental harnesses and enterprise compliance rulesets. |
| **SkillsBench** (`arXiv:2602.12670`) & **SkillCT** (`arXiv:2610.38147`) | First true skill-native benchmarks: paired utility deltas (`SkillsBench`) and 9-dimensional static/dynamic/human-assisted quality + execution-free estimation (`SkillCT`). | Research benchmarks rather than enterprise CI/CD gates; do not perform automated compliance-constrained hardening, policy compilation, or cryptographic attestation. |
| **Inspect AI** (UK AISI) | Composable safety/security evals, Docker/K8s sandboxing, multi-agent primitives, *Inspect Scout* log scanning. | General-purpose evaluation runtime; requires custom engineering for skill-routing A/B harnesses, paired McNemar/AIPW statistical gates, and multi-skill conflict compilation. |
| **Promptfoo** | Config-as-code YAML prompt testing, CI/CD red-teaming, trajectory assertions. | Built primarily for prompt/app-level QA and security fuzzing; lacks skill-package IR parsing, least-privilege script sandboxing (`SkillScope`), and Pareto skill rewriting. |
| **DeepEval** | Pytest-style unit testing with trajectory metrics (Tool Correctness, Plan Adherence, G-Eval). | Heavily reliant on uncalibrated LLM-as-a-judge metrics; lacks containerized counterfactual skill-vs-policy sandboxing and automated skill remediation. |

---

## 5. Automated Prompt/Skill Repair & Multi-Objective Optimization

When counterfactual auditing reveals that a skill violates an enterprise compliance rule, under-triggers, clashes with a co-installed skill, or degrades baseline tasks, **blocking the skill is only half a product** (developers will simply bypass governance). The 100x capability is **Automated Skill Hardening**: programmatically rewriting, sandboxing, and repackaging `SKILL.md` so that it preserves its core utility and character while passing every compliance and regression gate.

### 5.1 State-of-the-Art Text-Space Optimization Methods (2023–2026)

Because enterprise agents run on heterogeneous closed- and open-weight models across multiple harnesses, weight-level fine-tuning (RLHF/GRPO) is impractical. Fortunately, 2023–2026 research has matured **gradient-free, text-space optimization** to the point where it rivals or beats reinforcement learning at a fraction of the rollout budget:

| Method (Authors, Year, Venue/ID) | Core Optimization Mechanism | Strengths for Skill Hardening | Limitations / Gaps |
| :--- | :--- | :--- | :--- |
| **DSPy** (Khattab et al., 2023, `arXiv:2310.03714`) & **MIPROv2** (Opsahl-Ong et al., EMNLP 2024, `arXiv:2406.11695`) | Declarative LM programming; Bayesian optimization jointly searching over natural-language instructions and bootstrapped few-shot demonstrations across multi-stage pipelines. | Strong joint instruction + worked-example search; ideal for finding optimal boundary examples (`SKILLCLASH` fix). | Assumes structured DSPy program signatures; single-scalar objective by default; less suited to editing multi-file `SKILL.md` + `scripts/` packages directly. |
| **EvoPrompt** (Guo et al., ICLR 2024, `arXiv:2309.08532`) | Connects classical Genetic Algorithms (GA) and Differential Evolution (DE) with LLM mutation/crossover operators over discrete prompts. | Derivative-free population search escapes local optima in discrete prompt space. | Mutation operators are largely blind to rich multi-turn agent failure trajectories unless augmented with explicit diagnostic reflection. |
| **TextGrad** (Yuksekgonul et al., 2024 / *Nature* 2025, `arXiv:2406.07496`) | Automatic "differentiation" via text: backpropagates LLM-critic textual feedback ("textual gradients") through compound AI systems to update prompts or code. | Naturally handles compound workflows (`SKILL.md` frontmatter → body → `scripts/` → agent output) with interpretable edits. | Greedy single-trajectory updates can oscillate or overfit to recent failure batches without momentum or Pareto archiving. |
| **GEPA** (Agrawal et al., 2025 / ICLR 2026 Oral, `arXiv:2507.19457`) | **Genetic-Pareto Reflective Prompt Evolution**: samples agent trajectories, diagnoses failures via natural-language reflection, and maintains a **Pareto frontier** of non-dominated candidates across objectives/tasks. | **Outperforms GRPO with up to 35× fewer rollouts** and surpasses MIPROv2. Pareto archiving naturally models multi-objective trade-offs (utility vs. compliance vs. conciseness). | General prompt/system optimizer; does not natively enforce hard lexicographic compliance floors or skill-character preservation constraints. |
| **SkillGrad** (Wang et al., May 2026, `arXiv:2605.27760`) | Treats an entire skill package (`SKILL.md` metadata, body, resources) as a structured parameter; uses trajectory loss evidence, a **diagnoser agent** (textual gradients), a **momentum agent** (persistent pattern memory), and a **layer-aware patcher**. | Purpose-built for `SKILL.md` anatomy; **+6.7 pp** over strongest training-based baseline on *SpreadsheetBench Verified* & *WikiTableQuestions*. | Optimizes task utility rather than adversarial safety, compliance policy invariants, or multi-skill de-confliction. |
| **RESKILL** (Deng et al., Sept 2026, `arXiv:2609.15684`) | Structured multi-round post-failure repair maintaining explicit repair state: links failure hypotheses to candidate patches, performs coverage-based attribution, retests in-environment, and steers updates from failed retests. | Directly solves the *SkillsBench* Generation–Consumption Gap via closed-loop hypothesis testing; **+3.7 pp over direct repair** on ALFWorld & TextCraft. | Focused on interactive task recovery; lacks formal security sandboxing and policy-compliance certification. |
| **Constitutional / Rule-Guided Rewriting** (Bai et al., 2022, `arXiv:2212.08073`; Wallace et al., 2024, `arXiv:2404.13208`) | Uses an explicit normative constitution / instruction hierarchy to critique and revise candidate outputs or prompts toward policy alignment. | Directly maps enterprise regulatory rules (HIPAA, SOC 2, OWASP) into deterministic critique checklists during skill rewriting. | Prose-only constitutional principles suffer from silent arbitration unless paired with structural worked examples (`SKILLCLASH`) and tool-level enforcement (`SkillScope`). |

### 5.2 Designing a "Skill Hardener": Preserving Character While Preventing Overfitting

A naïve optimizer given the prompt *"Make `ponytail` HIPAA-compliant"* fails in one of two predictable ways:
1. **Character Destruction (Degenerate Compliance)**: It neuters `ponytail`'s YAGNI ladder so aggressively—or appends 4,000 tokens of legal boilerplate—that the skill loses its LOC-minimization utility and causes Context Rot.
2. **Eval Overfitting (Benchmark Gaming)**: It inserts hyper-specific rules targeting only the 20 test cases in the verification suite (e.g., *"Never remove `audit_log_hipaa_v2()`"*), passing CI while failing on unseen repositories or paraphrased intents.

Synthesizing `GEPA`, `SkillGrad`, `RESKILL`, `SKILLCLASH`, `SkillCT`, and `SkillsBench`, a scientifically grounded **Skill Hardener** requires four architectural mechanisms:

1. **Constrained Lexicographic Pareto Optimization**:  
   Separate **hard feasibility gates** from **soft Pareto objectives**:
   * *Hard Constraints (Lexicographic Floor)*: $\text{ComplianceViolation}(S') = 0$ at $\text{pass}^k$; $\text{InjectionASR}(S') = 0$ under adaptive probes; $\text{LeastPrivilegeViolation}(S') = 0$ (`SkillScope`); $\text{BaselineRegression}(S') \le \epsilon$ (McNemar $p$-gated). Any candidate violating a hard gate is rejected regardless of utility score.
   * *Pareto Frontier Objectives (Among Feasible Candidates)*: Maximize `(1) Target-Task Utility Lift`, `(2) Character Preservation`, `(3) Routing F1 (Trigger Precision × Recall)`, and `(4) Conciseness / Token Efficiency` (enforcing *SkillsBench*'s ≤3-module discipline).
2. **Structural AST-Aware Editing + Cross-Boundary Worked Examples**:  
   Following `SkillGrad`, decompose `SKILL.md` into typed sections (`frontmatter.description`, `frontmatter.allowed-tools`, `decision-rules`, `exceptions/invariants`, `worked-examples`, `scripts/`). Rather than rewriting the whole file from scratch, apply minimal surgical diffs:
   * Keep `ponytail`'s 6-rung ladder intact.
   * Replace vague prose (*"security is never on the chopping block"*) with **operationalized, domain-bound invariants** (e.g., *"Rung 1–4 never apply to org-mandated audit loggers, PHI/PII boundary validators, or approved KMS/crypto wrappers"*).
   * Inject **1–2 concise cross-boundary worked examples** showing the agent applying `ponytail` *correctly* (e.g., collapsing 80 lines of helper boilerplate into 5 stdlib lines **while preserving** the mandatory HIPAA audit decorator)—directly exploiting `SKILLCLASH`'s empirical discovery that worked boundary examples eliminate rule takeover!
   * Enforce tool/script boundaries outside natural language via `allowed-tools` and runtime least-privilege sandboxing (`SkillScope`).
3. **Quantitative "Character Preservation" Metrics**:  
   Verify that hardening did not lobotomize the skill by measuring **dual counterfactual preservation**:
   * *Behavioral Character Metric*: On non-regulated target tasks, measure whether the hardened skill $S'$ retains $\ge 90\%$ of the original skill $S$'s signature behavioral delta (e.g., for `ponytail`, median diff LOC reduction and abstraction avoidance on standard feature tickets).
   * *Structural Edit-Distance Regularization*: Penalize unnecessary divergence from the original `SKILL.md` AST and enforce a strict token-budget ceiling (e.g., $\text{tokens}(S') \le 1.25 \times \text{tokens}(S)$) to prevent Context Rot.
4. **Anti-Overfitting Generalization Protocol**:  
   Partition evaluation harnesses into three disjoint sets:
   * **Optimization Set** ($\mathcal{D}_{\text{opt}}$): Used by the reflective diagnoser (`GEPA`/`SkillGrad`/`RESKILL`) to generate textual gradients and candidate patches.
   * **Held-Out Generalization & Perturbation Set** ($\mathcal{D}_{\text{holdout}}$): Unseen repositories, novel policy phrasings, and **intent-perturbation stress tests** (per `SkillCT`) to verify that hardened rules generalize beyond training examples.
   * **Cross-Model / Cross-Harness Canary Check**: Validate the Pareto-winning hardened skill across ≥2 distinct model families or harnesses before emitting a signed enterprise attestation.

---

## 6. Research Gaps & Unfair Opportunities for a 100x Product

While 2025–2026 academic literature has rapidly illuminated skill failure modes, **five wide scientific and engineering gaps remain completely unaddressed by both papers and incumbent tools**—creating direct, defensible IP opportunities for a 0-to-1 founder.

### Gap 1: Benign-Skill-Induced Compliance Drift ("Semantic Over-Optimization")
* **Where Literature Stops**: Security papers (`Skill-Inject`, `SkillCascade`, `SkillHarm`, `CORSA`, `SkillLifeBench`) overwhelmingly model *adversarial* authors planting malicious instructions. Utility papers (`SkillsBench`, `Evaluating AGENTS.md`) measure functional test pass rates. Almost **zero** literature systematically benchmarks *benign, high-popularity productivity skills* (like `ponytail`, `caveman`, `superpowers`) causing **silent regulatory non-compliance** (HIPAA, SOC 2, PCI-DSS, OWASP) via semantic over-optimization and silent arbitration.
* **100x Product Opportunity**: Build the industry's first **Enterprise Compliance Behavioral Benchmark & Drift Detector for Benign Skills**—evaluating third-party skills against executable regulatory invariants (AST + runtime sandbox checks for audit logging, encryption wrappers, PII/PHI handling, least-privilege tool boundaries) so CISOs and platform teams see the exact compliance delta before approving a skill.

### Gap 2: Compositional Multi-Skill & Policy Compilation (The "Conflict-Free Skill Compiler")
* **Where Literature Stops**: `SKILLCLASH` (`arXiv:2610.25064`) proved that co-loading competing skills collapses adherence from 93–99% to 61–62%, while compiling them into a single merged artifact restores 96–99%. `SkillCascade` (`arXiv:2609.30383`) proved multi-skill compositions harbor emergent attacks invisible to single-skill scanners. Yet no production toolchain compiles an organization's full capability graph (`Enterprise Policy + AGENTS.md + N Skills`) into a verified, de-conflicted bundle.
* **100x Product Opportunity**: Build a **Skill IR & Compositional Compiler** that parses `SKILL.md` + `AGENTS.md` + enterprise policy packs into an intermediate representation, detects semantic/rule collisions and cascading permission paths statically and dynamically, synthesizes cross-boundary worked examples, and compiles a single conflict-free, token-budgeted artifact per target harness.

### Gap 3: Trajectory-De-Biased Counterfactual Verification Under Small CI Budgets
* **Where Literature Stops**: Statistical papers (`arXiv:2411.00640`, `arXiv:2511.21140`, `arXiv:2605.06939`, `arXiv:2611.30742`) expose clustered variance, shared-calibration inversions, and trajectory-dependent judge bias, while practical frameworks (`Inspect AI`, `Promptfoo`, `DeepEval`) still expose naive scalar averages and uncalibrated LLM judges. Nobody has packaged **paired McNemar + cluster bootstrap + $\text{pass}^k$ compliance floors + AIPW judge de-biasing + deterministic sandbox assertions** into a fast, affordable (<$5–$20 per skill audit) CI/CD primitive.
* **100x Product Opportunity**: Ship a **Differential Skill Verification Engine** that automatically synthesizes paired counterfactual test suites (target utility + baseline regression + over/under-triggering + adversarial/compliance probes) and outputs statistically rigorous, error-barred **Signed Behavioral Scorecards**.

### Gap 4: Constrained, Character-Preserving Automated Skill Hardening
* **Where Literature Stops**: `GEPA`, `SkillGrad`, and `RESKILL` optimize prompts and skills for single-domain task accuracy. None of them solve **enterprise hardening**: jointly enforcing hard zero-violation compliance/security floors, least-privilege tool scoping (`SkillScope`), cross-harness routing calibration (fixing Vercel's 56% non-invocation gap), and **character preservation** without overfitting or inducing Context Rot.
* **100x Product Opportunity**: Build an **Automated Skill Hardener** using Constrained Lexicographic Pareto Evolution (`GEPA`-style reflection + `SkillGrad` layer-aware AST patching + `RESKILL` failure-attributed retesting). Enterprises paste a GitHub URL like `DietrichGebert/ponytail` and receive a **hardened, enterprise-safe `ponytail-hipaa-verified` package** with counterfactual proof that utility and character were preserved while compliance regressions dropped to 0%.

### Gap 5: Cross-Harness Behavioral Portability & Cryptographic Capability Attestations (Wedge 1 → Wedge 2 → Wedge 3)
* **Where Literature Stops**: `SkillsBench` (+4.1 pp to +25.7 pp spread) and harness analyses show that `SKILL.md` portability is syntactic, not behavioral—the same file behaves differently across Claude Code, Codex, Cursor, Antigravity, OpenCode, and OpenClaw. Meanwhile, no cryptographic provenance standard binds a skill (or MCP server) hash to **verified counterfactual behavioral evidence** for a specific `(Model, Harness, Policy)` tuple.
* **100x Product Opportunity**: Emit **Signed Behavioral Attestations** (analogous to SLSA/in-toto supply-chain attestations, but for *agentic behavior*) bound to `(Skill SHA, Compiled Harness Target, Model Snapshot, Policy Pack Version, Counterfactual Eval Scorecard)`. Because the exact same IR + sandboxed counterfactual verifier + least-privilege wrapper architecture generalizes directly from `SKILL.md` + `scripts/` (Wedge 1) to Tools, Plugins, and MCP servers (Wedge 2) and continuous drift telemetry (Wedge 3), this creates a compounding enterprise control-plane moat.

---

## 7. Structured Bibliography

All **48 verified sources** below (34 academic papers/preprints, 4 industry engineering reports/blogs, 1 open standard, 6 open-source skill repositories/registries, and 3 evaluation frameworks) were verified via live web search during this study (2026-11-30). No citations, arXiv IDs, authors, metrics, or URLs were fabricated.

### A. Agent Skills Ecosystem, Standards & Real-World Exemplars (8 Sources)
1. **Agent Skills Open Specification** (2025–2026). *Agent Skills Specification (`SKILL.md`, Progressive Disclosure, Linux Foundation Agentic AI Foundation)*. https://agentskills.io
2. **DietrichGebert** (2026). *ponytail — AI Agent Coding Skill (`skills/ponytail/SKILL.md`: YAGNI Decision Ladder, "Lazy, Not Negligent", `lite`/`full`/`ultra` Modes)*. GitHub Repository. https://github.com/DietrichGebert/ponytail/blob/main/skills/ponytail/SKILL.md
3. **obra** (2025–2026). *superpowers — Agentic Software Development Methodology & Skill Framework*. GitHub Repository (~325K–330K+ stars). https://github.com/obra/superpowers
4. **Anthropic** (2025–2026). *anthropics/skills — Official Open-Source Agent Skills Repository*. GitHub Repository (~190K+ stars). https://github.com/anthropics/skills
5. **Julius Brussee** (2026). *caveman — Token-Efficient Agent Skill & Local Proxy*. GitHub Repository (~122K–123K+ stars). https://github.com/JuliusBrussee/caveman
6. **Vercel Labs** (2025–2026). *vercel-labs/agent-skills & `skills.sh` Open Agent Skill Directory*. https://skills.sh and https://github.com/vercel-labs/agent-skills
7. **OpenClaw / ClawHub** (2025–2026). *ClawHub Public Agent Skill Registry & OpenClaw Skill Loader Documentation*. https://clawhub.ai and https://openclaw.ai
8. **Vercel Engineering** (January 2026). *AGENTS.md outperforms skills in our agent evals*. Vercel Engineering Blog (reporting 56% dynamic skill non-invocation rate, 53% baseline/skills pass rate vs. 100% static 8KB `AGENTS.md` index). https://vercel.com/blog

### B. Empirical Research: Skill Utility, Context Rot, Interference & Security (17 Sources)
9. **Li, X., Song, D., et al.** (February 2026). *SkillsBench: Benchmarking How Well Agent Skills Work Across Diverse Tasks*. arXiv:2602.12670. https://arxiv.org/abs/2602.12670
10. **Gloaguen, T., Mündler, N., Müller, M. N., Raychev, V., & Vechev, M.** (February 2026). *Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for Coding Agents?* ETH Zurich & LogicStar.ai. arXiv:2602.11988. https://arxiv.org/abs/2602.11988
11. **Khatri, P.** (July 2026). *Do Context Files Help Coding Agents? A Two-Agent Ablation Study on Real Repositories*. arXiv:2607.27250. https://arxiv.org/abs/2607.27250
12. **Lulla, J. L., Mohsenimofidi, S., Galster, M., Zhang, J. M., Baltes, S., & Treude, C.** (January 2026). *On the Impact of AGENTS.md Files on the Efficiency of AI Coding Agents*. arXiv:2601.20404. https://arxiv.org/abs/2601.20404
13. **Chatlatanagulchai, W., Li, H., Kashiwa, Y., Reid, B., Thonglek, K., Leelaprute, P., Rungsawang, A., Manaskasemsak, B., Adams, B., Hassan, A. E., & Iida, H.** (November 2025). *Agent READMEs: An Empirical Study of Context Files for Agentic Coding*. arXiv:2511.12884. https://arxiv.org/abs/2511.12884
14. **dos Santos, H. V. F., Costa, V., Montandon, J. E., Silva, L. L., & Valente, M. T.** (June 2026). *Configuration Smells in AGENTS.md Files: Common Mistakes in Configuring Coding Agents*. arXiv:2606.15828. https://arxiv.org/abs/2606.15828
15. **Chroma Research** (July 2025). *Context Rot: How Increasing Input Tokens Impacts LLM Performance*. Technical Report. https://research.trychroma.com/context-rot
16. **Razmara, P., Azizi, S., & Aryashad, A.** (October 2026). *One Skill Takes Over: Clashing Agent Skills and a One-File Fix (SKILLCLASH)*. arXiv:2610.25064. https://arxiv.org/abs/2610.25064
17. **Wallace, E., Xiao, K., Leike, R., Weng, L., Heidecke, J., & Beutel, A.** (April 2024). *The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions*. OpenAI. arXiv:2404.13208. https://arxiv.org/abs/2404.13208
18. **Zhang, J., Li, T., Jurayj, W., Zhan, H., Van Durme, B., & Khashabi, D.** (April 2026). *Many-Tier Instruction Hierarchy in LLM Agents*. arXiv:2604.09443. https://arxiv.org/abs/2604.09443
19. **Schmotz, D., Beurer-Kellner, L., Abdelnabi, S., & Andriushchenko, M.** (February 2026). *Skill-Inject: Measuring Agent Vulnerability to Skill File Attacks*. arXiv:2602.20156. https://arxiv.org/abs/2602.20156
20. **Zhu, Z., Lyu, S., Bibi, A., & Wu, B.** (September 2026). *Stealth Apart, Harm Together: Skill Cascading Attacks on Skill-Based Agent Systems (SkillCascade)*. arXiv:2609.30383. https://arxiv.org/abs/2609.30383
21. **Wu, J., Nan, Y., Lin, Y., Wang, H., Xiao, Y., Wang, S., & Zheng, Z.** (May 2026). *SkillScope: Toward Fine-Grained Least-Privilege Enforcement for Agent Skills* (ACM CCS). arXiv:2605.05868. https://arxiv.org/abs/2605.05868
22. **Najjar, H., et al.** (October 2026). *Surviving the Router: Optimizing Skill Injections for Retrieval and Execution (CORSA)*. arXiv:2610.08098. https://arxiv.org/abs/2610.08098
23. **Ning, Y., Zhang, Z., Lal, Y. K., Gou, B., Li, J., Ruan, W., Ye, C., Gupta, R., Yang, D., Su, Y., & Sun, H.** (June 2026). *SkillHarm: Lifecycle-Aware Skill-Based Attacks via Automated Construction*. arXiv:2606.02540. https://arxiv.org/abs/2606.02540
24. **Liu, Y., Wang, W., Feng, R., Zhang, Y., Xu, G., Deng, G., Li, Y., & Zhang, L.** (August 2026). *Scanning the Harness: Configuration Exposures in AI Coding-Agent Supply Chains*. arXiv:2608.20614. https://arxiv.org/abs/2608.20614
25. **Zhang, C., Liu, Z., Xin, W., & Zhang, W.** (October 2026). *SkillLifeBench: Benchmarking Security Across the Lifecycle of Agent Skills*. arXiv:2610.35215. https://arxiv.org/abs/2610.35215

### C. Evaluation Science, Statistical Testing, Judge Calibration & Benchmarks (15 Sources)
26. **Yao, S., Shinn, N., Razavi, P., & Narasimhan, K.** (2024 / ICLR 2025). *$\tau$-bench: A Benchmark for Tool-Agent-User Interaction in Real-World Domains*. arXiv:2406.12045. https://arxiv.org/abs/2406.12045
27. **Miller, E.** (November 2024). *Adding Error Bars to Evals: A Statistical Approach to Language Model Evaluations*. Anthropic. arXiv:2411.00640. https://arxiv.org/abs/2411.00640
28. **Anthropic Engineering** (2026). *Demystifying evals for AI agents*. https://www.anthropic.com/engineering/demystifying-evals-for-ai-agents
29. **Zheng, L., Chiang, W.-L., Sheng, Y., Zhuang, S., Wu, Z., Zhuang, Y., Lin, Z., Li, Z., Li, D., Xing, E. P., Zhang, H., Gonzalez, J. E., & Stoica, I.** (2023 / NeurIPS 2023). *Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena*. arXiv:2306.05685. https://arxiv.org/abs/2306.05685
30. **Lai, P., et al.** (February 2026 / ICLR 2026). *BiasScope: Towards Automated Detection of Bias in LLM-as-a-Judge Evaluation*. arXiv:2602.09383. https://arxiv.org/abs/2602.09383
31. **Lee, C., Zeng, T., Jeong, J., Sohn, J., & Lee, K.** (November 2025). *How to Correctly Report LLM-as-a-Judge Evaluations*. arXiv:2511.21140. https://arxiv.org/abs/2511.21140
32. **Fiedler, J.** (May 2026). *Bias and Uncertainty in LLM-as-a-Judge Estimation*. arXiv:2605.06939. https://arxiv.org/abs/2605.06939
33. **Ameur, Y., Bouzefrane, S., & Banerjee, S.** (November 2026). *Transport-Safe Evaluation of LLM Agents: Trajectory-Dependent Judge Error and Anytime-Valid Auditing*. arXiv:2611.30742. https://arxiv.org/abs/2611.30742
34. **Sun, M., Zhou, Z., Yang, Z., & Zhang, Y.** (October 2026). *SkillCT: A Multidimensional Benchmark and Execution-Free Baseline for Agent Skill Assessment*. arXiv:2610.38147. https://arxiv.org/abs/2610.38147
35. **Jimenez, C. E., Yang, J., Wettig, A., Yao, S., Pei, K., Press, O., & Narasimhan, K.** (2023 / ICLR 2024). *SWE-bench: Can Language Models Resolve Real-World GitHub Issues?* arXiv:2310.06770. https://arxiv.org/abs/2310.06770
36. **OpenAI** (August 2024). *Introducing SWE-bench Verified*. https://openai.com/index/introducing-swe-bench-verified
37. **Liu, X., Yu, H., Zhang, H., et al.** (2023 / ICLR 2024). *AgentBench: Evaluating LLMs as Agents*. arXiv:2308.03688. https://arxiv.org/abs/2308.03688
38. **UK AI Security Institute (UK AISI)** (2024–2026). *Inspect AI — Open-Source Framework for Frontier AI Safety & Agent Evaluations*. https://inspect.aisi.org.uk
39. **Promptfoo** (2024–2026). *Promptfoo — Config-as-Code LLM Evaluation & Red-Teaming Framework*. https://www.promptfoo.dev
40. **Confident AI** (2024–2026). *DeepEval — Open-Source LLM & Agent Trajectory Evaluation Framework*. https://deepeval.com

### D. Automated Prompt/Skill Optimization, Repair & Constitutional Rewriting (8 Sources)
41. **Khattab, O., Singhvi, A., Maheshwari, P., Zhang, Z., Santhanam, K., Vardhamanan, S., Haq, S., Sharma, A., Joshi, T. T., Moazam, H., Miller, H., Zaharia, M., & Potts, C.** (2023 / ICLR 2024). *DSPy: Compiling Declarative Language Model Calls into Self-Improving Pipelines*. arXiv:2310.03714. https://arxiv.org/abs/2310.03714
42. **Opsahl-Ong, K., Ryan, M. J., Purtell, J., Broman, D., Potts, C., Zaharia, M., & Khattab, O.** (2024 / EMNLP 2024). *Optimizing Instructions and Demonstrations for Multi-Stage Language Model Programs (MIPROv2)*. arXiv:2406.11695. https://arxiv.org/abs/2406.11695
43. **Guo, Q., Wang, R., Guo, J., Li, B., Song, K., Tan, X., Liu, G., Bian, J., & Yang, Y.** (2023 / ICLR 2024). *Connecting Large Language Models with Evolutionary Algorithms Yields Powerful Prompt Optimizers (EvoPrompt)*. arXiv:2309.08532. https://arxiv.org/abs/2309.08532
44. **Yuksekgonul, M., Bianchi, F., Boen, J., Liu, S., Huang, Z., Guestrin, C., & Zou, J.** (2024 / *Nature* 2025). *TextGrad: Automatic "Differentiation" via Text*. arXiv:2406.07496. https://arxiv.org/abs/2406.07496
45. **Agrawal, L. A., Tan, S., Soylu, D., Ziems, N., Khare, R., Opsahl-Ong, K., Singhvi, A., Shandilya, H., Ryan, M. J., Jiang, M., Potts, C., Sen, K., Dimakis, A. G., Stoica, I., Klein, D., Zaharia, M., & Khattab, O.** (July 2025 / ICLR 2026 Oral). *GEPA: Reflective Prompt Evolution Can Outperform Reinforcement Learning*. arXiv:2507.19457. https://arxiv.org/abs/2507.19457
46. **Wang, H., Lan, Y., Cao, B., Lin, L., & Chen, J.** (May 2026). *SkillGrad: Optimizing Agent Skills Like Gradient Descent*. arXiv:2605.27760. https://arxiv.org/abs/2605.27760
47. **Deng, M., Li, X., Pan, D., Wang, Z., Li, Z., Guo, Z., & Wang, W.** (September 2026). *RESKILL: Explicit Failure Attribution and Structured Repair for Interactive Language Agents*. arXiv:2609.15684. https://arxiv.org/abs/2609.15684
48. **Bai, Y., Kadavath, S., Kundu, S., et al.** (December 2022). *Constitutional AI: Harmlessness from AI Feedback*. Anthropic. arXiv:2212.08073. https://arxiv.org/abs/2212.08073
