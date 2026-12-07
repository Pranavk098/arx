You are Research Worker R1 (Google Gemini / Antigravity) on Orca Run `run_1221f1ff8fbe`.

## Objective
Conduct a rigorous, citation-backed **Literature Review & Empirical State-of-the-Art Study** on **Agentic Skills (`SKILL.md` / instruction packs), Behavioral Interference & Regression, Counterfactual Agent Evaluation, and Automated Prompt/Skill Hardening**.

Read `docs/research/00-CHARTER.md` first for full product context.

## Strict Constraints
- Only write/edit ONE file: `docs/research/R1-literature-review-skill-evals.md`. Do NOT touch any other files.
- Use web search (`search_web`) extensively to gather real, verifiable 2024–2026 academic papers (arXiv, NeurIPS, ICML, ICLR, ACL, IEEE S&P, USENIX Security), industry engineering blogs, open standards, and real benchmarks.
- Never fabricate citations, paper titles, authors, numbers, or URLs. If something cannot be verified via search, explicitly mark it as unverified or omit it.
- Ground your analysis in real-world skills—specifically include a concrete analysis of **`DietrichGebert/ponytail`** (and 2–3 other widely used open-source agent skills / registries such as skills.sh, Anthropic/OpenAI/Cursor/OpenCode skill ecosystems) as concrete examples.

## Required Sections in `docs/research/R1-literature-review-skill-evals.md`
1. **Executive Takeaways (So-What for a 0-to-1 Founder)**: Top 7 evidence-backed insights that prove or challenge the viability of a Skill Verification & Hardening platform.
2. **The Agent Skills Ecosystem & Standardization (2024–2026)**:
   - Open Agent Skills specification (`SKILL.md`), progressive disclosure, scripts/references/assets, how Claude Code / Codex / Cursor / Antigravity / OpenCode / OpenClaw load and execute skills.
   - Public registries & distribution surfaces (GitHub repos, skills.sh, ClawHub, plugin marketplaces) and current adoption scale.
   - Concrete anatomy of `DietrichGebert/ponytail` (`SKILL.md` decision ladder) and why even *benign, well-intentioned* skills create subtle enterprise/compliance risks.
3. **Empirical Research: Do Skills Help or Hurt Agents?**:
   - Studies measuring skill/instruction/context effects on agent performance: utility lift vs. context rot, instruction conflict, hallucination amplification, over-triggering / under-triggering, baseline task regression, tool-calling degradation, and cross-model / cross-harness transfer failure.
   - What empirical failure modes occur when multiple skills or a skill + enterprise system prompt coexist?
4. **Evaluation Science for Agentic Skills (Counterfactual & Differential Eval)**:
   - How to rigorously measure `Delta(Agent + Skill) - Delta(Agent)` (counterfactual A/B testing).
   - Trajectory grading, deterministic verifiers, sandbox execution checks, LLM-as-a-judge bias/calibration, variance reduction (pass@k vs. pass^k, paired McNemar/bootstrap tests for small CI budgets).
   - Key benchmarks & frameworks (SWE-bench variants, Tau-bench, AgentBench, Inspect AI, Promptfoo, DeepEval, etc.) and where they fall short for *skill-level* differential testing.
5. **Automated Prompt/Skill Repair & Multi-Objective Optimization**:
   - State-of-the-art methods: DSPy, MIPROv2, TextGrad, EvoPrompt, GEPA, constitutional/rule-guided rewriting, Pareto optimization (maximizing task utility while enforcing zero compliance/safety regression).
   - How can a "Skill Hardener" rewrite an arbitrary `SKILL.md` without losing its "character" or overfitting to eval cases?
6. **Research Gaps & Unfair Opportunities for a 100x Product**:
   - 5 concrete scientific/engineering gaps where existing literature stops and our product can build defensible IP.
7. **Structured Bibliography**: Categorized list of every verified paper, blog, spec, and repo with exact titles, years, and URLs.

## Deliverable & Completion Evidence
- Save the complete report to `docs/research/R1-literature-review-skill-evals.md`.
- Report back with: word count, number of verified sources cited, top 3 most surprising empirical findings, and any gaps/uncertainties discovered.
Placement: this machine (local), the user named it.
