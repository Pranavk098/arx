You are Worker P1 (OpenCode — DeepSeek V4 Pro) on Orca Run `run_1221f1ff8fbe`.

## Objective
Perform a **ruthless Adversarial Pre-Mortem, Cross-Report Reconciliation, Blind-Spot Audit, and 100x Differentiation Stress Test** across all four Wave-1 research reports.

## Required Reading (Read ALL 4 first)
1. `docs/research/00-CHARTER.md`
2. `docs/research/R1-literature-review-skill-evals.md`
3. `docs/research/R2-security-compliance-landscape.md`
4. `docs/research/R3-market-competitive-100x-strategy.md`
5. `docs/research/R4-technical-architecture-blueprint.md`

## Strict Constraints
- Only write/edit ONE file: `docs/research/P1-premortem-and-100x-stress-test.md`. Do NOT touch any other files.
- Be brutally candid, incisive, and quantitative where possible. Your job is to save a solo founder 6–12 months of wasted effort by catching every hidden failure mode *before* a single line of product code is written.
- Do NOT invent citations; reference exact sections/findings from R1–R4 when reconciling or challenging them.

## Required Sections in `docs/research/P1-premortem-and-100x-stress-test.md`
1. **Cross-Report Contradictions & Hidden Gaps (R1 vs. R2 vs. R3 vs. R4)**:
   - Identify at least 5 real tensions or omissions across the 4 reports and resolve each decisively. Examples to investigate (plus any others you discover):
     - **SKILLCLASH (`R1`) vs. Single-Skill Architecture (`R4`)**: R1 proved co-loaded skills suffer catastrophic Rule Takeover (93–99% → 61–62%) unless *compiled together* into a unified artifact (96–99%), yet R4 primarily designed single-skill hardening. Should **Multi-Skill + Enterprise Policy Compilation** be core to v1 or v2?
     - **Dynamic Routing Non-Invocation (`R1`: 56% uninvoked per Vercel) vs. Forced-Arm Counterfactual Eval (`R4`)**: How does R4's 3-arm runner avoid measuring a mirage if skills aren't even triggered in realistic workflows?
     - **Auto-Hardener Feasibility (`R1`: generation-consumption gap, GEPA/SkillGrad) vs. Market Hedge (`R3`: pivot to pure trust broker if auto-hardening is brittle)**: Where is the exact technical line between deterministic/template-safe hardening vs. fragile LLM rewriting?
     - **Solo-Founder Sales Cycle vs. Regulated Enterprise Buyer (`R2` SOC2/HIPAA/FINRA vs. `R3` Chainguard model)**: Chainguard raised $612M and hired enterprise sales; how does ONE founder sell to CISOs/GRC without dying in a 9-month procurement swamp?
     - **Timing & Format Risk**: What if `SKILL.md` mutates or gets subsumed by MCP Prompts / Agent Plugins / Harness-native Skills within 12–18 months?
2. **The 7 Most Likely Ways This Startup Dies (Pre-Mortem — 18 Months From Now)**:
   - For each failure mode, provide: (a) Exact Failure Mechanism, (b) Early Warning Signal (measurable in Weeks 1–8), and (c) Concrete Architectural or GTM Vaccine.
   - Must explicitly cover:
     1. Eval cost & latency explosion (nobody waits 20 minutes or pays $15 per PR).
     2. Judge gaming / Goodhart's Law / "overfitted hardened skills that pass our tests but feel lobotomized to engineers."
     3. Incumbent crushing (Snyk + Invariant Labs adds auto-fix; OpenAI + Promptfoo adds skill eval; GitHub adds signed skills).
     4. CISO liability refusal ("who assumes liability if your 'HIPAA-certified' skill leaks PHI?").
     5. Solo-founder scope explosion (trying to build Capability IR + OPA + 6 harnesses + sandbox + GEPA compiler + registry + SaaS UI simultaneously and shipping nothing in 6 months).
     6. Cold-start / trust deficit (why trust an unknown solo founder's signature over Trail of Bits or Snyk?).
     7. Skill-author IP / licensing / copyright friction (can you legally fork, rewrite, and resell hardened versions of MIT/Apache/GPL/unlicensed GitHub skills like `ponytail` in a Chainguard-style registry?!).
3. **Unit Economics & Cost Reality Check**:
   - Concrete back-of-the-envelope COGS calculation for: (a) Layer 1 static + policy gate, (b) Layer 2 tiered counterfactual eval (CI PR vs. Full Release Certification), (c) Layer 3 Pareto hardening loop (GEPA/SkillGrad rollouts), and (d) Monthly continuous re-verification of a 100-skill enterprise registry across 3 frontier models. Identify exact cost traps and optimizations.
4. **Upgrading From 10x to True 100x (The "Unfair Compounding Architecture")**:
   - Synthesize the single sharpest 100x product thesis that survives every attack in Sections 1–3.
   - Define the **3 non-negotiable architectural bets** to make on Day 1, and the **5 seductive traps to explicitly CUT from v1**.
5. **Hard Go / No-Go & Pivot Decision Gates (Day 14, Day 30, Day 60, Day 90)**:
   - Exact falsifiable quantitative metrics the solo founder must hit at each checkpoint.

## Deliverable & Completion Evidence
- Save the complete report to `docs/research/P1-premortem-and-100x-stress-test.md`.
- Report back with: word count, the #1 deadliest blind spot uncovered across R1–R4, the legal/licensing verdict on a hardened-skill registry, and the 3 non-negotiable Day-1 bets.
Placement: this machine (local), the user named it.
