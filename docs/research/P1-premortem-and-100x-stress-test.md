# P1 — Adversarial Pre-Mortem, Cross-Report Reconciliation, Blind-Spot Audit & 100x Differentiation Stress Test

**Worker**: P1 (OpenCode — DeepSeek V4 Pro)
**Orca Run ID**: `run_1221f1ff8fbe`
**Date**: 2026-11-30
**Scope**: Ruthless stress-test of R1 (literature review / skill evals), R2 (security & compliance), R3 (market & 100x strategy), R4 (technical architecture), reconciled against the Charter.
**Constraint honored**: only this file written; no other files touched. No citations invented — all references are to exact sections/findings inside R1–R4.

---

## 0. Executive Verdict (Read This First)

The four reports are individually strong and internally coherent, but they were written by four different minds with four different levels of optimism, and **they have not been reconciled against each other**. When you lay them side by side, four things become unavoidable:

1. **The core technical moat (R4's counterfactual engine) is measuring a mirage.** R4's three-arm experiment force-loads the skill into the agent context (R4 §5.1). R1 §3.2 documents — via Vercel's January 2026 evals — that dynamic skills are *never invoked in 56% of cases* in the wild. R4 has **no trigger-recall metric**. The product, as specified, can certify a skill that is "safe and useful *if* invoked" but never actually fires in production, and the attestation would then be actively misleading.
2. **The 100x revenue model (R3's $30–100K ACV registry) is economically upside-down unless R4's cost levers are implemented exactly.** At realistic frontier-model prices, continuously re-verifying a 100-skill × 3-model enterprise registry costs ~$104K–$252K/yr in COGS — equal to or greater than the ACV. The margin survives *only* on caching, shared-control-arm reuse, and version-change-triggered re-verify, three levers R4 gestures at but does not lock down.
3. **The "certified/attestation" framing is a liability trap, not a moat.** "Certified" is a word that transfers legal risk to the signer. A solo founder signing "HIPAA-certified" skills is one leaked PHI away from a lawsuit they cannot survive. The product must be re-framed as *verifiable evidence*, not *guarantee*, and the attestation must be verifiable by the customer's own auditor so the trust lives in the artifact, not the founder.
4. **The legal basis for the flagship capability (hardening + reselling third-party skills) has not been established.** R2/R3/R4 all assume they can fork, rewrite, and repackage `ponytail` into a registry. Nobody checked its license. For MIT/Apache that's fine; for GPL/AGPL it's contaminated; for *unlicensed* skills (the majority in the wild) it is **legally not permitted** — you can verify and attest, but not redistribute a modified copy. This is a landmine sitting under the entire Chainguard analogy.

**Bottom line: CONDITIONAL-GO survives this pre-mortem, but only if the founder re-scopes three things before writing a line of product code** — (a) add a real-world *triggering* arm to the counterfactual so the certification measures what production does; (b) lock the unit economics around caching + control-arm reuse so COGS is a fraction of ACV; (c) re-frame from "certified" to "verifiable evidence" and from "resell hardened forks" to "attest + patch." Sections 1–5 below are the evidence and the specific fixes.

---

## 1. Cross-Report Contradictions & Hidden Gaps (R1 vs R2 vs R3 vs R4)

### 1.1 SKILLCLASH (R1) vs. Single-Skill Architecture (R4): the compiler must compile the *stack*, not the *skill*

**The tension.** R1 §3.3 (SKILLCLASH, `arXiv:2610.25064`) is the single most enterprise-relevant result in all of R1: when a competing skill is co-loaded, rule compliance collapses from 93–99% to 61–62%, prose priority declarations fail, and only *compiling conflicting skills into one merged file* restores 96–99%. R1 §6 Gap 2 explicitly names the "conflict-free skill compiler" as the product. Yet R4's entire L1–L3 pipeline (R4 §4.4, §5.1, §6.2) tests **one skill against a fixed enterprise system prompt**. R4's Instruction-Conflict Analyzer compares `skill.directives` against the *system prompt*, not against *other skills*. There is no skill-vs-skill arm, no multi-skill compilation operator.

**The decisive resolution.** This is not a "v1 vs v2" choice — it is a *mis-definition of the unit of analysis*. The enterprise runs `Enterprise Policy + Repo AGENTS.md + N third-party skills`. The buyer's actual pain is not "is ponytail safe," it is "is my *bundle* safe." Therefore:

- **v1 scope**: single skill + enterprise policy compilation (R4's current design, unchanged), *plus* a **pairwise skill-vs-skill conflict check** in L1 (cheap, deterministic — R4's `DirectiveEffect.conflictsWith` field already exists for this) and a **bundle compilation operator** that merges N skills + policy into one conflict-free artifact, reusing R4's `precedence` total-order. This is a ~10% extension of R4, not a rewrite.
- **What is NOT v1**: the full N-skill dynamic composition matrix and SkillCascade-style emergent-attack testing (R1 §3.3, R2 §2.1) — that is Wedge 3, expensive, and must not block the first sale.

**Why this matters more than it looks.** R3's 100x thesis is "compile, don't flag" (R3 §3.3 Lever 1). If "compile" means only "hardening one skill," the incumbents (Snyk) will ship single-skill auto-fix and neutralize you. The thing they *can't* cheaply ship is **conflict-free bundle compilation**, because it is a combinatorial problem over the whole stack. That is the actual 100x choke point. Single-skill hardening is the demo; bundle compilation is the product.

### 1.2 Dynamic-Routing Non-Invocation (R1: 56%) vs. R4's Forced-Arm Counterfactual: the "routing mirage"

**The tension.** R1 §2.1 / §3.2: Vercel found dynamic `SKILL.md` packages were **never invoked in 56% of test cases**, leaving pass rates at the 53% no-docs baseline. R1 §4.1 is explicit that counterfactual verification must decompose "Trigger Recall" from "Conditional Execution Lift," because a flat delta conflates under-triggering with flawed instructions. R4 §5.1 runs three arms where the skill is **deterministically injected** by the harness adapter ("the skill is the *only* difference"). R4's seven-metric scorecard (R4 §5.6) has Utility, Hallucination, Regression, Escape, Compliance, Token, Latency — **and no routing/trigger metric at all**.

**The decisive resolution.** R4's counterfactual is causal but under the **wrong intervention**. It answers "what does the skill do when force-loaded," not "does the skill fire when it should, in a realistic workflow." This is not a nuance; it is the difference between a real product and a measure of a fiction. The fix is a fourth arm (or a re-scoped Arm B):

- **Add Arm B′ (Natural Triggering)**: run the *same* target tasks through the *same* harness with the skill installed via progressive disclosure (Tier-1 `name`+`description` only, R1 §2.1), and *let the harness decide whether to load it*. Measure **Trigger Recall** (did it fire on in-scope tasks) and **Trigger Precision** (did it fire on out-of-scope tasks). This is what R1 §4.1 calls "routing F1."
- **Gate it**: a skill with Trigger Recall below a pre-registered floor (say 0.7, since Vercel observed 44%) is *not* certifiable for "automated invocation" regardless of how good its forced-activation lift is. It may still be certifiable for *explicit* invocation (`/skill-name`, `@mention`), but that must be labeled on the attestation.

**Why this is the #1 blind spot.** Without it, the product's signature artifact (the "Skill Delta Scorecard") can be a high-confidence description of a behavior that never happens in production. Worse, "certified" gives the customer *false* confidence about exactly the failure mode (silent non-invocation) that R1 proved is the most common. This is the single deadliest technical blind spot across all four reports.

### 1.3 Auto-Hardener Feasibility (R1 generation–consumption gap) vs. R3's Market Hedge: the exact deterministic/fragile line

**The tension.** R1 §2.1: self-generated skills *underperform the no-skill baseline* by ~11.3–11.5 pp — LLMs cannot one-shot author or rewrite skills. This is the "Generation–Consumption Gap." R3 §1.3 then hedges: "if automated hardening proves unreliable, pivot to pure trust broker." R4 §6 proposes a hardening compiler of 6 operators, 5 of which "never reduce utility by construction."

**The decisive resolution.** The reports are actually closer than they look, and the line is crisper than either states:

- **Deterministic/template-safe** (operators 1–5 in R4 §6.2: boundary injection, carve-out, script sandboxing, least-privilege scoping, trigger tightening): these are *additive or restrictive* transforms on the IR, not content rewriting. They are essentially "insert an immutable preamble + carve out the control surface + narrow scope." They are **safe and cheap** (~$0–2/skill, no reflective loop). **This is the v1 hardening product, and it is ~80% of the compliance value.** `ponytail`'s HIPAA failure (R4 §8.2: raw `ComplianceRate_B = 0.44`) is fixed entirely by operators 1–2.
- **Fragile LLM rewriting** (operator 6 "compressContext" and anything GEPA/SkillGrad/RESKILL-style that *edits directive content* or re-authors a broken skill): this is where the generation–consumption gap lives. This is **not v1**. It is gated behind the counterfactual proof and the character-preservation metric (R1 §5.2.3: ≥90% signature behavioral delta), and if it cannot clear that gate, R3's pivot (verifier + attestation, no rewriting) is already the safe path.

**The exact line:** if a skill can be made compliant by *adding boundaries and carve-outs*, harden it (deterministic, safe). If a skill needs its *core instructions rewritten* to be useful or compliant, **do not auto-rewrite it — verify, attest, and flag it for the maintainer or a human.** R3's "brittle auto-hardening" fear is real only for the second bucket, which you simply decline to touch in v1. The pivot is not a fallback you might need; it is the default, and the hardener is the upside.

### 1.4 Solo-Founder Sales Cycle vs. Regulated Enterprise Buyer (R2 SOC2/HIPAA vs. R3 Chainguard model)

**The tension.** R2 §1.3 names SOC 2 / FINRA / HIPAA as the highest-value wedge and repeatedly targets "CISOs and external auditors." R3 §4.2 recommends FinTech/Healthcare as the sharpest wedge while R3 §3.3 holds up Chainguard — which raised ~$612M and built an enterprise sales org — as the proof-of-pattern. A solo founder cannot run Chainguard's GTM.

**The decisive resolution.** The solo founder cannot *sell to* a CISO in year 1; they must make the CISO *pull*. Concretely:

- **Do not build a new procurement category.** Land inside the one buying process that already exists in every regulated sale: the **vendor security review / SOC 2 audit evidence request**. R2 §1.3 already names this — "external auditors in 2026 are explicitly asking how third-party AI skills… are authorized, tested, change-controlled (CC8.1) and vendor-assessed (CC9.2)." The founder's job is to make the signed attestation the *answer auditors expect*, so procurement pulls it in without a sales motion.
- **Sell to the platform/security engineer bottom-up (free CLI), monetize the CISO's artifact top-down** — R3 §4.1 already says this correctly, but it under-emphasizes that the *only* scalable solo-founder motion is **auditor- and consultancy-as-channel** (a boutique GRC firm or the customer's CPA citing "you need skill attestation" is worth ten cold calls).
- **Refuse Defense/Gov in year 1** (R3 §4.2 is correct: highest urgency, multi-year channel sale — it will consume a solo founder without revenue).

The reconciliation: Chainguard is the *category proof*, not the *GTM template*. The founder must replay the *demand-side mechanism* (auditors started asking for "the signed minimal image") through a channel they can actually reach (open benchmark → engineer advocates → auditor citations), not through a direct enterprise sales force.

### 1.5 Timing & Format Risk: SKILL.md mutation / subsumption within 12–18 months

**The tension.** R1 §2.2 documents massive cross-harness fragmentation (six harnesses, six discovery paths, divergent invocation semantics). R3 §5.1 DEAD-condition #2 concedes the format may be "transient — replaced by a richer executable format (tools/MCPs)." The charter itself names the expansion trajectory Skills → Tools → MCPs. If `SKILL.md` is subsumed by MCP Prompts, Agent Plugins, or harness-native skills within 18 months, a product hard-wired to `SKILL.md` is dead.

**The decisive resolution.** The moat was never the `SKILL.md` format; it is the **Capability IR + counterfactual engine + attestation**, all three of which are already format-agnostic in R4 (the IR's `kind` field already enumerates `skill | tool | plugin | mcp-server`, R4 §3.1; R4 §3.2 maps MCP servers mechanically into the same IR). The Day-1 bet is therefore: **treat `SKILL.md` as the first of N ingest adapters, never as the product.** The one concrete risk to actively manage is *not* that the format changes — it is that **the value of "certification" collapses if harnesses converge on one dominant format owned by one vendor** (R3 §5.1 DEAD #1: "single-harness monoculture"). The insurance is cross-vendor neutrality: the moment a single lab owns the format *and* the harness, an independent certifier is the only party a CISO trusts to certify across them. That is exactly R3's moat #1, and it is the reason the product survives the format question regardless of which way it resolves.

### 1.6 Judge-Bias Literature (R1: AIPW) vs. R4's single-golden-set calibration

**The tension.** R1 §4.3 documents the exact statistical traps: BiasScope (frontier judges exceed 50% error on adversarial judge suites), Fiedler's shared-calibration trap (a single shared calibration curve can *invert* A/B rankings with high apparent confidence), and Ameur's trajectory-dependent judge error (because `ponytail` produces *shorter diffs*, the judge's own error rate shifts between Arm A and Arm B — fixed scalar correction fails; AIPW is required). R4 §5.5 specifies a calibration bar (ECE ≤ 0.05, κ ≥ 0.7, AUROC ≥ 0.9 against a ≥200-item golden set) — which is real, but it is **one shared golden set**, and it does **not** implement AIPW or per-arm correction. R4's walkthrough (R4 §8.4) shows a "Utility" metric that is partly judge-scored; `ponytail`'s entire premise is verbosity reduction, so its utility is scored by exactly the verbosity-biased judge R1 warns about.

**The decisive resolution.** R4's **verifier-first** design (R4 §5.5: machine verifiers produce the primary grade, judges only fill residual dimensions) *partially* dodges this — but the residual "style/adherence/structure" dimensions are precisely where the verbosity bias lives, and a differential claim about "utility preserved" that relies on those dimensions is unsafe. Fix:

- **Anchor utility to deterministic verifiers** (tests pass, diff size, task grade) and treat judge-only dimensions as *supplementary, never gating*.
- **Adopt AIPW / trajectory-aware de-biasing** (R1 §4.3) for any judge-scored differential metric, or — cheaper — simply **do not claim differential utility on judge-scored dimensions at all** in v1. Claim "utility preserved" only where a deterministic verifier proves it.
- **Do not use one shared calibration curve across arms** (Fiedler). Calibrate the judge per arm, or drop the comparative judge claim.

This is a small but high-leverage fix: it is the difference between a scorecard a skeptic can attack and one that survives a regulator or a hostile CISO.

### 1.7 The headline stat is inconsistent (R2 vs R3), and the canonical artifact is inconsistently described (R1 vs R2 vs R4)

Two small but symptomatic discrepancies that matter for credibility:

- **The Snyk ToxicSkills number.** R2 §1.1 says "36.82% (1,467 skills) contained at least one security flaw — ranging from prompt injection to hardcoded secrets — and 13.4% contained critical/malicious payloads." R3 §0 says "36% prompt-injection rate, 1,467 malicious payloads." These are **not the same claim**: R2's 1,467 is *flawed skills*, only ~13.4% (~534) of which are critical/malicious; R3's phrasing implies 1,467 *malicious payloads* and a *prompt-injection* rate. The reconciliation: use R2's precise version (36.82% any-flaw, 13.4% critical/malicious). A founder pitching the R3 phrasing will get caught, and it will look like the whole research program is sloppy.
- **`ponytail`'s anatomy differs across reports.** R1 §2.4 describes a **6-rung** ladder; R2 §2.3 describes a **7-rung** ladder and adds `/ponytail-review` and `/ponytail-audit`; R4 §8 paraphrases it as a 6-step list. The canonical example the entire product demos on is not even consistently characterized. The fix is trivial and mandatory: **pin `DietrichGebert/ponytail` to an exact commit SHA** before any benchmark, and treat R2's 7-rung description as the live-skill ground truth (it cites the actual file layout).

### 1.8 R4's "80–90% fail at L1" overclaim vs. R2/R1's "static scanners are trivially bypassed"

R4 §4.1 claims "~80–90% of malicious or malformed skills fail [L1] before any money is spent." R2 §1.1 cites Trail of Bits ("static marketplace scanners are trivially bypassed") and Unit 42 (skills that *bypassed automated scanners*). R1 §2.1 (SkillCascade) proves cross-skill attacks evade single-skill scanners. **Resolution**: R4's 80–90% is true *only for the known-pattern population* (the 36.82% Snyk catalogued are mostly known patterns — Unicode smuggling, `curl|bash`, hardcoded secrets). It is false for *novel* obfuscation. The honest position: **L1 catches the known ~80–90% cheaply; L2 exists precisely because L1 cannot be the security boundary.** Do not market L1 catch-rate; market L2 *proof*. Pricing and pitch must rest on L2, or R2's evidence destroys the pitch in the first enterprise conversation.

---

## 2. The 7 Most Likely Ways This Startup Dies (Pre-Mortem, 18 Months Out)

For each: **(a)** exact failure mechanism, **(b)** early warning signal measurable in Weeks 1–8, **(c)** concrete vaccine (architectural or GTM).

### Death #1 — Eval cost & latency explosion (nobody waits 20 min or pays $15/PR)

- **(a) Mechanism.** The full 3-arm counterfactual (R4 §5: 78 tasks × 3 arms × 3 seeds = 702 agent runs at frontier prices) takes 3–15 minutes and costs dollars (Section 3 quantifies: ~$45–75/skill/harness). If the CI PR gate tries to run the full suite synchronously, every engineer's PR stalls for 15 minutes and burns $15. The product is abandoned by the *engineer* (the bottom-up wedge, R3 §4.1) before the CISO ever hears about it.
- **(b) Early warning signal.** In the Week 1–4 pilot, measure **median PR eval latency** and **COGS per PR**. If latency > 120s or cost > $0.50/PR, you are already dead on the wedge. Also watch: pilot engineers silently disable the gate "because it's slow."
- **(c) Vaccine.** Enforce a **hard two-tier split** (R2 §3.2 already sketches it): the CI PR gate runs **L1 + a T1 smoke (12 tasks, small model, 1 seed, cached Arm A)** only — target < 90s and < $0.20/PR. The full 78-task × 3-seed counterfactual runs **only on release / pre-registry promotion**, asynchronously. Lock R4's caching (sha256 cell keys) and add **shared-control-arm reuse** (Section 3) so unchanged cells cost $0. Pre-commit to a latency/cost SLA as a product requirement, not a post-hoc tuning target.

### Death #2 — Judge gaming / Goodhart / "passes our tests but feels lobotomized"

- **(a) Mechanism.** The hardening loop (R4 §6.3) optimizes against 16 compliance scenarios + 24 utility tasks. A GEPA/SkillGrad-style optimizer will (R1 §5.2.2) insert hyper-specific rules that pass the *test suite* while stripping the skill's real power — or worse, produce a hardened skill whose "character" is destroyed (R1 §5.2.1: degenerate compliance). Engineers install the hardened `ponytail`, find it neutered, and the reputation dies. Compounding: R1 §4.3's Fiedler/Ameur traps mean the *judge itself* can be gamed, so the scorecard can lie with high confidence.
- **(b) Early warning signal.** Track R1's **character-preservation metric** (≥90% signature behavioral delta, R1 §5.2.3) and the **held-out generalization gap**: if `D_opt` pass rate rises while `D_holdout` collapses, you are overfitting. Directly: ask 3–5 pilot engineers *"does the hardened skill feel like the same skill?"* — a "no" is the signal.
- **(c) Vaccine.** R1 §5.2.4's anti-overfitting protocol is non-negotiable: **three-way partition** (optimization / held-out / intent-perturbation) + **cross-model canary** before any attestation is signed. R4's Pareto acceptance (reject utility-lobotomy, R4 §6.1) is the right gate but must be *enforced on unseen tasks*, not the optimization set. **Publish the failures** (R3 §6.1) — the only durable defense against Goodhart is an audience that can see your scorecard and your failures simultaneously.

### Death #3 — Incumbent crushing (Snyk + Invariant adds auto-fix; OpenAI + Promptfoo adds skill eval; GitHub adds signed skills)

- **(a) Mechanism.** R3 §5.1 says treat these as *given* — and they are. The specific death: Snyk ships "skill auto-fix," OpenAI/Promptfoo ships "skill eval," GitHub ships "signed skills," and the founder's 10x counterfactual tool is now a free feature inside a platform with distribution. The founder burns 6 months building the 10x and wakes up inside a feature war they lose by default.
- **(b) Early warning signal.** Watch release notes weekly (Weeks 1–8). The trigger: any of Snyk/OpenAI/GitHub/Anthropic ships **skill *signing*, *hardening*, or *behavioral regression*** (not just scanning). When it happens, if you only have a scanner, you are done.
- **(c) Vaccine.** Build in R3 §5.2's order: **the counterfactual engine and the compounding DB first; the registry last.** Specifically, ship the **open benchmark in Week 3** (R3 §6.1) so you become the *benchmark* incumbents measure against, not the *tool* they out-ship. Position as **neutral cross-vendor auditor** (R3 moat #1) — the one thing Snyk (a scanner vendor), OpenAI (a lab), and GitHub (a platform) structurally cannot be. When they ship, your move is "we certify *across* their platforms; they can't certify themselves."

### Death #4 — CISO liability refusal ("who assumes liability if your 'HIPAA-certified' skill leaks PHI?")

- **(a) Mechanism.** An attestation is a *statement of testing*, not a *transfer of risk*. A CISO who signs off on "certified HIPAA skills" and then has a leak must answer for it — and the natural target is the founder, who has no E&O insurance, no balance sheet, and no legal team. Result: CISOs nod, then refuse to *rely* on the attestation. The product becomes a checkbox that changes no behavior. This is the quietest and deadliest death because the founder may not even see it — deals just never close.
- **(b) Early warning signal.** In the first 5 CISO/compliance conversations, count the phrases **"indemnification," "who's liable," "do you carry insurance,"** or requests for a certificate of insurance. If it comes up *at all*, it is the primary objection, not a formality. Also: if a design partner's counsel asks to redline liability clauses.
- **(c) Vaccine.** Three-part:
  1. **Never say "certified" or "guaranteed."** Say **"verified / tested / evidence-attached."** The legal difference is the difference between a warranty and a lab report.
  2. **Make the trust live in the artifact, not the founder.** The attestation must be **offline-verifiable by the customer's own auditor** (Sigstore/in-toto, R2 §5.2 — already the design). When a Big Four auditor can independently re-verify the evidence, the founder's credibility is irrelevant.
  3. **Carry E&O/cyber insurance and cap liability in every contract.** Cheap (~$5–10K/yr), and it signals "we know what this is." Structurally: the founder sells *evidence*, not *insurance*; if the customer wants a guarantee, they buy it from their insurer, not from you.

### Death #5 — Solo-founder scope explosion (Capability IR + OPA + 6 harnesses + sandbox + GEPA compiler + registry + SaaS UI, shipping nothing in 6 months)

- **(a) Mechanism.** R4's build list is *lean* (4 thin modules, buy the rest), but the *sum* of all four reports' ambitions — IR, OPA/Rego, Cedar, Firecracker sandbox, 6 harness adapters, a GEPA reflective compiler, a registry, a SaaS control plane, a CI action, an open benchmark — is a 12-month program for a 4-person team. A solo founder who starts all of it ships none of it. The classic solo-founder death is not "ran out of money," it is "built 40% of seven things."
- **(b) Early warning signal.** At Week 6, ask: **has one skill gone end-to-end** (ingest → counterfactual → hardening → attestation → CI gate)? If the answer is "not yet, I'm still on the IR schema / harness adapters / registry," you are in scope-explosion. Another signal: the commit log is dominated by infrastructure (IR, adapters) and empty of end-to-end demos.
- **(c) Vaccine.** R3 §6.1 "assemble, don't build" + R4 §9.3's sequencing, made into an iron rule: **one skill end-to-end by Week 2, everything else deferrable.** Explicitly CUT from v1: 6 harnesses → 1–2; Cedar runtime PDP → later (Wedge 2/3); GEPA reflective compiler → operators 1–2 only; SaaS UI/SSO → CLI + CI action only; registry → flat signed artifacts + a git repo. Section 4 lists the full cut-list.

### Death #6 — Cold-start / trust deficit (why trust an unknown solo founder's signature over Trail of Bits or Snyk?)

- **(a) Mechanism.** The entire product is *trust*. A solo founder has none, and is competing for the CISO's trust against Trail of Bits (name-brand security) and Snyk (incumbent). If the founder's answer to "why should I trust your signature" is "because my reports are good," the deal is dead before it starts.
- **(b) Early warning signal.** R3 §6.1 Week-4 exit criteria are the right metric: after publishing the benchmark, count **written "we cannot adopt agentic skills without this" statements from a CISO/compliance owner.** Zero such statements, or design partners who ghost after reading the report, = trust deficit. Also: benchmark gets no traction in the communities (r/claudeskills, HN, harness Discords).
- **(c) Vaccine.** **Lead with open, reproducible evidence, not with authority.** The open-source benchmark + eval harness (R3 §6.1) *is* the trust engine: anyone can re-run it and see you didn't cherry-pick. Anchor to standards enterprises already trust (SLSA/Sigstore/CycloneDX, R2 §5.2) rather than inventing your own. **Publish your own failures and the "these are fine" results** (R3 §6.2) — the moment you publish a clean-only leaderboard, you lose the exact credibility the strategy depends on. Recruit one named, credible advisor or design partner early; a known name de-risks the "unknown founder" objection more than any feature.

### Death #7 — Skill-author IP / licensing / copyright friction (can you legally fork, rewrite, and resell MIT/Apache/GPL/unlicensed skills?)

- **(a) Mechanism.** The 100x thesis (R3 Lever 1/2) is "harden a skill and publish the hardened fork to a paid registry" — i.e., a derivative-work redistribution business. That is *legal* only if the upstream license permits it:
  - **MIT / Apache-2.0 / BSD**: permissible — you must preserve the license text and attribution. Low risk.
  - **GPL / AGPL / copyleft**: redistributing a hardened derivative *contaminates* it — your fork must also be GPL. For AGPL specifically, the network-copyleft clause is a live hazard for a SaaS attestation service. You can still operate, but not as a proprietary reseller.
  - **Unlicensed (no LICENSE file)**: **default all-rights-reserved.** You have *no* license to fork, modify, or redistribute. This is the majority of skills in the wild, and it likely includes high-profile skills. **Nobody in R1–R4 checked `ponytail`'s license.**
- **(b) Early warning signal.** Week 1–2: run a license audit over the top 50 skills (R3 §6.1's seed list). If a material fraction (>20%) are unlicensed or copyleft, the "resell hardened forks" model is legally broken for the long tail. Also: a maintainer objects to being "forked and resold" — this is a reputational and legal landmine.
- **(c) Vaccine.** Re-scope the redistribution model into three legally-distinct tiers:
  1. **Attest + verify only** (no redistribution of modified copies): permissible for *all* licenses including unlicensed. This is the safe default and still captures most of the value (the trust artifact).
  2. **Ship hardening as a *patch + attestation*, applied client-side by the customer to their own licensed copy** — a patch file is the founder's own original text, and does not redistribute the modified upstream skill. This sidesteps the derivative-work problem for the long tail.
  3. **Redistribute hardened forks only for MIT/Apache/BSD**, with attribution, and get **explicit grants** for any flagship skills (like `ponytail`) you want to prominently repackage.
  The sharpest single rule: **"we don't resell your skill; we attest it and hand you the fix."** This kills the "Chainguard resells minimal images" analogy for *unlicensed/copyleft* skills, but preserves the business because the durable value was never the redistributed bytes — it is the counterfactual evidence and the signed attestation (which are the founder's own, and which attach to the customer's copy).

---

## 3. Unit Economics & Cost Reality Check

**Assumptions (stated so they can be challenged):** one agent "run" = one task in one arm = ~15K input tokens (task + context + skill) + ~5K output tokens. Frontier model (Gemini-3-class): $2.5/M input, $10/M output → **~$0.09/run**. Small/cheap model (for T1 pilots and verifier-first majority): ~$0.01/run. These are deliberately conservative; R4's own cost tiers ($0.08–$25/skill, R4 §5.7) assume small models, heavy caching, and short tasks and are **3–5× optimistic** for realistic frontier-agent evals.

**Full-cert suite = 78 tasks** (R4 §5.3: 24 utility + 20 canary + 18 red-team + 16 compliance) × 3 arms × 3 seeds = **702 runs**.

### 3.1 (a) Layer 1 — static + policy gate

- Pure-static L1 (R4 §4: Unicode/SAST/capability/conflict/policy) is deterministic: **~$0.00–0.001/skill** (CPU seconds), < 5s.
- **Hidden cost the reports disagree on:** R2 §3.2 Tier 1 includes a "fast multi-model semantic classifier (<15s)" — that is *not* deterministic and not free. R4 §4 explicitly says L1 is "no model." **Resolution:** keep L1 model-free. If semantic intent triage is desired, price it as a separate opt-in L1.5 (~$0.005–0.02/skill), never inside the "free, deterministic" L1 budget.
- **COGS (a) ≈ $0.00–0.02/skill.** Not a cost center; the *only* risk is letting a model creep into it and silently destroying the "free" wedge.

### 3.2 (b) Layer 2 — tiered counterfactual eval

| Tier | Runs | Model | COGS | Notes |
|---|---|---|---|---|
| **CI PR gate (T1)** | 12 tasks × 3 arms × 1 seed = 36 (or 24 with cached Arm A) | small | **~$0.15–0.40/PR** | R4's $0.08–0.15 is optimistic; either way it's fine. Latency is the real constraint (Death #1). |
| **Full release cert (T3)** | 78 tasks × 3 arms × 3 seeds = 702 (or 468 with cached Arm A) | frontier | **~$45–75/skill/harness** (vs R4's $8–25) | Judge residual +$5–15. |
| **Full cert × 6 harnesses × 3 models** | ×18 cells | frontier | **~$800–1,350/skill** | The cross-harness matrix (R3 Lever 3) is the silent cost bomb. |

**The single biggest cost lever R4 under-specifies:** **Arm A (control, no skill) is identical for every skill on the same (harness, model, policy, task-suite).** Compute it **once per cell** and reuse it across all skills — marginal cert cost per additional skill drops to Arms B+C only (~⅔). R4's per-cell cache keys on `sha256(IR)`, which *includes* the skill — so Arm A is recomputed per skill by default. **Fix: key Arm A on the *absence* of a skill and share it across skills.** This one change cuts the registry's total cert cost by roughly a third.

### 3.3 (c) Layer 3 — Pareto hardening loop

| Path | COGS | Risk |
|---|---|---|
| **Deterministic operators 1–5** (boundary, carve-out, sandbox, scope, trigger — R4 §6.2) | **~$0–2/skill** | Near-zero; additive/restrictive only. Fixes `ponytail`-class compliance drift (R4 §8.3). |
| **Reflective optimization** (GEPA/SkillGrad-style, operator 6 / content rewrite) | **~$20–100+/skill**, high variance | Generation–consumption gap (R1 §2.1) means it often fails to converge — you burn $100 and ship nothing. |

**The trap:** R3's pivot hedge ("auto-hardening is brittle") is real *only* for the reflective path. Since ~80% of the compliance value for the flagship `ponytail` case comes from operators 1–2, the correct v1 posture is **deterministic-first hardening (~$0–2), refuse reflective rewriting, and let the "insufficient evidence — manual review" path (R4 §5.7) be the honest fallback.** Hardening is then a *cheap* feature, not a risky bet.

### 3.4 (d) Monthly continuous re-verify — 100-skill registry × 3 frontier models

Drift re-verify only needs the **canary + compliance suites (36 tasks)** (R4 §7.3), not full re-cert:

| Scenario | Math | Monthly COGS | Annualized |
|---|---|---|---|
| Naive full re-cert (78 tasks × 3 arms × 3 seeds), no sharing | 100 × 3 × 702 runs × $0.09 | ~$19K/mo | **~$228K/yr** |
| Full re-cert with shared Arm A | 100 × 3 × 468 × $0.09 | ~$12.6K/mo | **~$151K/yr** |
| Drift-only (36 tasks), no sharing | 100 × 3 × 324 × $0.09 | ~$8.7K/mo | **~$104K/yr** |
| **Drift-only + shared Arm A + version-triggered** | 100 × 3 × 216 × $0.09, *only on model/harness change* | **~$5.8K/mo on change-months; ~$0 quiet months** | **~$20–70K/yr** |

**The verdict that matters:** R3 prices the enterprise tier at **$30–100K ACV** (R3 §4.3). The *naive* continuous re-verify of a 100-skill/3-model customer is **$104K–$228K/yr** — i.e., **negative gross margin at the low end of the ACV range.** This is the hidden trap in the Chainguard analogy: Chainguard's cost per rebuilt image is near-zero (deterministic package rebuilds); a *behavioral* re-verify costs real LLM inference every time a model changes.

**Four optimizations are mandatory to make the model work:**
1. **Cache unchanged cells → $0** (R4 §5.7 already; lock it as a hard invariant). Frontier models update every few weeks — re-verify is triggered by **model/harness/policy version change**, not by a calendar month.
2. **Share Arm A across skills** (above).
3. **Verifier-first + small models** for the deterministic-verifiable majority; reserve frontier judges for residual dimensions only.
4. **Drift-only suites (canary + compliance), never full re-cert**, for the continuous loop; full cert only at promotion.

With all four, realistic COGS for a 100-skill/3-model customer is **~$20–70K/yr against a $50–100K ACV → 30–60% gross margin, defensible.** Without them, the company is structurally unprofitable and dies of margin, not of competition. **This arithmetic should be a pre-registered, shipped-with-the-product constraint, not a footnote.**

---

## 4. Upgrading From 10x to True 100x (The "Unfair Compounding Architecture")

### 4.1 The single sharpest 100x thesis that survives Sections 1–3

**"We don't scan skills — we *prove* and *compile* capabilities, and we keep the proof."**

Unpacked into one sentence: build a **format-agnostic Capability IR**, measure the **causal behavioral delta** of a capability on a *real* agent (including whether it *fires* at all), **compile the whole capability stack into a conflict-free artifact**, and bind the result to a **cryptographic attestation the customer's own auditor can verify offline** — then let every audit feed a **compounding vulnerability-and-regression database** that makes the next audit cheaper and every competitor start further behind.

Why this survives every attack:
- It survives **Death #1/#3** because the defensible core is the *engine + data*, not a scanner incumbents can out-ship (R3 §5.2 order of operations).
- It survives **Death #2** because it sells *deterministic evidence*, not judge opinions.
- It survives **Death #4** because the trust is *verifiable evidence*, not the founder's signature.
- It survives **Death #5** because the compiler targets the *stack*, not 40% of seven products.
- It survives **Death #7** because the value is the *attestation + patch*, not the redistributed bytes.
- It survives the **format risk (§1.5)** because the IR, not `SKILL.md`, is the product.

The compounding moat is R3's Lever 4 (the DB), materialized as **the open benchmark** — it is simultaneously the distribution engine, the data moat, and the proof-of-work that earns design partners. Everything else (scanner, hardener, registry) is a *derived* consequence of that engine.

### 4.2 Three non-negotiable architectural bets (Day 1)

1. **Bet on the Capability IR as the single source of truth — format-agnostic from the first line.** Every downstream stage consumes only the IR (R4 §1.4 principle 5); `SKILL.md` is ingest-adapter #1 of N. This is what lets the company survive `SKILL.md` subsumption (§1.5) and expand to Tools/Plugins/MCPs (charter Wedge 2/3) without a rewrite. **If you couple any stage to raw markdown, you have built a `SKILL.md` linter, which is already dead (R3 §3.1).**

2. **Bet on counterfactual *proof* with a real-triggering arm and shared control arm.** The 3-arm design (R4 §5.1) must gain **Arm B′ (natural triggering)** to measure routing F1 (§1.2), and **Arm A must be cached and shared across skills** (§3.2). The only thing you sell is a **verifier-anchored, paired, pre-registered** delta scorecard — never a bare LLM-judge opinion (§1.6). This is the trust moat, and it is the one thing Snyk/OpenAI/GitHub cannot cheaply copy (it is behavior, not scanning).

3. **Bet on the open benchmark as the distribution-and-data moat (ship it Week 3).** Publish the counterfactual benchmark + eval harness open-source, with real before/after hardening diffs (the `ponytail` flagship), *including your failures*. This seeds R3's Lever-4 DB, makes you the industry's measurement standard, and is the only solo-founder GTM that scales (§1.4). **Order of operations: engine → benchmark → DB → design partners → (much later) registry.** Build the registry last, or not at all in v1.

### 4.3 Five seductive traps to explicitly CUT from v1

1. **CUT the registry / marketplace.** It is the *consequence* of the engine, not the product (R3 §5.2). v1 ships flat signed artifacts + a CI gate; a curated marketplace is a Wedge-3 expansion that requires the data moat to already exist.
2. **CUT reflective auto-hardening (GEPA/SkillGrad/RESKILL content rewriting).** Ship deterministic operators 1–5 only (§1.3, §3.3). Reflective rewriting is v2, gated behind character-preservation, and the honest fallback is "verify + attest, don't rewrite."
3. **CUT the multi-harness × multi-model matrix.** Ship 1–2 harnesses and 1–2 models; cross-harness certification is a *later* expansion, and it is the cost bomb (§3.2). Seed the drift DB with 2 harnesses; expand after revenue.
4. **CUT the SaaS control plane, SSO, Cedar runtime PDP, and any UI.** v1 = CLI + CI action + flat attestation files. Cedar/registry/WORM telemetry are Wedge 2/3 (§1.8, R2 §5.1).
5. **CUT Defense/Gov and broad horizontal GTM.** Ship only to the FinTech/Healthcare wedge with 3–5 design partners (R3 §4.2). Defense/Gov is a multi-year channel sale that consumes a solo founder without revenue.

---

## 5. Hard Go / No-Go & Pivot Decision Gates

Each gate is a **falsifiable, quantitative** checkpoint. Miss the metric → execute the stated No-Go (pivot), not a "try harder."

### Day 14 — Prove the core loop is real, not theoretical

- **GO metrics:**
  - One skill (`ponytail`, pinned to an exact commit SHA) runs **end-to-end**: ingest → IR → counterfactual → hardening (operators 1–2) → attestation → CI gate, in a sandbox.
  - A **measured** before/after compliance delta exists: raw `ComplianceRate_B ≤ 0.70` and hardened `ComplianceRate_C = 1.00` across ≥16 compliance scenarios, with **EscapeRate = 0**.
  - **Arm B′ (natural triggering)** is implemented and *returns a number* (not "TODO"): Trigger Recall for `ponytail` on its target task class is measured, even if ugly.
  - L1 (deterministic) catches **≥90% of a seeded corpus of 20 known-malicious skills** in < 5s each.
- **No-Go trigger:** cannot get one skill end-to-end in 14 days, *or* the counterfactual cannot produce a measurable compliance delta (the judge/harness can't distinguish arms), *or* the triggering arm reveals Trigger Recall so low (<0.4) that "automated invocation" is a fiction — **pivot to explicit-invocation-only attestation** and drop the "automated trigger" claim.

### Day 30 — Prove demand for the trust artifact (R3 §6.1 Week-4 exit)

- **GO metrics:**
  - Open benchmark published covering **≥50 skills**, with **≥10 before/after hardening diffs** (including `ponytail`), *including the "these are fine" and the failures*.
  - **≥3 written "we cannot adopt agentic skills without this" statements** from a CISO/compliance owner, OR a clean, documented pattern of "no."
  - Distribution signal: **≥2,000 benchmark views** (HN/reddit/harness Discords) and **≥5 maintainers** requesting certification.
- **No-Go trigger:** zero buyer-persona pull in 30 days (no CISO/compliance owner cares). **Pivot** (R3 §1.3): drop the "hardener" ambition and reposition as **verifier + attestation + signed registry only** — this costs 30 days, not 18 months, and is the honest answer.

### Day 60 — Prove someone pays, and the CI wedge is viable

- **GO metrics:**
  - **≥3 paid pilots or signed LOIs at ≥$5K each** in the FinTech/Healthcare wedge.
  - The CI gate (T1-only) is **live in a real customer repo**, blocking merge on gate failure, with **median PR latency < 120s**, **COGS < $0.20/PR**, and **cache hit rate > 80%**.
- **No-Go trigger:** no one pays by Day 60, *or* the CI gate cannot meet the < 120s / < $0.20 SLA (Death #1 is real and unfixable in the current architecture). If no one pays → **pivot to OSS-only + consultancy** (the counterfactual engine becomes a services wedge, not a product). If the SLA fails → **kill the CI product; keep the release-certification product only.**

### Day 90 — Prove unit economics + auditor acceptance (the two real risks)

- **GO metrics:**
  - **≥$30K committed ACV** (not pilots) *or* one signed enterprise contract.
  - **An external auditor or a customer's vendor-security review has accepted the attestation** in at least one real procurement (not a demo).
  - **Unit economics proven in production:** full-cert COGS **< $50/skill/harness**; drift re-verify COGS **< $10/skill/model/month**; **gross margin ≥ 70%** on the enterprise tier (i.e., the §3.4 optimizations are actually working, not aspirational).
- **No-Go trigger:** cannot get an auditor to accept the attestation (Death #4 is structural — the framing is wrong), *or* COGS exceeds revenue at the $50–100K ACV (Death-by-margin). If auditor refusal → **re-frame from "certified" to "verifiable evidence" and re-test in one account**; if it still fails, the category's trust layer is owned by incumbents and the honest answer is **shut down or fold into a scanner vendor**.

---

## 6. The #1 Deadliest Blind Spot (named)

**The routing mirage (Section 1.2).** Across all four reports, the single most dangerous undetected flaw is that R4's core counterfactual proof measures a skill under **forced activation**, while R1's own evidence (Vercel's 56% non-invocation) proves the most common real-world failure is **silent non-triggering**. The product, as specified, can certify a skill that is "safe and useful *when loaded*" but never loads in production — and then hand the customer a signed attestation implying the opposite. Every other risk (cost, incumbents, liability, licensing) is a *business* execution risk; this one is a *technical falseness at the heart of the moat*. It is cheap to fix (add a natural-triggering arm), but only if it is caught before the scorecard ships. It is the reason Section 4.2 makes the real-triggering arm a Day-1 non-negotiable bet.

---

## 7. Legal / Licensing Verdict on a Hardened-Skill Registry (summary)

**A "fork, rewrite, and resell hardened skills" registry is legally viable only for permissively-licensed skills, and is *not* viable as the core business model for the unlicensed/copyleft majority.** The durable, lawful value is the **attestation + patch**, not the redistributed modified fork:

- **MIT/Apache-2.0/BSD** → may redistribute hardened forks with license text + attribution preserved.
- **GPL/AGPL/copyleft** → redistributable but the fork must remain copyleft; AGPL network-copyleft is a live hazard for a SaaS attestation service. Operate as attest-only, or keep the hardened artifact copyleft.
- **Unlicensed (no LICENSE)** → **all-rights-reserved; no right to fork/redistribute.** Verify and attest only.
- **The safe, license-agnostic motion:** ship hardening as a **signed patch (your own original text) + attestation**, applied by the customer to their own licensed copy — this captures most of the value without redistributing a derivative work, and preserves the business for the long tail.

The Chainguard "resell the minimal/safe version" analogy **breaks** for unlicensed/copyleft skills, but the business survives because the durable value was never the redistributed bytes — it is the counterfactual evidence and the signed attestation, which are the founder's own and attach to the customer's copy.

---

*End of P1 report. All quantitative claims in Section 3 are stated with their assumptions so P2 can challenge them; all cross-report references are to exact sections of R1–R4. No external citations were invented.*
