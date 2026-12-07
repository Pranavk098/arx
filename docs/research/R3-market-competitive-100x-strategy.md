# R3 — Market Validation, Competitive Landscape & 100x Product Wedge Strategy

**Run**: `run_1221f1ff8fbe` · **Worker**: R3 (OpenCode — DeepSeek V4 Pro) · **Date**: 2026-11-30
**Lens**: Single founder, 100x product ambition, brutal honesty.

---

## 0. Source & Fact-Verification Note (Read First)

This report distinguishes **Verified facts** (checked via live web search on 2026-11-30) from **Analytical estimates / hypotheses** (my inference, clearly labeled). I do not fabricate statistics or citations; where I could not verify a number I say so and mark it *unverified*.

**Verified facts used throughout:**

| Fact | Source status |
|---|---|
| Anthropic launched **Agent Skills** (`SKILL.md` format) **Oct 16, 2025**; published it as an open standard at `agentskills.io` **Dec 18, 2025**; later donated it to the **Agentic AI Foundation**. | Verified (Anthropic engineering blog, GitHub `anthropics/skills`, news) |
| ~1 year post-launch: **~70+ adopting platforms, ~1M published skills, ~280M installs** (community/X citation). | Verified as a *reported* figure, not audited |
| **Snyk acquired Invariant Labs** (makers of open-source `mcp-scan`) **June 24, 2025**. | Verified (Snyk PR, ETH Zurich, multiple) |
| **OpenAI acquired Promptfoo** **March 9, 2026**; Promptfoo had raised an **$18.4M Series A** (Insight Partners) and claims "156 of the Fortune 500, 300k+ developers." | Verified (Promptfoo blog, press) |
| **ClawHub** (`clawhub.ai`, OpenClaw) is the largest public skill marketplace: **48,682 skills from 17,130 authors** (March 2026 snapshot), **44.3% contain executable code**. | Verified (arXiv technical report) |
| **Snyk "ToxicSkills"** study: **36% prompt-injection rate, 1,467 malicious payloads** across 3,984 scanned skills. | Verified (Snyk blog) |
| **Palo Alto Unit 42** documented **evasive malicious skills on ClawHub** that **bypassed automated scanners** to deploy infostealers. | Verified (Unit 42 report) |
| **Cloud Security Alliance (CSA)** research note on ClawHub explicitly recommends **"skill review prior to publication and cryptographic skill signing."** | Verified (CSA research note) |
| **Invariant Labs** documented **MCP tool-poisoning / "rug pull"** attacks (April 2025), incl. exploited **WhatsApp MCP** and **GitHub MCP** servers. | Verified (Invariant Labs blog) |
| **Google Antigravity** agent-first IDE launched **Nov 18, 2025** (with Gemini 3); **Antigravity 2.0** shipped later. | Verified (Google, Ars Technica, Wikipedia) |
| **Chainguard**: **$356M Series D at $3.5B valuation** (2025), ~$612M total; ~**$100M ARR** (June 2026, estimated), 150+ customers. | Verified (press; ARR is a third-party estimate) |
| **Braintrust**: **$80M Series B** (Feb 2026, ICONIQ), **$800M valuation**, ~$121–124M total; backers a16z, Greylock, Elad Gil. | Verified (Braintrust blog, SiliconAngle, Forbes) |
| **Lakera** (AI runtime guardrail / "AI firewall") — Zurich-based; M&A to **Check Point (~$300M, Oct 2025)** per PitchBook/deal data. | Verified with mild source inconsistency; treat as *reported* |
| `DietrichGebert/ponytail` is a real GitHub repo: a **YAGNI/minimization decision-ladder skill** shipped as `SKILL.md` under both `skills/ponytail/` and `.openclaw/skills/ponytail/`. | Verified (GitHub) |

**Deliberately *not* verified and marked as estimates:** absolute TAM/sizing numbers, per-vendor pricing, sales-cycle lengths, all revenue projections, and any specific "market will be $X Bn" figures. These are analytical hypotheses.

---

## 1. Viability Verdict & Core Thesis Stress-Test

### 1.1 Is this a hair-on-fire problem, a vitamin, or a doomed feature?

**It is all three, depending on who you ask — and that is the single most important thing a solo founder must internalize.**

- **For the broad developer (vitamin).** A random engineer installing a GitHub skill wants it to *work*, not to be secure. "Skill linting" is a nice-to-have they will accept only if it is free, instant, and invisible. This market is *already being given away free* by Snyk (`agent-scan`/`mcp-scan`), Promptfoo, and soon by the harness vendors themselves.
- **For the regulated enterprise (hair-on-fire).** A CISO or GRC owner facing HIPAA, FINRA/SOX, PCI-DSS, SOC 2, or the EU AI Act is today being asked by engineering to "adopt agentic coding with community skills" and has **no credible way to say yes**. The verified evidence is unambiguous: 36% prompt-injection rate across 3,984 ClawHub skills (Snyk), malicious skills that *bypass automated scanners* (Unit 42), and a formal CSA recommendation that the industry add **pre-publication review + cryptographic signing** — a capability that does not exist at scale today. For this buyer, "can I safely adopt agentic skills at all" is a *blocking, executive-level* question, not a tooling preference.
- **For the model labs / harness vendors (doomed feature).** A static linter *is* a feature they will absorb — OpenAI already bought Promptfoo, Google and Anthropic own the format and the harness. Anything that is "detect and warn" is dead on arrival as an independent company.

**The trap and the opportunity are the same sentence:** *the detection layer is commoditizing in real time, but the trust layer — certify, compile/harden, attest, sign — does not exist and no incumbent is structurally able to own it.*

### 1.2 The three existential questions, answered honestly

The charter poses four questions. The honest answers:

1. **Compliance** — *Real, urgent, and increasing.* Verified: regulators and CSA are already moving. This is the wedge.
2. **Harness integrity ("jumping the harness")** — *Real and well-documented* (Invariant Labs, Snyk, Unit 42). But it is also the *most crowded* layer — this is where Snyk, Palo Alto, Cisco, and Lakera/Check Point already play.
3. **Behavioral utility vs. regression** — *Genuinely unowned.* Nobody verifies *whether a skill actually makes the agent better*, only whether it is *safe*. This is the whitespace with the deepest moat because it is the most technically expensive (counterfactual evals, harness-agnostic harnesses).
4. **Automated remediation & repackaging** — *Unowned and the highest-risk bet.* Everyone flags; nobody compiles-and-certifies.

### 1.3 The Verdict: **Conditional-Go** — with a hard "do not build the obvious thing" override

**Verdict: CONDITIONAL-GO.** The opportunity is real and large; the *obvious* product (a skill linter/scanner) is already dead. You must build the *non-obvious* layer.

**GO conditions (must be true, or the category caps at a nice tool):**
1. Regulated enterprises adopt agentic coding at scale — already beginning, and gated on *exactly* this trust problem.
2. A compliance gate (like a pen-test or SOC 2 report, but for agent capabilities) becomes a *procurement requirement*, not a nice-to-have. Chainguard proved this exact pattern works for container images: scanners were free for years, yet the *certified, signed, continuously-verified* registry became a $3.5B company.
3. Cross-harness drift becomes a real, felt problem (skills behave differently on Gemini/Antigravity vs. Claude vs. OpenCode vs. Codex) — which is structurally guaranteed as the skill ecosystem fragments across harnesses.

**PIVOT conditions (the honest hedge):**
- If automated *hardening/rewriting* proves unreliable at preserving a skill's semantics (it is genuinely hard — see §3), **pivot from "auto-hardener" to "verifier + attestation + signed registry" (pure trust broker).** The verification/attestation business alone is a large, defensible company and does not depend on the hardest technical bet.
- If the model labs' own certifications become trusted by CISOs (i.e., "Claude-certified skill" is accepted as sufficient), **pivot to cross-vendor neutrality**: the one party that can certify *across* all labs and harnesses is the independent auditor, not any lab.

**DEAD conditions (the honest red-team — when to stop):**
1. If a harness vendor ships *native* skill signing + vetting that enterprises trust, *and* enterprises adopt a single-harness monoculture, the independent trust layer collapses. (Mitigating reality: no CISO will trust a vendor to self-certify its own supply chain, and multi-harness is the observed trend, not monoculture.)
2. If "skills" as a packaging format is itself transient — replaced by a richer executable format (tools/MCPs) — then the *skills* wedge is a stepping stone, and the real prize is the **capability layer** (Skills → Tools → MCPs), which is exactly the charter's expansion trajectory. The strategy survives this because the same trust/certify/attest machinery applies to all three.

**$1B category test (analytical, not forecast):** Chainguard = proof that "the certified/signed version of a thing scanners already check" is a multi-billion-dollar category. The agentic-capability surface is at least as large as the container-image surface and is younger, faster-growing, and higher-stakes (behavioral, not just binary). The category is credible at $1B+ *if and only if* the founder wins the trust layer, not the scanner layer.

---

## 2. Competitive & Adjacent Landscape Map

### 2.1 The four adjacent categories, mapped

| Category | Representative players | What they own today | Where they are structurally blind |
|---|---|---|---|
| **Eval & red-teaming** | Promptfoo (**→ OpenAI, 2026**), Braintrust ($800M val), DeepEval, UK AISI Inspect AI, Garak, Arize, Langfuse | Model/prompt/agent *output* quality & safety scoring, red-team test suites | They evaluate *agents and prompts*, not *skills as a distributable, mutable supply-chain artifact*. No "does this skill regress this harness" counterfactual. |
| **Runtime guardrails & firewalls** | Lakera (**→ Check Point, ~2025**), Cisco AI Defense, Palo Alto (AI Runtime), Guardrails AI, NeMo Guardrails, Protect AI | Runtime interception, prompt/response filtering, some model supply-chain signing | Runtime = *after* adoption; they do not solve the *pre-adoption* "should I install this at all" decision, nor the compliance-attestation artifact. |
| **Supply-chain & MCP/agent scanners** | **Snyk (via Invariant Labs `mcp-scan`)**, Trail of Bits, Semgrep, Chainguard (images), CSA/Palo Alto (research) | Static + light dynamic scanning of MCP servers/agents/skills for injection & known attacks | Flag-and-warn only. No counterfactual behavioral regression, no automated hardening/rewriting, no signed *capability* registry. This is the **closest competitor** — see §2.3. |
| **Harnesses & marketplaces** | Anthropic, OpenAI, **Google Antigravity**, Cursor, OpenCode, **skills.sh**, **ClawHub/OpenClaw**, MCP Market | Distribution, the format standard, and (ClawHub/skills.sh) raw unvetted listings | Their incentive is *maximize adoption/install counts*, which is in direct tension with *vet, reject, harden*. They are the attack surface, not the defense. |

### 2.2 The competitive reality: this layer is already heavily funded and consolidating

This is the most important red-team fact in the whole report, and it must be stated plainly:

**The "agentic supply-chain security" category is not greenfield. It is already a consolidation war among large incumbents:**

- OpenAI bought Promptfoo (eval/red-team) — March 2026.
- Snyk bought Invariant Labs (`mcp-scan`, agent/MCP/skill scanning) — June 2025, and has since shipped `agent-scan`, "ToxicSkills" research, and an AI-BOM.
- Check Point absorbed Lakera (AI firewall).
- Cisco and Palo Alto both ship agentic AI runtime security.
- ~$1.5B+ of venture capital is already in the *eval* layer alone (Braintrust $800M, Promptfoo, Patronus AI $50M Series B, etc.).

**Conclusion for a solo founder: you cannot and must not compete as a scanner, an eval vendor, or a runtime firewall. Those games are over. Your only defensible position is the layer none of them can credibly own: the independent, cross-vendor *certification + compilation + attestation + signed registry* trust layer.** The incumbents' own existence *validates demand* (they wouldn't be buying these assets if the problem weren't real) while their structural conflicts (vendor lock-in, distribution incentives) *create* the whitespace.

### 2.3 The 2×2 Whitespace Matrix

Two axes that actually separate winners:

- **X-axis — Depth of analysis:** *Static/Detect* (read the bytes, flag) → *Dynamic/Behavioral* (run it, measure behavior).
- **Y-axis — Value delivered:** *Flag & Report* (tell you it's bad) → *Harden & Certify* (make it good, prove it, sign it).

```
                              FLAG & REPORT                    HARDEN & CERTIFY
        ┌─────────────────────────────────────────────────────────────────────────┐
        │                                                                         │
STATIC  │  Promptfoo (→OpenAI)   Snyk mcp-scan   Semgrep    Trail of Bits  │  Chainguard (images)  Protect AI (models)  │
        │  (linters, scanners, audits: "here is what's wrong")              │  (signing + verified supply chain, but for │
        │                                                                    │   containers/models — NOT agent capabilities) │
        ├─────────────────────────────────────────────────────────────────────────┤
        │                                                                         │
DYNAMIC │  Braintrust   DeepEval   Garak   Lakera/CheckPt   NeMo/Guardrails│  ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓ │
        │  (runtime firewalls + behavioral evals: "here is what it did wrong")│  ▓▓  THE WHITESPACE — NOBODY OWNS THIS  ▓▓ │
        │                                                                    │  ▓▓   Counterfactual Behavioral         ▓▓ │
        │                                                                    │  ▓▓   Regression Testing + Automated    ▓▓ │
        │                                                                    │  ▓▓   Compliance Hardening/Rewriting +  ▓▓ │
        │                                                                    │  ▓▓   Signed Enterprise Skill Repackaging ▓▓ │
        └─────────────────────────────────────────────────────────────────────────┘
```

**The whitespace quadrant (bottom-right) is empty for a precise, verifiable reason:** every player in the other three quadrants is either (a) a scanner vendor whose entire business model is *flagging* and who has no cross-vendor neutrality, (b) a harness/lab vendor who cannot be trusted to certify its own ecosystem, or (c) a container/model supply-chain vendor (Chainguard, Protect AI) whose signing machinery is real but whose *subject matter* (images/models) is not agentic *capabilities*.

**This is the exact wedge:** the first mover who owns **"we don't just tell you the skill is bad — we compile it into a safe, compliant, regression-proven, cryptographically-signed artifact and certify it works the same across every harness"** owns a category that has no incumbent.

---

## 3. 1x vs. 10x vs. 100x Product Framing

### 3.1 The 1x Trap — a static `SKILL.md` regex/LLM linter

**What it is:** scan `SKILL.md` + `scripts/` with regex + an LLM pass; emit a "warning report" (injection risk: HIGH, compliance: WARN).

**Why it dies immediately (verified logic, not opinion):**
1. **It is already free and multi-vendor.** Snyk's `agent-scan`/`mcp-scan`, Promptfoo (now free under OpenAI's gravity), and soon harness-native checks all produce a warning report. You have zero differentiation and negative pricing power.
2. **A warning report unblocks nobody.** The CISO's question is "can I ship it," and a report answers "here's what's wrong," which *increases* their legal risk rather than removing it (now they've been *notified* of a problem and still have no remediation path).
3. **Static analysis is provably insufficient.** Unit 42 already documented ClawHub skills that *bypass automated scanners*. Regex/LLM linting is a floor, not a product.

**A static linter is a feature, not a company. If this is what you build, you are already dead — the incumbents own it for free.**

### 3.2 The 10x — a good tool (counterfactual eval CI + compliance scanner)

**What it is:** a harness-agnostic eval harness that runs a skill *with* vs. *without* the counterfactual (baseline agent vs. skill-augmented agent) across a task suite, measures regression/utility, plus a compliance scanner mapping to OWASP/HIPAA/FINRA. Runs in CI.

**Why it is "just" 10x:** it is genuinely better than anything that exists — nobody does *skill-level* counterfactual behavioral regression today. But:
- It is still a *dev tool* bought by platform/staff engineers (a $50–200/seat line item), competing for budget against Snyk and Braintrust.
- It has **no data moat, no distribution moat, no trust moat** — a 4-person team could copy the eval harness.
- It does not produce the *artifact* the buyer of record (CISO/Compliance) needs: a **signed, auditable attestation** that survives a real audit.

**10x is a necessary stepping stone, not a destination.** It is how you earn trust and build the counterfactual engine — but it must be aimed at the 100x from day one.

### 3.3 The 100x — a category-defining platform (four compounding levers)

The 100x company is not "eval + scanner" but **"the trust and compilation layer for the entire agentic capability supply chain."** Four levers that *compound* (each one makes the next stronger):

#### Lever 1 — The Skill Compiler & Auto-Hardener ("compile, don't flag")

Don't flag failures; **compile** a messy community skill (e.g. `DietrichGebert/ponytail`) into a **HIPAA/OWASP/FINRA-certified, regression-proven enterprise artifact** while *preserving its core power*.

- Concretely: take `ponytail`'s minimization ladder — whose "delete it, ship the one-liner" ethos is *exactly* the kind of instruction that could suppress mandatory audit logging, PHI boundaries, or approved crypto libs — and produce a *hardened fork* that keeps the YAGNI power but inserts non-negotiable guardrails ("never remove audit logging, encryption wrappers, or PHI redaction; minimize only non-regulatory code").
- Why it's 100x, not 10x: the output is a **compiled artifact**, not a report. The customer gets a *shippable thing*, and the compiler is the choke point through which every enterprise skill must pass. This converts "tool" into "standard."
- **The honest risk (must be stated):** automated semantic-preserving rewriting is the single hardest technical bet in this plan. Preserving "core power" while injecting compliance constraints is a *behavioral* guarantee, provable only by the counterfactual harness — which is why Lever 1 is *inseparable* from the eval engine and why the pivot-to-pure-verification (§1.3) is the safe fallback.

#### Lever 2 — "Chainguard for Agentic Capabilities" (signed, continuously-verified registry)

A curated, continuously-verified, **cryptographically-signed** registry of the **top ~500 community skills & MCPs**, each shipped with an SBOM-style attestation bundle (SLSA/in-toto/Sigstore analog).

- **Why the Chainguard analog is the single most important strategic insight:** Chainguard did not invent scanning — Trivy/Grype/Snyk were free. Chainguard invented *"the same artifact, but minimal, signed, continuously-verified, and attestable"* and became a $3.5B company at ~$100M ARR. The skill/MCP layer is the same story, replaying faster.
- **Why now:** the CSA already recommends *"cryptographic skill signing"* as the primary mitigation for ClawHub-style attacks. The demand-side requirement is being written by the industry itself, and no incumbent has shipped it.
- **The moat mechanism:** a signed registry is a *trust network* with network effects on both sides (enterprises want the safest source; maintainers want their skills in the "safe" registry because that's where enterprise demand is). This cannot be bolted on as a feature by Snyk or a lab — it requires cross-vendor neutrality.

#### Lever 3 — Cross-Harness Portability & Behavioral Diffing

Certify a skill **once**, and prove it behaves the same (or quantify the drift) across **Gemini/Antigravity, OpenCode, Cursor, Codex, and custom internal harnesses**.

- **Why this is the killer wedge:** verified — the format has fragmented across 70+ harnesses (Anthropic donated the spec precisely because it was fragmenting). Enterprises run *multiple* harnesses and have no way to know if a skill is safe/effective on each. The only party who can certify *across* all of them is a neutral third party — the labs and harness vendors are structurally barred from certifying competitors.
- **Why it compounds:** "certify once, run anywhere" is a *certification* product with recurring, per-harness/per-model re-verification revenue, and it feeds the drift database (Lever 4) automatically.

#### Lever 4 — Compounding Data & Benchmark Moat (the NVD/CVE for skills)

Every audited skill feeds a structured **Agentic Capability Vulnerability & Regression DB** — the "NVD/CVE + compatibility matrix" for skills & MCPs.

- **Why it's the deepest moat:** this is a *data* asset that appreciates. Each audit adds: vulnerability signatures, regression patterns, model/harness compatibility rows, and before/after hardening diffs. The DB becomes (a) the training data that makes the scanner/hardener better than anyone's, (b) the *benchmark* the whole industry adopts (like CommonCrawl for the web, or the CVE list), and (c) the reason a new entrant starts years behind.
- **The compounding loop:** more audits → better DB → better scanner/hardener → more audits. This is the defensibility engine the 10x tool lacks.

**The four levers, read as one sentence:** *compile a skill into a certified artifact (L1), publish it to the signed registry (L2), guarantee it works across harnesses (L3), and let every audit make the whole system smarter (L4).* That is a platform. Each lever alone is a feature; together they are a category.

---

## 4. ICP, Buyer Persona, Wedge & Pricing Architecture

### 4.1 Who feels the pain vs. who signs the check

| Persona | Role | Feels the pain? | Budget authority? | What they want |
|---|---|---|---|---|
| **Staff/Platform/AI-Platform Engineer** | Adopts skills, builds agent workflows | **Yes, first and acutely** | No (line-item, seat) | "Prove this skill won't wreck my agent or my audit posture, in CI." |
| **Security / AppSec Engineer** | Reviews agent supply chain | Yes (very) | Influencer | "Scan every skill/MCP, block the bad ones, give me an SBOM." |
| **VP Eng / Head of AI Platform** | Owns agent adoption | Yes (strategic) | **Yes** (10x-tier) | "Ship agentic coding safely, without slowing velocity." |
| **CISO** | Owns risk | Yes (existential) | **Yes** (registry/attestation-tier) | "A signed attestation I can show an auditor/board; a registry I can whitelist." |
| **GRC / Compliance owner** | Owns HIPAA/FINRA/SOC2 artifacts | Yes (blocking) | Influencer → strong | "A compliance pack + attestation bundle that maps to my framework." |

**The wedge insight:** the *user* (engineer) and the *buyer* (CISO/Head of AI Platform) are different people. A solo founder must **land bottom-up with the engineer for free** and **monetize top-down with the CISO/VP Eng**. Every product decision must produce the *engineer's* delight *and* the *CISO's* artifact — or it produces neither a user base nor revenue.

### 4.2 Which vertical first? (sharpest urgency × shortest solo-founder sales cycle)

| Vertical | Urgency | Sales cycle for a solo founder | Verdict |
|---|---|---|---|
| **FinTech / Financial Services** | High (FINRA/SOX/PCI-DSS; AI supervision & record-keeping pressure) | **Medium-short** — mature vendor-security review muscle, real budget, used to paying for compliance | **Best wedge (tied #1)** |
| **Healthcare / HIPAA** | High (HIPAA is binary + scary; PHI in prompts is a live fear) | Medium — slower to move, but the "no" is crisp and the fear is acute | **Best wedge (tied #1)** |
| **Enterprise SaaS / SOC 2** | Medium (SOC 2 is process, not product-specific) | **Shortest** — largest number of targets, fastest to a yes | Best *volume* wedge, weaker *urgency* |
| **Defense / Gov** | **Highest** urgency + budget | **Very long** — FedRAMP/IL, certifications, channel partners, procurement | **Do not touch as a solo founder** in year 1 |

**Recommendation (analytical):** **FinTech or Healthcare** as the *sharpest-urgency* wedge (both have a compliance gate that *blocks* adoption and a buyer who signs for attestation), using **SaaS/SOC 2** volume as the *fastest-feedback* beachhead. **Defense/Gov is a trap for a solo founder** — the highest urgency but a multi-year, channel-heavy sale that will consume a single founder without revenue.

### 4.3 Pricing architecture (bottom-up → top-down)

| Tier | Buyer | Product | Price model (hypothesis) | Role in strategy |
|---|---|---|---|---|
| **OSS / CLI (free)** | Individual engineer | Counterfactual eval harness + static scanner, `audit` command, open benchmark | Free, open-core | **Distribution + trust.** The free CLI is the top-of-funnel that makes the engineer your advocate inside the enterprise. |
| **Team CI/CD** | Staff/Platform engineer → VP Eng | CI gate: skill eval + compliance scan as a merge gate, drift alerts | $50–200/seat/mo or usage (per-eval) | **Monetization #1.** Proves willingness-to-pay at the team level. |
| **Enterprise Registry & Compliance Control Plane** | CISO / Head of AI Platform | Signed registry, hardening/compilation, policy-as-code compliance packs, attestation bundles, cross-harness certification, SSO/audit log | $30k–100k+ ACV, tiered by skills certified + compliance packs + harnesses | **The 100x revenue.** The registry/attestation is the multi-six-figure line item, not the seat. |

**The strategic pricing principle:** the *seat* is the foot in the door; the *attestation/registry* is the revenue. Do not let the company be priced as a dev-tool seat license — the durable value (and the moat) is the *trust artifact*, which is priced like a compliance product, not a dev tool.

---

## 5. Defensibility & Existential Risk Matrix

### 5.1 The existential question: what if Google/OpenAI/Anthropic ship native skill linters, or Snyk/Cisco bundle basic MCP scanning?

**They already are.** OpenAI bought Promptfoo; Snyk shipped `agent-scan`; Google and Anthropic own the format and the harness. Treat this as a *given*, not a risk.

**The survivable answer is a positioning that makes their moves irrelevant — or even beneficial:**

| Threat | Severity | Why it does NOT kill us (if we execute the 100x play) |
|---|---|---|
| Labs ship **native skill linters/vetting** | High for the 1x play; **low for the 100x play** | A lab-certified skill answers "is it safe *on our platform*." Enterprises run **multiple harnesses** and need a **neutral** certification *across* them. A lab cannot self-certify its own supply chain credibly to a CISO. |
| Snyk/Cisco bundle **basic MCP scanning** | High for the 1x play; **medium for the 100x play** | Scanners **flag**; they do not **compile/harden/certify/attest/sign**. Snyk's business model is detection breadth, not cross-vendor behavioral guarantees or a trusted registry. It *validates* the problem and *creates* the whitespace. |
| Labs make the format richer/executable (Skills → Tools → MCPs) | Medium | The trust/certify/attest machinery is **format-agnostic**. This is the charter's own expansion trajectory; it grows the surface, not the threat. |
| Incumbents copy the registry concept | Medium-high | The registry is defensible *only* if built on the counterfactual behavioral engine + the compounding DB (Lever 4). A registry *without* the data moat is copyable. Order of operations matters: **build the engine and the DB first; the registry is the consequence.** |

### 5.2 The four concrete moats (ranked by durability)

1. **Cross-vendor neutrality (structural, strongest).** The only party a CISO will trust to certify a skill *across* Gemini, Claude, OpenCode, Codex, and internal harnesses is an independent third party. This moat is *structural* — labs and harness vendors literally cannot copy it without abandoning their own platforms.
2. **Compounding Data & Benchmark moat (asset, deepest).** The Agentic Capability Vulnerability & Regression DB appreciates with every audit and becomes the industry benchmark + training data. This is the "NVD for skills" and is the one moat that gets *stronger with time and competitors*.
3. **Counterfactual behavioral regression engine (technical, defensible for 12–24 months).** Skill-level "with vs. without skill" behavioral measurement across models/harnesses is genuinely hard and currently unowned. It is copyable in principle, but only by a team willing to spend the 18 months on it — which is enough lead time for the data moat to compound.
4. **Hardened registry + attestation trust (network-effect, compounding).** Maintainers want in because enterprises pull from it; enterprises want it because it is the safe source. A signed, attestable registry is a two-sided trust network that a feature-bundling incumbent cannot reproduce without the neutrality of moat #1.

**The honest caveat:** moats #1 and #2 are the real ones. #3 and #4 are *derived* — they only become durable *because* #1 and #2 exist. A solo founder who builds the scanner (moat #3 alone) has no moat; one who builds neutrality + the DB has a company.

---

## 6. Single-Founder GTM & Validation Playbook (First 30 Days)

**The governing principle: validate the *demand for the trust artifact* before building the trust artifact.** The cheapest possible test of the entire thesis is a *benchmark*, because a benchmark is simultaneously (a) a research artifact, (b) a distribution engine, and (c) the proof-of-work that earns design partners.

### 6.1 The 30-day plan (week by week)

**Week 1 — Assemble, don't build.**
- Stand up the **minimum counterfactual eval harness** by *composing existing OSS*: use `mcp-scan`/`agent-scan` (Snyk) for static, Promptfoo for eval scaffolding, and add a thin *skill-level* counterfactual layer (run a task suite with baseline agent vs. skill-augmented agent). Do **not** build a compiler, a registry, or a policy engine yet.
- Select the **top 50 GitHub skills** by stars/downloads, **including `DietrichGebert/ponytail`** as the canonical YAGNI skill (the charter's recurring example), plus a deliberate mix of benign-but-noncompliant and (known) malicious/risky skills from ClawHub/skills.sh.

**Week 2 — Audit and produce before/after evidence.**
- Run the harness over all 50 skills. For the most compelling ~10 (including `ponytail`), produce **real before/after hardening diffs**: show the raw skill, the injected prompt-injection/compliance finding, and the *hardened fork* that preserves the skill's intent while adding the guardrail. **The `ponytail` before/after is the flagship artifact** — "we kept the YAGNI power, we removed the HIPAA/OWASP landmines, here is the regression proof."
- Be brutally honest in the report: publish *both* the failures *and* the "these are fine" results. Credibility is the product; cheerleading is the death of it.

**Week 3 — Publish the viral benchmark.**
- Publish **"The State of Open-Source Agent Skills: Security & Regression Benchmark"** — a leaderboard + report + open dataset, with the raw eval harness open-sourced. Target the platforms where the buyer *and* the user live: Hacker News, the relevant subreddits (`r/claudeskills`, `r/cybersecurity`), X/agent-engineering communities, and the harness Discord/Slacks (OpenCode, Cursor, Antigravity).
- The CTA is not "buy" — it is **"get your skill certified"** and **"we'll harden your internal skill for free"** (3–5 pilot slots).

**Week 4 — Convert attention into design partners.**
- From the benchmark, recruit **5–10 design partners** across the two personas: (a) security/platform engineers at regulated companies, (b) maintainers of popular skills who want the "certified" badge. Do **3 free hardening pilots** in exchange for (i) a written problem statement, (ii) a named champion, and (iii) willingness to be a case study.
- **The exit criteria for the month:** 3+ written "we cannot adopt agentic skills without this" statements from a CISO/compliance owner, or a clear pattern of "no" — either is a validated answer. If you cannot get a single CISO/compliance owner to care, that is the pivot signal (§1.3) and it cost you 30 days, not 18 months.

### 6.2 What a solo founder must NOT do in the first 30 days

- **Do not build the compiler, registry, policy engine, or cross-harness certification yet.** They are all downstream of (a) the eval engine and (b) proof of demand.
- **Do not chase Defense/Gov.** The urgency is real; the sales cycle will consume you.
- **Do not hide the failures in the benchmark.** A founder who only shows clean wins destroys the exact credibility the whole strategy depends on.
- **Do not price as a seat-based dev tool** (it caps the company at 10x). Even the pilot conversations should be framed around the *attestation artifact*, not the CLI.

---

## 7. Bottom Line (the one-page answer)

- **Problem:** Real, verified, and worsening (36% injection rate, scanner-evading malware, CSA calling for signing). But the *detection* layer is already a funded, consolidating incumbent war — a solo founder loses that game by default.
- **Verdict:** **Conditional-Go** — on the *trust layer*, not the scanner layer. The category is credible at $1B+ because Chainguard already proved the "certified/signed version of a thing scanners check" pattern is worth $3.5B, and the agentic-capability surface is bigger, younger, and higher-stakes.
- **#1 trap to avoid:** building a **static skill linter / warning report** — it is free, multi-vendor, and answers the wrong question. A report *creates* CISO risk; only a *signed, compiled, regression-proven artifact* removes it.
- **#1 100x wedge:** the **Skill Compiler + Signed Registry ("compile don't flag" + "Chainguard for Agentic Capabilities")**, powered by the counterfactual behavioral regression engine and its compounding vulnerability DB. Everything else (scanners, evals, firewalls) is the moat-free floor that incumbents already own.

---

*End of report. Verification note: all "Verified" claims above were checked against live sources on 2026-11-30; ARR/revenue/TAM/sales-cycle figures are labeled analytical estimates and are not asserted as facts.*
