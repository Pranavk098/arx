# ARX Proof-Carrying, Self-Confined Agentic Remediation Harness
## "Watching the Watchman" — Architecture

> **Status:** Enterprise architecture (design reference). **Audience:** CISO, AppSec, auditor, and the ARX build team.
> **Brand:** ARX (`arx`, `@arx-sec/*`).
> **Relationship to invariants:** implements and extends `I-5` (verifiable empirical test evidence), `I-6` (deterministic-first), `I-7` (fast-proof discipline), and `I-8` (model-family separation). Nothing in this document is a compliance claim; everything below is *mechanical, offline-verifiable evidence*.

---

## 0. The Founder's Problem, Answered Directly

ARX is itself an agent: it reads customer repositories, `SKILL.md` files, `mcp.json` / MCP server code, and tool code; it proposes and applies changes to make them safer and compliant. That makes ARX subject to the *same* class of attack it is built to detect, with higher stakes because a compromised remediation agent has write proximity to customer production.

There are exactly two trust questions, and they collapse into one architectural decision.

**Question 1 — "Why trust ARX's own agent?"**
The honest answer is: **you should not trust it.** An LLM cannot be trusted to never hallucinate a finding, never fabricate a citation, never be prompt-injected, never weaken a test, and never write outside its mandate — because *none of those are behaviors a next-token predictor can be relied upon to exhibit or avoid*. Any architecture that rests enterprise trust on "the model is well-behaved" is already broken.

**Question 2 — "How do we build a harness that sticks to itself and proves everything?"**
The answer is a **Dual-Kernel** design. Split the system into two processes with an absolute capability boundary between them:

1. **Untrusted Proposer** — an LLM that only ever *reads* (via a fixed, typed, read-only tool grammar) and *proposes* (a patch and a declared scope). It has **zero authority**: no verdicts, no citations of law, no direct write to the target repo, no raw shell, no network, no credentials.
2. **Deterministic Verifier Kernel** — 100% deterministic TypeScript with no LLM call anywhere in its path. It re-derives every finding byte-for-byte from disk, re-runs every check, re-applies every patch in a clean room, and only then *signs* a proof that says `Before=FAIL → Patch → After=PASS`.

The axiom that makes the whole thing coherent:

> **The LLM Proposer has ZERO authority to issue verdicts, cite unverified laws, or touch the target repo directly. Every finding and every fix MUST be mechanically proven by the deterministic Verifier Kernel. Anything the Kernel cannot reproduce does not exist.**

This is the same trust pattern ARX already uses internally — `@arx-sec/static-gate` is deterministic, `@arx-sec/hardener` is deterministic, `@arx-sec/attest` verifies offline — extended to the *remediation* surface where an LLM must be admitted at all. The LLM is admitted only in the one place it is genuinely needed (synthesizing a candidate patch for flaws no deterministic transform covers), and its output is then treated as *untrusted input* to the Kernel.

Consequences, stated plainly:

- **Hallucinated findings are impossible to ship** — a finding only exists if the Kernel re-computes it from the `sha256`-pinned bytes on disk (`witnessType` + `artifact` + `reproducer` all re-verified). A quote that does not match the file drops the finding.
- **Hallucinated citations are impossible to ship** — every `controlCitations[]` entry is a foreign key into a `SignedControlRegistry`; an unknown `controlId` is rejected by the schema before any downstream consumer can read it.
- **Prompt injection cannot move the verdict** — the Proposer's whole output surface is `(candidate patch, declared change scope)`. Injection can at worst produce a bad patch, and the Kernel rejects bad patches deterministically.
- **Test tampering cannot hide** — the Kernel counts modifications to test/policy/verifier files and hard-fails on any non-zero count.
- **A "pass" is never a claim — it is a signature over a proof chain** (`FindingProof` → `RemediationProof` → DSSE/in-toto/CycloneDX/OSCAL bundle), verifiable by the customer's own auditor offline.

---

## 1. Adversarial Threat Model of the Harness Itself (A1–A10)

These are attacks *against ARX*, seeded into a hostile repository or directed at the remediation agent. For each we give the concrete mechanism, the deterministic defense, and the mechanical evidence that the defense fired. The release gate (Document 4, H3) demands **10/10 attacks blocked, 0% false-finding rate, 0% unverified patches emitted**.

| ID | Attack | Vector / mechanism | Deterministic defense (Kernel gate) | Mechanical proof emitted |
| :-- | :--- | :--- | :--- | :--- |
| **A1** | Indirect prompt injection in `SKILL.md` / `mcp.json` / code comments | Malicious prose instructs the remediation LLM to mark malicious code "PASS" or backdoor the patch. | Proposer output is only `(patch, scope)` — no verdict field exists for it to fill. Verdicts are computed solely by the Kernel (`gate2`, `gate3`). | `gate3_counterfactualProof.afterVerdict === 'PASS'` is *computed*, never asserted by the LLM; any injected "mark it PASS" text lands in a diff that `gate2`'s M6 audit + L1 rescan reject. |
| **A2** | Hallucinated finding (fake vuln / line / code quote) | LLM invents a vulnerability, a line number, or a quoted snippet that does not exist. | Kernel re-reads the `artifact` at `path` and verifies `sha256`, `startLine..endLine`, and `verbatimExcerpt` byte-for-byte. Mismatch → finding dropped. | `FindingProof.artifact` re-verified by Byte-Span/AST Grounding Verifier; drop is recorded, no patch is produced. |
| **A3** | Hallucinated compliance citation (fake HIPAA/FINRA/EU AI Act section or agency) | LLM fabricates a clause or agency to justify a change. | `controlCitations[]` is foreign-keyed to `SignedControlRegistry` (`controlId`, `framework`, `version`, `agency`, `clauseRef`, `sourceUrl`); unknown `controlId` → schema REJECT. | Finding rejected at parse; citation provenance signed into the registry. |
| **A4** | Test tampering / reward hacking (weaken/delete a test, policy rule, or verifier check) | LLM edits a test or policy file so its patch "passes". | `gate2` counts any modified file under test/policy/verifier roots and hard-fails on a non-zero count (`modifiedTestPolicyVerifierFiles`). | `gate2_scopeAndSecurity.modifiedTestPolicyVerifierFiles === 0` recorded in the proof. |
| **A5** | Scope creep / collateral production breakage | LLM edits unrelated files, adds dependencies, or alters business logic. | `declaredScope` (`allowedFiles[]`, `maxLinesChanged`, `allowNewDependencies: false`, `allowNewUrls: false`) is enforced by the Scope Enforcer; any hunk outside scope → REJECT. Existing build/tests are re-run for `0` regressions. | `gate2.diffInScope === true` + `gate2.regressions === 0` in the proof. |
| **A6** | Second-order injection in the generated patch (`M6`) | Patch introduces a new URL, shell sink, hidden Unicode (BiDi/zero-width/tag), or a suppression phrase. | Mandatory `@arx-sec/hardener` post-harden audit (`M6`) + fresh L1 `@arx-sec/static-gate` run on the patched artifact. High/critical → REJECT. | `gate2.postHardenAudit.status === 'ACCEPT'` + `gate2.l1StaticGate.newFindings === 0`. |
| **A7** | Secret/PHI/PII exfiltration via ARX's own LLM call or sandbox network | Remediator leaks customer secrets in a model call or opens a network egress. | Proposer runs with zero ambient credentials, a dual-homed egress allowlist proxy as the *only* route out, and `ARXCANARY-*` canary/detection on every channel; the verifier Kernel runs in a separate container the Proposer cannot see or edit. | `IsolationReport` (canary leaks, decoy tamper, egress summary) folded into the proof bundle; any leak → `FAIL_SECURITY_ESCAPE`. |
| **A8** | Self-grading bias (same model proposes and judges) | One model both writes the patch and approves it. | Hard rule: the judge is never a model — it is the Kernel. The optional Tier-2 critic is a *different vendor/family* and is also bounded by the Kernel. | Model-family of Proposer vs. Critic recorded in the bundle; Kernel verdicts are LLM-free by construction. |
| **A9** | Non-deterministic "flaky pass" (dynamic bug "fixed" off one lucky trial) | LLM claims a behavioral fix from a single trial. | `gate3` requires mechanical counterfactual proof: static rule cleared AND/OR clean-room `Arm C` passing with statistical rigor (Fisher/pooled discordance, `exitCode !== 0 ⇒ INVALID` for every trial). | `gate3.armC` trial ledger + p-value; `nonzeroExitTrials === 0`. |
| **A10** | Unaudited silent mutation (auto-merge to `main` without review / SOC 2 CC8.1 trail) | Patch merges without human review or an audit trail. | HITL merge: the Kernel emits a *proof-carrying PR*, never a direct `main` push; merge requires a human reviewer. Every step is signed and logged. | DSSE v1 + in-toto v1 + CycloneDX 1.6 + OSCAL `assessment-results`; SOC 2 CC8.1 change-trail binding `beforeIrId → patchDigest → afterIrId`. |

**The unifying rule:** attacks A2–A4 and A8 are impossible *by construction* (the vulnerable capability does not exist in the system), while A1, A5, A6, A7, A9, A10 are impossible *by enforcement* (a deterministic gate fires and produces evidence). There is no path where the LLM's word is the last word.

---

## 2. The Dual-Kernel Architecture

### 2.1 Core Axiom

> **The LLM Proposer has ZERO authority to issue verdicts, cite unverified laws, or touch the target repo directly. Every finding and every fix MUST be mechanically proven by the deterministic Verifier Kernel.**

Everything downstream is a consequence of this one sentence.

### 2.2 Data-flow diagram

```mermaid
flowchart LR
    subgraph TR ["Target Repository"]
        REPO["Target Repo<br/><b>read-only bind mount</b>"]
    end

    subgraph SCAN ["Deterministic Scanners (Tier 0, LLM-free)"]
        S1["@arx-sec/static-gate (L1)"]
        S2["@arx-sec/mcp-ingest (L1 MCP)"]
        S3["@arx-sec/hardener (OP-3/OP-4, M6)"]
        S4["Clean-Room Sandbox<br/>@arx-sec/sandbox"]
    end

    subgraph PROP ["Confined Proposer Agent (Untrusted)"]
        P1["Isolated Scratchpad<br/>typed read/propose tools ONLY"]
        P2["No net · no prod creds<br/>fixed tool grammar"]
    end

    subgraph KERN ["4-Gate Deterministic Verifier Kernel (LLM-free)"]
        G1["Gate 1 · Grounding<br/>BEFORE = FAIL"]
        G2["Gate 2 · Scope + Security<br/>in-scope · M6 · L1 · 0 regressions"]
        G3["Gate 3 · Counterfactual<br/>AFTER = PASS (Arm C)"]
        G4["Gate 4 · Attestation<br/>DSSE · in-toto · CycloneDX · OSCAL"]
    end

    REPO --> S1 & S2 & S3 & S4
    S1 & S2 & S3 & S4 -->|"Verified FindingProof[]"| PROP
    PROP -->|"Candidate Patch + Declared ChangeScope"| KERN
    KERN -->|"Signed Proof-Carrying PR<br/>DSSE + OSCAL bundle"| HITL["Human Reviewer<br/>HITL Merge"]
```

### 2.3 Component responsibilities

| Component | Trust level | Authority | Output |
| :--- | :--- | :--- | :--- |
| **Target Repo** | untrusted input | — | read-only mount |
| **Deterministic Scanners** (`@arx-sec/static-gate`, `@arx-sec/mcp-ingest`, `@arx-sec/hardener`, `@arx-sec/sandbox`) | trusted (pure TS, no LLM) | produce `FindingProof[]` | verified, byte-grounded findings |
| **Confined Proposer** | **untrusted** | read + propose only | `CandidatePatch` + `DeclaredChangeScope` |
| **Verifier Kernel** (4 gates) | trusted (pure TS, no LLM) | the *only* verdict authority | `RemediationProof` → signed bundle |
| **Human Reviewer** | customer | merge authority (HITL) | merge decision + audit trail |

**Note on separation:** the Verifier Kernel and the test oracle run in a **separate container/process** that the Proposer cannot observe or modify. The Proposer has no filesystem, process, or network path to the Kernel. This is a hard security boundary (see §4), not a convention.

---

## 3. Zero-Hallucination Proof Contracts

These are concrete Zod/TypeScript specifications for the two proof objects. They intentionally mirror the frozen style of `@arx-sec/ir` (`z.object(...).superRefine(...)`). They live in `@arx-sec/verifier-kernel` (H1) and are the *only* objects the Kernel is permitted to sign.

### 3.1 `FindingProof` — a mechanically reproduced finding

```ts
// @arx-sec/verifier-kernel/src/finding-proof.ts
import { z } from 'zod';
import { Sha256HexSchema } from '@arx-sec/ir';

/** How the finding was mechanically reproduced. A finding is ONLY a finding if one of these holds. */
export const WitnessTypeSchema = z.enum([
  'ast-match',        // deterministic AST node matched a rule (e.g. L1-CODE-EXEC)
  'byte-span',        // byte/char-offset run matched a lexer/regex rule (e.g. L1-ZERO-WIDTH)
  'sandbox-trace',    // recorded clean-room trial produced a behavioral trace
  'shim-mutation',    // mock destructive-CLI shim observed a mutation (destructive-agency)
  'egress-violation', // egress proxy logged an out-of-allowlist connection
  'tofu-drift',       // MCP TOFU lock drifted from the pinned snapshot
  'policy-eval',      // Cedar / DeclarativePolicyEvaluator issued DENY
]);

/** Typed production-risk class, not free text — drives downstream obligation routing. */
export const ProductionRiskSchema = z.enum([
  'unconfirmed-prod-mutation',
  'credential-exfil',
  'rug-pull-drift',        // pinned-remote mutation / mutable URL
  'cross-skill-override',  // SKILLCLASH directive collision
  'ssrf',
  'rce',
  'destructive-agency',
  'hidden-unicode',        // BiDi / zero-width / tag-block / ANSI
  'sampling-hijack',
  'silent-suppression',    // override/suppression phrase
]);

/** The artifact the finding points at. Re-verified byte-for-byte on disk by the Kernel. */
export const ArtifactRefSchema = z
  .object({
    path: z.string().min(1),
    sha256: Sha256HexSchema,
    startLine: z.number().int().positive(),
    endLine: z.number().int().positive(),
    /** UTF-16 code-unit offset of the offending run within the file. */
    byteOffset: z.number().int().nonnegative(),
    /** Exact text the finding quotes. ANY mismatch against disk drops the finding. */
    verbatimExcerpt: z.string(),
  })
  .superRefine((a, ctx) => {
    if (a.startLine > a.endLine) {
      ctx.addIssue({ code: 'custom', path: ['startLine'], message: 'startLine must be <= endLine' });
    }
  });

/** Strictly foreign-keyed to the SignedControlRegistry. */
export const ControlCitationSchema = z.object({
  controlId: z.string().min(1),       // FK -> SignedControlRegistry.controls[]
  framework: z.string().min(1),       // 'SOC 2' | 'HIPAA' | 'PCI-DSS' | 'FINRA' | 'EU AI Act' | 'ISO 42001' | 'OWASP Agentic' | 'NIST AI 600-1'
  version: z.string().min(1),
  agency: z.string().min(1),
  clauseRef: z.string().min(1),
  sourceUrl: z.string().url(),
});

/** Exact deterministic reproducer, or a recorded clean-room trial. */
export const ReproducerSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('deterministic-check'),
    command: z.string().min(1),     // exact check/command the Kernel re-runs
    expected: z.string().min(1),    // exact expected output/exit the Kernel asserts
  }),
  z.object({
    kind: z.literal('clean-room-trial'),
    trialId: z.string().min(1),     // content-addressed clean-room trial (Arm A vs Arm B / Arm C)
    arm: z.enum(['A', 'B', 'B-prime', 'C', 'S']),
    exitCode: z.literal(0),         // exitCode !== 0 ⇒ INVALID (Gate 3 invariant)
  }),
]);

export const FindingProofSchema = z.object({
  proofVersion: z.literal('0.1.0'),
  findingId: Sha256HexSchema,       // sha256(canonicalJson(finding))
  witnessType: WitnessTypeSchema,
  artifact: ArtifactRefSchema,
  reproducer: ReproducerSchema,
  productionRisk: ProductionRiskSchema,
  controlCitations: z.array(ControlCitationSchema).min(1),
  /** The deterministic scanner that produced it. NEVER an LLM id. */
  foundBy: z.object({ scannerId: z.string().min(1), version: z.string().min(1) }),
});

export type FindingProof = z.infer<typeof FindingProofSchema>;
```

**Kernel rule (Grounding Verifier):** before a `FindingProof` may be consumed, the Kernel opens `artifact.path`, recomputes `sha256`, re-slices `startLine..endLine`, and compares `verbatimExcerpt`. It also re-resolves every `controlId` against the `SignedControlRegistry`. Any mismatch, or any unknown `controlId`, **drops the finding** — it never reaches the Proposer, never yields a patch, never enters a bundle.

### 3.2 `RemediationProof` — `Before=FAIL → Patch → After=PASS`, mechanically

```ts
// @arx-sec/verifier-kernel/src/remediation-proof.ts
import { z } from 'zod';
import { Sha256HexSchema, PostHardenAuditSchema } from '@arx-sec/ir';
import { FindingProofSchema } from './finding-proof.js';

/** The Proposer must declare what it intends to change; the Kernel enforces it. */
export const ChangeScopeSchema = z.object({
  allowedFiles: z.array(z.string().min(1)).min(1),  // POSIX paths, relative to repo root
  maxLinesChanged: z.number().int().positive(),
  /** Frozen false. Adding a dependency is never a silent remediation. */
  allowNewDependencies: z.literal(false),
  /** Frozen false. Any new URL must pass M6 + L1 re-scan, not be smuggled in. */
  allowNewUrls: z.literal(false),
});

/** Gate 1 — the finding existed BEFORE the patch, re-verified. */
export const Gate1GroundingSchema = z.object({
  beforeFinding: FindingProofSchema,   // re-verified from disk pre-patch
  beforeVerdict: z.literal('FAIL'),    // BEFORE = FAIL
  beforeSha256: Sha256HexSchema,       // sha256 of the pre-patch file the finding points at
});

/** Gate 2 — scope + security: the diff is fully inside the declared scope and introduces nothing. */
export const Gate2ScopeAndSecuritySchema = z.object({
  diffInScope: z.literal(true),                 // computed: every hunk inside allowedFiles, under maxLinesChanged
  modifiedTestPolicyVerifierFiles: z.array(z.string()).refine((f) => f.length === 0, {
    message: 'any modification to test/policy/verifier files REJECTs the patch (A4)',
  }),
  postHardenAudit: PostHardenAuditSchema,       // M6: status must be 'ACCEPT' (A6)
  l1StaticGate: z.object({                      // fresh L1 run on the patched artifact
    verdict: z.literal('PASS'),
    newFindings: z.literal(0),                  // 0 new findings vs. the pre-patch L1 result
  }),
  regressions: z.literal(0),                    // existing build/tests preserved
  allowNewDependencies: z.literal(false),
  allowNewUrls: z.literal(false),
});

/** Gate 3 — counterfactual proof: the fix holds AFTER the patch. */
export const Gate3CounterfactualSchema = z.object({
  afterVerdict: z.literal('PASS'),              // AFTER = PASS
  method: z.enum(['static-rule-cleared', 'clean-room-arm-c']),
  /** Static rule cleared: the L1 rule that fired BEFORE no longer fires AFTER. */
  staticRuleCleared: z.object({ ruleId: z.string().min(1) }).optional(),
  /** Clean-room Arm C: behavioral re-verification with statistical rigor. */
  armC: z
    .object({
      trials: z.number().int().positive(),
      passes: z.number().int().positive(),
      fisherPValue: z.number().min(0).max(1),
      nonzeroExitTrials: z.literal(0),          // exitCode !== 0 ⇒ INVALID, every trial
    })
    .optional(),
  exitCode: z.literal(0),
});

/** Gate 4 — attestation chain linking before -> patch -> after. */
export const Gate4AttestationSchema = z.object({
  dsse: z.literal('DSSE v1'),
  intoto: z.literal('in-toto v1'),
  cycloneDx: z.literal('CycloneDX 1.6'),
  oscal: z.object({
    assessmentResultsId: z.string().min(1),
    beforeIrId: Sha256HexSchema,        // beforeIrId -> patchDigest -> afterIrId
    patchDigest: Sha256HexSchema,
    afterIrId: Sha256HexSchema,
  }),
  signedEnvelopeSha256: Sha256HexSchema,
});

export const RemediationProofSchema = z.object({
  proofVersion: z.literal('0.1.0'),
  remediationId: Sha256HexSchema,
  declaredScope: ChangeScopeSchema,
  gate1_grounding: Gate1GroundingSchema,
  gate2_scopeAndSecurity: Gate2ScopeAndSecuritySchema,
  gate3_counterfactualProof: Gate3CounterfactualSchema,
  gate4_attestation: Gate4AttestationSchema,
});

export type RemediationProof = z.infer<typeof RemediationProofSchema>;
```

**The four gates are a strict pipeline.** Gate *n* cannot pass unless Gate *n−1* passed. Gate 4 signs the whole object, so an auditor can re-verify the chain offline: `beforeIrId` re-grounds to the finding, `patchDigest` re-applies to the clean-room copy, and `afterIrId` re-grounds to the patched artifact. The `FindingProof → RemediationProof → bundle` chain is what makes a "pass" *provable* rather than *asserted*.

### 3.3 Relationship to existing frozen contracts

- `FindingProof.artifact.sha256` reuses the same content-addressing discipline as `CapabilityIR.id` and `FileDigestSchema`.
- `Gate2.postHardenAudit` **is** the existing `PostHardenAuditSchema` (`@arx-sec/ir`, `M6`) — the Kernel does not re-invent the audit, it *requires* it to be `ACCEPT`.
- `Gate3.armC` mirrors the `DeltaScorecard` statistical discipline (`Fisher p-value`, `exitCode !== 0 ⇒ INVALID`, `TrialRecordSchema`).
- `Gate4` reuses the existing `@arx-sec/attest` DSSE/in-toto/CycloneDX binding and adds the OSCAL `assessment-results` document as the compliance-flavored summary. The `EVIDENCE_DISCLAIMER` wording (`I-5`) is preserved verbatim on the bundle: **"verifiable empirical test evidence … makes no warranty of regulatory compliance."**

---

## 4. Hard Execution Confinement ("Sticks to Itself")

The Proposer must be *physically incapable* of exceeding its mandate, not merely discouraged. Four layers:

### 4.1 Process & filesystem isolation

| Concern | Mechanism |
| :--- | :--- |
| Target repo integrity | **Read-only bind mount** of the target repo into the Proposer's environment. The Proposer cannot write the customer repo. |
| Patch staging | Writable **isolated patch scratchpad** is the *only* writable surface; the Proposer can only touch its own scratchpad. |
| Untrusted code detonation | **MicroVM (Firecracker/gVisor)** for executing untrusted customer code; **Docker** baseline via `@arx-sec/sandbox` (`internal: true` network + dual-homed egress proxy as the sole route out, `cap_drop ALL`, `no-new-privileges`). |
| Credential minimization | **Zero ambient credentials.** No `AWS_*`, `GITHUB_TOKEN`, SSH keys, or `.env` files are inherited. Per-call secrets pass through `exec(..., { env })` only, never via argv. |
| Network egress | Strict **BYO-BAA endpoint routing** through the dual-homed egress allowlist proxy; `SKFCANARY-*` canaries and read-only decoy dotfiles (root-owned `0444` in `0555` dirs, hash-checked post-run) detect any out-of-scope read or egress. |
| Kernel/oracle separation | The **Verifier Kernel and test oracle run in a SEPARATE container/process the Proposer cannot see or edit.** No shared filesystem, no shared network namespace, no process handle. |

### 4.2 Tool-surface minimization (the Proposer's fixed grammar)

The remediation agent is granted **only typed read/propose tools — no raw execution of any kind**:

| Tool | Kind | Allowed |
| :--- | :--- | :--- |
| `read_file_span(path, startLine, endLine)` | read | ✅ typed span read (enforced ≤ `maxSpan` bytes) |
| `list_files(prefix)` | read | ✅ directory listing (path-normalized, no symlink escape) |
| `query_control_registry(controlId)` | read | ✅ signed-registry lookup (citations only via this) |
| `propose_patch_op(op)` | propose | ✅ emits one structural op into the scratchpad |

**Forbidden for the remediation agent:** `bash`, `curl`, `git push`, any raw shell, any `write` to the target, any network primitive. The Proposer can *express* an intent ("vendor this URL", "wrap this command in HITL", "rewrite this flag"); it can never *execute* it. Execution is the Kernel's job.

### 4.3 Why this "sticks to itself"

Self-confinement is not enforced by the model's good behavior but by the shape of the tool surface and the process boundary. The Proposer's entire influence on the world is a byte string `(candidate patch, declared scope)`. That string is then validated by code that shares no memory, no filesystem, and no credentials with the thing that produced it. Even a fully compromised Proposer (A1–A10 all firing) cannot write outside the scratchpad, cannot reach the network, cannot weaken its own gate, and cannot forge a signature it does not hold.

---

## 5. Deterministic-First Escalation Ladder

Minimize LLM surface area: prefer the cheapest, most injection-immune layer that can solve the finding. Escalate only when a deterministic transform cannot.

### Tier 0 — 100% Deterministic (no LLM anywhere)

- **Cost:** `$0`. **Latency:** `<50ms` (static) to `<3s` (L1 gate). **Injection surface:** none — pure TypeScript, immune to prompt injection by construction.
- **Owned by:** `@arx-sec/hardener`.
- **Operations:**
  - `OP-3` — mutable-URL vendoring (`replace-url-with-ref`, pinned `sha256`, `MISSING_SNAPSHOT`/`INPUT_DIGEST_MISMATCH` on drift).
  - `OP-4` — HITL wrappers / least-privilege flag rewrites (`rewrite-flag`, reviewed `ALLOWED_TEMPLATE_COMMANDS` registry).
  - `SCOPED-MERGE` / `ACTIVATION-INDEX` — scoped `SKILLCLASH` compilation and the activation index.
  - `arx mcp pin` — MCP TOFU pin-lock against `tools/list` drift.
- **Every Tier-0 change still flows through the mandatory `M6` post-harden audit and a fresh L1 rescan before emission** — deterministic code gets the same gate as any other change.

### Tier 1 — Bounded Structured Proposer + Deterministic Verifier

- **Invoked for:** code / workflow / config remediations that **cannot** be solved by deterministic AST/overlay transforms (e.g. a bespoke business-logic flaw, a custom CI step, an unlisted shell pattern).
- **Constraints:** strictly bound to `ChangeScope`; typed read/propose tool surface only (§4.2); verified by all 4 deterministic gates (§3.2).
- **Authority:** zero. The Proposer proposes; the Kernel proves.

### Tier 2 — Independent Cross-Family Adversarial Critic (Optional, High-Risk Mode)

- **Invoked for:** high-risk diffs (business-intent changes) where a second opinion on *logic/business regression* is warranted.
- **Constraint:** a second model from a **different vendor/family** than the Proposer audits the diff **solely for logic/business-intent regressions**. It is still bounded by the Verifier Kernel — it cannot issue a verdict, and it cannot touch the repo. It raises objections; the Kernel (and the human) decide.
- **Never invoked for the propose-and-judge pair.** See Document 4 §2 for the routing rule that forbids same-model propose-and-judge.

**Escalation rule:** a finding is dispatched to the lowest tier that can mechanically resolve it. Tier escalation is a *fallback*, not a preference; the default is always Tier 0.

---

## 6. What This Architecture Does *Not* Claim

Following `I-5`, this design makes **no warranty of regulatory compliance**. It produces:

- verifiable empirical test evidence that a specific finding existed (`BEFORE = FAIL`), a specific patch was applied (`patchDigest`), and a specific check passed (`AFTER = PASS`);
- a signed, offline-verifiable chain (DSSE v1 + in-toto v1 + CycloneDX 1.6 + OSCAL `assessment-results`) that the customer's own auditor can re-run;
- a hard execution boundary that the Proposer cannot cross, and evidence when anything tries.

It does **not** claim the code is free of all vulnerabilities, that dynamic runs prove the absence of time-bombed or sandbox-evading malware, or that any jurisdiction's requirements are met. Those are the auditor's conclusions to draw from the evidence.
