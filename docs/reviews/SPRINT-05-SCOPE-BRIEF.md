# Sprint 5 Scope Brief — Canonical Control Graph, Multi-Framework Crosswalk & Official OSCAL 1.1.2 (`v2.2.x`)

**Status:** **READY FOR FOUNDER REVIEW & APPROVAL** (not started yet)  
**GitHub Milestone:** `Sprint 05 — Canonical Control Graph & OSCAL 1.1.2 (v2.2.x)`  
**Tracked Issues:** `#83` (`S5-01`), `#84` (`S5-02`), `#85` (`S5-03`), `#86` (`S5-04`)

---

## Why Sprint 5 Matters Strategically

Sprint 4 built the **scoping & population engine** (`arx.compliance.yaml`, 3-valued calculus, full-snapshot discovery, `ObservationRecord`). Sprint 5 populates it with **enterprise-grade compliance breadth without rule sprawl** by implementing the **Canonical Control Graph**:

1. **Write ~20–25 Reusable Technical Primitives Once (`#83`):** Deterministic code, IaC, supply-chain, and AI-agent detectors that emit byte-span grounded `FindingProof`s across TS/JS, Python, Terraform/K8s, and MCP/skills.
2. **Map Across 6 Compliance Frameworks Declaratively (`#84`):** Turning on `SOC 2 + ISO 42001 + HIPAA` in `arx.compliance.yaml` is a signed crosswalk config toggle, not new detector code.
3. **Deliver Auditor-Ready Technical Output (`#85`):** Two-Column Readiness Report (Column A: verifiable technical observations vs Column B: org/legal prerequisites ARX never fakes) + vendored official NIST OSCAL v1.1.2 schema validation.
4. **Prove Low Noise Empirically (`#86`):** SHA-256-locked precision/FPR corpus enforcing **`< 5%` false-positive rate** on held-out benign repositories.

---

## Proposed Workstreams & File-Disjoint Wave Plan (100% L-007 Flash-First)

### Step 0 — Design Bake-Off (`architect`, Flash-First)
- 2-way competitive design bake-off compiling `.factory/specs/S5-CONTROL-GRAPH.md` and `.factory/sprints/sprint-05.json`.
- **Invariants Locked:** exact 16 `@arx-sec/*` packages (`I-1`), zero cloud/DB/OTel SDKs (`I-2`), strict empirical wording (`I-3`), zero `packages/ir/**` changes (`I-4` — `ObservationRecord` is already frozen in `contract-freeze-v2.2.0`!).

### Wave 1 — 3 Parallel File-Disjoint Flash Workers
| Workstream | Issue | Target Package(s) | Core Deliverables |
| :--- | :---: | :--- | :--- |
| **`S5-PRIMITIVES`** | `#83` | `packages/workflow-scanner` (+ `packages/static-gate` if needed) | 20–25 deterministic primitives across TS/JS, Python, Terraform/K8s, MCP/skills: unencrypted PII/PHI sinks, missing authz/RBAC, weak TLS/crypto, hardcoded secrets, missing structured audit logging, insecure IaC defaults (public buckets, wildcard IAM, unencrypted stores), **dependency slopsquatting / hallucinated package detection**, AI model/vendor ZDR & pinning, and HITL gates on high-impact agent actions. |
| **`S5-CROSSWALK`** | `#84` | `packages/control-registry` | Ed25519-signable declarative YAML/JSON crosswalk linking every primitive to **SOC 2 (CC6–CC9), ISO 27001, ISO 42001 (A.6/A.9/A.10), HIPAA, PCI-DSS, and EU AI Act**. Coverage-aware resolver that **suppresses `satisfied`** whenever evidence is partial, stale, unmapped, or `UNKNOWN` in Sprint 4 scope. |
| **`S5-OSCAL-SCHEMA`** | `#85` | `packages/oscal-export` | Vendored official NIST OSCAL v1.1.2 `assessment-results` JSON Schema offline validator (zero network calls) + **Two-Column Technical Readiness Report** (`Column A: Technical Observations` vs `Column B: Org/Legal Prerequisites`) + 1-byte tamper fail-closed suite. |

### Wave 2 — Precision/FPR Corpus, CLI Wiring & CI Gate
| Workstream | Issue | Target Package(s) | Core Deliverables |
| :--- | :---: | :--- | :--- |
| **`S5-CORPUS-CLI`** | `#86` | `benchmarks/compliance-fpr/**`, `packages/cli`, `.github/workflows/ci.yml` | SHA-256-locked held-out benign + vulnerable repo fixture corpus (`< 5%` FPR gate), CLI flags (`arx scan --framework ...`, `arx report --readiness`, `arx oscal validate --strict`), and Ubuntu/Windows CI gates. |

---

## Mandatory Sprint 5 Exit Gate
1. `< 5%` false-positive rate across held-out benign codebases (`benchmarks/compliance-fpr/`).
2. `100%` of crosswalk mappings reference reviewed, signed control records with zero broken citations and zero I-3 wording violations.
3. `100%` official NIST OSCAL v1.1.2 schema validation pass + round-trip verified + 1-byte tamper fails offline verification `100%`.
4. All PRs include `Closes #83`..`Closes #86` so GitHub Project #1 cards auto-advance to **Done** on Founder merge.

---

## Optional Parallel PMF Track (Market Gate #1 — `#3`, `#4`, `#5`)
While bots execute Sprint 5, we can run `--mode live` Flash evals for `#3` & `#4` and kick off 1–3 external design-partner pilot conversations (`#5`) so real buyer feedback directly validates Sprint 5's rule priorities and shapes Sprint 6–8.
