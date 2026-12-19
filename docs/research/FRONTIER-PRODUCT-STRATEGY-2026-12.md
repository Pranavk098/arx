# ARX Frontier Product Strategy & Research-First Sprint Architecture

**Planning date:** 2026-12-19  
**Repository baseline inspected:** ARX `v2.0.0`, active Epic 6 / `v2.1.0`  
**Planning horizon:** sequenced outcomes, approximately 15–21 months after Founder Market Gate #1; calendar time never overrides an evidence gate  
**Document status:** product and architecture plan, not a claim that the proposed capabilities exist today

---

## 0. Executive decision

ARX should not become a sixth broad GRC dashboard. It should become the **customer-hosted technical discovery, deterministic verification, proof-carrying remediation, and signed evidence plane underneath the systems customers already use for organizational compliance work**.

The defensible closed loop is:

1. **Discover and scope** the customer's actual agent, skill, MCP, repository, external-tool, database, and validator population, with an explicit denominator and human-approved applicability decisions.
2. **Measure** technical checks deterministically, preserving unknown coverage instead of converting it into a clean result.
3. **Remediate safely** through minimal, repository-idiomatic patches whose vulnerable state is mechanically reproduced before the patch and whose elimination is independently verified afterward.
4. **Prove and project** the exact observations through `FindingProof`, `RemediationProof`, DSSE/in-toto/SLSA/CycloneDX, OSCAL 1.1.2, population manifests, and customer-controlled WORM storage.
5. **Distribute underneath** OneLeet, Vanta, Drata, Thoropass, and eventually Delve through each platform's real integration semantics, not a generic webhook disguised as a native integration.

The commercial inversion is important: the GRC platform remains the system of engagement for policies, organization-wide workflows, questionnaires, vendor management, and auditor collaboration. ARX becomes its **deep agentic technical evidence and safe-remediation supplier**. The customer buys ARX through or alongside an existing GRC relationship; ARX does not need to displace that relationship.

### Non-negotiable claims boundary

ARX supplies **verifiable technical compliance-readiness evidence and safe code remediation for human reviewers and auditors**. It does not determine that an organization, system, or codebase meets a legal or assurance framework. A signature establishes integrity and origin, not sufficiency. A passing check is a scoped technical observation, not an organizational conclusion. Auditor acceptance is an empirical outcome to earn and measure, never a product feature to assert.

### Package and dependency boundary

The plan preserves **exactly the existing 16 publishable `@arx-sec/*` packages plus `apps/control-plane` and `deploy/`**. There is no connector, discovery, evidence, or website package 17. New shared cross-package contracts go into `@arx-sec/ir` only through an explicit versioned contract-freeze ADR. New outbound connectors go into `@arx-sec/enterprise-sinks`; orchestration and tenant-specific state go into `apps/control-plane`.

All new integration paths use Node's built-in HTTP facilities and existing safe-delivery code, the existing pure-Node cloud signing implementations, `node:sqlite`, and the control plane's existing `pg-wire` implementation. **No cloud-vendor SDK and no database-vendor SDK is introduced into any proposed path.** External analysis engines such as CodeQL or Semgrep may run as customer-side, pinned CLI validators; they are not embedded as ARX network services.

---

## 1. What the repository already proves—and what it does not

### 1.1 Source-of-truth reconciliation

`docs/MASTER-CONTEXT.md` and `.factory/TRAJECTORY.md` are the current execution truth: 16 packages are at `2.0.0`, Epic 6 is active, and Epics 7–10 remain gated on hardening, empirical proof, and at least three external design-partner signals. Some older enterprise documents describe earlier states. For example, `docs/enterprise/01-ENTERPRISE-COMPLIANCE-ARCHITECTURE.md` says OSCAL and GRC connectors are absent, while the current `packages/oscal-export/src/` and `packages/enterprise-sinks/src/grc.ts` implementations exist. This plan follows code, not stale prose.

Similarly, `docs/enterprise/05-OPEN-CORE-AND-COMMERCIAL-BOUNDARY.md` describes an earlier 15-package boundary. The current package manifest and master context show 16; this plan uses 16 and does not treat the private control plane as a publishable seventeenth package.

### 1.2 Existing assets to build on

| Existing implementation | Strategic value | Honest current boundary |
|---|---|---|
| `packages/verifier-kernel/src/schemas.ts` | Strict `FindingProof` and four-gate `RemediationProof` contracts, grounded artifacts, declared patch scope, cross-family proposer/critic separation | Proof schemas are not a dynamic scope or period-coverage model |
| `packages/verifier-kernel/src/pipeline.ts` | Deterministic `Before=FAIL → Patch → After=PASS`, scope/diff/M6 checks, regression hook, after-rescan, signed attestation | Non-L1 findings need a mechanical counterfactual check; unsupported cases must remain rejected |
| `packages/verifier-kernel/src/dual-oracle.ts` | Independent structural BEFORE/AFTER probes for five rule IDs, including relocation detection | These are static structural oracles for a small rule subset, not general dynamic exploit-test synthesis |
| `packages/workflow-scanner/src/scanner.ts` | TS/JS, Python, Go, Terraform, YAML/JSON scanning; self-verified byte-span proofs; dropped-proof reporting | Unknown language/runtime behavior is not a complete soundness proof |
| `packages/workflow-scanner/src/graph/cross-tool-taint.ts` | Real AST/dataflow work, cross-file call summaries, bounded four-hop cross-tool injection analysis | Name/effect models and bounded depth leave residual unknowns; arbitrary DB, callback, dynamic dispatch, and validator semantics require a larger declared model |
| `packages/workflow-scanner/src/graph/iac-extractor.ts` | Bounded Terraform/Kubernetes parsing and IaC asset nodes | Static manifests do not establish deployed cloud state or CDE/ePHI scope |
| `packages/workflow-scanner/src/graph/framework-extractors.ts` | Agent-framework and OpenAPI extraction, including bounded local `$ref` processing | Discovery coverage must be measured against a source-of-truth population |
| `packages/workflow-scanner/src/codemods.ts` | Four deterministic, fail-closed Tier-0 repair families | This is not yet repository-convention-aware idiomatic rewriting |
| `packages/remediation-harness/src/repair-loop.ts` | Bounded confined proposer loop, isolated tests, sanitized feedback, no unverified patch output | LLM output remains proposal-only and needs stronger convention and oracle grounding |
| `packages/control-registry/src/schema.ts` | Signed, versioned catalog with reviewer, review status, source URL, limitations, and check IDs | Current record lacks mapping coverage, jurisdiction, effective interval, source digest, applicability predicate, and check determinism metadata |
| `packages/control-registry/catalogs/arx-enterprise-controls.v1.json` | 86 candidate control records across multiple frameworks | The records are marked `draft` with “human review required”; they are not 86 reviewed obligations |
| `packages/control-registry/src/registry.ts` | Signature verification, reviewed-only lookup, optional maximum-age staleness check | Review-date age alone is not applicability, evidence freshness, or source-population completeness |
| `packages/oscal-export/src/export.ts` | Deterministic OSCAL 1.1.2 assessment-results with stable UUIDs, limitations, unmapped IDs, native evidence references | The exporter can produce a `satisfied` technical summary when mapped checks have observations and no trigger; future exports must additionally suppress that summary for missing, stale, partial, or insufficient coverage |
| `packages/oscal-export/src/validate.ts` | Structural Zod/reference/warranty validation | It explicitly is not validation against NIST's official schema; official offline schema validation remains a release gate |
| `packages/attest/src/` and `packages/enterprise-sinks/src/trust-bundle.ts` | DSSE, in-toto, SLSA, CycloneDX, offline verification, key rotation/revocation, optional Rekor proof | Signed bytes do not establish trusted time, truthful scope, auditor reliance, or legal retention |
| `packages/enterprise-sinks/src/grc.ts` | Vendor-neutral auditor JSON, controlled HTTPS webhook, idempotency, retry, redaction, dead-letter | It is not a native OneLeet/Vanta/Drata connector and has no population/session reconciliation semantics |
| `apps/control-plane/src/store.ts`, `pg-store.ts`, `job-queue.ts` | Tenant-isolated inventory, approvals, audit chain, SQLite/Postgres paths, durable job types including remediation campaigns | Current registry is not a bitemporal evidence ledger or complete population manifest |
| `apps/control-plane/src/drift-monitor.ts`, `drift-scheduler.ts` | Fleet content and MCP `tools/list` drift, no auto-remediation | A snapshot comparison is not full scheduled discovery, freshness invalidation, or period coverage |
| `apps/control-plane/src/evidence.ts` | Live tenant OSCAL plus signed approvals and open drift observations | Uses the draft reference catalog and lacks source-query completeness and period-gap accounting |
| `apps/control-plane/src/auth.ts`, `server.ts`, `ui.ts` | OIDC/SCIM/RBAC, read permissions, OSCAL/audit export, zero-CDN UI | A general viewer is not a time-boxed, period-scoped external auditor grant or sampling workflow |
| `apps/control-plane/src/worm-sink.ts` | Customer-controlled local/S3/GCS retention adapters without cloud SDKs | Local WORM is application-level retention; legal record selection and retention remain customer decisions |

### 1.3 Product gaps that must not be papered over

1. **No dynamic applicability engine.** Framework labels on a rule do not decide whether a clause applies to a particular asset, environment, jurisdiction, role, or data class.
2. **No complete population denominator.** “Files scanned” and “capabilities registered” do not answer “how many assets existed, which were excluded, and why.”
3. **No bitemporal continuous-evidence ledger.** Current drift events and OSCAL exports do not establish uninterrupted period coverage.
4. **No native GRC distribution connectors.** A generic JSON webhook cannot safely emulate Vanta full-state sync, Drata atomic sessions, or OneLeet upload/link semantics.
5. **No repository-convention fingerprint.** Four deterministic codemods and signed playbooks are a foundation, not idiomatic repair across arbitrary repositories.
6. **No general cross-tool/DB/validator soundness boundary.** The existing four-hop analyzer is valuable, but the product must expose unresolved semantics instead of claiming whole-repository cleanliness.
7. **No proven external auditor acceptance.** The current pilot checklist correctly treats artifacts as auditor inputs; actual acceptance remains an Epic 6 research question.

---

## 2. Product architecture: the evidence plane underneath GRC

### 2.1 End-to-end deployment and data flow

```text
Customer VPC / air-gapped enclave
│
│  Full scheduled snapshots + signed webhook deltas (never delta-only discovery)
│
├─ Repositories / skills / CI / OpenAPI / Terraform / Kubernetes
│    └─ @arx-sec/workflow-scanner → WorkflowGraphIR + grounded byte spans
├─ MCP servers and live tools/list
│    └─ @arx-sec/mcp-ingest → sanitized, pinned CapabilityIR and drift observations
├─ Customer-side external validators (pinned CLI, SARIF/JSON)
│    └─ untrusted third-party observations; reperform before calling them ARX proofs
├─ Agent runtimes / Cedar decisions
│    └─ @arx-sec/cedar-proxy → policy observations and machine/tool identities
│
▼
Canonical discovery snapshot and stable native asset identity  (@arx-sec/ir)
  → source/query/filter provenance + counts + tombstones + extraction cursor
  → human-confirmed scope decisions  (@arx-sec/control-registry + control-plane)
  → required check plan with explicit unknowns
  → deterministic static/behavioral/runtime observations
  → optional confined patch proposal  (@arx-sec/remediation-harness)
  → independent BEFORE/AFTER verification  (@arx-sec/verifier-kernel)
  → signed native evidence  (@arx-sec/attest)
  → immutable event history + materialized current view  (control-plane)
  → OSCAL / population & sample packages / SARIF / vendor-native projections
       (@arx-sec/oscal-export + @arx-sec/enterprise-sinks)
│
├─ Customer WORM and SIEM
├─ OneLeet / Vanta / Drata via customer-authorized outbound APIs
├─ Thoropass via mapped population/evidence documents and auditor workflow
└─ Offline transfer for true air gaps; no direct SaaS connection is claimed
```

**Default egress rule:** source code, prompts, raw tool arguments, secrets, PHI, and card data remain inside the customer boundary. Outbound GRC delivery is a separate, customer-enabled data flow containing the minimum normalized asset fields, scoped results, evidence digests, and customer-selected artifacts. A true air gap uses signed export media and offline verification, not a hidden “phone home” fallback.

### 2.2 Stable identity is separate from content identity

Every discovered item receives two identities:

- **Native identity:** `(tenant, sourceType, sourceAccount, nativeId)`. This survives edits and is used for population reconciliation.
- **Content identity:** canonical digest of the normalized subject plus environment. This changes when bytes or security-relevant configuration changes and is used for evidence and invalidation.

A repository slug, MCP server name, file path, or tool name is not a sufficient native identity. Renames are links between native identities, not silent delete/recreate operations. Missing items become tombstones with first-missing and confirmed-deleted timestamps; they never disappear from a period report retroactively.

### 2.3 Dynamic applicability calculus

Applicability, execution, observation, and assessment are four different things.

```text
Requirement R: signed, human-reviewed clause + effective interval + jurisdiction
Asset A: discovered native asset + typed facts + source provenance
ApplicabilityRule P: signed deterministic predicate over declared facts

applies(R,A) = APPLICABLE | NOT_APPLICABLE | UNKNOWN
executes(C,A) = EXECUTABLE | NOT_EXECUTABLE | UNKNOWN
observe(C,A,t) = PASS | FAIL | NOT_TESTED | INSUFFICIENT_EVIDENCE | EXCEPTION | STALE
assess(...) = customer / assessor / counsel only
```

`UNKNOWN` is a first-class readiness gap. It cannot become `PASS`, disappear from the denominator, or be treated as an exception. `NOT_APPLICABLE` requires a signed reason, the facts and rule version used, and a named human confirmation for high-impact scope exclusions. Exceptions have an owner, rationale, compensating evidence, expiry, and review state; they do not rewrite the original observation.

#### Research-first rule-engine decision

The initial spike should compare:

- hand-written TypeScript predicates;
- Cedar policies, already trusted at ARX's runtime boundary;
- a Datalog-style relational evaluator;
- signed declarative rule tables with a tiny deterministic three-valued evaluator.

**Recommended first implementation:** signed rule tables and an explicit three-valued evaluator over a normalized fact snapshot. It gives reproducible explanations and no new runtime dependency. Cedar remains the authorization/enforcement engine, not a pretend graph/query calculus. Each decision returns the rule ID/version, matched and missing facts, source snapshot digest, and an explanation trace. If later design partners require recursive graph applicability, revisit Datalog through a new bake-off rather than silently growing an ad hoc DSL.

### 2.4 Population completeness and IPE accuracy

For a discovery snapshot:

- `D`: all reconciled discovered native assets;
- `S`: confirmed in-scope assets;
- `O`: confirmed out-of-scope assets with signed reasons;
- `U`: unclassified assets.

These sets are disjoint and `D = S ∪ O ∪ U`.

- **Scope-decision completeness:** `(|S| + |O|) / |D|`; release target 100%.
- **Applicable asset-check pairs:** `A = {(a,r,c) | a∈S, applies(r,a)=APPLICABLE, check c is selected}`.
- **Execution coverage:** `|executed A| / |A|`.
- **Fresh evidence coverage:** `|fresh executed A| / |A|`.
- **Unaccounted scope:** always display `|U|`, never hide it inside “out of scope.”

Every `PopulationManifest` includes:

- source system/account and native source query or API operation;
- exact parameters, filters, pagination/cursor and page count;
- source-reported count where available;
- raw, normalized, duplicate, rejected, excluded, and tombstone counts;
- extractor and normalization versions and source snapshot digest;
- extraction start/end, observation period, watermark, and resume checkpoint;
- source-to-report and report-to-source reconciliation samples;
- signed scope decisions and exclusions;
- limitations, including sources that cannot independently prove completeness.

A manifest is **evidence about completeness and accuracy**, not proof that completeness is metaphysically guaranteed. Independent source counts, full-state snapshots, and auditor reperformance remain necessary.

### 2.5 Bitemporal evidence and staleness DAG

Use two stores for two different jobs:

1. an **append-only observation/event ledger**, signed and forwarded to customer-selected WORM storage;
2. a **materialized current view** in `node:sqlite` or existing `pg-wire`, optimized for dashboards and connectors.

Every observation carries `observedAt`, `validFrom`, optional `validTo`, `supersedes`, and `invalidatedBy`. A new scan updates the current view but never erases history.

Freshness is invalidated by a dependency DAG, not just a timer:

- source commit/file bytes;
- MCP tool schema/description/annotations or transport;
- repository policy, ignore file, approved sanitizer, or external validator version;
- control catalog/check/applicability release;
- model, prompt protocol, harness, sandbox image, or inference endpoint;
- environment or ownership change;
- source disappearance/tombstone;
- signing-key retirement/revocation;
- maximum evidence age and required cadence.

The period view shows expected observation windows, actual observations, downtime, backfill, stale intervals, and exceptions. “Ninety days covered” is allowed only when the manifest accounts for every day and every applicable pair; otherwise it shows the exact uncovered cells.

---

## 3. Exact complementarity and distribution strategy

### 3.1 Shared integration principles

1. **Canonical first, vendor-native second.** OSCAL remains a standards projection, but ARX does not assume a GRC accepts OSCAL. Each vendor receives its supported native objects plus a reference to the signed native bundle.
2. **Customer-specific control mapping.** Framework clause IDs are not vendor control IDs. A tenant-approved, signed mapping records `ARX requirement/check ↔ vendor control/test/document/request`, coverage, and limitations. No model guesses that mapping at delivery time.
3. **Dedicated ARX-owned resources only.** Full-state connectors never write into a resource populated by another integration.
4. **Dry-run, snapshot, reconcile, then commit.** A delivery includes an idempotency key derived from tenant, connector/resource, manifest digest, and mapping version. Post-write reads verify counts and digests.
5. **Submission is not acceptance.** ARX can upload and, where explicitly enabled, submit technical evidence for review. It never labels that action as auditor acceptance.
6. **No unattended policy/review changes.** Control review submission, monitor publication, custom-test publication, and remediation merge remain human-approved by default.
7. **Partner reality over marketing.** Public documentation and sandbox behavior determine what ships. A missing API becomes a partner/manual package, not an undocumented scraping connector.

### 3.2 OneLeet — deepest initial “plug-underneath” channel

**What OneLeet retains:** managed security program, vCISO and human review, organizational integrations, pentesting, control workflows, evidence requests, and auditor portal.

**What ARX adds beneath it:** dynamic agent/MCP/code/DB discovery, deterministic technical checks, repository-idiomatic proof-carrying fixes, complete population manifests, offline-verifiable native evidence, and self-hosted/air-gapped execution that OneLeet's hosted control plane does not need to ingest as source code.

**Verified integration path:** OneLeet's public API documents scoped tenant service keys and the following flow:

1. Read tenant controls and existing evidence with least-privilege `READ_CONTROLS` and `READ_EVIDENCE` to resolve the customer-approved mapping.
2. `EvidenceCreateUploadUrl` (`POST /api/v1/tenants/{tenant}/evidence/upload-url`) with exact MIME type and size.
3. HTTP `PUT` the bytes to the returned presigned URL with the required headers; this requires no S3 SDK.
4. `EvidenceCreateFromUpload` to register the file, optionally binding `controlId`, `evidenceRequestId`, or `scopeItemId`.
5. `EvidenceUpdateLink` when linking an existing evidence item to a control.
6. Read back the evidence and record the OneLeet evidence ID, ARX bundle digest, mapping version, and delivery receipt.

Grant `WRITE_EVIDENCE` only to a dedicated, expiring service key. Do not grant `WRITE_CONTROLS`, policy, integration, or code-security permissions for the baseline connector. OneLeet documents that API-uploaded evidence has no owner and does not add the normal control-timeline entry; the ARX delivery receipt and a customer review step must compensate for that provenance limitation rather than hide it.

**Evidence payload per applicable control:**

- concise human-readable Markdown/PDF narrative with system identifier, timestamp, scope, limitations, and check versions;
- population CSV and query/filter log for period controls;
- selected sample bundles chosen after the population freeze;
- OSCAL JSON where the customer wants it;
- signed native bundle or a customer-accessible WORM link plus digest and offline verifier;
- a remediation appendix containing before/after digests, oracle results, patch link, and named human approval.

**Human workflow:** ARX prepares and links evidence; the customer's OneLeet administrator or Security Program Manager reviews and submits the control. ARX does not auto-submit reviews or infer OneLeet's separate AI/review result.

**Distribution motion:** build the first managed-service reference integration with one OneLeet design partner. The partner offers “agentic technical evidence and verified remediation inside your VPC” as an add-on while OneLeet remains the program and audit interface. A OneLeet pentest or generic SAST finding can become an ARX remediation input, but it must be independently grounded before receiving an ARX proof.

**Exit benchmark:** duplicate replays produce one logical evidence item per manifest revision; 100% of uploaded bytes and control links reconcile; zero raw secret canaries leave the VPC; a OneLeet reviewer and an external auditor can reperform the sample offline without ARX engineers.

### 3.3 Vanta — customer-private custom resources first, not a marketplace fantasy

**What Vanta retains:** broad organizational resource graph, built-in tests, controls, trust center, documents, and auditor workflows.

**What ARX adds:** the deep agentic technical resource and proof plane for assets Vanta does not natively model, plus actual code changes with before/after evidence.

**Verified integration path:**

- Vanta documents `CustomResource` and Custom Tests as **private-integration features for a direct customer's own tenant**, not public marketplace integrations.
- The customer creates an ARX-specific custom resource and Custom Tests in the Vanta UI. ARX generates the setup manifest and exact field/test specification, but does not pretend there is an API to create Custom Tests; Vanta's documentation explicitly says there is no such API and tests are immutable after creation.
- ARX flattens evidence fields into top-level booleans, integers, strings, and timestamps because Vanta Custom Tests cannot evaluate nested properties.
- ARX computes a complete current state from a signed `PopulationManifest` and sends it through `PUT /v1/resources/custom_resource`. This is full-state synchronization, not an incremental append.
- The customer maps the Custom Test to controls in Vanta. ARX queries results and preserves them as external platform observations, not as a substitute for its own native proof.

**Required resource fields:** stable native asset ID, display name, environment, owner reference, data class, applicability state, latest scoped result, evidence freshness timestamp, open finding count, verified patch count, population manifest digest, native bundle digest, and customer-internal evidence URL. Nested taint paths and raw source remain in ARX.

**Document evidence:** Vanta also documents `POST /v1/documents/{documentId}/uploads` followed by `POST /v1/documents/{documentId}/submit`. Use this only for a customer-mapped document and approved MIME/artifact. The two-step state change is recorded as submission, not auditor acceptance. The signed native bundle remains in customer WORM with a digest and verifier so the GRC file is not the sole root of trust.

**Safety gate:** full-state sync requires a pre-sync snapshot, an ARX-owned resource ID, complete pagination, count/hash reconciliation, and an explicit first-run approval. If the manifest is partial or stale, ARX cancels rather than causing Vanta to mark omitted resources deleted.

**Distribution motion:** start with a per-customer private integration and a guided five-minute setup. Only pursue a public marketplace app for supported base-resource types after a Vanta partner spike; do not promise custom resources or Custom Tests through that public app.

**Exit benchmark:** a 10,000-asset rehearsal has exact post-sync count and digest parity; an injected missing page aborts before write; repeated full syncs are idempotent in effect; customer-created tests evaluate all flattened fields; Vanta and ARX populations reconcile to zero unexplained differences.

### 3.4 Drata — custom data plus draft monitors, with destructive-session guards

**What Drata retains:** control/monitor/evidence workflows, organizational integrations, tickets, risk and trust functions.

**What ARX adds:** arbitrary JSON evidence records backed by actual agent/code analysis and safe patches, not just configuration assertions.

**Verified integration path:**

- Create a dedicated `CUSTOM` connection and resource with an ARX versioned JSON Schema and stable display key. Confirm the account has the Custom Connections and Tests feature; some API surfaces and features are plan/beta dependent.
- Use **session-based upload** for periodic full populations: stage all records in one `IN_PROGRESS` session, verify staged count/digest, then call `complete` only after approval and reconciliation.
- Use direct upsert only for deliberately scoped single-record updates, never mixed into a full-state campaign.
- Validate a Custom Monitoring Test recipe through the API, create it as a **draft**, and leave run/publish/control mapping in the Drata app to the customer.
- Optionally upload the signed human-readable artifact to the Evidence Library using the supported evidence/upload flow.

Drata's documentation is explicit: completing a session atomically replaces the active dataset and permanently deletes records absent from the session, including directly uploaded records. Therefore the connector must enforce an ARX-owned connection/resource, snapshot prior state, block partial manifests, and record a signed destructive-operation approval for the first production sync. A generic retry must never complete the same new session blindly after an ambiguous response; it must read session state first.

**Distribution motion:** sell to engineering-heavy Drata customers that want custom agent inventories and technical remediation evidence without replacing Drata. A partner/OEM variant can pre-package the schema and draft monitor recipes while leaving publication and control mapping to the customer.

**Exit benchmark:** malformed and missing-page sessions never complete; zero non-ARX records are deleted; the active dataset matches the manifest exactly; duplicate transport attempts preserve one active session; a draft monitor produces the expected per-record result and remains unpublished until human action.

### 3.5 Thoropass — population-complete technical evidence into an auditor-led channel

**What Thoropass retains:** bundled GRC workflow, evidence requests, audit services, population calls, and CPA judgment.

**What ARX adds:** the exact source/query/filter lineage and reproducible technical samples that auditors need for agent/MCP/code populations.

Thoropass's population guidance asks for two core pieces: the complete unfiltered population and supporting evidence of completeness and accuracy, including source, extraction steps, and tools/queries/filters. ARX's `PopulationManifest` should be designed directly around that requirement.

**Verified document pathway:** Thoropass supports mapping codes in Google Drive, SharePoint, and Confluence to surface documents as Recommended Evidence. Its documentation describes a human “Attach as Evidence” step. ARX therefore emits:

1. complete population CSV with no silent filters;
2. a source/query/filter/extraction log and count reconciliation;
3. a period index and tombstone/exclusion register;
4. auditor-selected sample packages with native proof and offline verification;
5. a concise technical narrative and limitations.

For the first release, ARX writes a signed package into a customer-controlled staging folder and applies the audit-specific mapping code through the customer's approved document automation. A later connector may use customer-authorized Drive/SharePoint REST calls without vendor SDKs. It must copy mapping codes from the specific Thoropass audit, never invent them. If a partner offers a supported attachment API, evaluate it in the spike; do not assume a public Thoropass evidence API from third-party integration listings.

**Distribution motion:** co-design one SOC 2 agentic/change-management population package with a Thoropass audit team. The auditor receives reproducible samples and can reject specific assumptions; ARX feeds those findings into check and manifest revisions. This makes the auditor a design and referral channel rather than a sales obstacle.

**Exit benchmark:** 100% of population rows reconcile to the source count; all exclusions have reasons; the auditor can trace a sample in both directions; mapping-code documents appear in the intended request; no auto-attach or acceptance claim is made.

### 3.6 Delve — deterministic evidence and remediation partner, gated on a real intake path

**What Delve retains:** AI-native organizational evidence collection, browser/API workflows, questionnaires, and customer onboarding.

**What ARX could add:** independently reproducible technical observations, source-grounded patches, offline verification, and VPC/air-gapped analysis that can complement rather than duplicate browser evidence.

The reviewed public material establishes Delve's evidence-collection positioning but does not establish a general public evidence-intake API suitable for this plan. Therefore **there is no Delve connector commitment in the base roadmap**.

The partner spike must answer:

- Is there a supported custom evidence/check/document intake available to a design partner?
- Can Delve preserve an external artifact's source timestamp, system identifier, digest, signature, and limitations?
- Can an independent auditor reperform the result rather than relying on an LLM-produced verdict?
- What customer consent and data-processing terms apply to normalized ARX evidence?

Until those answers exist, ship the vendor-neutral package: `arx.auditor-evidence/v1`, OSCAL, population/sample files, native DSSE bundle, and an offline verifier for customer-managed upload. If a supported pathway emerges, implement the thinnest deterministic connector in `@arx-sec/enterprise-sinks`, using the same reconciliation and human-submission gates as the other platforms.

**Distribution motion:** position ARX to Delve and its customers as the deterministic technical evidence/remediation layer for high-scrutiny environments, not as a claim about Delve's organizational platform. No competitive allegations belong in product marketing.

**Exit benchmark:** a partner and an independent auditor validate provenance and reperformance in a sandbox before any “Delve integration” claim appears. Otherwise the website lists only “export for customer-managed import,” never a native connector.

### 3.7 Channel comparison

| Platform | Initial integration ARX should ship | Build-on-top / plug-underneath boundary | Primary commercial trigger |
|---|---|---|---|
| OneLeet | Scoped service-key upload, register, and control link plus population/sample packages | OneLeet owns managed program and review; ARX owns agentic technical discovery, proof, and fixes inside the VPC | One managed-service design partner and auditor review |
| Vanta | Customer-private CustomResource full-state sync + UI-authored Custom Test + document upload | Vanta owns broad resource/test/control plane; ARX supplies deep agentic resources and native proof | Active Vanta tenant, private integration and feature availability |
| Drata | Dedicated CUSTOM connection, guarded session sync, validated draft monitor, evidence upload | Drata owns controls/monitors/tickets; ARX supplies records, recipes, proof, and patches | Active Drata tenant with Custom Connections and Tests |
| Thoropass | Population manifest, query/filter lineage, sample bundles, audit-specific mapping-code documents | Thoropass owns evidence requests and audit judgment; ARX supplies reproducible technical population and samples | One audit team willing to define an agentic population request |
| Delve | Vendor-neutral export now; native connector only after partner/API validation | Delve owns AI-native evidence/workflow; ARX offers deterministic technical verification and remediation | Confirmed supported intake and a joint customer |

---

## 4. Feature placement across exactly 16 packages

| Existing component | Planned responsibility | Explicitly not added |
|---|---|---|
| `@arx-sec/ir` | Versioned additive `AssetSnapshot`, `ScopeDecision`, `PopulationManifest`, `ObservationRecord`, `FreshnessPolicy`, `EvidenceDeliveryReceipt`, and `RepoContextPack` contracts after a contract-freeze ADR; preserve existing frozen v1 contracts | Cloud calls, connector logic, database SDKs, mutable in-place contract changes |
| `@arx-sec/static-gate` | Focused deterministic policy packs and new highest-demand L1 checks; retain declarative pack evaluation | Legal applicability decisions, organization-level scores |
| `@arx-sec/sandbox` | Deterministic external-tool/DB mocks, dynamic exploit oracles, hostile repository execution isolation, no-real-credential fixtures | Production DB connections, cloud control-plane calls |
| `@arx-sec/adapters` | Harness/inference trace normalization and pinned model/environment facts used in freshness and behavior evidence | A generic GRC connector library |
| `@arx-sec/eval-engine` | Counterfactual/differential test execution, paired statistics, negative controls, reproducible trial ledgers | LLM-as-judge verdicts |
| `@arx-sec/hardener` | Deterministic hardening primitives reused by repository-aware plans; post-harden audit enforcement | Unscoped whole-repository reformatting |
| `@arx-sec/attest` | Native signed observation/remediation/population bundles, detached digests, offline verifier packaging, trusted-time references | Claims that a signature establishes control effectiveness or legal retention |
| `@arx-sec/mcp-ingest` | Live MCP discovery, atomic surface hydration, native MCP identity, TOFU pin/drift, tool effect metadata | Claims about unseen remote SaaS internals |
| `@arx-sec/cedar-proxy` | Runtime enforcement and signed policy observations; machine/tool identity and policy-driven freshness events | Generic SIEM or organization-wide anomaly detection |
| `@arx-sec/control-registry` | Registry v2: requirement/check separation, applicability predicates, coverage/limitations per mapping edge, jurisdiction/effective dates/source digest/reviewer, freshness and oracle references | Model-authored clauses, auto-approved mappings, a new package |
| `@arx-sec/oscal-export` | Projection of canonical observations and populations, official offline 1.1.2 schema validation, back-matter evidence links, explicit insufficient/stale states | Treating OSCAL as the only evidence root or emitting unsupported satisfaction summaries |
| `@arx-sec/verifier-kernel` | Full taint-path witnesses, independent static/dynamic Dual-Oracle gates, anti-relocation and negative controls, proof graph validation | Proposer-authored verdicts, verifier/test edits inside a patch |
| `@arx-sec/workflow-scanner` | Repo/OpenAPI/IaC discovery facts, typed source/sink/effect graph, DB/validator summaries, unknown coverage, incremental persistent index, AST-span codemods | Universal soundness claims, production DB SDKs |
| `@arx-sec/remediation-harness` | `RepoContextPack` fingerprinting, local-helper-first patch plans, signed playbooks, bounded confined proposals, trusted external oracles, human PR output | Auto-merge, production writes, secrets in prompts, new package 17 |
| `@arx-sec/enterprise-sinks` | Native OneLeet/Vanta/Drata connectors, Thoropass document staging, optional future Delve connector, WORM/SIEM, schema mapping, reconciliation and dead letters | Browser scraping, vendor SDKs, uncontrolled full-state writes |
| `@arx-sec/cli` | Proposed `discover`, `scope`, `readiness`, `evidence export/deliver`, and `auditor verify` workflows behind existing frozen exit codes | New verdict vocabulary or network-by-default behavior |
| `apps/control-plane` | Source connector credentials/jobs, tenant mappings, scope workflow, bitemporal ledger/materialized views, population exports, scheduling, exceptions, external auditor grants, GRC delivery worker | Becoming a full GRC suite, storing private signing keys in the database |
| `deploy/` | Mirrored offline release/verifier bundles, deny-all acceptance fixtures, customer WORM/KMS examples, website only in the final sprint | A hidden update service or hosted telemetry dependency |

---

## 5. Sprint operating system: research before implementation

Every sprint, including the final website sprint, follows the same gate:

1. **Research question memo:** threat model, user/job-to-be-done, concrete CS/security/audit questions, prior art, measurable hypotheses, and explicit non-goals.
2. **Architecture bake-off:** at least two viable approaches evaluated against correctness, adversarial resistance, offline operation, complexity, latency, and migration cost. Prototypes use the same fixtures and resource budget.
3. **Corpus and oracle plan:** public/synthetic development corpus, disjoint held-out corpus, malicious and negative controls, realistic customer fixtures, and no hand-authored answer leakage.
4. **External review:** the relevant design partner and, for evidence/applicability/UX, an auditor or qualified control reviewer signs the assumptions—not the product outcome.
5. **ADR and kill criterion:** selected approach, rejected alternatives, residual unknowns, rollout/rollback, and conditions under which the sprint stops rather than forcing a feature.
6. **Implementation and independent verification:** deterministic checks, adversarial tests, package/dependency guards, Windows/Linux parity, offline/air-gap behavior, and reproducible benchmark output.
7. **Claims gate:** all UI, docs, exports, and marketing use technical-evidence language; measured results include sample size, confidence intervals where appropriate, and limitations.

A spike is timeboxed to roughly 20–30% of a sprint. A failed hypothesis produces an ADR and a smaller scope, not a fabricated success metric.

---

## 6. Research-first product sprint roadmap

### Sprint 0 — Finish Epic 6: hardening closure, external proof, and evidence baseline

**Enterprise trigger:** mandatory Founder Market Gate #1; no Epic 7 work begins before it.

**Research spike and bake-off:** Compare internally curated versus independently blind red-team and benchmark evaluation. Research questions: Which known bypasses invalidate proof claims? Which corpora are truly held out? What artifact can an external engineer verify in five minutes? What does one auditor actually reject?

**Build/outcomes:** close issues #18–#27; expand the 200+ skill/malicious corpus; replace the `arx compile` leakage caveat; rerun destructive-agency evaluation; conduct blind external testing and three outside design-partner runs; publish the reproducible MCP/skill report and five-minute demo.

**Quantitative exit:** all ten hardening issues closed; 100% benchmark fixtures separated from held-out tasks; at least three external engineers document adoption/pricing feedback; one auditor supplies written artifact feedback; offline verification and tamper drills pass on Windows and Linux; no unverified patch is emitted.

**Packages:** existing Epic 6 scope only, especially `mcp-ingest`, `cedar-proxy`, `enterprise-sinks`, `remediation-harness`, `sandbox`, `cli`, and control plane.

### Sprint 1 — Canonical scope, applicability, and observation contracts

**Enterprise trigger:** three partners agree on one SOC 2 agentic scope workshop; at least one control reviewer is available.

**Research spike and architecture bake-off:** Evaluate TypeScript predicates, Cedar, Datalog, and signed three-valued rule tables. Research questions: How do I distinguish requirement applicability from check executability and observation? Which facts are knowable from static discovery versus requiring human declaration? How are reclassification and retroactive correction represented without erasing history?

**Build/outcomes:** registry v2 requirement/check/mapping-edge model; versioned additive IR contracts; `arx.compliance.yaml` containing declarations and human scope decisions, not legal conclusions; explanation traces for every decision; initial SOC 2 CC6/7/8/9 and ISO 42001 A.6/A.9/A.10 profile only.

**Benchmarks:** a 2,000-case versioned applicability corpus covering unknown facts, jurisdiction, environment, asset role, data class, and framework effective dates; 100% of decisions have explanation traces; ≥99% detection of deliberately underdetermined cases as `UNKNOWN`; zero automatic high-impact exclusions without signed review; bit-identical replay across supported platforms.

**Exit/kill gate:** if partners cannot supply the facts required by the proposed rules, reduce the initial profile rather than hiding the unknowns.

**Packages:** `ir`, `control-registry`, `static-gate`, `cli`, control-plane scope state.

### Sprint 2 — Full-snapshot discovery and population manifests

**Enterprise trigger:** at least 25 real repositories across three partners, with MCP and at least one external tool/DB source.

**Research spike and bake-off:** Compare API-only incremental discovery, local repo walking only, and hybrid scheduled full snapshots plus signed webhook deltas. Research questions: How are native identities reconciled across rename, fork, pagination, and deletion? What evidence makes a list complete and accurate? How are external-validator observations prevented from becoming unsupported ARX proofs?

**Build/outcomes:** stable native/content identities; source/query/filter/cursor lineage; full snapshot plus tombstones; repo/MCP/OpenAPI/IaC normalizers; external validator envelope; first `PopulationManifest`; source-to-report and report-to-source tooling.

**Benchmarks:** 10,000 synthetic assets plus three real fleets with planted duplicates, renames, deletions, empty pages, and out-of-order events; ≥99.5% native-asset precision on supported sources; <0.1% unresolved duplicates; 100% count and exclusion accounting; every delta-only outage is visible until the next full snapshot; no third-party finding receives ARX proof without independent grounding.

**Packages:** `ir`, `workflow-scanner`, `mcp-ingest`, `cedar-proxy`, `attest`, control-plane store/jobs; outbound delivery remains in `enterprise-sinks`.

### Sprint 3 — Focused profiles and auditor-grade evidence projection

**Enterprise trigger:** buyers select SOC 2 plus ISO 42001 as the first paid profile; 12–15 highest-value rules are identified from actual findings.

**Research spike and bake-off:** Compare shipping all catalog labels, a broad generic SAST clone, and a focused clause-to-check profile. For OSCAL, compare the existing structural validator with vendored official NIST 1.1.2 schemas and independent consumer tools. Research questions: Which checks have defensible partial coverage? When must a summary be suppressed? How are mapping changes versioned without invalidating old evidence?

**Build/outcomes:** top 12–15 demand-driven TS/JS/Python/Terraform/Kubernetes checks; two-column “technical observation / customer-auditor interpretation” report; signed mapping releases; native population and observation bundles; official offline OSCAL schema validation; unmapped/stale/insufficient propagation.

**Benchmarks:** every emitted mapping has source, reviewer, coverage, and limitations; 100% of outputs pass both structural and official NIST schema validation; two independent OSCAL consumers round-trip fixtures; no `satisfied` summary exists with missing/stale/partial/unmapped coverage; one-byte tamper always fails offline verification.

**Packages:** `control-registry`, `workflow-scanner`, `static-gate`, `attest`, `oscal-export`, `cli`.

### Sprint 4 — Continuous IPE, staleness, exceptions, and read-only auditor mode

**Enterprise trigger:** a partner has a SOC 2 Type II observation window and an external auditor willing to test a sample.

**Research spike and bake-off:** Compare mutable latest-only storage, WORM-only files, and append-only bitemporal history plus a materialized current view. Compare general viewer access, period-scoped hosted auditor access, and offline auditor packages. Research questions: How are backfill, deletion, connector downtime, late events, and exceptions represented? Who chooses the sample and when is the population frozen?

**Build/outcomes:** bitemporal observation ledger; freshness DAG; expected-versus-actual cadence; exceptions with expiry; period-scoped read-only external auditor grants; complete population download; auditor-selected seed/sample manifest; offline verifier and plain-English limitations.

The auditor has no write permission, cannot manage jobs/users/policies, and cannot see raw source by default. The auditor chooses a seed after the population digest is frozen; a compliance officer records the seed and selection receipt, preserving the external auditor's read-only role.

**Benchmarks:** a simulated 90-day period with duplicates, late arrivals, deletions, clock skew, and a seven-day connector outage has 100% accounted days/assets and zero silent gaps; restoration reproduces the same head digest; 100% of auditor API routes are read-only; three auditors complete freeze → sample → verify → inspect limitation tasks with ≥90% success and no engineer assistance; WCAG 2.2 AA keyboard/accessibility review passes.

**Packages:** `attest`, `enterprise-sinks`, `oscal-export`, `cli`, control-plane store/auth/server/UI/jobs/WORM.

### Sprint 5 — Native GRC distribution: OneLeet, Vanta, Drata, and Thoropass

**Enterprise trigger:** separate customers provide sandbox tenants and approve one real mapping per platform; Delve is excluded until its own partner gate succeeds.

**Research spike and bake-off:** For each vendor compare generic webhook, vendor-native API, and customer-managed file import. Research questions: What is the full-state/deletion semantics? Which actions create versus merely submit evidence? How are tenant-specific control IDs mapped? How are credentials scoped, rotated, and redacted? What does post-write reconciliation prove?

**Build/outcomes:** native connectors and exact safeguards in §3; connector contract-test record/replay; tenant mapping UI; delivery receipts and DLQ; post-write reads; staged manual air-gap package. Delve receives only vendor-neutral export unless the partner spike validates a supported path.

**Benchmarks:** 100% count/digest parity on 10,000-record rehearsals; missing page, expired token, 401/403/409/413/429/500, timeout, and ambiguous-response drills have zero uncontrolled deletion or duplicate logical delivery; zero cross-tenant writes; zero secret canaries outbound; all control-review/publication actions require human approval; two external auditors validate one end-to-end package.

**Packages:** `enterprise-sinks`, `oscal-export`, `attest`, `cli`, control-plane delivery worker and mappings. No new cloud/DB SDK.

### Sprint 6 — Multi-hop cross-tool, DB, and validator taint with explicit soundness bounds

**Enterprise trigger:** a partner has a real incident or at least five repositories where external content crosses an LLM/tool/DB boundary.

**Research spike and bake-off:** Compare the current bounded name/effect analyzer, an IFDS-inspired summary/worklist analysis, dynamic instrumentation alone, and hybrid static analysis plus sandbox traces and optional pinned external validators. Research questions:

- What is sound within a formally declared language/framework/effect model, and what remains unknown?
- How are ORM repositories, raw SQL builders, parameterized queries, stored procedures, tenant filters, DB-returned content, and transaction boundaries modeled?
- When does schema validation actually neutralize injection risk, and when is it only shape checking?
- How are callbacks, decorators, dynamic imports, reflection, aliases, concurrency, and unresolved virtual calls represented?
- Can every emitted path include all source/transform/guard/sink witnesses and every unresolved edge?

**Recommended architecture:** typed effect signatures and path-sensitive summaries in `WorkflowGraphIR`, hybrid static/dynamic proof, and an explicit `coverage-unknown` result for unsupported or unresolved semantics. Schema validation is not automatically a prompt-injection sanitizer; each sanitizer has a signed effect contract and adversarial tests. Over-approximation may create review findings, but it cannot silently create a clean result.

**Build/outcomes:** DB source/sink/effect nodes, ORM adapter summaries, validator contracts, unknown-edge ledger, full path proof, optional customer-side CodeQL/Semgrep/Joern validation adapter, dynamic DB/tool mocks, safe/unsafe negative controls.

**Benchmarks:** at least 1,500 held-out cases across TS/JS, Python, and Go, including four-plus-hop paths, ORM/DB read/write, stored procedures, tenant filters, decorators, callbacks, dynamic dispatch, sanitizer bypasses, and relocated sinks; on the declared supported model target ≥95% recall and ≥98% precision with per-language confidence intervals; 100% of unresolved edges are surfaced; zero clean results on the adversarial unknown corpus; every reported path re-verifies from its byte spans.

**Exit/kill gate:** publish the supported model and residual unknowns. If DB semantics cannot be represented faithfully for a framework, mark it unsupported rather than claiming sound analysis.

**Packages:** `workflow-scanner`, `verifier-kernel`, `sandbox`, `eval-engine`, `control-registry`, `attest`.

### Sprint 7 — `RepoContextPack`, idiomatic AST rewriting, and generalized Dual-Oracle remediation

**Enterprise trigger:** at least 20 recurring fixable findings across repositories with functional test suites; engineering reviewers will grade patch idiom.

**Research spike and bake-off:** Compare line codemods, full-file AST pretty-printing, tree-sitter/Comby-style rewrites, and compiler-AST-guided minimal span edits. Compare proposer-authored tests, ARX-owned external oracles, and human-authored regression tests. Research questions:

- Which conventions can be inferred with sufficient evidence: module system, aliases, local HTTP/DB/logger/env/validation helpers, errors, DI, formatting, and test runner?
- How does the planner avoid replacing a working local abstraction with a generic internet pattern?
- How can BEFORE reproduce vulnerability and AFTER prove semantic elimination rather than detector evasion?
- How are suppression, relocation, constant folding, async order, and negative safe-code controls tested?

**Recommended architecture:** evidence-backed `RepoContextPack`; local-helper-first planning; compiler-AST-guided span edits; deterministic Tier-0 expansion from 4 to 15+ only where semantics are unambiguous; confined LLM proposals for the remainder; ARX-owned signed oracle bundles outside the candidate patch. Human-authored repo regression tests remain a separate human PR, preserving the no-test/policy/verifier-edit boundary.

**Build/outcomes:** convention confidence and provenance; idiom-aware patch planner; independent static plus dynamic oracles for all supported remediation rules; safe-code negative controls; mutation/relocation/suppression tests; human-reviewed draft PR only.

**Benchmarks:** at least 50 held-out repositories and 1,000 findings; 100% of emitted patches pass all four gates by construction; ≥95% of applicable deterministic repairs verify on held-out cases; zero test/policy/verifier edits and zero unapproved new dependencies/URLs; ≥90% character preservation where required; zero confirmed functional regressions in verified patches; ≥80% blind reviewer preference for repository-idiomatic output versus generic patches; Tier-0 model/API cost remains $0.

**Exit/kill gate:** low convention confidence or parser uncertainty yields no patch. Unsupported rules return `INSUFFICIENT_EVIDENCE` or `REJECTED`, never a best-effort “verified” label.

**Packages:** `remediation-harness`, `workflow-scanner`, `verifier-kernel`, `eval-engine`, `sandbox`, `hardener`, `attest`.

### Sprint 8 — Closed-loop fleet remediation and GRC feedback without self-attestation

**Enterprise trigger:** one GRC-integrated customer has at least ten repositories and approves draft-PR campaigns.

**Research spike and bake-off:** Compare scanner-to-GRC one-way export, GRC-driven auto-remediation, and ARX-owned campaigns with separate proposer, verifier, approver, and delivery identities. Research questions: How does a GRC finding map to a native proof? How are duplicate populations avoided when both platforms collect changes? Who may close or reopen a finding? How does a merged patch invalidate evidence without claiming the whole control now passes?

**Build/outcomes:** durable remediation campaigns using the existing job kind; owner/scope quotas; draft PR and approval reconciliation; post-merge re-scan; GRC status writeback limited to submitted technical states; new evidence revision linked to the exact patch and approval; re-open on drift.

**Benchmarks:** 100-repository rehearsal with retries and worker crashes produces no duplicate PR and no auto-merge; every GRC update references the correct native proof and mapping version; 100% of merged patches have a distinct human approver; stale results re-open within one scheduled cycle; duplicate OneLeet/Thoropass populations reconcile rather than multiply.

**Packages:** `remediation-harness`, `verifier-kernel`, `enterprise-sinks`, `workflow-scanner`, control-plane jobs/store/auth; no production writes by ARX.

### Sprint 9 — 10M-LOC semantic scale and multi-repo pack SDK, only on measured pull

**Enterprise trigger:** a real repository exceeds 100k LOC with PR latency pain, or a fleet requires more than 100 repositories; this sprint is not automatic merely because it sounds impressive.

**Research spike and bake-off:** Compare current full graph plus content cache, sharded persistent `node:sqlite` symbol/effect indexes, control-plane-only Postgres indexing, and external SCIP/CodeQL indexing. Research questions: Which dependency closure is required for exact invalidation? How do parser/rule/catalog versions affect cache keys? How are cross-shard paths and tombstones handled? What belongs in a declarative pack SDK without allowing arbitrary verifier changes?

**Build/outcomes:** persistent sharded content-addressed symbol/taint index; cross-shard summaries; affected-test selection with fail-open full verification when uncertain; durable multi-repo campaigns; signed declarative compliance/discovery pack SDK that cannot edit verdict code or weaken scope.

**Benchmarks:** exact finding parity with full scans on 1,000 random change sets; 10M-LOC initial index below 60 minutes and 8 GiB on the declared reference machine; changed-PR p95 below two minutes with ≥95% cache reuse; crash recovery loses no committed index generation; any uncertain affected-test selection runs the full suite; Windows/Linux results match.

**Packages:** primarily `workflow-scanner`, `eval-engine`, `remediation-harness`, control-plane storage/jobs. No database vendor SDK and no new package.

### Sprint 10 — Regulated vertical packs and genuine air-gapped acceptance

**Enterprise trigger:** signed customer need for HIPAA, PCI DSS, FINRA/SEC, EU AI Act, or FedRAMP-adjacent artifacts, plus a named reviewer and deployment environment.

**Research spike and bake-off:** Compare reusing generic controls with separately reviewed vertical applicability/evidence packs. Compare cooperative isolated-home/Docker tests, deny-all VPC tests, and physically disconnected media-only acceptance. Research questions: Which legal/source revisions are effective on the assessment date? What is the actual CDE/ePHI/EU role and system boundary? Which retention and deletion conflicts require customer decisions? Can all artifacts, models, parsers, schemas, and verifier dependencies operate without a network?

**Build/outcomes:** only the customer-selected vertical pack; jurisdiction/effective-date catalog migration; retention decision records; offline model/inference option; mirrored dependencies and signed release/verifier bundles; offline WORM/local retention limitation documentation; live deny-all and media-transfer acceptance.

**Benchmarks:** zero outbound connection attempts in a deny-all environment and no DNS dependence for core discovery/scan/fix/verify; 100% mirrored artifact digest verification; fresh install and sample verification below 30 minutes on the approved reference environment; every vertical clause has named human review, source digest, effective date, and limitations; retention deletion/overwrite drills behave as documented.

**Packages:** `control-registry`, `static-gate`, `workflow-scanner`, `sandbox`, `adapters`, `attest`, `enterprise-sinks`, `cli`, control plane and `deploy/`.

### Sprint 11 — Commercial polish and advertisable website, strictly last

**Enterprise trigger:** all previous claimed capabilities are stable; at least three production references, two independent auditor/assessor reviews, 30 days of clean production operation, zero open severity-1 defects, and approved legal/pricing copy.

**Research spike and bake-off:** Compare broad “AI compliance platform” messaging with the defensible “proof-carrying agentic technical evidence and remediation in your environment” message. Compare a third-party marketing stack with a static, zero-CDN, zero-tracker site. Test comprehension with at least five target buyers and two auditors. Research questions: Which claims are substantiated by public reproducible artifacts? Which integration labels accurately distinguish native, private, partner, and manual paths? Can a visitor verify a sample without signup?

**Build/outcomes:** static commercial site, integration matrix, reproducible benchmarks and limitations, downloadable sample evidence/offline verifier, deployment/security/trust pages, approved pricing/support card, accessible demos, no unearned partner logos.

**Quantitative exit:** Lighthouse performance/accessibility/best-practices ≥95 on the agreed mobile profile; LCP <2.0 seconds on the declared throttled connection; WCAG 2.2 AA review; zero third-party scripts, trackers, CDNs, or form endpoints that receive source/evidence; every benchmark link reproduces; every integration and performance claim has a dated artifact; legal claims review approves every public sentence.

**Packages/components:** `cli` demo packaging, control-plane sample read-only evidence, `deploy/` demo and static site only now. No product architecture churn for marketing.

---

## 7. Frontier benchmark portfolio and release scorecard

Benchmarks are **targets for the relevant sprint**, not current ARX measurements. Each published result includes commit, corpus version/hash, fixture separation, hardware, OS, runtime/model versions, sample size, uncertainty, failures, and known unsupported cases.

| Dimension | Required public measure | Minimum frontier gate |
|---|---|---|
| Scope correctness | Applicability decision matrix and explanation coverage | 100% explained; ≥99% underdetermination detection; no automatic unsigned high-impact exclusion |
| Discovery | Native asset precision, duplicate rate, reconciliation, tombstones | ≥99.5% supported-source precision; <0.1% unresolved duplicates; 100% count/exclusion accounting |
| Observation coverage | Applicable pairs executed and fresh, unknown cells | Denominator visible for 100% of reports; no unknown-to-pass conversion |
| IPE | Source-to-report/report-to-source trace, query/filter replay, counts | 100% unexplained-difference elimination before export |
| Period evidence | Expected versus actual cadence, outage/backfill/tombstone reconstruction | Zero silent gaps in 90-day adversarial simulation |
| Taint | Precision/recall on held-out supported model, unknown-edge rate | ≥95% recall and ≥98% precision on declared model; 100% unresolved edges exposed |
| Remediation | Gate pass, before reproduction, after elimination, regressions, idiom | 100% emitted patches four-gate verified; zero confirmed regressions; ≥80% blind idiom preference |
| Oracle quality | Mutation, relocation, suppression, safe-code negative controls | Zero false safe-pass on seeded adversarial set; all oracle bundles signed and external to patch |
| Cryptography | Offline clean/tamper/rotation/revocation/replay verification | 100% expected accept/reject decisions; deterministic bytes for static artifacts |
| OSCAL | Official 1.1.2 schema and independent consumer interoperability | 100% fixtures valid; no satisfaction with incomplete/stale coverage |
| GRC delivery | Count/digest reconciliation, retries, ambiguous completion, tenant isolation | Zero uncontrolled deletion, cross-tenant write, duplicate logical delivery, or secret canary |
| Scale | Full-scan parity, memory/time/cache/crash recovery | 10M LOC within declared budgets; 1,000 change sets with exact parity |
| Air gap | Egress attempts, offline mirror/install/verify | Zero network dependency for claimed offline workflows; all artifact digests verify |
| Auditor UX | Unassisted freeze/sample/verify/interpret tasks | ≥90% task success with three auditors; 100% read-only external grants |
| Commercial | Time saved, fix acceptance, partner conversion, production stability | Baseline measured before ROI claims; at least three references before website launch |

### North-star and business metrics

The north-star operational metric is **fresh, human-scoped asset-check pairs with independently verifiable evidence in the selected period**, shown alongside unknown and stale counts. Supporting metrics are:

- scope-decision completeness and fresh applicable coverage;
- auditor technical acceptance/rework rate and reasons;
- engineering audit-preparation hours saved against a measured pre-ARX baseline;
- finding precision and published escape rate;
- verified patch acceptance and post-merge regression rate;
- suppression and exception ageing;
- GRC reconciliation success and connector DLQ age;
- time to first local evidence and first GRC-reconciled evidence;
- pilot-to-paid conversion, expansion by in-scope assets, and air-gapped support cost.

There is no single “compliance score.” A red/amber/green organizational verdict is replaced by a matrix of scoped observations, unknowns, exceptions, and evidence freshness.

---

## 8. Commercial packaging and customer-trigger discipline

### Open core

Keep all 16 existing packages Apache-2.0: local scan, deterministic checks, native proofs, OSCAL, offline verification, and customer-operated CI remain usable without an ARX account or telemetry.

### Team Self-Hosted

Monetize control-plane orchestration, tenant mappings, scheduled discovery, bitemporal evidence history, native GRC connectors, remediation campaigns, updates, and support.

### Enterprise Regulated / Air-Gapped

Monetize supported offline distribution, external auditor grants, advanced reviewed catalogs/vertical packs, WORM/KMS operating guidance, high-isolation remediation, deployment acceptance, and contracted SLAs.

### GRC/OEM partner

Offer a customer-hosted ARX engine and reference connector through OneLeet/Vanta/Drata/Thoropass partners. Any revenue share, co-marketing, logo, or resale arrangement is a human-reviewed contract. ARX never receives partner customer source or evidence as a hidden data processor.

### Pricing and scope discipline

Use in-scope native assets plus framework/deployment/support tier as the value metric. Avoid pure per-seat developer pricing and evidence-volume pricing that rewards noise. Publish no numeric price until a real price card exists.

Do not build a feature merely because it is technically frontier:

- vertical packs require a named regulated buyer and reviewer;
- 10M-LOC scale requires a real latency problem;
- multi-repo SDK requires multi-repo pilot demand;
- Delve requires a supported intake path and joint customer;
- FedRAMP/public-sector claims require a separate authorization-focused strategy and must not be inferred from OSCAL export.

ARX explicitly does **not** build a general HRIS/IdP/cloud integration catalog, generic SIEM, pentest service, policy template suite, auditor firm, generic SAST/SCA clone, or legal decision engine. Those remain partner/customer responsibilities and distribution surfaces.

---

## 9. Principal risks and pre-mortem controls

| Risk | Failure mode | Required control and gate |
|---|---|---|
| False population completeness | A partial API page silently removes assets from Vanta/Drata | Full snapshots, page/count checkpoints, ARX-owned resources, dry-run, post-write reconciliation, destructive-operation block |
| Applicability overreach | A framework label becomes an unsupported organizational conclusion | Three-valued applicability, signed human scope, partial mapping coverage, unknown cells, no aggregate score |
| Taint false negatives | Dynamic dispatch/ORM/validator behavior hides an exploit path | Declared soundness model, unknown-edge ledger, hybrid dynamic proof, external red-team corpus, no universal clean claim |
| Sanitizer theater | Shape validation is mistaken for semantic injection removal | Signed effect contracts, adversarial sanitizer tests, source-to-sink dominance and exact-value checks |
| Detector-evading patch | Regex disappears but sink moves or behavior remains | Independent Dual-Oracle, relocation detection, dynamic exploit replay, negative controls, no same-regex-only verification |
| Self-attestation | The agent that finds and fixes also approves and attests | Separate proposer/verifier/human approver/signer identities; draft PR only; no auto-merge |
| Prompt injection from audited content | Repository/tool text alters the proposer or scanner | Treat all scanned text as hostile data, confined read-only tools, signed playbooks, secret stripping, no active instructions from artifacts |
| Signature overclaim | A valid signature is mistaken for truth, time, or legal sufficiency | Trust bundles, rotation/revocation, optional timestamp/inclusion proof, plain limitations, auditor reperformance |
| Key compromise | Signed evidence remains apparently trusted | Customer KMS/HSM, trust-bundle revocation, key rotation drills, no private keys in control-plane DB |
| WORM/legal mismatch | Hash chain or local folder is sold as statutory retention | Distinguish tamper-evidence from WORM; verify backend retention/delete refusal; customer records owner/counsel decides |
| Evidence privacy | Raw source, secrets, prompts, or regulated data leave the VPC | Normalize/redact, outbound allowlists, secret-canary tests, customer-controlled export, offline mode |
| API/platform drift | A connector breaks or changes semantics | Versioned contract replay, sandbox certification, feature detection, circuit breaker, signed connector packs, manual export fallback |
| Benchmark leakage | Hand-authored examples inflate claims | Disjoint held-out corpora, external blind tests, hashes and versioned results, publish failures |
| Scope creep into GRC | Engineering capacity is spent duplicating partners | Partner-first build/integrate/skip rules and explicit customer triggers for every expansion |
| Premature marketing | Website outruns verified capability and auditor trust | Final website sprint only after production, auditor, accessibility, legal, and reproducibility gates |

---

## 10. Final website message architecture (for Sprint 11 only)

### Hero

**Proof-carrying security remediation and technical readiness evidence for AI agents, MCP servers, and tool-using workflows—running in your environment.**

ARX discovers in-scope agentic assets, reproduces grounded findings, drafts scoped patches, and verifies `Before=FAIL → Patch → After=PASS`. Export signed evidence and population-complete technical packages into your existing GRC and auditor workflow. Your team and your auditors interpret the results.

### Four proof pillars

1. **Discover the denominator:** repos, skills, MCP tools, workflows, external tools, databases, and validators—with scope decisions and unknowns.
2. **Verify, do not speculate:** deterministic checks, behavioral trials, independent oracles, and explicit unsupported cases.
3. **Remediate with proof:** repository-idiomatic patches, isolated tests, human approval, and before/after cryptographic evidence.
4. **Deploy on your terms:** self-hosted, zero ARX telemetry, offline verification, customer WORM/KMS, and air-gapped operation for the workflows that passed the air-gap gate.

### Integration page labels

Use precise labels: **Native scoped API**, **Customer-private integration**, **Partner-validated**, **Document/population workflow**, and **Customer-managed import**. OneLeet, Vanta, Drata, and Thoropass entries link to their actual contract tests and limitations. Delve appears only at the level validated by Sprint 5 research. Logos require permission.

### Evidence, not slogans

Publish a downloadable sample containing a population manifest, source/query/filter log, selected sample, `FindingProof`, `RemediationProof`, DSSE bundle, OSCAL document, verification commands, and a deliberate tamper example. Include a visible “limitations and unsupported cases” link next to every benchmark.

### Explicitly prohibited marketing

No organizational assurance verdicts, universal auditor acceptance, guaranteed security, “all code is sound,” “zero vulnerabilities,” “audit passed,” or claims that every framework/asset is supported. No numerical savings, accuracy, scale, or partner claim without a dated reproducible artifact. ARX's own trust page lists only independently completed and current attestations/reviews.

---

## 11. Research and source references

### Repository evidence inspected

- `docs/MASTER-CONTEXT.md` — current release, active Epic 6, package inventory, invariants, empirical and enterprise gaps.
- `.factory/VISION.md` and `.factory/TRAJECTORY.md` — non-negotiable evidence boundary and Founder Market Gate #1.
- `docs/enterprise/01-ENTERPRISE-COMPLIANCE-ARCHITECTURE.md` — audit reality, tiering, clause mappings, and target evidence flow; older absence claims reconciled against current code.
- `docs/enterprise/05-OPEN-CORE-AND-COMMERCIAL-BOUNDARY.md` and `07-PILOT-ONBOARDING-CHECKLIST.md` — commercial/data boundary and auditor handoff expectations.
- `packages/control-registry/src/{schema,registry,signing}.ts` and `catalogs/arx-enterprise-controls.v1.json` — current catalog schema/signature/review semantics and 86 draft records.
- `packages/workflow-scanner/src/{scanner,rules,rules-v2,enterprise-rules,codemods,incremental}.ts` and `graph/{types,cross-tool-taint,framework-extractors,iac-extractor}.ts` — current discovery, taint, proof, rules, codemods, and scale behavior.
- `packages/oscal-export/src/{types,export,validate}.ts` — current OSCAL 1.1.2 model, exporter, and structural validator.
- `packages/verifier-kernel/src/{schemas,pipeline,dual-oracle}.ts` — current proof contracts, four-gate pipeline, and five structural oracle families.
- `packages/remediation-harness/src/{repair-loop,proposer,playbooks}.ts` — current bounded remediation, independent-oracle wiring, and signed playbooks.
- `packages/enterprise-sinks/src/{grc,trust-bundle,worm}.ts` — current generic delivery, trust rotation, and retention mechanisms.
- `apps/control-plane/src/{store,evidence,auth,server,drift-monitor,drift-scheduler,job-queue,delivery-worker,worm-sink}.ts` — current tenant, evidence, RBAC, jobs, drift, and retention behavior.

### Vendor and standards documentation

1. OneLeet, **API Service Keys & MCP** — scoped keys, public OpenAPI, evidence/scans and auditor separation: https://docs.oneleet.com/api-and-mcp/service-keys-and-mcp
2. OneLeet public OpenAPI — `EvidenceCreateUploadUrl`, `EvidenceCreateFromUpload`, `EvidenceUpdateLink` and exact request schemas: https://api.oneleet.com/api/v1/public/openapi.json
3. OneLeet, **Evidence** and **What makes good evidence?** — file types, population/sample requirements, timestamps, API-upload limitations, and separate auditor review: https://docs.oneleet.com/compliance/evidence and https://docs.oneleet.com/guides/what-makes-good-evidence
4. OneLeet, **Custom Integrations** — current GET/API-key user-access-review integration limits; it is not treated as the evidence connector: https://docs.oneleet.com/integrations/custom
5. Vanta, **Resources** and **Tests** — private custom resources, flat properties, full-state sync, no API to create immutable Custom Tests: https://developer.vanta.com/docs/concepts/resources and https://developer.vanta.com/docs/concepts/tests
6. Vanta, **Upload a document** — upload then submit, required scopes, and review-state semantics: https://developer.vanta.com/docs/upload-a-document
7. Drata, **Work with Custom Connections** — custom schemas, direct/session upload, atomic replacement, and deletion warning: https://developers.drata.com/developer-portal/v2/recipes/custom-connections
8. Drata, **Monitoring Tests** and **Controls** — validated draft custom monitors and evidence/control APIs: https://developers.drata.com/openapi/reference/v2/tag/Monitoring-Tests and https://developers.drata.com/openapi/reference/v2/tag/Controls
9. Thoropass, **Guidance for Population Requests** — complete population plus source/query/filter and completeness/accuracy support: https://help.thoropass.com/en/articles/13017909-guidance-for-population-requests
10. Thoropass, **Using Mapping Codes** — Recommended Evidence and explicit attach workflow: https://help.thoropass.com/en/articles/12631331-using-mapping-codes-to-pre-sort-documents-into-evidence-requests
11. Delve, **How is AI transforming GRC compliance in 2026?** — evidence collection and continuous monitoring positioning used only as market context, not evidence of a public intake API: https://www.delve.co/learn/grc/ai-transforming-grc-compliance
12. NIST, **OSCAL Assessment Results Model v1.1.2 JSON Metaschema** — official model and metaschema reference: https://pages.nist.gov/OSCAL-Reference/models/v1.1.2/assessment-results/json-definitions
13. DSSE, **protocol and v1 specification** — PAE, payload-type authentication, and threshold verification: https://github.com/secure-systems-lab/dsse/blob/master/protocol.md and https://github.com/secure-systems-lab/dsse/tree/v1.0.0

### CS/security research directions for the spikes

14. Reps, Horwitz, and Sagiv, **Precise Interprocedural Finite Distributive Subset (IFDS) dataflow analysis** — graph-reachability foundation for Sprint 6's interprocedural bake-off: https://cs.au.dk/~amoeller/spa/8-distributive.pdf
15. Arzt et al., **FlowDroid: Precise Context, Flow, Field, Object-sensitive and Lifecycle-aware Taint Analysis for Android Apps**, PLDI 2014 — precision dimensions and reusable adversarial benchmark inspiration, not a claim that mobile results transfer to agentic repositories: https://docteau.github.io/pubs/arzt-pldi14.pdf
16. McKeeman, **Differential Testing for Software**, 1998 — independent-implementation comparison principle behind Dual-Oracle and external-validator cross-checks.
17. Claessen and Hughes, **QuickCheck: A Lightweight Tool for Random Testing of Haskell Programs**, 2000 — property-based generation and shrinking concepts for applicability, parser, and oracle fuzzing.
18. Fraser and Arcuri, **EvoSuite: Automatic Test Suite Generation for Object-Oriented Software**, 2011 — test-generation prior art to compare against ARX's stricter signed, externally held compliance oracles.
19. NIST SP 800-218A and NIST AI 600-1 — secure AI/software development and GenAI risk references used as reviewed check inputs, not pass/fail organizational scorecards: https://doi.org/10.6028/NIST.SP.800-218A and https://doi.org/10.6028/NIST.AI.600-1

---

## 12. Immediate next actions

1. Finish Sprint 0 and Founder Market Gate #1 without opening Epic 7 implementation.
2. Run one scope/artifact workshop with three design partners and one auditor; collect their actual asset inventory, GRC tenant type, rejected evidence examples, and top recurring technical findings.
3. Freeze the Sprint 1 applicability corpus and contract-freeze ADR before changing shared IR.
4. Prototype OneLeet and one of Vanta or Drata against sandboxes, prioritizing destructive-sync and reconciliation tests before any polished UI.
5. Publish the first small, externally reviewed population/sample package with limitations and an offline tamper drill.
6. Start Sprint 6 only after a real partner supplies cross-tool/DB cases; start Sprint 7 only after real repositories and test suites exist.

The sequence deliberately earns the right to automate: **scope before scanning, completeness before continuous evidence, independent oracles before autonomous remediation, and reproducible production outcomes before commercial claims.**
