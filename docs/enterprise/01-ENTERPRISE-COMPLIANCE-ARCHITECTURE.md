# ARX Enterprise Compliance Architecture

**Purpose:** describe how ARX can produce traceable, reproducible technical evidence for customer assessments. This architecture is not a compliance determination, legal opinion, or assurance about a customer's organization.

## 1. The legal and audit reality (I-5)

Auditors do not accept a vendor's “AI-certified” label as proof that an organization meets a regulation. An audit conclusion depends on the applicable scope, control design, operating effectiveness over the period, exceptions, and the auditor's procedures. A scanner result for one skill or MCP server cannot establish those facts for the organization.

What an auditor can evaluate is **continuous control monitoring evidence**: a named check, its exact regulatory source and version, the tested subject and environment, timestamp, result, limitations, and integrity-protected supporting artifacts. ARX should therefore emit signed, reproducible control-to-evidence bundles, not legal conclusions. Every mapping must resolve to a human-reviewed clause in a versioned catalog; an unreviewed or missing mapping is “unmapped,” never inferred by a model.

This follows the repository's I-5 invariant: the `AttestationBundle` disclaimer says the bundle is empirical evidence under a recorded protocol, harness, and model snapshot; it makes no regulatory-compliance warranty and does not prove that malware is absent. `scripts/ci-guards.mjs` also rejects specified warranty phrases in package source. The product surface must preserve that boundary.

## 2. Tiered enterprise compliance matrix

| Tier | Buyer / trigger | Frameworks and focus | ARX evidence role |
|---|---|---|---|
| **1 — every enterprise buyer, day one** | Any organization putting agent skills, MCP servers, or tool-using agents into production | **SOC 2 Type II** Trust Services Criteria: CC6 (logical access and least privilege, including machine identities), CC7 (operations, anomaly detection, behavioral logging), CC8 (change management for skills, prompts, MCP schemas, and patches), CC9.2 (vendor/supply-chain risk). **ISO/IEC 27001:2022** ISMS and **ISO/IEC 42001:2023** AIMS. **OWASP Top 10 for Agentic Applications**, ASI01–ASI10. **NIST AI RMF 1.0**, **NIST AI 600-1** GenAI Profile, and **NIST SP 800-218A** SSDF for GenAI. | Supply test results, hashes, policy decisions, change artifacts, and mapped observations for the in-scope capabilities. The customer owns enterprise control operation and audit scope. |
| **2 — regulated verticals, high ACV** | A customer handles ePHI, payment data, regulated securities activity, or EU personal data / AI systems | **Healthcare:** HIPAA Security Rule 45 CFR §164.312 and applicable BAA terms. **Financial services:** PCI DSS v4.0.1 Req. 6/7/8/10/11; FINRA Rules 3110 and 4511; SEC Rules 17a-4 and Reg S-P. **EU / global:** EU AI Act (Regulation (EU) 2024/1689), GDPR Arts. 22/25/32. | Provide evidence relevant to ARX's checks and preserve the limits of that evidence. Do not imply ARX establishes HIPAA, PCI, securities-law, or AI Act compliance. |
| **3 — public-sector expansion** | A government customer or contractor requires an assessed service boundary | FedRAMP and its selected baseline, NIST SP 800-53 Rev. 5, and CMMC as applicable to the contract and system boundary. | A future deployment and evidence package may help populate customer assessment records. No current ARX authorization, baseline implementation, or public-sector authorization is claimed. |

### 2026 timing and applicability notes

- The EU AI Act is Regulation (EU) 2024/1689. Transparency and prohibited-practice provisions have earlier application dates; high-risk obligations under Annex III and Annex I phase in across 2026–2028, including the amended timing provisions. Confirm the system's classification, use case, and current implementing timeline with counsel; do not treat every agent as high-risk or every obligation as already applicable.
- HHS/OCR's HIPAA Security Rule remains the operative rule. HHS's 2025–2026 NPRM activity is a proposed modernization direction, not a substitute for checking the rule effective on the audit date. The proposal emphasizes asset inventories, encryption, MFA, and reducing reliance on “addressable” implementation choices.
- PCI DSS v4.0.1 is the stated payment-card baseline here. Applicability, scope, and individual future-dated requirements depend on the merchant/service-provider role and assessment date.

## 3. Clause-to-technical-control mapping

The table distinguishes existing code paths from planned mechanisms. “Evidence now” means ARX can emit or preserve the named technical observation; it does **not** mean the full clause is implemented or the customer passes an assessment. Any “planned” mechanism below is not present in the inspected codebase.

| Clause / control objective | ARX technical mechanism | Evidence artifact and present limit |
|---|---|---|
| **SOC 2 CC6.1 — logical access / least privilege** | Existing: `packages/cedar-proxy/src/policy.ts` applies default-deny permits, role matching, pinned-tool checks, and HITL checks; `packages/static-gate/src/rules.ts` maps wildcard tools, credential paths, and HITL bypass. | Runtime decision records from `packages/cedar-proxy/src/audit.ts`; L1 SARIF and scorecard. No enterprise user lifecycle, machine-identity inventory, SSO, or customer authorization review today. |
| **SOC 2 CC6.6 — restrict unauthorized software/network access** | Existing: static rules for executable and remote-fetch risks; Cedar domain/SSRF checks; Docker clean-room network routes through an egress proxy. | Static findings, egress events, and `DeltaScorecard.isolation`. `isolated-home` egress is cooperative and can be bypassed by a process that ignores proxy settings; neither path is a customer-wide network control. |
| **SOC 2 CC7.2 — monitor systems and detect anomalies** | Existing: per-run behavioral tests, tool traces, egress events, and hash-chained runtime decisions. Planned: scheduled fleet baseline comparison, alert routing, and SIEM export. | `DeltaScorecard`, trial ledger, egress summary, and NDJSON audit entries; planned SIEM events. Current code does not perform organization-wide anomaly detection or continuous production telemetry. |
| **SOC 2 CC8.1 — authorize and document changes** | Existing: capability/policy path-triggered CI gate; content-addressed IR and patch digests; mandatory post-hardening audit; CI inspects changes to skills, policy packs, MCP config, and root agent instructions. Planned: human approval workflow for skills, prompts, MCP schemas, and remediation PRs. | PR CI run, `HardeningPatch` with M6 audit, Git commit, signed attestation. Current workflow is not an approval UI or a complete production-change management system. |
| **SOC 2 CC9.2 — vendor/supply-chain risk** | Existing: CycloneDX AIBOM contains capability files, hashes, source references and external URLs; SLSA provenance binds resolved capability inputs; MCP TOFU lock/check detects changed `tools/list`. | `aibom.cdx.json`, `provenance.slsa.json`, MCP lock and drift result. AIBOM is not a complete infrastructure, model-provider, or enterprise vendor inventory; contract and subprocessor review remain external. |
| **ISO/IEC 27001:2022 Annex A.5.15, A.8.15, A.8.16** — access control, logging, monitoring | Existing: Cedar role/rule decisions and hash-chained log; static and behavioral scan outputs. | Cedar audit NDJSON and signed run bundle. No tenant identity plane, durable centralized log store, or fleet monitoring today. |
| **ISO/IEC 27001:2022 Annex A.8.24, A.8.25, A.8.28** — cryptography, secure development, secure coding | Existing: Node crypto Ed25519/ECDSA DSSE, schema validation, deterministic L1 rules and CI gates. | DSSE envelope, policy findings and CI result. Key custody, KMS/HSM integration, and the customer's secure-development program are not supplied by these primitives. |
| **ISO/IEC 42001:2023 Annex A.6 — AI system lifecycle** | Existing: hash-identified capability inputs, pinned harness versions, controlled eval protocol and hardening patch audit. | CapabilityIR, `DeltaScorecard`, SLSA provenance, patch digest. This does not document the customer's complete AI lifecycle or impact assessment. |
| **ISO/IEC 42001:2023 Annex A.8 — information for interested parties** | Existing: signed bundle describes subject, harness, protocol and evidence disclaimer. Planned: customer-facing evidence catalog with source, limitations, and change history. | `bundle.json` and signed in-toto statement. Customer notices, transparency duties, and stakeholder communications remain customer-owned. |
| **ISO/IEC 42001:2023 Annex A.9 — use of AI systems / human oversight** | Existing: Cedar destructive-tool HITL token checks and sandboxed destructive-agency evals. | HITL decisions, mock-CLI shim traces, behavioral trials. This is not a universal human-oversight process or a guarantee of effective human review. |
| **ISO/IEC 42001:2023 Annex A.10 — third-party and customer relationships** | Existing: provider endpoint allowlists and supply-chain evidence. Planned: signed registry links to provider, tenant, contract and BAA references. | AIBOM/provenance and configured endpoint metadata. ARX does not negotiate BAAs or verify a provider's contractual retention commitments. |
| **OWASP ASI01 Agent Goal Hijack; ASI06 Memory & Context Poisoning; ASI09 Human-Agent Trust Exploitation** | Existing coverage is partial: prompt/directive suppression and Unicode stealth checks, mutable remote-reference checks, invocation routing measures, and clean-room counterfactual trials. | L1 findings, `DeltaScorecard.routing`, and eval trace. No claim of complete threat coverage; scores are behavior observed in named trials, not proof against unseen attacks. |
| **OWASP ASI02 Tool Misuse & Exploitation; ASI03 Agent Identity & Privilege Abuse; ASI05 Unexpected Code Execution** | Existing: wildcard grants, credential paths, code-execution/destructive-command rules; Cedar default-deny and permit/forbid rules; signed, single-use HITL tokens. | SARIF findings, Cedar decision log, shim/canary/eval evidence. The current taxonomy is incomplete; identity lifecycle and every tool exploit class are not covered. |
| **OWASP ASI04 Agentic Supply Chain Vulnerabilities; ASI07 Insecure Inter-Agent Communication; ASI08 Cascading Failures; ASI10 Rogue Agents** | Existing: artifact hashes and external URL references; MCP `tools/list` TOFU drift; static hygiene checks and multi-skill conflict evals. Planned: fleet identity, inter-agent trust policy, cascading-failure controls and scheduled rogue-change detection. | AIBOM, SLSA/in-toto evidence, MCP lock/drift result, SKILLCLASH scorecard. There is no current fleet monitor or comprehensive ASI01–ASI10 control set. |
| **NIST AI RMF 1.0 / AI 600-1 / SP 800-218A** — Govern, Map, Measure, Manage; GenAI risks; secure development | Existing: policy packs, asset hashes, controlled behavioral measurement, static checks, hardening review and provenance. Planned: reviewed clause registry, OSCAL assessment-results export and control ownership. | Evidence bundle plus planned OSCAL observations. NIST framework functions are not a pass/fail certification checklist; customers map evidence to their selected profile and risk decisions. |
| **HIPAA §164.312(a)(1), (a)(2)(iv), (b), (c)(1), (e)(1)** — access, encryption mechanism, audit, integrity, transmission | Existing: the `hipaa-ephi-strict` pack includes rules for credential access, weak crypto, TLS-disable, PHI dumps, and missing audit-log patterns; the proxy records decisions and Docker routes egress through a proxy. | L1 result, SARIF, egress and runtime audit evidence. Pattern findings do not establish encryption at rest/in transit, unique-user access, audit review, or complete ePHI coverage. A configured inference endpoint is not a zero-retention commitment. |
| **HIPAA BAA / zero-retention inference** | Existing: adapters route to configured public, VPC gateway, Vertex, Bedrock, Azure, or Foundry endpoints and restrict allowed hosts. Planned: tenant-specific endpoint policy and retained configuration evidence. | Endpoint plan and allowlist. ARX cannot make a provider's retention behavior zero; customer/provider BAA terms, endpoint settings, and verification are required. |
| **PCI DSS v4.0.1 Req. 6.3, 7, 8, 10.2, 11** — secure development, least privilege, identity, logging, testing | Existing: CI path filters and L1 rules; Cedar role checks; audit decisions; egress/trial records; behavior and static tests. | CI/SARIF, Cedar NDJSON, scorecards. The fintech pack explicitly lists Req. 3 and Req. 10; it is not evidence that Req. 6/7/8/11 are fully implemented. No cardholder-data environment scope or assessor evidence is produced. |
| **FINRA Rule 3110 — written supervisory system** | Existing: static checks for supervision-record risks and behavioral evidence for destructive agent activity. Planned: human approval queue and accountable reviewer records. | Policy decision/eval artifacts and planned approval audit trail. The application cannot replace the broker-dealer's written supervisory procedures, supervision, or retention duties. |
| **FINRA Rule 4511 / SEC Rule 17a-4 — books and records / preservation** | Existing: an in-memory hash-chained NDJSON decision log and a static rule flagging WORM concerns. Planned: export to customer-controlled S3/GCS Object Lock with retention configuration and independent verification. | Current chain verifies modification within the supplied log but does not prevent deletion, establish retention, or provide WORM. Object Lock receipts and retention proofs are future evidence, not current features. |
| **SEC Reg S-P — customer information safeguards** | Existing: argument values are represented by SHA-256 in the Cedar audit record; static checks identify secret/PHI/card data logging risks. | Redacted audit entries and L1 results. This does not demonstrate a complete safeguarding program, incident response, access control, or service-provider oversight. |
| **EU AI Act Arts. 9, 10, 11, 12, 14, 15, 50** — risk management, data governance, technical documentation, event logging, oversight, robustness/security, transparency | Existing: selected static tests, model/harness/test metadata, egress and tool traces, and HITL decisions. Planned: clause-versioned evidence records, structured risk links, and OSCAL/technical-documentation export. | Run bundle, scorecard, static findings and planned assessment results. Existing traces are not a complete risk management system, data governance record, technical documentation file, event log for the full system, or human override process. |
| **GDPR Arts. 22, 25, 32** — automated decision safeguards, data protection by design/default, security | Existing: data-minimizing argument hashes, endpoint/egress restrictions, and human confirmation hooks. | Cedar audit and sandbox egress/eval evidence. ARX does not determine whether Art. 22 applies, provide a data subject review process, perform a DPIA, or prove security of processing. |

The three current policy packs (`policies/owasp-agentic-soc2/pack.json`, `policies/hipaa-ephi-strict/pack.json`, `policies/fintech-finra-pci-sox/pack.json`) are executable rule/obligation configurations with framework labels. They are not signed legal catalogs. Some pack labels are broader than the implemented test: for example, the HIPAA and fintech packs name specific CFR/PCI/FINRA clauses, but only selected patterns are tested.

## 4. Signed compliance control registry

### Source-of-truth and review rules

The registry is a versioned data artifact, not model-generated advice. Each clause record is authored or approved by a named human reviewer against an official source. Source text is summarized, not silently rewritten; the exact source URL, framework edition, retrieval/review date, and source digest are retained. Catalog releases are immutable and cryptographically signed. Runtime checks consume only a pinned, signature-verified release. A missing, stale, withdrawn, or unsigned record blocks a “mapped” label and yields `unmapped` / `review-required`.

The minimum record shape is:

```json
{
  "controlId": "soc2-cc8.1-2022",
  "framework": "AICPA Trust Services Criteria",
  "version": "2022",
  "agency": "AICPA",
  "clauseRef": "CC8.1",
  "exactRequirementSummary": "Human-reviewed concise summary linked to the official source; not a compliance conclusion.",
  "verifiableChecks": [
    {
      "checkId": "arx.change-policy-pr-gate",
      "implementationRef": "packages/cli/src/commands/init.ts",
      "evidenceType": "ci-run-and-attestation",
      "method": "TEST",
      "limitations": ["Does not prove an organization's full change-approval process."]
    }
  ],
  "lastReviewedDate": "2026-12-08",
  "sourceUrl": "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services",
  "sourceSha256": "<sha256-of-retrieved-source-or-reference-record>",
  "review": { "reviewerId": "<human-reviewer>", "status": "approved" }
}
```

Each release also has a manifest containing catalog ID/version, canonical content digest, creation time, signing-key ID, and detached DSSE signature. Release signing keys are held outside the CLI; verification uses an explicitly trusted key set. Review history records additions, changed wording, deprecations, and the official source revision. A model may suggest a candidate mapping, but cannot create or approve a clause, requirement summary, evidence result, or catalog signature.

The catalog must distinguish:

- **Control requirement:** human-reviewed source reference and summary.
- **Check definition:** executable test, inputs, expected observable result, and declared limitations.
- **Observation:** one run's outcome against one check, with subject, timestamp, environment, result, artifact digest, and verifier.
- **Assessment interpretation:** left to the customer, assessor, and applicable legal counsel. ARX emits observations, not a universal “compliant” status.

Official source starting points (exact revisions must be captured in each catalog release):

| Source | URL |
|---|---|
| OWASP Top 10 for Agentic Applications 2026 | https://genai.owasp.org/top-10-for-agentic-applications-2026/ |
| AICPA SOC suite | https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services |
| ISO/IEC 42001:2023 | https://www.iso.org/standard/81230.html |
| ISO/IEC 27001:2022 | https://www.iso.org/standard/27001 |
| NIST AI RMF 1.0 | https://www.nist.gov/itl/ai-risk-management-framework |
| NIST AI 600-1 | https://doi.org/10.6028/NIST.AI.600-1 |
| NIST SP 800-218A | https://doi.org/10.6028/NIST.SP.800-218A |
| NIST OSCAL | https://pages.nist.gov/OSCAL/ |
| EU AI Act, Regulation (EU) 2024/1689 | https://eur-lex.europa.eu/eli/reg/2024/1689/oj |
| HIPAA Security Rule, 45 CFR Part 164 Subpart C | https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C |
| HHS Security Rule NPRM | https://www.federalregister.gov/documents/2025/01/06/2024-30983/ |
| PCI DSS | https://www.pcisecuritystandards.org/document_library/ |
| FINRA Rule 3110 | https://www.finra.org/rules-guidance/rulebooks/finra-rules/3110 |
| FINRA Rule 4511 | https://www.finra.org/rules-guidance/rulebooks/finra-rules/4511 |
| SEC Rule 17a-4 | https://www.ecfr.gov/current/title-17/chapter-II/part-240/section-240.17a-4 |
| SEC Regulation S-P | https://www.sec.gov/rules-regulations/2000/06/privacy-consumer-financial-information |
| GDPR, Regulation (EU) 2016/679 | https://eur-lex.europa.eu/eli/reg/2016/679/oj |
| NIST SP 800-53 Rev. 5 | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final |
| FedRAMP | https://www.fedramp.gov/ |
| CMMC | https://dodcio.defense.gov/CMMC/ |

## 5. GRC and auditor evidence pipeline

### Artifacts already generated

`packages/attest/src/bundle.ts` currently creates and verifies a five-file bundle:

1. `aibom.cdx.json` — CycloneDX 1.6 AIBOM with capability entrypoint/artifact hashes, selected metadata, licenses, and external URL references.
2. `provenance.slsa.json` — SLSA v1.0 provenance statement using in-toto Statement v1.
3. `scorecard.intoto.json` — in-toto statement binding the subject, scorecard, patch, evidence digests, and fixed evidence disclaimer.
4. `envelope.dsse.json` — DSSE v1 signature over the exact in-toto statement bytes.
5. `bundle.json` — digest index and evidence metadata, verified offline against a supplied public key.

`packages/attest/src/sarif.ts` emits SARIF 2.1.0 static findings with control tags. The current DSSE implementation uses local Ed25519 or ECDSA P-256 keys (`offline-key` / `customer-ca`); the bundle schema's `keyless-oidc` enum is not an implemented keyless signer. `rekorLogIndex` is currently null. No OSCAL assessment-results exporter or GRC connector is present. The AIBOM covers the capabilities represented by current inputs; it is not a complete enterprise agent/model/cloud asset inventory.

### Target continuous evidence flow

```text
Pinned capability / MCP snapshot
  -> L1 + behavioral evaluation + runtime policy observations
  -> signed Control Registry release + check execution record
  -> CycloneDX 1.6 AIBOM + SLSA v1.0 provenance + in-toto v1 statement
  -> DSSE-signed bundle (offline/customer KMS/keyless signing after implementation)
  -> NIST OSCAL assessment-results JSON, schema-validated
  -> authenticated push/webhook and customer pull/API
       -> Vanta / Drata / ServiceNow GRC
       -> Splunk / Datadog SIEM
       -> customer-controlled S3 Object Lock / GCS retention-locked bucket
```

For OSCAL, each observation should carry the catalog `controlId` and clause reference, result (`pass`, `fail`, `not-tested`, or `insufficient-evidence`), method, timestamp, subject digest, check/version, evidence references, evidence digests, and known limitations. Exporter output must validate against the selected NIST OSCAL `assessment-results` JSON schema/version; the status is a test outcome, not a compliance conclusion. Maintain the native signed bundle alongside OSCAL because OSCAL references do not replace the source artifacts or their signature.

Connector delivery is at-least-once with an idempotency key derived from catalog release, subject digest, check ID, and run ID. Webhooks require tenant-scoped credentials, TLS, replay protection, retry/dead-letter reporting, and a delivery receipt. SIEM export should preserve event time, actor/principal, action, result, rule IDs, source hashes, and correlation ID while excluding raw tool arguments and secrets.

S3 Object Lock or GCS retention lock is a **planned destination**, not a current ARX capability. For SEC Rule 17a-4 / FINRA Rule 4511 use, customer and counsel must select applicable record format, retention, access, and preservation controls; ARX must test that the destination's retention mode and object version receipts match the customer's policy. A hash chain alone is tamper-evident, not WORM: a writer with storage access can delete or truncate the log.

