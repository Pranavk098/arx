# ARX Open-Core and Commercial Boundary

**Status:** Product and licensing boundary, based on repository version 0.5.0 (2026-12-08). The 15 workspace packages are Apache-2.0. The Enterprise Self-Hosted control plane and distribution described below are commercial product scope; they are not treated as generally available until implementation, packaging, security tests, and operating procedures are reviewed.

## 1. Package-by-package boundary

Apache-2.0 grants broad rights to use, modify, and redistribute the covered code, subject to its terms. The commercial boundary is a separate product and service layer; it does not relicense or withdraw the open-source packages.

| Open-core component | License | Purpose / boundary |
|---|---|---|
| `@arx-sec/ir` | Apache-2.0 | Shared schemas and contracts. |
| `@arx-sec/static-gate` | Apache-2.0 | Deterministic static checks, policy packs, and conflict analysis. |
| `@arx-sec/sandbox` | Apache-2.0 | Local evaluation backends and isolation helpers. |
| `@arx-sec/adapters` | Apache-2.0 | Harness adapters and customer-configured inference routing. |
| `@arx-sec/eval-engine` | Apache-2.0 | Behavioral evaluation, statistics, and local trial cache. |
| `@arx-sec/hardener` | Apache-2.0 | Deterministic hardening, patch audit, and skill compilation. |
| `@arx-sec/attest` | Apache-2.0 | Offline evidence bundles, signatures, verification, and SARIF. |
| `@arx-sec/mcp-ingest` | Apache-2.0 | MCP ingestion, sanitization, and local drift checks. |
| `@arx-sec/cedar-proxy` | Apache-2.0 | Runtime tool-policy proxy and audit events. |
| `@arx-sec/control-registry` | Apache-2.0 | Signed catalog and control lookup primitives. |
| `@arx-sec/oscal-export` | Apache-2.0 | OSCAL assessment-results export and validation. |
| `@arx-sec/verifier-kernel` | Apache-2.0 | Deterministic finding, scope, and remediation proof verification. |
| `@arx-sec/remediation-harness` | Apache-2.0 | Confined remediation proposal and human-approval-locked PR payloads. |
| `@arx-sec/enterprise-sinks` | Apache-2.0 | Connector interfaces and current package implementations for trust, retention, GRC, and SIEM evidence delivery. |
| `@arx-sec/cli` | Apache-2.0 | `arx` CLI wiring for the open-core workflows. |
| GitHub Action (`.github/actions/verify-action`) | Apache-2.0 | Customer-operated capability and policy pull-request gate. |

These components remain free forever for individual developers and customer-operated, self-hosted CI pipelines. No ARX account, hosted control plane, telemetry opt-in, or paid license is required to use them.

## 2. Commercial product boundary

| Product | License / availability | Included scope |
|---|---|---|
| **OSS Free** | Apache-2.0; available from source and npm | The 15 packages and GitHub Action above. Local evidence generation and self-hosted CI remain usable without ARX services. |
| **Team Self-Hosted** | Commercial subscription; proposed tier, not yet shipped | Customer-operated control plane for team inventory and governance, with agreed update and support terms. |
| **Enterprise Regulated / Air-Gapped** | Commercial agreement; proposed tier, not yet shipped | `apps/control-plane`; supported Helm/Terraform and air-gap distribution; regulated deployment guidance; enterprise support and contract-defined SLAs. |

The planned Enterprise Self-Hosted control plane is the commercial boundary for:

- Multi-tenant Agent & MCP Registry.
- SAML/OIDC SSO, SCIM 2.0 provisioning, and RBAC.
- Signed SOC 2 CC8.1 approval workflow UI.
- Scheduled fleet drift monitoring across GitHub/GitLab organizations and live MCP fleets.
- Managed compliance control-catalog updates, reviewed by qualified specialists.
- Supported air-gapped Helm/Terraform distribution and Enterprise SLAs.

None of these control-plane or deployment items should be represented as generally available until the application, packaging, security tests, and operating procedures are reviewed. A parallel `apps/control-plane` work-in-progress is outside this document's ownership and was not reviewed for this boundary. Current `@arx-sec/enterprise-sinks` code remains Apache-2.0; the commercial distinction is managed orchestration, control-plane UX, curated update operations, support, and packaging—not an implied closed license on that package.

## 3. Packaging, support, and pricing

- **OSS Free:** no license fee; community support through public project channels; no contractual response time.
- **Team Self-Hosted:** commercial annual subscription, with update cadence, deployment scope, and support response target stated in the order form.
- **Enterprise Regulated / Air-Gapped:** negotiated annual subscription with named deployment scope, air-gap update process, support escalation, and written SLA.
- **BYO-LLM:** customers select and pay their inference provider directly. ARX does not meter or resell model tokens. The BYO-LLM delivery model targets approximately 90% gross margin for ARX software subscriptions; this is a business target, not a measured or guaranteed margin.
- **Price transparency:** no approved numeric price schedule is present in this repository. Do not present an unpublished figure as a list price; publish the current price card and define included environments, support, and renewal terms before quoting.

## 4. Data flow and customer boundary

**Data-flow guarantee:** both the Open Core and the intended Enterprise Self-Hosted product send zero telemetry to ARX servers and send no customer source code, skills, prompts, MCP contents, or PHI to ARX servers. The software runs in the customer's environment; ARX has no runtime data plane or hidden collection endpoint.

The customer controls any separate outbound flow:

- Evaluation prompts and model inputs go only to the inference endpoint the customer configures. Customers handling PHI must select their own provider, configure the endpoint, and establish any required BAA directly; ARX does not supply or extend a BAA.
- GitHub/GitLab scans, npm package retrieval, and GRC/SIEM or retention exports connect to customer-selected systems under customer credentials and policies. These are customer-authorized integrations, not ARX telemetry.
- Support receives customer data only if a customer deliberately includes it in a support request; redact secrets and PHI before sending.
- In a genuine air gap, the customer mirrors and transfers approved artifacts. An inference endpoint or integration requiring a network connection is not part of the isolated boundary.

## 5. Trademarks and contributions

- Apache-2.0 licenses the code; it does not grant rights to ARX names, logos, or product marks. Use the marks only for truthful, customary identification of the upstream project. A fork must identify its changes and must not imply ARX endorsement.
- Preserve the Apache license, copyright, and applicable NOTICE files when redistributing. Do not add a commercial restriction to covered Apache-2.0 code.
- **Open-core contributions:** require a Developer Certificate of Origin sign-off (`Signed-off-by`) for each contribution. Contributors retain copyright and submit contributions under the repository's Apache-2.0 terms, consistent with the license's contribution clause.
- **Enterprise-specific work:** accept under a separate CLA or commercial agreement only when the contributor explicitly agrees to it. Do not infer relicensing consent from a pull request or DCO sign-off; keep separate agreements and contribution provenance.
- The project should publish its DCO check and contribution instructions before accepting external contributions under this policy.
