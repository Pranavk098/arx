# ARX Enterprise Readiness: Gap Audit and Build Plan

**Assessment basis:** inspected repository snapshot on 2026-12-08, using source files and manifests rather than roadmap claims. This is a technical readiness estimate, not a regulatory assessment. All future capabilities below are planned; none should be represented as shipping until implemented and tested.

## 1. Readiness scorecard: current vs. enterprise GA

Scale: **0** absent; **1** a primitive or partial hook; **2** useful but manual/narrow; **3** functional core with material enterprise gaps; **4** strong, production-oriented capability with a bounded gap; **5** demonstrated enterprise-grade capability with operational evidence. Scores are equally weighted, 0–5 each; denominator is 60.

| Criterion | Today / 5 | Evidence in inspected code | GA delta |
|---|---:|---|---|
| Static, MCP, and capability security | **4** | `packages/static-gate/src/rules.ts`; packs in `policies/*/pack.json`; `packages/mcp-ingest/src/index.ts` covers sanitizer/threat scans and optional TOFU lock verification. | Extend and test threat coverage, especially across all OWASP ASI01–ASI10; establish production update/review cadence and false-positive operations. |
| Behavioral evaluation | **4** | `packages/eval-engine/src/scorecard.ts`, `stats.ts`, and runner modules; `packages/ir/src/contracts/delta-scorecard.ts`; `packages/sandbox/src/provider.ts` provides isolated-home and Docker backends. | Add broader scenarios, durable run operations, enterprise policy/profile management, and fleet-scale execution/monitoring. Evidence is trial-scoped and sample-size-limited. |
| Runtime policy proxy | **3** | `packages/cedar-proxy/src/policy.ts` implements default-deny, forbid-overrides-permit, SSRF/domain checks, pinned tools, and HITL; `stdio-proxy.ts` and `audit.ts` provide JSON-RPC gating and a hash-chained in-memory NDJSON log. | Production identity integration, persistent distributed deployment, policy administration, availability controls, and centralized audit delivery. |
| Offline cryptographic attestation | **4** | `packages/attest/src/{aibom,slsa,intoto,dsse,bundle}.ts` produce/verify hashed CycloneDX 1.6, SLSA v1.0, in-toto, and DSSE documents offline; `bundle.ts` verifies binding and signatures. | Managed trust roots and key lifecycle; external KMS/HSM and keyless OIDC/Rekor are not implemented. |
| Control registry and OSCAL export | **1** | `packages/static-gate/src/rules.ts` has hard-coded rule-to-control tags; `packages/attest/src/sarif.ts` adds control tags. No signed clause catalog or OSCAL exporter exists. | Human-reviewed, versioned signed registry; exact source/version mapping; schema-validated OSCAL `assessment-results`. |
| Vanta / Drata / ServiceNow GRC integrations | **0** | No connector package or delivery client in the inspected workspace; current bundle and SARIF are local artifacts. | Authenticated exports, mapping, retries, delivery receipts, tenant-scoped secrets, and integration tests. |
| Multi-tenant control plane, RBAC, SSO, SCIM | **0** | No `apps/control-plane` or org/user provisioning plane. `EvaluateOptions.tenantId` in `packages/eval-engine/src/scorecard.ts` is cache context, not multi-tenant authorization. | Org inventory, isolation boundaries, SAML/OIDC, SCIM lifecycle, RBAC and audit. |
| WORM immutable retention | **0** | `packages/cedar-proxy/src/audit.ts` provides a verifiable hash chain only; fintech pack mentions WORM as a policy rule, not as storage. | Durable S3 Object Lock/GCS retention-locked sink, retention-policy verification, export and retrieval evidence. |
| Keyless Sigstore and customer KMS/HSM | **1** | `packages/attest/src/dsse.ts` supports locally supplied Ed25519/ECDSA keys; `bundle.ts` reads PEM. `AttestationBundleSchema` allows a `keyless-oidc` label, but no OIDC/Rekor integration exists and the current bundle builder records `rekorLogIndex: null`. | Implement actual workload-identity signing, transparency-log inclusion verification, KMS/HSM sign/verify adapters, rotation, revocation, and trust policy. |
| Continuous fleet drift monitoring | **2** | `packages/mcp-ingest/src/tofu.ts` plus `packages/cli/src/commands/mcp.ts` support manual MCP pin/check-drift of supplied snapshots. | Scheduled GitHub/GitLab org scans and live MCP inventory polling, drift baselines, alerting, ownership, and remediation tracking. |
| Air-gapped VPC / Helm deployment | **1** | `packages/adapters/src/claude-adapter.ts` and `opencode-adapter.ts` support provider routing and a configured VPC gateway; `packages/sandbox/src/provider.ts` supports Docker. No production Helm chart or Terraform modules. | Reproducible offline image/artifact distribution, supported Helm/Terraform, private registry updates, secrets and upgrade/rollback operations. VPC inference routing is not air-gap packaging. |
| MicroVM isolation / Firecracker | **1** | `packages/sandbox/src/provider.ts` has isolated-home (explicitly cooperative egress) and Docker (untrusted fixtures) providers; no Firecracker/gVisor `MicroVmSandboxProvider`. | Threat-modelled microVM provider, hardened lifecycle, resource limits, network boundary and escape testing. |
| **Total** | **21 / 60 (35%)** | Equal-weight mean: 1.75 / 5. Scores measure platform capability, not regulatory-control coverage. | Enterprise GA requires the seven release gaps below. |

### Honest executive answer

**Is ARX enterprise-compliance-ready today? Partially.** The current engine has substantial L1/L2, MCP, behavioral-evaluation, runtime-policy, and offline-crypto capability. The requested “about 55% of technical controls” is not a reproducible repository metric: the codebase has no defined denominator or weighted control inventory that produces that percentage. On the explicit 12-row, equal-weight readiness scorecard above, ARX is **21/60 (35%)**; use that score only for platform readiness, not compliance.

The current root manifest is `arx-workspace` **0.4.0** and the published CLI manifest is `@arx-sec/cli` **0.4.0**. The readiness scores are based on the capabilities present in the inspected source, not on package names, release labels, or the brand migration.

## 2. Seven enterprise GA gaps

1. **No authoritative clause source:** mappings are inline tags, not signed, versioned, human-reviewed control records.
2. **No interoperable assessment export:** there is no OSCAL `assessment-results` exporter.
3. **No enterprise trust/key operations:** local PEM signing exists; managed customer KMS/HSM, workload-identity keyless signing, and Rekor verification do not.
4. **No durable evidence retention or downstream delivery:** hash-chain verification is not WORM, and GRC/SIEM connectors are absent.
5. **No tenant control plane:** no org inventory, SSO/SCIM, RBAC, or org-scoped agent/MCP registry.
6. **No governed approval and continuous fleet operations:** no approval UI or scheduled multi-repository/live-fleet drift service.
7. **No enterprise deployment/isolation package:** no supported air-gap Helm/Terraform distribution, production control-plane operations, or microVM sandbox; ARX's own SOC 2 readiness package and OSS/enterprise boundary are also undefined.

## 3. Four-sprint enterprise build plan

Sprint ordering assumes one small team, with each sprint ending in a demoable, testable increment. Preserve the existing `@arx-sec/ir` boundaries and the current offline CLI workflow. Do not add cloud SDKs to core packages; use optional connector/provider packages or customer-operated adapters, consistent with `scripts/ci-guards.mjs`.

### Sprint E1 — signed Control Registry and NIST OSCAL exporter

**Deliverables:** `@arx-sec/control-registry` and `@arx-sec/oscal-export`.

- Define immutable registry and check schemas with the required fields: `controlId`, `framework`, `version`, `agency`, `clauseRef`, `exactRequirementSummary`, `verifiableChecks[]`, `lastReviewedDate`, `sourceUrl`, source digest, and reviewer identity/status.
- Implement catalog canonicalization, detached signature generation/verification, trusted-key configuration, pinned release selection, and explicit stale/unmapped behavior. Human review is required before signing; AI suggestions cannot be merged as authoritative clauses.
- Map current `controlsFor()`/SARIF tags to registry IDs without silently widening existing checks. Mark each mapping's implementation and limitations.
- Export test observations into schema-validated NIST OSCAL `assessment-results` JSON; include check version, subject digest, timestamp, result, methods, artifact references/digests, and limitations.
- Keep “test result” statuses separate from legal or organization-level compliance conclusions.

**Acceptance evidence:** checked-in signed example catalog with official sources and review metadata; mutation/signature/tampering tests; OSCAL JSON validated against the selected NIST schema; CLI export from a real existing scorecard and SARIF result; unmapped/stale-clause tests; no generated or inferred clauses.

**Why first:** it closes the immediate auditor evidence gap in the OSS CLI without waiting for a hosted control plane.

### Sprint E2 — enterprise trust, isolation, retention, and exports

- Add customer KMS/HSM signing support and Sigstore keyless OIDC with Rekor inclusion verification. Support customer key policy, identity binding, rotation and offline verification. Do not claim keyless support until the signing and verification path is implemented end-to-end.
- Add `MicroVmSandboxProvider` using Firecracker or gVisor only after a threat model and escape/resource/network test plan. Retain the Docker backend as the current supported untrusted-fixture option until the new provider is validated.
- Add a WORM sink for S3 Object Lock and GCS retention-locked buckets. Verify destination configuration and record object/version/retention receipts; distinguish chain integrity from deletion-resistant retention.
- Add exporter interfaces for Vanta, Drata, ServiceNow GRC, Splunk, and Datadog. Begin with documented payloads and idempotent, retryable delivery; avoid hard dependency on provider SDKs in the core.
- Maintain local bundle and OSCAL export when remote destinations are unavailable; never silently drop evidence.

**Acceptance evidence:** signature verification from a clean machine; keyless transparency proof verification; sandbox escape/resource/network tests; WORM retention and attempted-delete integration tests against test accounts; connector contract tests, delivery receipts, retry/dead-letter tests, and redaction checks.

### Sprint E3 — self-hosted enterprise control plane (`apps/control-plane`)

- Build a self-hostable, tenant-isolated organization inventory: an **Agent & MCP Registry** for repos, capability hashes, owner, environment, MCP server identity, policy pack, and last observed state.
- Add SAML/OIDC SSO, SCIM provisioning/deprovisioning, role-based access control, tenant boundaries, and auditable admin actions.
- Add SOC 2 CC8.1 approval workflow UI for approving/rejecting skill, prompt, MCP schema, and remediation-PR changes. Approval records must bind reviewer identity, subject digest, action, timestamp, and policy version; sign the approval event and preserve it in evidence.
- Add scheduled GitHub/GitLab organization scans and live MCP fleet drift monitoring. Emit baseline changes, owner/risk context, alert events, and remediation status without automatically merging or deploying changes.
- Keep the control plane optional: the OSS CLI and local evidence generation remain useful without an account or service dependency.

**Acceptance evidence:** tenant-isolation tests; SAML/OIDC and SCIM lifecycle tests; RBAC negative tests; signed approval verification; reproducible drift alerts from controlled repository/MCP changes; audit export through E1 OSCAL and E2 sinks.

### Sprint E4 — air-gapped packaging and company readiness

- Produce a production Helm chart and Terraform modules for AWS, GCP, and Azure VPC deployments, including offline image/artifact mirroring, private registry flow, upgrades/rollback, secrets, backup/restore, and support boundaries.
- Document genuinely air-gapped operation separately from “private VPC with outbound inference.” Test install, scan, attestation verification, and upgrade with network egress denied.
- Build ARX's own SOC 2 Type II readiness package: system description, control owners, policies, vendor inventory, change/access/log evidence, incident process, and evidence collection. Readiness is an internal program; any examination is independent and scoped.
- Publish the Open-Core boundary: Apache-2.0 CLI/engine versus separately licensed enterprise self-hosted control plane/connectors, with exact package, support, update, and data-flow boundaries.
- Validate the E2 MicroVM provider and E2 external evidence sinks in the deployment supported by the chart.

**Acceptance evidence:** signed image/artifact inventory; reproducible Helm/Terraform deployment and rollback tests; air-gap acceptance run; customer-operated backup/restore test; published license/support matrix; ARX internal control-owner and evidence register with independent readiness review.

## 4. What NOT to build yet

- **Do not build a hosted multi-tenant SaaS first.** Prove the self-hosted control plane, tenant isolation, and evidence export before taking on a new hosted data-processing boundary.
- **Do not add every GRC connector or bespoke framework.** Ship OSCAL and stable evidence contracts first; prioritize connectors from paid-customer demand.
- **Do not build a proprietary compliance rules language.** Human-curated signed catalog records and the existing policy/check interfaces are sufficient for E1.
- **Do not promise a universal agent “compliance score,” regulator-ready status, or auto-generated legal mappings.** Keep results scoped to the exact check, subject, protocol, and evidence.
- **Do not claim WORM because a file is hash-chained, or keyless because a schema enum names it.** Implement and verify the external storage/signing protocol.
- **Do not add all cloud SDKs to core packages.** Keep cloud integrations isolated and optional; preserve the repository's cloud-SDK guard.
- **Do not add model monitoring, prompt observability, a data lake, or automatic remediation execution yet.** The initial objective is trustworthy control evidence and human-governed changes, not a broad agent platform.
- **Do not target FedRAMP/CMMC authorization in E1–E4.** Revisit only with a funded customer, defined boundary, control-owner capacity, and authorization partner.

