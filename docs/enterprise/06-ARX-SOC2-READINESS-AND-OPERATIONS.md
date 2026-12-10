# ARX SOC 2 Readiness and Operations

**Assessment date:** 2026-12-08, updated 2026-12-10 for the v0.9.0 control-plane, `deploy/` distribution, and Watchman v2 evidence. This is an internal engineering and governance readiness baseline, not an audit report, compliance determination, or assurance about a customer's organization. ARX has not completed an independent AICPA SOC 2 Type II examination. Only an independent CPA firm can perform that examination and issue a report for its agreed scope and period.

## 1. System description and scope

### Customer-operated product boundary

The OSS CLI, libraries, GitHub Action, and evidence sinks execute in the customer's workstation, CI, or VPC. The Enterprise Self-Hosted control plane (`apps/control-plane`) and the Helm/Terraform distribution (`deploy/`) also execute in the customer's VPC. As of v0.9.0 the control plane ships with live WORM evidence persistence (`ARX_CP_WORM_MODE=local|s3|gcs`), Ed25519-signed policy-bundle sync, RBAC/SSO/SCIM, signed SOC 2 CC8.1 approvals, and a fleet drift monitor. The `docker-control-plane.yml` workflow publishes `ghcr.io/pranavk098/arx-control-plane`, and [`k8s-smoke.yml`](../../.github/workflows/k8s-smoke.yml) installs the chart into a live `kind` cluster on every relevant change, asserting uid 10001, a read-only root filesystem, local WORM wiring, and `GET /healthz` 200. This is repository and CI test evidence, not an operating period in a customer production environment; production deployment, retention selection, and operating records remain customer-owned. The pilot procedure is [07-PILOT-ONBOARDING-CHECKLIST.md](07-PILOT-ONBOARDING-CHECKLIST.md). ARX does not operate a hosted customer-data service in the described product model.

Customer-configured inference, GitHub/GitLab APIs, npm, and selected GRC/SIEM or retention destinations are separate customer-authorized connections. Their availability, data retention, and contractual controls are owned by the customer and the selected provider. With no inference or export integration configured, the core scan, proof, and local verification flow can run locally.

### ARX engineering and release boundary

ARX's own engineering/release infrastructure includes `github.com/Pranavk098/arx`, GitHub Actions, and npm distribution for `@arx-sec/*`. The release workflow checks tag/package version alignment, builds, tests, runs CI guards and Watchman, then publishes packages with npm provenance when release credentials are configured. This is a software supply-chain boundary, not the customer runtime boundary; customer source, skill, prompt, MCP, and PHI data are not required inputs to it.

The documented baseline can evidence repository controls and release mechanisms. It does not show operating effectiveness over an audit period. Readiness preparation is internal work ahead of any independent CPA firm's SOC 2 Type II examination; no examination, report, or conclusion is represented here.

## 2. Control owner register (AICPA TSC CC1–CC9)

Owners below are accountable **roles**, not named appointments. Leadership must assign a person to each role and retain dated evidence. “Repository evidence” identifies an artifact or mechanism; it is not proof that a control operated effectively throughout an examination period.

| Criteria | Accountable owner | Technical implementation / activity | Frequency | Verifiable evidence artifact |
|---|---|---|---|---|
| **CC1 — Control environment** | Founder / Security Officer | Approve security responsibilities, risk appetite, and the control-owner register; review exceptions. | Annual and on material change; quarterly owner review. | Signed policy and owner register; dated management review and exception decisions. These operating records must be created and retained. |
| **CC2 — Communication and information** | Security Officer | Publish security contact and private vulnerability reporting path; communicate approved security notices. | Continuous intake; review quarterly. | `SECURITY.md`, GitHub Security Advisory records, incident communications, and dated acknowledgement/closure log. |
| **CC3 — Risk assessment** | Security Officer with Engineering Lead | Maintain threat model, asset/vendor inventory, and risk register; evaluate changes to the product and release boundary. | Annual and on material change; quarterly risk review. | Versioned risk register, threat-model review, dependency-audit output with disposition, and dated risk acceptance. |
| **CC4 — Monitoring activities** | Engineering Lead | Run cross-platform CI, regression tests, CI guards, and the adversarial Watchman suite. | Every pull request and release; review failures before merge/release. | GitHub Actions Ubuntu/Windows job logs; `ci:guards` result; Watchman `15/15` output from `benchmarks/watchman/validate-watchman.mjs` (`npm run watchman:verify`; [Watchman v2 adversarial evaluation](../research/WATCHMAN-V2-ADVERSARIAL-EVAL.md)); reviewed failure records. |
| **CC5 — Control activities** | Engineering Lead | Enforce branch protection and required review/checks; separate code changes from release authorization. | Every protected change; quarterly settings review. | GitHub branch-protection/ruleset export, pull-request approval history, required-check records, and access review. Settings are external to this repository and must be captured. |
| **CC6 — Logical access** | Repository Administrator | Limit GitHub and npm roles; require MFA where available; review release credentials and revoke stale access. Customer runtime identity is customer-owned. | Quarterly and on role change. | Dated GitHub/npm access review, MFA/role settings export, credential rotation/revocation record, and access-removal ticket. |
| **CC7 — System operations** | Security Officer and Engineering Lead | Triage security reports, monitor CI/release failures, preserve incident timeline and customer notices. Customer deployment logs remain customer-controlled. | Continuous monitoring/intake; quarterly incident-tabletop review. | Incident register, GitHub Advisory timeline, release/action logs, tabletop record, and corrective-action evidence. An absent incident is recorded as no events, not reconstructed later. |
| **CC8 — Change management** | Engineering Lead; Security Officer for security-sensitive changes | Require reviewed PRs and passing tests; retain signed commit/release provenance and the CC8.1 customer approval record where applicable. | Every change and release. | Signed commit/tag verification, PR approval/check logs, `release.yml` version checks and npm provenance, and signed customer approval records. Signed CC8.1 approvals and the review UI ship in `apps/control-plane` (v0.9.0+); customer deployment and operating records remain customer-owned. |
| **CC9 — Risk mitigation** | Security Officer | Maintain third-party register, review dependencies and security disclosures, and track mitigations to closure. | Dependency review each release; full register quarterly and on provider change. | `package-lock.json`, dated `npm audit` report and findings disposition, vendor/subprocessor register, security advisories, and remediation tickets. Automated scheduled audits are not evidenced by current CI. |

The current GitHub CI matrix explicitly covers `ubuntu-latest` and `windows-latest` and runs build, typecheck, tests, guards, benchmark checks, Watchman (15/15), and `deploy/validate-deploy.mjs`. Separate workflows publish the control-plane image (`docker-control-plane.yml`) and verify the Helm install in a live `kind` cluster (`k8s-smoke.yml`). Branch-protection configuration, named control owners, access-review records, dependency-audit schedules, and a period of operating evidence must be captured outside the source tree.

## 3. Operational runbooks

These are operating procedures to adopt and test. Writing a runbook does not establish that its steps have been performed or that the proposed control plane is available.

### 3.1 Signing-key rotation and revocation

**Scope:** local/offline Ed25519 keys used for catalog signatures and evidence, plus customer KMS/HSM or external signer adapters. Customers own customer signing keys and trust policy.

1. Maintain an inventory of key ID, purpose, algorithm, custodian, storage location, trusted consumers, creation date, and next review. Never commit private keys or place them in build artifacts.
2. Restrict key access to named custodians. Store release/catalog signing keys offline or in customer-controlled KMS/HSM; require a second authorized reviewer for production key changes.
3. Rotate at least annually and immediately on custodian departure, suspected exposure, algorithm/policy change, or compromise. Generate a new key, verify its public key out of band, and assign a new key ID.
4. For planned rotation, publish and sign the new trust metadata; overlap old and new public keys only for a documented transition window. Re-sign new catalogs/artifacts with the new key and verify from a clean environment before retiring the old key.
5. For suspected compromise, declare an incident, stop signing with the key, revoke its key ID in trusted configuration, publish a signed revocation/update through an independent channel, and distribute the new trust root. Preserve affected artifacts and timestamps; mark signatures from the compromise window as requiring re-verification against trusted checkpoints. Do not silently rewrite history.
6. Record the approval, fingerprints, test verification, consumer notification, effective time, and destruction/disablement evidence. Confirm retired credentials no longer sign.

### 3.2 Incident response and vulnerability disclosure

Use the private GitHub Security Advisory flow in `SECURITY.md`; do not request public issue disclosure for an exploitable vulnerability. Assign an incident commander, preserve logs and affected revisions, assess scope and customer exposure, prepare a fix and mitigation, and coordinate publication with the reporter through the advisory.

| Severity | Examples | Internal target |
|---|---|---|
| **P0** | Sandbox escape, policy bypass with material impact, or evidence/signature verification bypass | Acknowledge within **4 hours**; mitigation within **24 hours**. |
| **P1** | High-impact vulnerability without immediate P0 exposure | Mitigate within **72 hours**. |
| **P2** | Medium-impact vulnerability with a bounded workaround | Mitigate within **14 days**. |

These are internal response targets, not a contractual guarantee; an Enterprise agreement may define a separate SLA. Targets begin when a report is received through the monitored security channel. If staffing or technical facts prevent a target, record the reason, mitigation, owner, and next update in the advisory. Follow the published supported-version policy (latest 0.x release) and coordinate disclosure timing with the reporter.

### 3.3 Control-plane backup, restore, and disaster recovery

**Applicability:** the self-hosted control plane ships as of v0.9.0 (single-writer SQLite on a persistent volume, live WORM evidence persistence, Ed25519-signed policy-bundle sync). `k8s-smoke.yml` verifies the Helm install and pod invariants in a live `kind` cluster in CI; no production backup job or restore drill is evidenced by CI, so the procedure below remains customer-operated. The VolumeSnapshot backup/restore procedure is in [`deploy/airgap/README.md`](../../deploy/airgap/README.md) §7.

- **Targets:** RPO ≤ 15 minutes and RTO ≤ 4 hours for the control-plane metadata service. Confirm feasibility and contractual targets with each deployment before sale.
- **Backup:** create transactionally consistent SQLite snapshots using SQLite's online backup API. If using filesystem snapshots, quiesce writes or checkpoint and capture the database plus its WAL consistently; never treat a copy of the live main database file alone as a verified backup. Encrypt in transit and at rest, restrict restore roles, and write backup manifests/checksums to a customer-controlled WORM bucket with retention policy.
- **Verification:** after each backup, validate the manifest, checksum, expected database, retention mode, object/version receipt, and recoverability. Alert the customer owner on missing or invalid receipts.
- **Quarterly restore drill:** restore into an isolated environment; verify checksums, SQLite `integrity_check`, application-level tenant and approval records, audit continuity, and key/trust configuration. Measure RPO/RTO, record discrepancies, and track corrective actions. Do not restore production signing secrets from a database backup.
- **Evidence:** dated backup/receipt records, access log, restore-drill report with measured RPO/RTO, test result, and remediation closure. The customer owns backup storage and disaster recovery execution for a self-hosted deployment.

### 3.4 Subprocessor and third-party dependency register

This initial inventory distinguishes ARX's engineering/release services from providers selected by each customer. It is not a substitute for confirming the final legal entity, data location, contract, retention, and subprocessor terms before production use.

| Provider / category | Role and data boundary | Owner / review |
|---|---|---|
| **GitHub** | Hosts public source and runs ARX engineering/release CI. Processes repository content and CI/release metadata; no customer runtime source, skill, prompt, MCP, or PHI is required by ARX's release pipeline. | ARX Repository Administrator; review contract/settings annually and on service change. |
| **npmjs** | Distributes public `@arx-sec/*` packages and package provenance/metadata. Customer package-install activity is between the customer and npm; ARX receives no customer workload data through package installation. | ARX Release Owner; review account, provenance, and publishing permissions quarterly. |
| **Customer-chosen inference provider** | Optional, selected and configured by the customer. Receives only the inference request data the customer sends through its configured endpoint; the provider's BAA, retention, and processing terms are directly customer/provider matters. No provider is selected or hidden by ARX. | Customer system owner; review before enabling and when model/provider/endpoint terms change. |
| **Customer-selected GitHub/GitLab, GRC/SIEM, and storage services** | Optional customer-authorized API calls or evidence export. They receive data explicitly selected for the integration; customer credentials, retention, and processing configuration remain customer-controlled. | Customer system owner; review the data fields, permissions, and retention before enabling. |

There are no other runtime data processors in the self-hosted design. Revisit this inventory before adding a hosted service, telemetry, support tooling, or any provider that handles customer data.

## 4. Updated enterprise readiness scorecard

Same 12 equally weighted criteria and 0–5 scale as Document 2: 0 absent, 1 primitive/partial, 2 useful but manual/narrow, 3 functional core with material enterprise gaps, 4 strong capability with a bounded gap, 5 demonstrated enterprise-grade capability with operating evidence. Scores measure repository/platform capability, not SOC 2 control coverage.

| Criterion | Previous | Current | Basis and remaining gap |
|---|---:|---:|---|
| Static, MCP, and capability security | 4 | **4** | Existing deterministic static checks, MCP ingestion/TOFU, policy packs, and tests; threat coverage and production false-positive operations remain bounded. |
| Behavioral evaluation | 4 | **4** | Counterfactual evaluation, statistics, and sandbox backends exist; evidence remains trial- and environment-scoped. |
| Runtime policy proxy | 3 | **3** | Default-deny policy, hash-chained audit, and single-use HITL tokens exist; the control plane distributes Ed25519-signed policy bundles to tenants (v0.9.0+). The proxy itself still has no enterprise identity plane or durable distributed operation. |
| Offline cryptographic attestation | 4 | **4** | Offline DSSE and evidence verification exist; key custody, rotation, and customer KMS operations require deployment evidence. |
| Control registry and OSCAL export | 1 | **4** | Signed registry, lookup, exporter, validation, and tests are present; human review cadence, customer-specific catalog operations, and independent source review need sustained evidence. |
| Vanta / Drata / ServiceNow GRC integrations | 0 | **3** | `enterprise-sinks` includes connector implementations and tests; live customer credentials, delivery receipts, retries, and operational support are not demonstrated. |
| Multi-tenant control plane, RBAC, SSO, SCIM | 0 | **3** | Ships in v0.9.0: multi-tenant registry, RBAC/SSO/SCIM, signed CC8.1 approvals, signed policy-bundle sync, live WORM persistence, and a fleet drift monitor, with package tests and a live `kind` install verified by `k8s-smoke.yml`. Remaining gaps: single-writer SQLite, no independent audit, and no production operating period. |
| WORM immutable retention | 0 | **3** | S3 Object Lock, GCS retention, and local sink implementations exist; the control plane persists evidence and signed policy bundles to WORM (v0.9.0+), with local-worm wiring verified in `k8s-smoke.yml`. Customer bucket configuration, legal retention selection, and live cloud restore/retention verification remain operational. |
| Keyless Sigstore and customer KMS/HSM | 1 | **3** | External signer interface, OIDC claim checks, Rekor submission and offline inclusion verification exist; concrete customer key integrations, trust configuration, and live key lifecycle evidence remain. |
| Continuous fleet drift monitoring | 2 | **2** | Manual MCP pin/check-drift exists; the control plane adds a fleet drift scan API, persisted drift events, and an alert UI (v0.9.0+). Snapshot collection scheduling, live fleet polling, and remediation ownership remain customer-side work. |
| Air-gapped VPC / Helm deployment | 1 | **3** | Helm chart (`deploy/helm/arx`), AWS/GCP/Azure Terraform modules, and an air-gap mirroring kit exist; `helm lint`, kubeconform, `deploy/validate-deploy.mjs`, and a live `kind` install run in CI. No module has been applied to a live cloud account and no strictly air-gapped installation has been acceptance-tested. |
| MicroVM isolation / Firecracker | 1 | **1** | Isolated-home and Docker backends exist; no validated Firecracker/gVisor provider or escape-test evidence. |
| **Total** | **21 / 60** | **37 / 60 (62%)** | **+16 points**: +11 from the delivered E1/E2 and H1–H3 code, +5 from the v0.9.0 control-plane and `deploy/` distribution now verified by package tests and live `kind` CI. Production operating evidence in customer environments is still absent and is not credited. |

The increase is for implemented library and test capabilities, not for writing this readiness document. The score does not establish control design or operating effectiveness at ARX. Remaining prerequisites include named owners, approved policies, verified GitHub branch/access settings, dependency-audit disposition, incident and change records, backup/restore drills for any production control plane, and a complete evidence period. An independent CPA firm must still define the examination scope and period, test controls, and issue any conclusion; customer control operation and compliance decisions remain customer-owned.
