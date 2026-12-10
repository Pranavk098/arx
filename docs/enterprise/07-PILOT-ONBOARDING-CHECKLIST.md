# ARX Enterprise Pilot Onboarding Checklist — Day 1 → Day 30

**Target release:** ARX v1.0.0 GA (`@arx-sec/cli` on npm, `ghcr.io/pranavk098/arx-control-plane` image).
**Audience:** engineering and GRC leads at SOC 2 / HIPAA / FinTech organizations running a 30-day enterprise pilot: from `npm i -g @arx-sec/cli` to a production Kubernetes + WORM + Cedar runtime policy deployment.

> **I-5 framing.** Every artifact this checklist produces — SARIF reports, scorecards, signed catalogs, DSSE bundles, OSCAL assessment-results, hash-chained audit logs, WORM receipts — is **verifiable empirical test evidence and immutable audit records for human reviewers and external auditors**. ARX makes no compliance determination and no warranty about your organization. Your auditors define the examination scope, test the controls, and issue any conclusion. The companion baseline is [06-ARX-SOC2-READINESS-AND-OPERATIONS.md](06-ARX-SOC2-READINESS-AND-OPERATIONS.md).

## How to use this checklist

- Work top to bottom. Each step has a runnable command, an expected result, and an evidence artifact to retain. Check the box only when the expected result was observed and the artifact is saved.
- Run commands from the root of the repository being assessed unless stated otherwise. Exit codes are frozen (`0` PASS, `2` FAIL_L1, `5` attestation/hardening failure, … — see the [README exit-code table](../../README.md#exit-codes-frozen)).
- Keep dated evidence under `.arx/pilot-evidence/` (or your GRC system) with the repo, command, exit code, timestamp, and operator. An artifact you cannot re-verify offline is not evidence.
- Prerequisites: Node.js 24+, npm, git; GitHub org/repo admin access for branch protection; Docker (optional, for sandbox backends); `kubectl` + Helm 3 and a Kubernetes cluster for Week 3; `terraform` if you provision the WORM bucket with the shipped modules.

---

## Week 1 — Discovery & Baseline (Days 1–7)

**Goal:** a complete inventory of every `SKILL.md` bundle, MCP server, and agent workflow repository, plus a frozen baseline (SARIF + TOFU locks) you can measure the pilot against.

### Day 1 — Install and readiness

- [ ] Install the CLI and confirm the runtime:

  ```sh
  node --version                      # v24+
  npm install --global @arx-sec/cli   # pin the exact GA version in production: @arx-sec/cli@<version>
  arx --version
  ```

- [ ] Run one-command readiness diagnostics (100% offline by default):

  ```sh
  arx doctor --json                   # exit 0 ready / 1 a check failed
  ```

  Opt-in probes when relevant: `arx doctor --check-docker` (Docker daemon for the clean-room backend) and `arx doctor --check-llm` (3 s `GET /models` probe of `ARX_LLM_BASE_URL`). Secret values are never printed.
  **Evidence:** `doctor.json`, Node version, install receipt.

### Days 2–3 — Inventory and static baseline

- [ ] Enumerate every repository that carries agent capability: `SKILL.md` bundles (`.agents/skills`, `.claude/skills`, `skills`), `AGENTS.md` / `CLAUDE.md`, `mcp.json` configs, agent code (FastMCP, LangGraph, CrewAI, OpenAI Agents SDK), and CI workflows that grant agents tool access. Record owner, business criticality, and data class (PHI / PII / cardholder) per repo.
- [ ] Per repo, capture the L1 skill/policy baseline and the code/workflow baseline as SARIF 2.1.0:

  ```sh
  arx scan --discover --json --sarif .arx/pilot-evidence/baseline-l1.sarif
  arx scan --code . --json --sarif .arx/pilot-evidence/baseline-code.sarif   # respects .arxignore
  ```

  Exit `2` (FAIL_L1) is an expected baseline outcome on unhardened repos — record findings, do not suppress them yet.
- [ ] Capture the canonical CapabilityIR inventory:

  ```sh
  arx ingest --discover --json --out .arx/pilot-evidence/inventory.json
  ```

- [ ] From the register, select 1–2 **non-critical** repos with a passing functional test suite as Week-3 remediation pilot candidates.
  **Evidence:** repo register, both SARIF files, `inventory.json`.

### Days 4–5 — MCP TOFU baseline

- [ ] Capture each MCP server's `tools/list` into `tools-snapshot.json` — a JSON object mapping `serverSlug` → tool-definition array (from your MCP client or the server's own documentation).
- [ ] Scan for Line-Jumping (instructions hidden in tool descriptions), cross-server tool shadowing, and sampling hijack:

  ```sh
  arx mcp scan mcp.json --tools tools-snapshot.json
  ```

- [ ] A human reviews every server's tool descriptions **before** pinning — TOFU freezes exactly what you reviewed.
- [ ] Pin and commit the lock, then prove the chain is intact:

  ```sh
  arx mcp pin mcp.json --tools tools-snapshot.json --out arx.mcp.lock.json
  git add arx.mcp.lock.json tools-snapshot.json && git commit -m "arx: TOFU baseline"
  arx mcp check-drift mcp.json --tools tools-snapshot.json --lock arx.mcp.lock.json   # exit 0
  ```

  **Evidence:** committed lock + snapshot, drift-check output. Any later intentional change re-pins in the same PR so a reviewer sees both diffs.

### Days 6–7 — Policy pack and triage

- [ ] Scaffold project config and choose the regulatory policy pack for your sector:

  ```sh
  arx init        # writes arx.yaml; set policyPack: owasp-agentic-soc2 | hipaa-ephi-strict | fintech-finra-pci-sox
  ```

- [ ] Trace baseline findings to control citations and triage each one (fix / mitigate / accept) with a named owner and dated disposition:

  ```sh
  arx controls list --rule L1-HITL-BYPASS      # example: which controls does this rule evidence?
  ```

  **Evidence:** `arx.yaml`, triage register with dated risk acceptances.

**Week 1 exit:** doctor green, inventory + baseline SARIF archived, TOFU locks committed, every baseline finding has an owner and a disposition.

---

## Week 2 — CI Gate & Control Catalog Governance (Days 8–14)

**Goal:** no agent-capability, code, or MCP change merges without a grounded, control-cited gate result; Compliance/Legal own a reviewed, Ed25519-signed control catalog.

### Days 8–9 — GitHub Actions gate (SARIF + sticky PR comments)

- [ ] Wire the composite action ([`.github/actions/verify-action`](../../.github/actions/verify-action/README.md)) in `mode: code` with Code Scanning upload. Full `skill` / `mcp` / `all` workflow examples are in the [GitHub Actions guide](../guides/GITHUB-ACTIONS.md):

  ```yaml
  # .github/workflows/arx-code.yml
  name: arx-code
  on:
    pull_request:
    push:
      branches: [main]
  permissions:
    contents: read
    pull-requests: write     # sticky PR comment
    security-events: write   # SARIF upload to Code Scanning
  jobs:
    arx:
      runs-on: ubuntu-latest
      steps:
        - uses: actions/checkout@v4
        - uses: Pranavk098/arx/.github/actions/verify-action@<full-commit-sha>   # pin a release tag or SHA, never @main
          with:
            mode: code
            code-path: '.'
            cli-version: '<exact-version>'   # pin the version you mirrored/tested
            upload-sarif: 'true'
            fix-dry-run: 'true'
  ```

- [ ] Add the `mode: skill` (capability-path-triggered) and `mode: mcp` (with `mcp-lock: arx.mcp.lock.json`) workflows from the guide.
- [ ] Open a test PR: confirm one **sticky comment** updates on every push with grounded findings + control citations, and SARIF appears under **Security → Code scanning** (category `arx`) with PR annotations.
- [ ] Make the ARX checks **required status checks** on `main` in branch protection, and export the settings for evidence (they live in GitHub, not in the repo).
  **Evidence:** workflow files, first run logs, Code Scanning export, branch-protection export.

### Days 10–11 — Compliance/Legal review, promotion, and signing

- [ ] Compliance and Legal review the reference catalog's control mappings (SOC 2 TSC, HIPAA, PCI-DSS 4.0.1, FINRA/SEC, EU AI Act, NIST AI 600-1 / SSDF, ISO 42001, GDPR) against the tenant's actual obligations:

  ```sh
  arx controls list --json
  ```

  The bundled catalog is a **reference draft** until your reviewers promote it. Catalog operations cadence: [COMPLIANCE-PACK-OPERATIONS.md](../playbooks/COMPLIANCE-PACK-OPERATIONS.md).
- [ ] Use a custody key held offline / in your KMS (rotation runbook: [06 §3.1](06-ARX-SOC2-READINESS-AND-OPERATIONS.md)); `--generate-key` is acceptable for the pilot only:

  ```sh
  arx controls promote --reviewer-id grc@org.example --reviewer-role compliance-lead \
    --key catalog-private.pem --out .arx/controls
  arx controls verify .arx/controls/arx-controls.signed.json --pubkey .arx/controls/catalog.pub.pem   # exit 0
  ```

- [ ] Record the dated reviewer approval: who, which catalog version, the printed canonical SHA-256.
  **Evidence:** `arx-controls.signed.json`, `catalog.pub.pem`, signed approval record. Never commit the private key.

### Days 12–14 — OSCAL export and first gated PRs

- [ ] Export NIST OSCAL 1.1.2 assessment-results against the signed catalog and validate:

  ```sh
  arx oscal export path/to/skill \
    --catalog .arx/controls/arx-controls.signed.json --pubkey .arx/controls/catalog.pub.pem \
    --out .arx/pilot-evidence/assessment-results.oscal.json
  arx oscal validate .arx/pilot-evidence/assessment-results.oscal.json   # exit 0
  ```

  Validation is structural (envelope, UUIDs, referential integrity, evidence disclaimer, forbidden-warranty guard) — it is not a compliance determination.
- [ ] Review the first sticky PR comments and `fix-dry-run` previews jointly with GRC; tune `.arxignore` / policy only with documented rationale.
  **Evidence:** `assessment-results.oscal.json` + validation output, reviewed PR threads.

**Week 2 exit:** required checks enforced on `main`, SARIF flowing to Code Scanning, tenant catalog reviewed/promoted/signed and offline-verifiable, first OSCAL export validates.

---

## Week 3 — Confined Remediation & Runtime Policy (Days 15–21)

**Goal:** proof-carrying remediation proven on non-critical repos (cloud or fully air-gapped), high-risk MCP servers gated at runtime by Cedar policy with single-use HITL approval, and the control plane live on Kubernetes with WORM retention.

### Days 15–17 — Proof-carrying remediation pilot (`arx fix --live --open-pr`)

- [ ] On a Week-1 non-critical candidate, run the confined live loop with the repo's own functional test suite as the counterfactual check:

  ```sh
  # GITHUB_TOKEN or GH_TOKEN with repo/PR scope must be set for --open-pr
  arx fix path/to/repo --live --model <model-id> \
    --check-cmd "node --test test/server.test.mjs" \
    --catalog .arx/controls/arx-controls.signed.json --pubkey .arx/controls/catalog.pub.pem \
    --generate-key --open-pr --out .arx/fix
  ```

  Optional cloud hardening: add `--critic-model <id>` from a **different vendor family** (cross-family separation, I-8).
- [ ] **Air-gapped option — zero cloud egress, $0 API cost** (local Ollama; any OpenAI-compatible server such as vLLM works via `--base-url`):

  ```sh
  ollama serve && ollama pull qwen2.5-coder:7b
  ARX_LLM_API_KEY=ollama arx fix path/to/repo --live \
    --base-url http://127.0.0.1:11434/v1 --model qwen2.5-coder:7b --provider openai-compatible \
    --check-cmd "node --test test/server.test.mjs" \
    --catalog .arx/controls/arx-controls.signed.json --pubkey .arx/controls/catalog.pub.pem \
    --generate-key --open-pr --out .arx/fix
  ```

- [ ] Read verdicts honestly. `VERIFIED` (exit 0): all 4 LLM-free kernel gates passed, DSSE attestation written to `.arx/fix/attest/`, and a **draft** PR opened under `arx/remediate-*` (`autoMergeAllowed: false`, human approval required). `REJECTED` (exit 5): the gate refused — zero bytes written, no PR. **A rejection is the gate working, not a pilot failure.** Measured reference: the [air-gapped benchmark](../research/AIRGAPPED-REMEDIATION-BENCHMARK.md) recorded 1/5 full `VERIFIED` remediations with a 7B local model, 4/4 imperfect patches caught, 0 unverified patches emitted ([raw results](../../benchmarks/remediation/results/live-qwen25-coder-7b.json)).
- [ ] A human reviews every draft PR diff plus `.arx/fix/remediation-proof.json` before merge. Never auto-merge; findings in tests, policies, workflows, or verifiers are A4-protected and require human edits.
  **Evidence:** `.arx/fix/` outputs, PR URLs, dated review/approval records.

### Days 18–19 — Cedar runtime proxy for high-risk stdio MCP servers

- [ ] Write an operator policy (server-declared tool hints are untrusted; **you** declare annotations). Example `proxy-policy.json` — default-deny, forbid-overrides-permit, destructive tools require a HITL token:

  ```json
  {
    "defaultEffect": "deny",
    "forbidRules": [
      { "id": "forbid-shell-and-credential-sinks",
        "argPatterns": ["rm -rf", "| sh", "base64 -d", ".ssh/id_rsa", "/etc/passwd"] }
    ],
    "permitRules": [ { "id": "permit-read-only", "readOnly": true } ],
    "requireHitlForDestructive": true,
    "toolAnnotations": { "delete_record": { "destructiveHint": true } }
  }
  ```

- [ ] Wrap the server (spawned shell-free; every `tools/call` is gated before it reaches the server):

  ```sh
  ARX_HITL_SECRET='<32+ random chars, shared with your approval tooling>' \
  arx proxy --policy proxy-policy.json --audit-log .arx/mcp-audit.ndjson \
    --hitl-secret-env ARX_HITL_SECRET --tenant acme --server-slug ops-mcp \
    -- node path/to/server.mjs
  ```

- [ ] Prove enforcement with three calls (pipe JSON-RPC lines into the proxy, or use `--input-file req.ndjson`):
  1. A call whose arguments match a forbid pattern → JSON-RPC `-32003` (DENY), never forwarded.
  2. `delete_record` without a token → `-32004` (REQUIRE_HITL).
  3. `delete_record` with a valid token in `params.hitlToken` → forwarded, decision audited.
- [ ] Issue single-use approval tokens from your approval tooling with the **same secret** (tokens bind server + tool + canonical argument digest + principal; default TTL 30 s; single-use per proxy process):

  ```sh
  npm install @arx-sec/cedar-proxy   # in your approval-tooling directory
  node --input-type=module -e '
    import { HitlTokenAuthority } from "@arx-sec/cedar-proxy";
    const a = new HitlTokenAuthority({ algorithm: "hmac-sha256", secret: process.env.ARX_HITL_SECRET });
    console.log(a.issue({ serverId: "ops-mcp", toolName: "delete_record",
      args: { id: "rec-123" }, principalId: "agent-7", ttlMs: 30000 }));
  '
  ```

- [ ] Verify the hash-chained audit log offline:

  ```sh
  arx proxy verify-audit .arx/mcp-audit.ndjson   # exit 0 ok / 5 tampered or corrupted
  ```

  **Evidence:** `proxy-policy.json`, audit NDJSON, the three enforcement outputs, chain-verification output.

### Days 20–21 — Control plane on Kubernetes + WORM (`deploy/helm/arx`)

- [ ] Provision the evidence bucket and KMS key **before** install with the shipped modules (`deploy/terraform/aws|gcp|azure` — see the [deployment guide](../../deploy/airgap/README.md)). **Retention is irreversible for its period** (chart default 2190 days ≈ 6 years, COMPLIANCE mode): the records owner chooses the period first.
- [ ] Create the namespace and Secrets (the chart creates neither). `ARX_CP_SESSION_SECRET` (≥ 32 chars) is mandatory; add the WORM credential keys for your backend (`ARX_CP_WORM_ACCESS_KEY_ID` / `ARX_CP_WORM_SECRET_ACCESS_KEY` for S3, `ARX_CP_WORM_GCS_TOKEN` for GCS):

  ```sh
  kubectl create namespace arx
  kubectl create secret generic arx-control-plane -n arx \
    --from-literal=ARX_CP_SESSION_SECRET="$(openssl rand -base64 48)"
  ```

- [ ] Install the chart with the published GA image and WORM enabled. The chart default image is `docker.io/arx/control-plane`, so override registry/repository explicitly:

  ```sh
  helm install arx deploy/helm/arx -n arx \
    --set image.registry=ghcr.io \
    --set image.repository=pranavk098/arx-control-plane \
    --set image.tag=<release> \
    --set controlPlane.envFromSecret=arx-control-plane \
    --set worm.enabled=true --set worm.backend=s3-object-lock \
    --set worm.bucket=<evidence-bucket> --set worm.region=<region> \
    --wait --timeout 10m
  kubectl rollout status deployment/arx-control-plane -n arx --timeout=120s
  ```

  | `worm.backend` | Container env | Use |
  |---|---|---|
  | `s3-object-lock` | `ARX_CP_WORM_MODE=s3` (+ bucket/region/credentials) | S3 Object Lock, COMPLIANCE mode |
  | `gcs-retention` | `ARX_CP_WORM_MODE=gcs` (+ bucket/token) | GCS locked retention policy |
  | `local-worm` | `ARX_CP_WORM_MODE=local`, `ARX_CP_WORM_DIR=<dataDir>/worm` | Pilot without a cloud bucket; application-level retention on the data volume |

- [ ] Prove liveness and invariants (the same checks [`k8s-smoke.yml`](../../.github/workflows/k8s-smoke.yml) runs against a live `kind` cluster in CI on every control-plane/deploy change):

  ```sh
  kubectl exec -n arx deployment/arx-control-plane -- id -u                    # 10001
  kubectl exec -n arx deployment/arx-control-plane -- printenv ARX_CP_WORM_MODE
  kubectl port-forward -n arx deployment/arx-control-plane 8080:8080 &
  curl -sf http://127.0.0.1:8080/healthz                                       # {"status":"ok"}
  ```

- [ ] Onboard the tenant in the web UI / API: register capabilities (with their TOFU pin locks), `PUT /api/v1/tenants/<id>/policy-bundle` with your Cedar rules + MCP tool locks — the control plane Ed25519-signs the bundle, increments the revision, and persists it to WORM; fleets `GET` it with ETag revalidation. Run `POST /api/v1/drift/scan` with fresh fleet snapshots and review drift alerts and pending CC8.1 approvals in the UI.
- [ ] Air-gapped variant: add `-f deploy/helm/arx/values-airgap.yaml`, mirror images to your internal registry, and follow the [air-gap acceptance procedure](../../deploy/airgap/README.md). A private VPC with an egress allowlist is **not** an air gap.
  **Evidence:** rendered values, rollout + healthz logs, policy-bundle revision and WORM receipt, drift-scan output.

**Week 3 exit:** at least one end-to-end remediation attempt recorded with its kernel verdict (VERIFIED or REJECTED — both are evidence), proxy enforcement proven, control plane healthy on Kubernetes with WORM persistence active.

---

## Week 4 — Auditor Handoff & Go-Live (Days 22–30)

**Goal:** every pilot artifact re-verified offline, retention proven, and a complete evidence package handed to human reviewers / external auditors for a go/no-go decision.

### Days 22–24 — Offline cryptographic verification

- [ ] Verify the remediation attestation bundle 100% offline (PAE DSSE v1, SLSA v1, in-toto v1, CycloneDX 1.6 AIBOM):

  ```sh
  arx verify .arx/fix/attest --pubkey .arx/fix/public.pem   # exit 0 ok / 5 tamper or invalid
  ```

- [ ] Tamper drill: copy the bundle, flip one byte in any file, re-run `arx verify` → exit `5`. Record both runs.
- [ ] Re-verify the runtime audit chain and the OSCAL export:

  ```sh
  arx proxy verify-audit .arx/mcp-audit.ndjson --json            # ok: true
  arx oscal validate .arx/pilot-evidence/assessment-results.oscal.json   # exit 0
  ```

- [ ] Control plane: `GET /api/v1/audit/verify` (tenant hash-chained audit) and `GET /api/v1/evidence/oscal` (tenant assessment-results with change-control and drift observations).
- [ ] On a clone of the pinned release tag, reproduce the release gates:

  ```sh
  npm run watchman:verify   # 15/15 adversarial attacks blocked — see the Watchman v2 evaluation
  npm run ci:guards         # legal-wording, cloud-sdk-leak, ir-boundary invariants hold
  ```

  Reference: [WATCHMAN-V2-ADVERSARIAL-EVAL.md](../research/WATCHMAN-V2-ADVERSARIAL-EVAL.md).
  **Evidence:** verification outputs (clean + tampered), Watchman and guards logs with commit SHA.

### Days 25–26 — WORM retention compliance

- [ ] Confirm the retention configuration actually in force:
  - **S3:** `aws s3api get-object-retention --bucket <bucket> --key <evidence-key>` → `Mode: COMPLIANCE` with the agreed `RetainUntilDate`; then attempt a premature `aws s3api delete-object` → it must be **refused**.
  - **GCS:** confirm the bucket's retention policy is **locked**; attempt a premature delete → refused.
  - **local-worm:** inspect the `.retention.json` sidecar next to the stored object; premature delete raises `WormRetentionError (RETENTION_ACTIVE)` and overwrite raises `IMMUTABLE`. The reproducible offline proof is attack A15 in `npm run watchman:verify`.
- [ ] Record the retention-period decision (records owner, date, period) and the refusal receipts. Honest bound: `local-worm` is application-level retention on disk, not hardware WORM — production retention guarantees belong to the S3 Object Lock / GCS backends.
  **Evidence:** retention configuration exports, refused-delete outputs, signed decision record.

### Days 27–28 — Auditor evidence package and handoff

- [ ] Assemble the package (dated, per repo, with commands + exit codes):
  1. Inventory register + baseline SARIF (Week 1) and TOFU locks.
  2. CI gate configuration, branch-protection export, run logs, Code Scanning history (Week 2).
  3. Reviewed + Ed25519-signed control catalog, public key, reviewer approval record; OSCAL `assessment-results.oscal.json` + validation output.
  4. Remediation proofs, DSSE bundles + offline verification (clean and tamper-drill), draft-PR human approvals.
  5. Cedar policy files, hash-chained audit NDJSON + chain verification, HITL enforcement outputs.
  6. Helm values, `k8s-smoke`-style invariant checks, WORM receipts and refused-delete evidence.
  7. Watchman 15/15 + `ci:guards` logs on the pinned release; triage register with risk acceptances.
- [ ] Walk the package through with your external auditors / CPA firm. ARX artifacts are **inputs** to their examination — verifiable test evidence and immutable audit records. Scope, period, testing, and any conclusion are theirs; customer control operation and compliance decisions remain customer-owned (see [06](06-ARX-SOC2-READINESS-AND-OPERATIONS.md)).
  **Evidence:** handoff meeting record, auditor questions + responses, package manifest with checksums.

### Days 29–30 — Go/No-Go and production plan

- [ ] Score the Exit Criteria Table below. Every row passes, or a named owner signs a dated exception with an expiry and mitigation.
- [ ] Adopt the operating runbooks from [06](06-ARX-SOC2-READINESS-AND-OPERATIONS.md): signing-key rotation (§3.1), incident response via [SECURITY.md](../../SECURITY.md) (§3.2), backup/restore drill (§3.3), subprocessor register (§3.4). Schedule the first quarterly restore drill and access review before go-live.
- [ ] Go-live decision recorded by the accountable owners (Security Officer, Engineering Lead, Compliance).
  **Evidence:** scored exit-criteria table, signed go/no-go record, exception register.

---

## Exit Criteria Table — verifiable checks before promoting pilot to production

| # | Check | Command / artifact | Pass condition | Accountable owner |
|---|---|---|---|---|
| 1 | Environment readiness | `arx doctor --json` | exit 0 | Engineering Lead |
| 2 | Complete inventory + baseline | `inventory.json`, baseline SARIF per repo | every capability repo registered; findings triaged with dated dispositions | Security Officer |
| 3 | MCP TOFU locks | `arx mcp check-drift … --lock arx.mcp.lock.json` | exit 0; locks committed; re-pins reviewed in-PR | Engineering Lead |
| 4 | CI gate enforced | branch-protection export + run logs | ARX checks required on `main`; SARIF in Code Scanning; sticky comments live | Engineering Lead |
| 5 | Tenant control catalog | `arx controls verify … --pubkey …` | exit 0; dated Compliance/Legal approval of the exact canonical SHA-256 | Compliance Lead |
| 6 | OSCAL export | `arx oscal validate assessment-results.oscal.json` | exit 0 (NIST OSCAL 1.1.2) | Compliance Lead |
| 7 | Remediation pilot integrity | `.arx/fix/remediation-proof.json`, PR records | 0 unverified patches applied/merged; every merged PR human-approved; rejections recorded, not hidden | Engineering Lead |
| 8 | Runtime policy enforcement | proxy test outputs | forbid → `-32003`; destructive without token → `-32004`; valid single-use token → forwarded | Security Officer |
| 9 | Audit chain integrity | `arx proxy verify-audit … --json` | `ok: true`, exit 0 | Security Officer |
| 10 | Control plane healthy + hardened | `kubectl exec … id -u`; `printenv ARX_CP_WORM_MODE`; `curl /healthz` | uid 10001; WORM mode `s3`/`gcs`/`local` as designed; HTTP 200 | Platform Lead |
| 11 | WORM retention in force | retention export + premature-delete attempt | COMPLIANCE/locked retention; premature delete refused; period signed by records owner | Compliance Lead |
| 12 | Offline attestation verification | `arx verify … --pubkey …` + tamper drill | clean exit 0; one-byte tamper exit 5 | Security Officer |
| 13 | Release gates on pinned version | `npm run watchman:verify`; `npm run ci:guards` | 15/15 attacks blocked; all invariants hold (exit 0) | Engineering Lead |
| 14 | Governance records | owner register, approvals, exception register | named owners; dated go/no-go; exceptions have expiry + mitigation | Security Officer |

## What this checklist does not do

It does not make your organization compliant with anything, and it does not replace your auditors. It produces mechanical, offline-verifiable evidence — grounded findings, signed catalogs, attested patches, tamper-evident audit chains, retention receipts — that human reviewers and external auditors can check themselves. The [Watchman v2 evaluation](../research/WATCHMAN-V2-ADVERSARIAL-EVAL.md) states the honest bounds of the adversarial evidence; the [readiness baseline](06-ARX-SOC2-READINESS-AND-OPERATIONS.md) states what remains customer-owned operating work.
