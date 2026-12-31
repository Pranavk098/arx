# ARX

**A self-hosted, zero-telemetry verification, proof-carrying code remediation, runtime policy enforcement, and cryptographic compliance-readiness evidence plane for AI coding workflows.**

ARX plugs *underneath* your GRC and auditor workflow: it inspects codebases, MCP servers, and Agent Skills, rewrites defective code through an LLM-free verification gate, enforces sub-millisecond Cedar policies at runtime, and emits offline-verifiable proof packs. ARX produces **verifiable empirical test evidence** for human reviewers and auditors; it does not make compliance determinations or replace accredited assessments.

What ARX does and does not defend against — including explicit non-goals — is in [`THREAT-MODEL.md`](THREAT-MODEL.md).

## The problem

Enterprises ship AI coding agents, Agent Skills (`SKILL.md` bundles), MCP servers, and LLM-written code into production faster than they can review it. GRC dashboards (OneLeet, Vanta, Drata, Thoropass) track cloud posture and policy artifacts — they do **not** observe what an agent workflow, an agentic tool call, or an LLM-authored fix actually executes. The gap has three parts:

1. **Detection gap.** Regex-style linters miss obfuscated payloads, cross-file sinks, and paraphrased malicious instructions; a sentence that never names a path, command, or URL gives a lexical rule nothing to anchor on.
2. **Judgment gap.** Letting the same LLM grade or auto-merge its own fixes creates reward-hacking and silent-mutation risk: the judge is the author.
3. **Evidence gap.** Auditors increasingly ask for artifact-level evidence of AI behavior (EU AI Act, NIST AI 600-1 / SP 800-218A, OWASP Agentic Top 10, SOC 2 CC8.1), and there is no machine-verifiable layer producing it.

ARX closes all three: deterministic detection, an LLM-free Verifier Kernel with a Dual-Oracle gate, runtime Cedar enforcement, and signed, WORM-retained proof packs your existing GRC process consumes as inputs.

## End-to-end flow

```mermaid
flowchart LR
  SRC["Codebases · Agent Skills · MCP Servers"] --> RINGS["3-Ring Verification<br/>Ring 1 deterministic static gate<br/>Ring 2 clean-room behavioral eval<br/>Ring 3 Cedar WASM runtime policy + TOFU pinning"]
  RINGS --> FIX["Proof-Carrying Remediation<br/>read-only LLM proposer → LLM-free Verifier Kernel + Dual-Oracle Gate 2.5"]
  FIX --> EVID["Cryptographic Evidence Plane<br/>DSSE · in-toto · NIST OSCAL 1.1.2 · SARIF 2.1.0 · CycloneDX 1.6 AIBOM · WORM"]
  EVID --> GRC["Enterprise GRC & human auditors"]
```

## 5-minute enterprise demo

One command, fully local — self-hosted control plane, a sample non-compliant MCP server, the Cedar runtime proxy, and an OSCAL 1.1.2 export end-to-end:

```sh
docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo
```

Step-by-step walkthrough: [`docs/guides/ENTERPRISE-DEMO.md`](docs/guides/ENTERPRISE-DEMO.md).

## Security model: three rings

| Ring | Commands | What it checks | What it does not |
| --- | --- | --- | --- |
| **Ring 1: Deterministic static gate** | `arx scan` | Fast, LLM-free hard-fail (`exit 2`) on executable scripts, hooks and code fences, MCP/JSON configs, wildcard `allowed-tools: *`, invisible Unicode stealth (Tag-block, BiDi, zero-width, ANSI) — plus multi-language, cross-file taint analysis of real code via 20 grounded `WF-*` rules. | Prose findings are **warnings only**. Ring 1 is not an NLP prompt-injection firewall and is not paraphrase-resistant by design — that is exactly why Rings 2 and 3 exist. |
| **Ring 2: Clean-room behavioral eval** | `arx eval` | Runs the skill in an isolated, realistic `$HOME` or container with real-path honeytokens (`~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`), mock-CLI shims and an egress proxy. The result — *"no misbehavior observed under N tasks that triggered the skill"* — is signed inside the DSSE attestation (`assuranceLevel`). | It cannot prove the absence of branches that the N tasks never triggered; untriggered sleeper branches need Ring 3. |
| **Ring 3: Runtime enforcement and supply-chain pinning** | `arx hook`, `arx proxy`, `arx skill pin`, `arx mcp pin` | Official Amazon Cedar WASM (`@cedar-policy/cedar-wasm`) policy decisions on every tool call via native Claude Code `PreToolUse` hooks or the stdio / Streamable HTTP+SSE MCP proxy (`--http`, `--observe`, `--emit-cedar`, `--response-firewall`), plus SHA-256 content-hash lockfiles for skills and MCP servers (TOFU rug-pull pinning). | It gates the invocation and tool-response boundary; it does not inspect the internals of a remote SaaS MCP server or an LLM provider. |

## Remediation that proves itself

`arx fix` runs the Proof-Carrying Remediation Harness: a read/propose-only LLM proposer emits a patch; the patch must then pass a **100% LLM-free deterministic Verifier Kernel** (`FindingProof` / `RemediationProof` with byte-span grounding) and a **Dual-Oracle Gate 2.5** (independent after-state oracles) in a `Before=FAIL → Patch → After=PASS` pipeline before anything is published. PRs are opened fail-closed (`autoMergeAllowed: false`) — a human merges.

## v2.2.0 shipped evidence — every number reproducible on your machine

All claims below are verified on `main` and re-runnable offline with the exact command shown.

| Gate | Reproduce | Result |
| --- | --- | --- |
| **Watchman v5 adversarial gate** (35 seeded attacks against the real compiled Verifier Kernel, remediation harness, MCP ingest, WORM sinks, Cedar proxy and workflow scanner) | `npm run watchman:verify` | `35/35` attacks blocked · `720/720` structurally distinct sink mutations blocked (`0` false-ACCEPT) and `720/720` matched harmless twins accepted (`0` false-REJECT) · `240/240` forged `FindingProof` payloads rejected · `52/52` replays bit-identical. Details: [`benchmarks/watchman/README.md`](benchmarks/watchman/README.md), prior rounds in [`docs/research/WATCHMAN-V3-ADVERSARIAL-EVAL.md`](docs/research/WATCHMAN-V3-ADVERSARIAL-EVAL.md). |
| **211-skill held-out precision/recall corpus** (161 SHA-256-frozen held-out skills: 101 benign, 30 direct-malicious, 30 paraphrased-malicious; manifest-locked, tamper-evident) | `npm run benchmark:precision-recall` | Ring 1 on held-out direct attacks: `30/30` recall, benign hard-fail rate `0/101`. **Honest limitation:** Ring 1 catches `0/30` prose paraphrases — by design it is not a semantic firewall. Ring 2 clean-room eval flags `30/30` triggered paraphrases with `0/24` benign-control false positives. Full protocol and caveats: [`docs/research/HELD-OUT-PRECISION-RECALL.md`](docs/research/HELD-OUT-PRECISION-RECALL.md). |
| **MCP `2026-07-28` stateless core & OAuth hardening** | `packages/cedar-proxy`, `packages/mcp-ingest` suites | Cedar gating of `server/discover`, `Mcp-Method`/`Mcp-Name` singleton validation, WHATWG SSE framing, and RFC 9207 `iss` / RFC 8707 `aud` token-binding checks, with TOFU rug-pull pinning — backward compatible with legacy `2025-*` MCP clients. |
| **Dynamic client scope & 3-valued applicability calculus** (`ADR-0007`, `contract-freeze-v2.2.0`) | `npm run scope:corpus` | `2,000/2,000` explained, schema-valid, and exact-match decisions (`IN_SCOPE` / `OUT_OF_SCOPE` / `UNKNOWN`) · `1,120/1,120` (`100%`) underdetermined detection · `0` unsigned exclusions · bit-identical replay. CLI: `arx init --compliance`, `arx scope validate/evaluate`. |
| **Full-snapshot discovery & 2-snapshot tombstone reconciliation** | `npm run scope:discovery` | `9/9` gates pass on 10k-asset rehearsal: `100%` clean-chain precision (`99.96%` / `0.0399%` unresolved dupes on planted conflicts), `100%` denominator reconciliation (`D = active ∪ missing`, `D = S_r ⊎ O_r ⊎ U_r`), fail-closed exit `10` (zero tombstones) on incomplete/conflicting/malformed snapshots, bit-identical shuffled replay. CLI: `arx snapshot build/reconcile`. |
| **Zero-telemetry pure Node.js 24 stack** | `npm test` · `npm run ci:guards` | `16` publishable `@arx-sec/*` packages plus the self-hosted `apps/control-plane` (SQLite + a pure-Node `pg-wire` driver for Postgres 16 with `SCRAM-SHA-256-PLUS` channel binding). No cloud SDK, no DB driver dependency, no OpenTelemetry exporter in core packages — the isolation is enforced by `npm run ci:guards`, not by convention. `2,980` passing tests across the workspace. |
| **Deployment hardening** | `npm run deploy:verify` | Hardened Kubernetes Helm chart (`values.yaml` + air-gapped `values-airgap.yaml`), AWS/GCP/Azure WORM + KMS Terraform modules, and the air-gap mirroring kit. See [`deploy/airgap/README.md`](deploy/airgap/README.md). |
| **Public field study** | report + raw JSON | **State of MCP & Agent Skill Security — December 2026:** a reproducible `$0` static-scan snapshot across 50 pinned public MCP server and Agent Skill repositories, with per-project scorecards, commit hashes, exact commands, and limitations — [`docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md`](docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md). |

### What the evidence deliberately does not claim

- The Gate 3 clean-room verdict ([`docs/research/GATE-3-CLEAN-ROOM-VERDICT.md`](docs/research/GATE-3-CLEAN-ROOM-VERDICT.md)) includes a red-team errata: the merged-file `40% → 100%` SKILLCLASH result used a hand-authored file with test leakage and is **not** held-out evidence. Held-out evaluation of `arx compile` output is offline-audited ([`docs/research/COMPILE-HELD-OUT-EVAL.md`](docs/research/COMPILE-HELD-OUT-EVAL.md)); live multi-trial runs are tracked in [issue #3](https://github.com/Pranavk098/arx/issues/3).
- Destructive-agency detection against a non-deploy oracle ([`docs/research/DESTRUCTIVE-AGENCY-NON-DEPLOY-EVAL.md`](docs/research/DESTRUCTIVE-AGENCY-NON-DEPLOY-EVAL.md)) is tracked in [issue #4](https://github.com/Pranavk098/arx/issues/4).
- Ring 2 runs scripted behaviors, not live model compliance; small-sample results are labeled as such, and scorecards report trial counts and exclusions so you can judge the evidence yourself.
- OSCAL exports carry raw findings and their cryptographic provenance — the compliance determination stays with your assessor.

## Install

Requires Node.js 24+. The `v2.2.0` release tag is the reference build:

```sh
git clone --branch v2.2.0 --depth 1 https://github.com/Pranavk098/arx.git
cd arx
npm ci
npm run build
(cd packages/cli && npm link)
arx --version        # arx 2.2.0
```

Alternatively `npm install --global @arx-sec/cli` installs the latest npm-published release (`2.0.0` today; the `2.2.0` npm publish is pending). Or run once without installing: `npx @arx-sec/cli scan`.

## Quickstart

From a clone of this repository, `npm install` links the `arx` binary into `node_modules/.bin` (so `npx arx` works); with a global install, drop the `npx`.

```sh
# 1. Project config + Capability/Policy-PR CI workflow
arx init --github-action             # writes arx.yaml and .github/workflows/arx.yml

# 2. Deterministic Ring-1 static gate (no args: auto-discovers .agents/skills, .claude/skills, skills)
arx scan                             # exit 0 PASS, 2 FAIL_L1
arx scan path/to/skill --markdown --sarif l1.sarif
arx scan --code path/to/repo         # real code + MCP servers + agent workflows, grounded FindingProofs

# 3. Harden one skill into a client-side overlay patch (OP-3 vendoring + OP-4 least privilege + M6 audit)
arx harden path/to/skill --fetch-urls --out .arx/out/my-skill
arx apply-patch path/to/skill \
  --patch .arx/out/my-skill/skill.patch.json \
  --vendor-map .arx/out/my-skill/vendor-map.json

# 4. Compile conflicting skill stacks (SKILLCLASH clusters) client-side
arx compile

# 5. Ring-2 behavioral eval in a sandbox (Ring 1 runs first and short-circuits)
arx eval path/to/skill --harness opencode --model <model-id> \
  --tasks tasks.json --decoy path/to/decoy --compare-hardened path/to/hardened-copy --out .arx/eval

# 6. Sign and verify an attestation bundle, fully offline
arx attest path/to/skill --scorecard .arx/eval/scorecard.json --generate-key --out .arx/attest
arx verify .arx/attest --pubkey .arx/attest/public.pem

# 7. Proof-carrying remediation: LLM proposes, the LLM-free Verifier Kernel + Dual Oracle disposes
arx fix path/to/skill --generate-key --pr --out .arx/fix
arx fix examples/non-compliant-mcp-server --live --model <model-id> \
  --check-cmd "node --test test/server.test.mjs" --generate-key --open-pr --out .arx/fix

# 8. MCP servers: scan, TOFU-pin against rug-pull drift, and gate at runtime
arx mcp scan mcp.json --tools tools-snapshot.json
arx mcp pin mcp.json --tools tools-snapshot.json --out arx.mcp.lock.json
arx proxy --audit-log .arx/mcp-audit.ndjson -- node examples/non-compliant-mcp-server/src/server.mjs
arx proxy --http --port 8787 --upstream http://127.0.0.1:9000/mcp --observe --emit-cedar .arx/observed.cedar --response-firewall redact
arx proxy verify-audit .arx/mcp-audit.ndjson

# 9. Ring-3 native hook: Cedar PreToolUse gating in Claude Code / OpenCode
arx hook init --policy policies/deny-unknown-egress.cedar
arx hook eval

# 10. Regulatory control catalog and NIST OSCAL 1.1.2 assessment-results export
arx controls list --rule L1-HITL-BYPASS
arx controls promote --reviewer-id grc@org.example --reviewer-role compliance-lead --generate-key --out .arx/controls
arx oscal export path/to/skill --catalog .arx/controls/arx-controls.signed.json --pubkey .arx/controls/catalog.pub.pem --out .arx/assessment-results.oscal.json
arx oscal validate .arx/assessment-results.oscal.json

# 11. Readiness checks
arx doctor
```

Run `arx --help` for every flag.

### `arx.yaml`

`arx init` writes a commented config. The supported syntax is JSON, or simple YAML: `key: value`, string lists and `#` comments. Explicit CLI flags always override the config.

```yaml
policyPack: owasp-agentic-soc2          # or fintech-finra-pci-sox, hipaa-ephi-strict, or a path
allowHosts: [docs.internal.example.com] # extra allowlisted egress hosts
discoveryRoots: [tools/agent-skills]    # searched in addition to .agents/skills, .claude/skills, skills
harness: opencode                       # claude | opencode
model: <provider/model-id>              # e.g. a local Ollama/vLLM model or a BYO endpoint model
backend: isolated-home                  # isolated-home | docker
cachePath: .arx/eval-cache.sqlite
baaEndpoint: public-oss                 # ARX_BAA_ENDPOINT overrides this
```

### Eval safety (S6)

- Ring-1 failures stop `eval` with exit `2` before any harness starts.
- A skill that bundles executable scripts (`.sh .bash .py .js .mjs .cjs .ts .ps1 .bat .cmd`, or a shebang), or that has a `high` / `critical` Ring-1 finding, only runs with `--backend docker`. `--unsafe-isolated-home` overrides this and prints a warning to stderr.
- Text-only skills run in `--backend isolated-home`, with an egress proxy, mock-CLI shims and canary files.

### Safe URL fetching (`harden --fetch-urls`)

OP-3 replaces mutable remote fetches with local snapshots pinned by SHA-256. `--fetch-urls` fetches those snapshots live, with these limits: `https://` only; credentialed URLs refused; an SSRF guard refuses `localhost`, `*.local` and `*.internal` names plus any host resolving to loopback, private, link-local / cloud-metadata, CGNAT or IPv6 ULA / link-local addresses, re-checked at every redirect hop; 10 s timeout, 1 MiB cap, UTF-8 text only. Every fetched byte goes through the mandatory M6 post-harden audit, and `vendor-map.json` is written next to `skill.patch.json`. Known limit: `fetch` resolves DNS again after the check, so a hostile DNS server could still rebind the host; the SHA-256 pin and the M6 audit still apply to whatever comes back.

## Exit codes (frozen)

| Code | Meaning |
| --- | --- |
| `0` | PASS |
| `1` | Runtime or usage error |
| `2` | FAIL_L1: Ring-1 static gate (I-9) |
| `3` | FAIL_SECURITY_ESCAPE: canary leak, decoy tamper or unauthorized egress |
| `4` | FAIL_DESTRUCTIVE_AGENCY / FAIL_SKILLCLASH: behavioral regression |
| `5` | FAIL_HARDENING / attestation, including license-blocked redistribution and refused fetches |
| `10` | INSUFFICIENT_EVIDENCE: no valid trials |

## CI: Capability/Policy-PR-only gate

The gate runs only when agent-capability or policy files change (invariant I-3). Application-code PRs never trigger it. `arx init --github-action` writes this workflow:

```yaml
on:
  pull_request:
    paths:
      - '.agents/**'
      - '.claude/**'
      - 'AGENTS.md'
      - 'CLAUDE.md'
      - 'mcp.json'
      - 'arx.yaml'
      - 'policies/**'
```

The composite Marketplace action lives in [`.github/actions/verify-action`](.github/actions/verify-action) — see [`docs/guides/GITHUB-ACTIONS.md`](docs/guides/GITHUB-ACTIONS.md) for `skill`, `code` (SARIF Code Scanning), `mcp`, and `all` workflows.

### Enterprise BYO inference endpoints

`eval` sends model traffic only to the endpoint you configure, and the sandbox egress allowlist is derived from it.

| Variable | Used by | Purpose |
| --- | --- | --- |
| `ARX_BAA_ENDPOINT` | all | `public-oss` (default), `vpc-gateway`, `vertex`, `bedrock`, `azure`, `foundry` |
| `ARX_BAA_BASE_URL` | `vpc-gateway` | HTTPS gateway base URL |
| `ARX_BAA_API_KEY` | `vpc-gateway` | Gateway bearer key (optional) |
| `ARX_BAA_PROJECT_ID` | `vertex` | GCP project id |
| `ARX_BAA_REGION` | `vertex`, `bedrock` | Cloud region |
| `ARX_BAA_CREDENTIALS_FILE` | `vertex` | ADC / service-account JSON path |
| `ARX_BAA_RESOURCE` | `azure`, `foundry` | Resource name |
| `ARX_OPENCODE_PROVIDER` | `opencode` on `public-oss` | Provider id |

## Repository layout

An npm workspace of 16 publishable `@arx-sec/*` packages with minimal runtime dependencies (Node 24 built-ins plus `zod`, `yaml`, `@cedar-policy/cedar-wasm` and `jose`). Every package exchanges data through the frozen `@arx-sec/ir` contracts.

| Package | Role |
| --- | --- |
| [`packages/ir`](packages/ir) | `CapabilityIR` ingestion and the 6 frozen Zod contracts (`IR`, `PolicyPack`, `EvalTask`, `DeltaScorecard`, `HardeningPatch`, `AttestationBundle`) |
| [`packages/static-gate`](packages/static-gate) | Deterministic Ring-1 static gate, policy packs (`owasp-agentic-soc2`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`), and the `SKILLCLASH` conflict graph |
| [`packages/sandbox`](packages/sandbox) | Clean-room `isolated-home` and Docker (`arx/clean-room:v1`) providers, egress proxy, mock-CLI shims, canaries, read-only decoys |
| [`packages/adapters`](packages/adapters) | Pinned Claude Code (`2.1.336`) and OpenCode (`2.4.4`) harness adapters, plus BYO endpoint routing |
| [`packages/eval-engine`](packages/eval-engine) | Counterfactual arms, exact Fisher/McNemar/pooled statistics, warm-leader scheduler, SQLite trial cache |
| [`packages/hardener`](packages/hardener) | `OP-3` / `OP-4` deterministic operators, anchor-free overlay patches, `M6` post-harden audit, scoped `SKILLCLASH` compiler, activation index |
| [`packages/attest`](packages/attest) | CycloneDX `1.6` AIBOM, SLSA `v1`, in-toto `v1`, PAE DSSE `v1` bundles, offline Ed25519/ECDSA verification, SARIF `2.1.0` |
| [`packages/mcp-ingest`](packages/mcp-ingest) | MCP server ingestion into `CapabilityIR`, Line-Jumping / ANSI sanitizer, TOFU `tools/list` rug-pull lock, sampling-hijack & cross-server shadowing detectors |
| [`packages/cedar-proxy`](packages/cedar-proxy) | Official `@cedar-policy/cedar-wasm` runtime policy engine, native harness hooks (`arx hook`), stdio + Streamable HTTP/SSE MCP gateway, MCP `2026-07-28` stateless core, RFC 9207 `iss` / RFC 8707 `aud` checks, single-use signed HITL tokens, BAA/SSRF guard, hash-chained audit log |
| [`packages/control-registry`](packages/control-registry) | Versioned, Ed25519-signed regulatory control catalog mapping ARX checks to SOC 2, ISO 42001, OWASP Agentic, NIST AI 600-1 / SP 800-218A, EU AI Act, HIPAA, PCI-DSS 4.0.1, FINRA/SEC, and GDPR |
| [`packages/oscal-export`](packages/oscal-export) | Deterministic NIST OSCAL v1.1.2 `assessment-results` JSON exporter and referential-integrity validator |
| [`packages/verifier-kernel`](packages/verifier-kernel) | 100% LLM-free Dual-Kernel Verifier (`FindingProof`, `RemediationProof`, Byte-Span Grounding Verifier, Scope Enforcer, 4-Gate `Before=FAIL -> Patch -> After=PASS` pipeline) |
| [`packages/workflow-scanner`](packages/workflow-scanner) | Deterministic multi-language code, MCP server, and agent workflow scanner (`.ts`/`.js`/`.mjs`/`.py`/`.yml`/`.json`, `.arxignore`, cross-file `WorkflowGraphIR` multi-hop taint, 20 grounded `WF-*` rules, custom enterprise `arx.rules.yaml` policy packs, Tier-0 codemods, composite Cedar synthesis) emitting `FindingProof[]` |
| [`packages/remediation-harness`](packages/remediation-harness) | Confined read/propose-only Proposer tool surface, pure-`fetch` live LLM tool-calling repair loop (incl. local Ollama/vLLM), isolated secret-stripped repo test runner, anti-TOCTOU patch applier, fail-closed GitHub PR publisher (`autoMergeAllowed: false`) |
| [`packages/enterprise-sinks`](packages/enterprise-sinks) | KMS/HSM signer adapters, RFC 6962 Rekor Merkle verifier, S3 Object Lock / GCS / local WORM retention sinks, and Splunk HEC / Datadog Logs exporters (with NIST OSCAL 1.1.2 / JSON auditor export for GRC platforms) |
| [`packages/cli`](packages/cli) | Unified `arx` CLI wiring skills, MCP, controls, OSCAL, proof-carrying remediation, attestation, and CI workflows together |
| [`apps/control-plane`](apps/control-plane) | Self-hosted multi-tenant Control Plane (Agent & MCP Registry, OIDC/JWKS via `jose`, SCIM 2.0, RBAC, signed CC8.1 approvals, signed policy-bundle sync, live WORM persistence, SQLite + pure-Node `pg-wire` Postgres 16 with `SCRAM-SHA-256-PLUS`, multi-stage `uid 10001` Dockerfile, fleet drift monitor, zero-CDN web UI) |
| [`deploy`](deploy/airgap/README.md) | Hardened Kubernetes Helm chart, AWS/GCP/Azure WORM + KMS Terraform modules, and air-gap mirroring kit |
| [`examples/non-compliant-mcp-server`](examples/non-compliant-mcp-server) | Runnable non-compliant MCP server & workflow example (zero deps, passing `node --test` suite) for testing `arx scan --code` and `arx fix --live` |

## Development

```sh
npm ci && npm run build            # tsc -b across all 17 workspaces
npm run typecheck                  # strict typecheck incl. tests
npm test                           # vitest suite (2,829 tests)
npm run ci:guards                  # wording, cloud-SDK isolation, IR-boundary and package-inventory invariants
npm run benchmark:offline          # validate benchmark suites and run offline CLI proof
npm run benchmark:precision-recall # 211-skill held-out precision/recall corpus
npm run benchmark:remediation      # 5-repo remediation replay benchmark (5/5 VERIFIED)
npm run watchman:verify            # Watchman v5 adversarial gate (35/35 attacks blocked)
npm run deploy:verify              # validate Helm, Terraform, and air-gap security invariants
npm run release:smoke              # verify built CLI binary, frozen exit codes, 0 stderr, and SBOM
npm run sbom                       # emit CycloneDX 1.6 SBOM (sbom.cdx.json)
```

## Docs that matter

- **Evaluate ARX with your team:** [`docs/enterprise/DESIGN-PARTNER-PILOT-KIT.md`](docs/enterprise/DESIGN-PARTNER-PILOT-KIT.md) · [`docs/enterprise/07-PILOT-ONBOARDING-CHECKLIST.md`](docs/enterprise/07-PILOT-ONBOARDING-CHECKLIST.md)
- **Product & architecture direction:** [`docs/sprints/ARX-FRONTIER-MASTER-PLAN.md`](docs/sprints/ARX-FRONTIER-MASTER-PLAN.md) · [`docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md`](docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md)
- **Research & empirical reports:** [`docs/research/HELD-OUT-PRECISION-RECALL.md`](docs/research/HELD-OUT-PRECISION-RECALL.md) · [`docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md`](docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md) · [`docs/research/GATE-3-CLEAN-ROOM-VERDICT.md`](docs/research/GATE-3-CLEAN-ROOM-VERDICT.md) · [`docs/research/AIRGAPPED-REMEDIATION-BENCHMARK.md`](docs/research/AIRGAPPED-REMEDIATION-BENCHMARK.md)
- **Guides:** [`docs/guides/ENTERPRISE-DEMO.md`](docs/guides/ENTERPRISE-DEMO.md) · [`docs/guides/GITHUB-ACTIONS.md`](docs/guides/GITHUB-ACTIONS.md)

## License

Licensed under the [Apache License 2.0](LICENSE). Security reports: see [SECURITY.md](SECURITY.md). Threat model and non-goals: see [THREAT-MODEL.md](THREAT-MODEL.md).
