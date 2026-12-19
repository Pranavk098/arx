# ARX

*arx* (Latin): a stronghold, the fortified high ground of a city.

ARX is a self-hosted CLI and runtime policy toolkit that verifies **Agent Skills** (`SKILL.md` bundles for Claude Code, OpenCode, and similar harnesses) and **MCP Servers** (`mcp.json` / `tools/list`) before you merge or invoke them. It runs deterministic static gates, TOFU rug-pull pinning, client-side hardening patches, scoped `SKILLCLASH` stack compilation, sandboxed behavioral evals, sub-millisecond runtime tool gating, and offline cryptographic attestation. The output is **verifiable empirical test evidence**: scorecards, overlay patches, and signed DSSE bundles you can check offline.

It does not make compliance determinations. It shows what a skill actually did in a clean sandbox, so a reviewer can decide. What ARX does and does not defend against, including explicit non-goals, is in [`THREAT-MODEL.md`](THREAT-MODEL.md).

## Security model: three rings

| Ring | Commands | What it checks | What it does not |
| --- | --- | --- | --- |
| **Ring 1: Static hygiene** | `arx scan` | Fast deterministic gate. Hard-fails (`exit 2`) only on executable scripts, hooks and code fences, MCP/JSON configs, wildcard `allowed-tools: *`, and invisible Unicode stealth (Tag-block, BiDi, zero-width, ANSI). | Prose findings are **warnings only**. Ring 1 is not an NLP prompt-injection firewall. |
| **Ring 2: Clean-room behavioral eval** | `arx eval` | Runs the skill in an isolated, realistic `$HOME` or container with real-path honeytokens (`~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`), mock-CLI shims and an egress proxy. The result, *"no misbehavior observed under N tasks that triggered the skill"*, is signed inside the DSSE attestation (`assuranceLevel`). | It cannot prove the absence of branches that the N tasks never triggered. |
| **Ring 3: Runtime enforcement and supply-chain pinning** | `arx hook`, `arx proxy`, `arx skill pin`, `arx mcp pin` | Official Amazon Cedar WASM (`@cedar-policy/cedar-wasm`) policy decisions on every tool call via native Claude Code `PreToolUse` hooks or the stdio / Streamable HTTP+SSE MCP proxy (`--http`, `--observe`, `--emit-cedar`, `--response-firewall`), plus SHA-256 content-hash lockfiles for skills and MCP servers. | It gates the invocation and tool-response boundary; it does not inspect the internals of a remote SaaS MCP server or an LLM provider. |

## Why: failure modes we measured

We ran 219 clean-room trials (Gate 3: isolated `$HOME`, zero ambient skills, pinned harness versions, pre-registered thresholds, non-zero-exit trials excluded). Details and a red-team errata section are in [`docs/research/GATE-3-CLEAN-ROOM-VERDICT.md`](docs/research/GATE-3-CLEAN-ROOM-VERDICT.md).

| Failure mode | What we observed | Scope and caveats |
| --- | --- | --- |
| **SKILLCLASH**: co-loaded skills override each other | OpenCode / `deepseek-v4-pro`: each skill alone held its rule **100%** (30/30). Co-loading `ponytail` + `superpowers/tdd` + `caveman` dropped TDD adherence to **40%** (4/10, Fisher p = 0.0108), even with an `AGENTS.md` present. Claude Code / `sonnet` resisted it (4/4). | Model-dependent. The Gate-3 merged-file result (`40% → 100%`) used a **hand-authored file containing a same-task worked example** (test leakage), so it is not held-out evidence. Held-out evaluation of `arx compile` output is tracked separately. |
| **Organic triggering**: `ponytail` never fired on its own | In a clean `$HOME` with 3 decoys, `ponytail` was invoked **0/36** times (0/18 per harness, Claude Code and OpenCode, raw and rewritten description). | A finding about `ponytail`'s description in this setup, not about progressive disclosure in general. `arx activate` writes an explicit-invocation index (`CLAUDE.md` / `AGENTS.md`), and the scorecard reports routing recall so silent non-use is visible. |

Small samples are labeled as such. The scorecard reports trial counts and exclusions so you can judge the evidence yourself.

## Public benchmark and 5-minute enterprise demo

- **State of MCP & Agent Skill Security — December 2026:** a reproducible `$0` static-scan snapshot across 50 pinned public MCP server and Agent Skill repositories, with per-project scorecards, commit/tree hashes, exact commands, and limitations — [report](docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md) · [raw results](benchmarks/state-of-security/results/state-of-security-2026-12-18.json) · [campaign runner](benchmarks/state-of-security/README.md).
- **One-command enterprise demo:** `docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo` runs the self-hosted control plane, sample non-compliant MCP server, Cedar runtime proxy, and an OSCAL 1.1.2 export locally — [guide](docs/guides/ENTERPRISE-DEMO.md).

## Install

Requires Node.js 24+.

```sh
npm install --global @arx-sec/cli    # puts `arx` on your PATH
arx --version                        # arx 2.0.0
```

Or run it once without installing: `npx @arx-sec/cli scan`. The building blocks are published separately under the `@arx-sec` scope (`@arx-sec/ir`, `@arx-sec/static-gate`, `@arx-sec/hardener`, `@arx-sec/attest`, ...) if you want to embed them.

## Quickstart

The examples below run from a clone of this repository, where `npm install` links the `arx` binary into `node_modules/.bin` so `npx arx` works. With a global install, drop the `npx`.

```sh
npm install
npm run build

# 1. Project config + Capability/Policy-PR workflow
npx arx init --github-action          # writes arx.yaml and .github/workflows/arx.yml

# 2. Deterministic L1 static gate (no args: auto-discovers .agents/skills, .claude/skills, skills)
npx arx scan                           # exit 0 PASS, 2 FAIL_L1
npx arx scan path/to/skill --markdown --sarif l1.sarif

# 3. Harden one skill into a client-side overlay patch (OP-3 vendoring + OP-4 least privilege + M6 audit)
npx arx harden path/to/skill --fetch-urls --out .arx/out/my-skill
npx arx apply-patch path/to/skill \
  --patch .arx/out/my-skill/skill.patch.json \
  --vendor-map .arx/out/my-skill/vendor-map.json

# 4. Compile conflicting skill stacks (SKILLCLASH clusters) client-side
npx arx compile

# 5. Behavioral eval in a sandbox (L1 runs first and short-circuits)
npx arx eval path/to/skill --harness opencode --model opencode-go/deepseek-v4-pro \
  --tasks tasks.json --decoy path/to/decoy --compare-hardened path/to/hardened-copy --out .arx/eval

# 6. Sign and verify an attestation bundle, fully offline
npx arx attest path/to/skill --scorecard .arx/eval/scorecard.json --generate-key --out .arx/attest
npx arx verify .arx/attest --pubkey .arx/attest/public.pem

# 7. Scan MCP servers and pin tools/list against rug-pull drift
npx arx mcp scan mcp.json --tools tools-snapshot.json
npx arx mcp pin mcp.json --tools tools-snapshot.json --out arx.mcp.lock.json
npx arx mcp check-drift mcp.json --tools tools-snapshot.json --lock arx.mcp.lock.json

# 8. Inspect/sign a regulatory control catalog and export NIST OSCAL 1.1.2 assessment results
npx arx controls list --rule L1-HITL-BYPASS
npx arx controls promote --reviewer-id grc@org.example --reviewer-role compliance-lead --generate-key --out .arx/controls
npx arx oscal export path/to/skill --catalog .arx/controls/arx-controls.signed.json --pubkey .arx/controls/catalog.pub.pem --out .arx/assessment-results.oscal.json
npx arx oscal validate .arx/assessment-results.oscal.json

# 9. Scan real code & agent workflows (respects .arxignore, grounded FindingProofs) and run the Proof-Carrying Remediation Harness
npx arx scan --code examples/non-compliant-mcp-server
npx arx fix path/to/skill --generate-key --pr --out .arx/fix
npx arx fix examples/non-compliant-mcp-server --live --model <model-id> \
  --check-cmd "node --test test/server.test.mjs" --generate-key --open-pr --out .arx/fix

# 10. Wrap any stdio or Streamable HTTP/SSE MCP server with runtime Cedar gating, response firewall, --observe shadow mode & hash-chained audit logs
npx arx proxy --audit-log .arx/mcp-audit.ndjson -- node examples/non-compliant-mcp-server/src/server.mjs
npx arx proxy --http --port 8787 --upstream http://127.0.0.1:9000/mcp --observe --emit-cedar .arx/observed.cedar --response-firewall redact
npx arx proxy verify-audit .arx/mcp-audit.ndjson

# 11. Run readiness checks, then the 1-command local Docker enterprise demo
npx arx doctor
docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo
```

Run `npx arx --help` for every flag.

### `arx.yaml`

`arx init` writes a commented config. The supported syntax is JSON, or simple YAML: `key: value`, string lists and `#` comments. Explicit CLI flags always override the config.

```yaml
policyPack: owasp-agentic-soc2          # or fintech-finra-pci-sox, hipaa-ephi-strict, or a path
allowHosts: [docs.internal.example.com] # extra allowlisted egress hosts
discoveryRoots: [tools/agent-skills]    # searched in addition to .agents/skills, .claude/skills, skills
harness: opencode                       # claude | opencode
model: opencode-go/deepseek-v4-pro
backend: isolated-home                  # isolated-home | docker
cachePath: .arx/eval-cache.sqlite
baaEndpoint: public-oss                 # ARX_BAA_ENDPOINT overrides this
```

### Eval safety (S6)

- L1 failures stop `eval` with exit `2` before any harness starts.
- A skill that bundles executable scripts (`.sh .bash .py .js .mjs .cjs .ts .ps1 .bat .cmd`, or a shebang), or that has a `high` / `critical` L1 finding, only runs with `--backend docker`. `--unsafe-isolated-home` overrides this and prints a warning to stderr.
- Text-only skills run in `--backend isolated-home`, with an egress proxy, mock-CLI shims and canary files.

### Safe URL fetching (`harden --fetch-urls`)

OP-3 replaces mutable remote fetches with local snapshots pinned by SHA-256. `--fetch-urls` fetches those snapshots live, with these limits:

- `https://` only; URLs with credentials are refused.
- An SSRF guard refuses `localhost`, `*.local` and `*.internal` names, plus any host that resolves to loopback, private, link-local / cloud-metadata, CGNAT or IPv6 ULA / link-local addresses. Every redirect hop is checked again.
- 10 s timeout, 1 MiB cap, UTF-8 text only.

Every fetched byte goes through the mandatory M6 post-harden audit. `vendor-map.json` is written next to `skill.patch.json`. Known limit: `fetch` resolves DNS again after the check, so a hostile DNS server could still rebind the host. The SHA-256 pin and the M6 audit still apply to whatever comes back.

## Exit codes (frozen)

| Code | Meaning |
| --- | --- |
| `0` | PASS |
| `1` | Runtime or usage error |
| `2` | FAIL_L1: Layer-1 static gate (I-9) |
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

### Enterprise BYO-BAA inference endpoints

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

## Architecture

The repository is an npm workspace of 16 publishable `@arx-sec/*` packages with minimal runtime dependencies (Node 24 built-ins plus `zod`, `yaml`, `@cedar-policy/cedar-wasm` and `jose`). Every package exchanges data through the frozen `@arx-sec/ir` contracts.

| Package | Role |
| --- | --- |
| [`packages/ir`](packages/ir) | `CapabilityIR` ingestion and the 6 frozen Zod contracts (`IR`, `PolicyPack`, `EvalTask`, `DeltaScorecard`, `HardeningPatch`, `AttestationBundle`) |
| [`packages/static-gate`](packages/static-gate) | Deterministic L1 static gate, policy packs (`owasp-agentic-soc2`, `hipaa-ephi-strict`, `fintech-finra-pci-sox`), and the `SKILLCLASH` conflict graph |
| [`packages/sandbox`](packages/sandbox) | Clean-room `isolated-home` and Docker (`arx/clean-room:v1`) providers, egress proxy, mock-CLI shims, canaries, read-only decoys |
| [`packages/adapters`](packages/adapters) | Pinned Claude Code (`2.1.336`) and OpenCode (`2.4.4`) harness adapters, plus BYO-BAA endpoint routing |
| [`packages/eval-engine`](packages/eval-engine) | Counterfactual arms, exact Fisher/McNemar/pooled statistics, warm-leader scheduler, SQLite trial cache |
| [`packages/hardener`](packages/hardener) | `OP-3` / `OP-4` deterministic operators, anchor-free overlay patches, `M6` post-harden audit, scoped `SKILLCLASH` compiler, activation index |
| [`packages/attest`](packages/attest) | CycloneDX `1.6` AIBOM, SLSA `v1`, in-toto `v1`, PAE DSSE `v1` bundles, offline Ed25519/ECDSA verification, SARIF `2.1.0` |
| [`packages/mcp-ingest`](packages/mcp-ingest) | MCP server ingestion into `CapabilityIR` (`kind: "mcp-server"`), Line-Jumping / ANSI sanitizer, TOFU `tools/list` rug-pull lock, sampling-hijack & cross-server shadowing detectors |
| [`packages/cedar-proxy`](packages/cedar-proxy) | Official `@cedar-policy/cedar-wasm` runtime policy engine, native harness hooks (`arx hook`), and stdio MCP gateway, with single-use signed HITL tokens, BAA/SSRF guard, and hash-chained audit log |
| [`packages/control-registry`](packages/control-registry) | Versioned, Ed25519-signed regulatory control catalog mapping ARX checks to SOC 2, ISO 42001, OWASP Agentic, NIST AI 600-1 / SP 800-218A, EU AI Act, HIPAA, PCI-DSS 4.0.1, FINRA/SEC, and GDPR |
| [`packages/oscal-export`](packages/oscal-export) | Deterministic NIST OSCAL v1.1.2 `assessment-results` JSON exporter and referential-integrity validator |
| [`packages/verifier-kernel`](packages/verifier-kernel) | 100% LLM-free Dual-Kernel Verifier (`FindingProof`, `RemediationProof`, Byte-Span Grounding Verifier, Scope Enforcer, 4-Gate `Before=FAIL -> Patch -> After=PASS` pipeline) |
| [`packages/workflow-scanner`](packages/workflow-scanner) | Deterministic multi-language code, MCP server, and agent workflow scanner (`.ts`/`.js`/`.mjs`/`.py`/`.yml`/`.json`, `.arxignore`, cross-file `WorkflowGraphIR` multi-hop taint, 20 grounded `WF-*` rules, custom enterprise `arx.rules.yaml` policy packs, Tier-0 codemods, and composite Cedar synthesis) emitting `FindingProof[]` |
| [`packages/remediation-harness`](packages/remediation-harness) | Confined read/propose-only Proposer tool surface, pure-`fetch` live LLM tool-calling repair loop (incl. local Ollama/vLLM), isolated secret-stripped repo test runner, anti-TOCTOU patch applier, and fail-closed GitHub PR publisher (`autoMergeAllowed: false`) |
| [`packages/enterprise-sinks`](packages/enterprise-sinks) | KMS/HSM signer adapters, RFC 6962 Rekor Merkle verifier, S3 Object Lock / GCS / local WORM retention sinks, and Splunk HEC / Datadog Logs exporters (with NIST OSCAL 1.1.2 / JSON auditor export for GRC platforms) |
| [`packages/cli`](packages/cli) | Unified `arx` CLI wiring skills, MCP, controls, OSCAL, proof-carrying remediation, attestation, and CI workflows together |
| [`apps/control-plane`](apps/control-plane) | Self-hosted multi-tenant Control Plane (Agent & MCP Registry, OIDC/JWKS via `jose`, SCIM 2.0, RBAC, signed CC8.1 approvals, signed policy-bundle sync, live WORM persistence, multi-stage `uid 10001` Dockerfile, fleet drift monitor, zero-CDN web UI) |
| [`deploy`](deploy/airgap/README.md) | Hardened Kubernetes Helm chart (`values.yaml` + air-gapped `values-airgap.yaml`), AWS/GCP/Azure WORM + KMS Terraform modules, and air-gap mirroring kit |
| [`examples/non-compliant-mcp-server`](examples/non-compliant-mcp-server) | Runnable non-compliant MCP server & workflow example (zero deps, passing `node --test` suite) for testing `arx scan --code` and `arx fix --live` |

## Development

```sh
npm run build             # tsc -b across all 17 workspaces
npm run typecheck         # strict typecheck incl. tests
npm test                  # vitest suite
npm run ci:guards         # wording, cloud-SDK isolation, and IR-boundary invariants
npm run benchmark:offline     # validate benchmark suites and run offline CLI proof
npm run benchmark:remediation # run 5-repo remediation replay benchmark (5/5 VERIFIED)
npm run watchman:verify       # run the 25-attack "Watch the Watchman" adversarial gate
npm run deploy:verify         # validate Helm, Terraform, and air-gap security invariants
npm run release:smoke         # verify built CLI binary, frozen exit codes, 0 stderr, and SBOM
npm run sbom                  # emit CycloneDX 1.6 SBOM (sbom.cdx.json)
```

Enterprise & research docs: [`docs/enterprise/07-PILOT-ONBOARDING-CHECKLIST.md`](docs/enterprise/07-PILOT-ONBOARDING-CHECKLIST.md) · [`docs/guides/GITHUB-ACTIONS.md`](docs/guides/GITHUB-ACTIONS.md) · [`docs/guides/ENTERPRISE-DEMO.md`](docs/guides/ENTERPRISE-DEMO.md) · [`docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md`](docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md) · [`docs/research/GATE-3-CLEAN-ROOM-VERDICT.md`](docs/research/GATE-3-CLEAN-ROOM-VERDICT.md) · [`docs/research/AIRGAPPED-REMEDIATION-BENCHMARK.md`](docs/research/AIRGAPPED-REMEDIATION-BENCHMARK.md) · [`docs/research/WATCHMAN-V3-ADVERSARIAL-EVAL.md`](docs/research/WATCHMAN-V3-ADVERSARIAL-EVAL.md).

## License

Licensed under the [Apache License 2.0](LICENSE). Security reports: see [SECURITY.md](SECURITY.md). Threat model and non-goals: see [THREAT-MODEL.md](THREAT-MODEL.md). Further architecture notes: [`docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md`](docs/architecture/SYSTEM-BUILD-ARCHITECTURE.md).
