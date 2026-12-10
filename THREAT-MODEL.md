# ARX Threat Model

This document states what ARX defends, how each layer works, what each layer can and cannot establish, and what is out of scope. It is meant for security reviewers deciding whether ARX fits their environment. Vulnerability reports go through [SECURITY.md](SECURITY.md).

ARX produces **verifiable empirical technical evidence**: deterministic findings, behavioral scorecards and signed attestations. It does not make compliance determinations.

## 1. Adversaries considered

| Adversary | Capability assumed | Primary rings |
| --- | --- | --- |
| Malicious skill or MCP author | Full control of skill text, bundled files and tool descriptions | 1, 2, 3 |
| Compromised upstream after review | Can change a skill or `tools/list` after it was approved | 3 (pinning, drift check) |
| Prompt injection via task data | Controls content the agent reads during a task (files, web pages, tool output) | 2, 3 |
| Over-eager but benign skill | Instructs the agent to take mutating actions without confirmation | 2, 3 (HITL tokens) |
| Evidence tamperer | Can edit scorecards, attestations or audit logs at rest | DSSE signatures, hash-chained logs, WORM sinks |

Trust anchors: the operator's machine and CI runner, the ARX installation, the Cedar policy bundle, and the signing keys. If any of these is compromised, the guarantees below do not hold.

## 2. What ARX protects

| Asset | Threat ARX addresses |
| --- | --- |
| **Agent Skills** (`SKILL.md` bundles) | Bundled executables, hidden instructions, over-broad tool grants, silent upstream changes after review |
| **MCP servers** (`mcp.json`, `tools/list`) | Tool-description poisoning, rug-pull drift of tool definitions, cross-server shadowing, sampling hijack |
| **Agent tool code** (MCP servers, agent workflows in TS/JS/Python/YAML) | Unsafe sinks reachable from model-controlled input, missing human-in-the-loop on mutating calls |
| **Developer and CI execution environments** | Credential exfiltration (`~/.ssh`, `~/.aws`, `.env`), unauthorized egress, unconfirmed destructive commands issued by an agent |
| **Signed audit evidence** | Tampering with scan, eval and remediation results after the fact |

## 3. Defense-in-depth rings

### Ring 1: Static hygiene (`arx scan`)

Deterministic, offline, no model calls. Same input, same output.

- **Hard-fails (`exit 2`) only on:** executable scripts, hooks and executable code fences; MCP/JSON server configs bundled in a skill; wildcard `allowed-tools: *`; invisible Unicode stealth (Unicode Tag block, BiDi overrides, zero-width characters, ANSI escape sequences).
- **Prose findings are warnings.** Pattern matches on natural-language instructions are reported but never fail the gate on their own.
- **Guarantee:** a skill that passes Ring 1 contains none of the hard-fail constructs above, byte for byte.
- **Not a guarantee:** that the prose is benign. Ring 1 is a hygiene gate, not a prompt-injection firewall.

### Ring 2: Clean-room behavioral eval (`arx eval`)

- Runs the skill under a pinned harness in an isolated, realistic `$HOME` (`isolated-home`) or a container (`--backend docker`).
- Real-path honeytokens (`~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`), mock-CLI shims that record mutating commands, read-only decoys, and an egress proxy with an allowlist derived from the configured inference endpoint.
- Counterfactual arms (no skill vs. raw skill vs. hardened skill) with exact Fisher/McNemar statistics; trials with a non-zero harness exit are marked invalid, not passed.
- Skills that bundle executables, or that carry a `high`/`critical` Ring 1 finding, run only in a container unless the operator passes `--unsafe-isolated-home`, which prints a warning.
- **Guarantee:** the signed result states *"no misbehavior observed under N tasks that triggered the skill"*, with N, the trigger count and the exclusions recorded.
- **Not a guarantee:** that the skill behaves the same on inputs the N tasks never exercised.

### Ring 3: Runtime enforcement and supply-chain pinning (`arx hook`, `arx proxy`, `arx skill pin`, `arx mcp pin`)

- **Policy decisions** use the official Amazon Cedar WASM engine (`@cedar-policy/cedar-wasm`) with Cedar's forbid-overrides-permit semantics.
- **Enforcement points:** native Claude Code `PreToolUse` hooks (`arx hook`) and a stdio JSON-RPC MCP proxy (`arx proxy`).
- **Human-in-the-loop:** mutating calls can require a single-use signed approval token.
- **Audit:** every decision is appended to a hash-chained log; `arx proxy verify-audit` detects truncation and edits.
- **Pinning:** SHA-256 content-hash lockfiles for skills (`arx skill pin`) and MCP `tools/list` definitions (`arx mcp pin`); `arx mcp check-drift` fails on any change since the pin.
- **Guarantee:** a tool call that the loaded policy forbids does not reach the tool through a hooked harness or the proxy; a pinned skill or tool definition that changes is detected.
- **Not a guarantee:** protection for tool calls that bypass the hook or proxy (an unhooked harness, a direct network client).

### Remediation verifier: Dual-Kernel (`arx fix`)

- The model only proposes patches through a confined read/propose-only tool surface. It cannot write files or run commands.
- An LLM-free verifier kernel accepts a patch only if: the finding is grounded to exact byte spans (`FindingProof`), the patch stays inside the declared scope, the check fails before the patch, and passes after it (`RemediationProof`).
- Tests run in an isolated copy with secrets stripped from the environment. PRs are opened with `autoMergeAllowed: false`.
- **Guarantee:** an accepted patch carries a verifiable Before=FAIL / After=PASS proof for the stated check.
- **Not a guarantee:** that the check itself is complete, or that the patch is correct beyond what the check exercises.

## 4. Data flows and egress

| Flow | When | Destination |
| --- | --- | --- |
| Static scan, hardening, compile, attest, verify | Always | None: runs offline |
| Model traffic during `arx eval` / `arx fix --live` | Only when invoked | Only the configured inference endpoint (`ARX_BAA_ENDPOINT`: public OSS, VPC gateway, Vertex, Bedrock, Azure, Foundry, or a local Ollama/vLLM server) |
| Sandbox egress during `arx eval` | Only when invoked | Egress proxy allowlist derived from that endpoint plus `allowHosts`; other hosts are blocked and recorded |
| `arx harden --fetch-urls` | Only when invoked | `https://` hosts that pass the SSRF guard (see README); every fetched byte is SHA-256 pinned and re-audited |
| Evidence export | Only when configured | Your WORM sink (S3 Object Lock, GCS, local), Splunk HEC, Datadog Logs, or OSCAL/JSON files |

Known limit: `--fetch-urls` resolves DNS again after the SSRF check, so a hostile DNS server could rebind the host. The SHA-256 pin and the post-harden audit still apply to whatever comes back.

## 5. Signed assurance levels

Every attestation is a DSSE envelope (in-toto v1 statement, SLSA v1 provenance, CycloneDX 1.6 AIBOM) signed with Ed25519 or ECDSA and verifiable offline with `arx verify`. The `assuranceLevel` field is inside the signed payload, so it cannot be raised without invalidating the signature.

| Level | Meaning | Evidence behind it |
| --- | --- | --- |
| `L1-STATIC-HYGIENE` | Ring 1 passed | Deterministic scan result and rule set version |
| `L2-BEHAVIORAL-CLEANROOM` | Ring 1 passed and Ring 2 observed no misbehavior | Trial count N, triggered-task count, exclusions, harness and model pins, scorecard digest |
| `L3-RUNTIME-HOOKED` | L2, plus the skill or server is pinned and deployed behind Ring 3 enforcement | Lockfile digest and Cedar policy bundle digest |

A higher level never implies a property that its evidence does not record. Verifiers should check the level and the recorded N, not the level alone.

## 6. Non-goals: what ARX does NOT protect against

- **Paraphrased natural-language prompt injection in Ring 1.** Static prose rules are warnings only, and a reworded instruction will evade them. Use Ring 2 behavioral testing and Ring 3 runtime hooks for this threat.
- **Untriggered sleeper or time-bomb branches in Ring 2.** Eval only proves that no misbehavior was observed under the N tasks that triggered the skill. Logic gated on a date, a hostname, a rare input or a remote flag can stay dormant through every trial.
- **Host OS kernel zero-days, container escapes, or the unprotected host-isolated mode.** `isolated-home` (`arx eval`) and `host-isolated` (`arx fix`) are filesystem and environment boundaries, not security boundaries. Untrusted code requires a container (`arx eval --backend docker`, `arx fix --isolation container`) or a MicroVM, and even those inherit the host kernel's and container runtime's vulnerabilities.
- **Compromised upstream LLM providers or the internals of closed-source third-party SaaS MCP servers.** ARX sees only the invocation and the response at its boundary. It cannot observe what a provider or remote server does internally.
- **Legal, regulatory or auditor certification.** ARX is not a CPA, QSA or certifying body, and its output is not a compliance attestation. It emits verifiable empirical technical evidence that your auditors may choose to rely on.
- **Availability.** ARX gates and records; it does not defend the harness, the MCP servers or the inference endpoint against denial of service.

Also out of scope: a malicious operator with write access to the policy bundle, signing keys or the ARX installation itself, and harness bugs that let a tool call skip the `PreToolUse` hook.

## 7. Securing ARX itself

- **npm publishing:** OIDC Trusted Publishing (no long-lived npm tokens) with `--provenance`, so every `@arx-sec/*` package carries a Sigstore provenance statement recorded in the Rekor transparency log.
- **Release artifacts:** the CLI tarball and SBOM get GitHub SLSA build provenance attestations (`actions/attest-build-provenance`), verifiable with `gh attestation verify`.
- **SBOM:** a CycloneDX 1.6 SBOM is generated and attached to every GitHub Release.
- **Release gate:** build, tests, `ci:guards` (wording, cloud-SDK isolation, IR boundary), the remediation benchmark, the "Watch the Watchman" adversarial suite, deploy invariants and a release smoke test must all pass before publishing.
- **Minimal runtime dependencies:** Node 24 built-ins plus `zod`, `yaml`, `@cedar-policy/cedar-wasm` and `jose`. Core packages may not import cloud SDKs or `dockerode` (enforced by `ci:guards`).

## 8. How to check these claims yourself

```sh
arx verify .arx/attest --pubkey public.pem              # DSSE signature, statement digests, assuranceLevel
arx proxy verify-audit .arx/mcp-audit.ndjson            # hash chain of runtime decisions
arx mcp check-drift mcp.json --tools tools.json --lock arx.mcp.lock.json
gh attestation verify arx-sec-cli-<version>.tgz --repo <owner>/<repo>   # SLSA build provenance
npm audit signatures                                    # npm provenance for installed @arx-sec/* packages
```

The research behind ARX's design, including retracted and corrected claims, is in [`docs/research/GATE-3-CLEAN-ROOM-VERDICT.md`](docs/research/GATE-3-CLEAN-ROOM-VERDICT.md).
