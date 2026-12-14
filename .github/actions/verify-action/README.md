# ARX verify action

Turnkey Capability/Policy PR-only verification gate. It runs `arx scan` (the
deterministic L1 static gate) on every agent-capability or policy PR and blocks merge on the
frozen exit code. Normal application-code PRs never trigger it, so they cost **$0 and 0s**.

## Quick start

```yaml
# .github/workflows/arx-gate.yml
name: arx-admission
on:
  pull_request:
    paths: ['.agents/**', '.claude/**', 'AGENTS.md', 'CLAUDE.md', 'mcp.json', 'arx.yaml', 'policies/**']
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Pranavk098/arx/.github/actions/verify-action@v0.4.0
        with:
          paths: '.agents .claude'
          policy-pack: owasp-agentic-soc2
          mode: static
```

## Modes

| `mode` | Runs | Blocks on |
| --- | --- | --- |
| `skill` (default) | `arx scan <paths>` — L1 static gate + SKILLCLASH | non-zero frozen exit code |
| `code` | `arx scan --code <code-path>` — agent code & CI workflow scanner | `FAIL_L1` (grounded `WF-*` findings) |
| `mcp` | `arx mcp scan <mcp-config>` — Line-Jumping, shadowing, sampling hijack, TOFU drift | high/critical findings or any drift |
| `all` | all three (MCP skipped with a notice when `mcp-config` is absent) | first non-zero result |

Legacy values keep working: `static` and `harden` behave as `skill`; `pr-screen` scans skills and
comments without blocking (unless `fail-on-warning: 'true'`).

Full copy-paste workflows: [`docs/guides/GITHUB-ACTIONS.md`](../../../docs/guides/GITHUB-ACTIONS.md).

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `mode` | `skill` | `skill` \| `code` \| `mcp` \| `all` (legacy: `static`, `pr-screen`, `harden`). |
| `paths` | `.` | Skill/capability directories to scan (space or newline separated). |
| `policy-pack` | `owasp-agentic-soc2` | Policy pack id or filesystem path. |
| `code-path` | `.` | Repository path for `arx scan --code`. |
| `ignore-patterns` | `''` | Newline- or comma-separated globs, passed as repeated `--ignore`. |
| `mcp-config` | `mcp.json` | MCP client config to scan. |
| `mcp-tools` | `''` | Optional `tools/list` snapshot JSON (`--tools`). |
| `mcp-lock` | `''` | Optional `arx mcp pin` lock; any drift blocks (`--lock`). |
| `upload-sarif` | `false` | Upload SARIF 2.1.0 to GitHub Code Scanning (needs `security-events: write`). |
| `fix-dry-run` | `false` | Add an `arx fix --dry-run` remediation preview to the PR comment. Never writes or pushes. |
| `harness` | `opencode` | Harness for `eval` (`claude` \| `opencode`). |
| `node-version` | `24` | Node.js major version. |
| `cli-version` | `0.8.x` | `@arx-sec/cli` version range to install. |
| `fail-on-warning` | `false` | Fail on a non-zero result even in `pr-screen` mode. |
| `comment-pr` | `true` | Post one sticky summary comment on the PR (updated in place on every push). |
| `working-directory` | `.` | Working directory for the scan. |
| `verify-git-binding` | `false` | Verify the signed DSSE bundle against the checked-out Git tree SHA (and optional unified diff SHA-256), failing closed (exit `5`) on drift. |
| `attest-bundle` | `''` | Path to an ARX DSSE attestation bundle directory to verify offline. |
| `attest-pubkey` | `''` | Path to the PEM public key or X.509 certificate for `arx verify`. |
| `expected-tree-sha` | `''` | Expected Git tree SHA (defaults to `git rev-parse HEAD^{tree}` when `verify-git-binding` is `true`). |
| `expected-diff-sha` | `''` | Optional expected LF-normalized unified diff SHA-256 hex digest. |
| `require-os-isolation` | `false` | Pass `--require-os-isolation` to `arx verify`, rejecting non-OS-isolated scorecards (exit `5`). |

## Outputs

| Output | Description |
| --- | --- |
| `verdict` | `PASS` or `FAIL_L1` (overall). |
| `exit-code` | Frozen exit code (`0/1/2/3/4/5/10`); first non-zero across scanners. |
| `summary-markdown-path` | Path to the PR summary markdown. |
| `json-report-path` | Path to the primary JSON report (skill; code or MCP in those modes). |
| `sarif-path` | Skill/policy SARIF 2.1.0 report (empty if the skill scan did not run). |
| `code-verdict` | `PASS` / `FAIL_L1` from `arx scan --code` (empty if it did not run). |
| `code-sarif-path` | Code/workflow SARIF 2.1.0 report (empty if it did not run). |
| `findings-count` | Total findings plus MCP drift events. |
| `attest-verified` | `'true'` or `'false'` when DSSE attestation verification ran (empty otherwise). |
| `attest-tree-sha` | Verified signed Git tree SHA from the DSSE attestation bundle. |
| `attest-diff-sha` | Verified signed unified diff SHA-256 from the DSSE attestation bundle. |

### DSSE & Git tree merge gate

Combine branch protection with `verify-git-binding: 'true'` so merges fail closed (exit `5`) if
the PR commit tree drifts even 1 byte from the DSSE-signed attestation bundle:

```yaml
- uses: Pranavk098/arx/.github/actions/verify-action@v1
  with:
    mode: code
    verify-git-binding: 'true'
    attest-bundle: '.arx/attest/my-agent'
    attest-pubkey: 'keys/arx-attest.pub.pem'
    require-os-isolation: 'true'
```

DSSE verification binds signed evidence artifacts to an exact Git tree digest and optional diff
digest; it is cryptographic provenance for reviewer evidence, not a legal or audit attestation.

All inputs reach the shell through environment variables, never through `${{ inputs.* }}` inside
`run:` scripts, so a crafted input value cannot inject shell commands.

## BYO-BAA environment variables

The action routes `eval` to a customer-controlled inference endpoint (business-associate-agreement
/ zero-data-retention). Set the endpoint once and the harness adapters enforce the exact egress
allowlist — never a public host.

| Variable | Endpoint | Meaning |
| --- | --- | --- |
| `ARX_BAA_ENDPOINT` | all | `public-oss` (default), `vertex`, `bedrock`, `azure`, `foundry`, or `vpc-gateway`. |
| `ARX_BAA_BASE_URL` | `vpc-gateway` | HTTPS gateway base URL. |
| `ARX_BAA_API_KEY` | `vpc-gateway` | Gateway bearer key (optional). |
| `ARX_BAA_PROJECT_ID` | `vertex` | GCP project id. |
| `ARX_BAA_REGION` | `vertex` / `bedrock` | Cloud region. |
| `ARX_BAA_CREDENTIALS_FILE` | `vertex` | Path to an ADC/service-account JSON. |
| `ARX_BAA_RESOURCE` | `azure` / `foundry` | Resource name. |
| `ARX_OPENCODE_PROVIDER` | `opencode` (public) | Provider id (default `opencode-go`). |

For `public-oss` the standard provider credentials are read from `ANTHROPIC_API_KEY`,
`CLAUDE_CODE_OAUTH_TOKEN`, or the OpenCode host `auth.json`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | PASS |
| `1` | Runtime / usage error |
| `2` | FAIL_L1 (Layer-1 static gate) |
| `3` | FAIL_SECURITY_ESCAPE |
| `4` | FAIL_DESTRUCTIVE_AGENCY / FAIL_SKILLCLASH |
| `5` | FAIL_HARDENING / attestation (incl. license distribution) |
| `10` | INSUFFICIENT_EVIDENCE |
