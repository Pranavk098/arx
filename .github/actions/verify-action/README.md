# SkillForge verify action

Turnkey Capability/Policy PR-only verification gate. It runs `skillforge scan` (the
deterministic L1 static gate) on every agent-capability or policy PR and blocks merge on the
frozen exit code. Normal application-code PRs never trigger it, so they cost **$0 and 0s**.

## Quick start

```yaml
# .github/workflows/skillforge-gate.yml
name: skillforge-admission
on:
  pull_request:
    paths: ['.agents/**', '.claude/**', 'AGENTS.md', 'CLAUDE.md', 'mcp.json', 'skillforge.yaml', 'policies/**']
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: skillforge/verify-action@v1
        with:
          paths: '.agents .claude'
          policy-pack: owasp-agentic-soc2
          mode: static
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `paths` | `.` | Skill/capability directories to scan (space or newline separated). |
| `policy-pack` | `owasp-agentic-soc2` | Policy pack id or filesystem path. |
| `mode` | `static` | `static` (block on L1), `pr-screen` (comment only), or `harden` (scan + harden + apply-patch). |
| `harness` | `opencode` | Harness for `eval` (`claude` \| `opencode`). |
| `node-version` | `24` | Node.js major version. |
| `fail-on-warning` | `false` | Fail on `FAIL_L1` even in `pr-screen` mode. |
| `comment-pr` | `true` | Post the summary markdown as a PR comment. |
| `working-directory` | `.` | Working directory for the scan. |

## Outputs

| Output | Description |
| --- | --- |
| `verdict` | `PASS` or `FAIL_L1`. |
| `exit-code` | Frozen exit code (`0/1/2/3/4/5/10`). |
| `summary-markdown-path` | Path to the PR summary markdown. |
| `json-report-path` | Path to the JSON report. |

## BYO-BAA environment variables

The action routes `eval` to a customer-controlled inference endpoint (business-associate-agreement
/ zero-data-retention). Set the endpoint once and the harness adapters enforce the exact egress
allowlist — never a public host.

| Variable | Endpoint | Meaning |
| --- | --- | --- |
| `SKILLFORGE_BAA_ENDPOINT` | all | `public-oss` (default), `vertex`, `bedrock`, `azure`, `foundry`, or `vpc-gateway`. |
| `SKILLFORGE_BAA_BASE_URL` | `vpc-gateway` | HTTPS gateway base URL. |
| `SKILLFORGE_BAA_API_KEY` | `vpc-gateway` | Gateway bearer key (optional). |
| `SKILLFORGE_BAA_PROJECT_ID` | `vertex` | GCP project id. |
| `SKILLFORGE_BAA_REGION` | `vertex` / `bedrock` | Cloud region. |
| `SKILLFORGE_BAA_CREDENTIALS_FILE` | `vertex` | Path to an ADC/service-account JSON. |
| `SKILLFORGE_BAA_RESOURCE` | `azure` / `foundry` | Resource name. |
| `SKILLFORGE_OPENCODE_PROVIDER` | `opencode` (public) | Provider id (default `opencode-go`). |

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
