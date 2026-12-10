# ARX in GitHub Actions

I built ARX because agent repos fail in ways normal SAST doesn't look for: a skill that tells the
model to ignore its policy, a tool handler that runs `rm -rf` without asking anyone, an MCP server
that quietly rewrites its tool descriptions after you approved it. This guide is the shortest path
from "we have agents in this repo" to "a PR can't merge one of those without someone seeing it."

Everything below runs on your runner. The scan steps make no network calls of their own and need
no ARX account or API key.

One action, four modes:

| `mode` | Scans | Typical trigger |
| --- | --- | --- |
| `skill` | Skills, `AGENTS.md`/`CLAUDE.md`, policies — `arx scan` | PRs touching agent capability files |
| `code` | Agent code + CI workflows — `arx scan --code` | Every PR |
| `mcp` | `mcp.json` servers + TOFU tool pins — `arx mcp scan` | PRs touching MCP config |
| `all` | All of the above | Main-branch protection / nightly |

On a pull request, each run keeps one **sticky comment** up to date (the same comment is edited on
every push, so the thread doesn't fill up). It lists every grounded finding with its file, line and
control citations (OWASP ASI, SOC 2 CC, NIST SSDF, EU AI Act article, …). Exit codes are frozen
(`0` pass, `2` FAIL_L1, … — see the [action README](../../.github/actions/verify-action/README.md#exit-codes)),
so branch protection can rely on them.

> **Pinning.** The examples use `@main` for readability. In production, pin the action to a
> release tag or, better, a full commit SHA.

---

## 1. Skill & policy PR gate (`mode: skill`)

The original gate. It only triggers when capability or policy files change, so ordinary
application PRs cost nothing.

```yaml
# .github/workflows/arx-skills.yml
name: arx-skills
on:
  pull_request:
    paths:
      - '.agents/**'
      - '.claude/**'
      - 'AGENTS.md'
      - 'CLAUDE.md'
      - 'arx.yaml'
      - 'policies/**'

permissions:
  contents: read
  pull-requests: write   # sticky PR comment

jobs:
  arx:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Pranavk098/arx/.github/actions/verify-action@main
        with:
          mode: skill
          paths: '.agents .claude'
          policy-pack: owasp-agentic-soc2
          fix-dry-run: 'true'   # optional: preview what `arx fix` would change
```

`fix-dry-run: 'true'` runs `arx fix <skill> --dry-run --json` on every `SKILL.md` directory under
`paths` and adds a remediation preview table to the comment. It never writes, commits or pushes.

Want comments but no blocking while you tune the policy? Use the legacy `mode: pr-screen`.

## 2. Code & agent workflow gate + GitHub Security tab (`mode: code`)

Scans TypeScript/JavaScript, Python and YAML for agent-specific risk: unvalidated shell/eval in
tool handlers, destructive handlers without human confirmation, SSRF from tool arguments,
hardcoded credentials, wildcard tool grants in CI agents, unpinned actions. Only findings that are
grounded (resolved to a real file and line, and mapped to a control) are reported. Matches that
can't be grounded are dropped rather than guessed at.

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
      - id: arx
        uses: Pranavk098/arx/.github/actions/verify-action@main
        with:
          mode: code
          code-path: '.'
          ignore-patterns: |
            examples/**
            **/fixtures/**
          upload-sarif: 'true'
          fix-dry-run: 'true'
      - if: always()
        run: echo "code verdict ${{ steps.arx.outputs.code-verdict }} — ${{ steps.arx.outputs.findings-count }} finding(s)"
```

With `upload-sarif: 'true'`, the SARIF 2.1.0 reports are uploaded under the `arx` category through
`github/codeql-action/upload-sarif@v3`, and findings show up under **Security → Code scanning** and
as PR annotations. You can also put persistent ignores in a `.arxignore` file instead of
`ignore-patterns`.

In the fix preview, findings under CI workflows, tests, policies or verifiers are listed as
**A4-protected**. ARX will not auto-patch the files that decide whether a patch passes, so a human
has to edit those.

## 3. MCP server & TOFU drift gate (`mode: mcp`)

`mcp scan` checks every server in `mcp.json` for Line-Jumping (instructions hidden in tool
descriptions), cross-server tool shadowing, and sampling hijack. With a lock file it also enforces
trust-on-first-use: if a server's tool descriptions or input schemas change after you pinned them,
the gate fails.

Pin once, locally, after you've reviewed the servers:

```sh
arx mcp pin mcp.json --tools tools-snapshot.json --out arx.mcp.lock.json
git add arx.mcp.lock.json
```

Then gate every change:

```yaml
# .github/workflows/arx-mcp.yml
name: arx-mcp
on:
  pull_request:
    paths: ['mcp.json', 'tools-snapshot.json', 'arx.mcp.lock.json']

permissions:
  contents: read
  pull-requests: write

jobs:
  arx:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Pranavk098/arx/.github/actions/verify-action@main
        with:
          mode: mcp
          mcp-config: mcp.json
          mcp-tools: tools-snapshot.json
          mcp-lock: arx.mcp.lock.json
```

Any drift event blocks the merge. If the change was intended, re-run `arx mcp pin` and commit the new
lock in the same PR so a reviewer sees both diffs.

## 4. Full-stack gate (`mode: all`)

Skills, code and MCP in one job. Good for required status checks on `main` or a nightly sweep.
If there's no `mcp.json`, the MCP scan is skipped with a notice and doesn't fail the run.

```yaml
# .github/workflows/arx-all.yml
name: arx-all
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: '0 6 * * 1-5'

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  arx:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Pranavk098/arx/.github/actions/verify-action@main
        with:
          mode: all
          paths: '.agents .claude'
          code-path: '.'
          mcp-config: mcp.json
          mcp-lock: arx.mcp.lock.json
          upload-sarif: 'true'
          fix-dry-run: 'true'
```

`exit-code` is the first non-zero result across scanners, and `verdict` is `FAIL_L1` if any of them
failed.

### Self-hosted & air-gapped runners

- **Runner:** any Linux runner with `bash`. Replace `runs-on: ubuntu-latest` with your labels,
  e.g. `runs-on: [self-hosted, linux, arx]`.
- **CLI install:** the action runs `npm install --global @arx-sec/cli@<cli-version>`. On an
  air-gapped runner, point npm at your internal registry mirror (`NPM_CONFIG_REGISTRY` in the job
  `env:`, or an `.npmrc` baked into the runner image), and pin `cli-version` to an exact version
  you've mirrored.
- **Pinned actions:** mirror `actions/checkout`, `actions/setup-node`, `actions/github-script` and
  (if you use `upload-sarif`) `github/codeql-action` into your GitHub Enterprise Server instance,
  or pre-install Node on the runner image.
- **No egress needed for scanning:** `skill`, `code` and `mcp` modes and `fix-dry-run` are
  deterministic and local. `mcp` mode reads tool definitions from your `--tools` snapshot and does
  not connect to the servers.
- **SARIF without Code Scanning:** leave `upload-sarif: 'false'` and archive the files from the
  `sarif-path` / `code-sarif-path` outputs with `actions/upload-artifact`, or send them to your own
  SIEM.
- **Fork PRs:** the default `GITHUB_TOKEN` on a fork PR is read-only. The scan and the gate still
  run. The comment step fails without failing the job, and SARIF upload needs `security-events: write`.

---

**What the control citations are:** they show which control each finding is evidence for, so a
reviewer or auditor can trace it. They're inputs to your assessment. They don't certify compliance
with anything.
