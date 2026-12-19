# State of MCP & Agent Skill Security — public benchmark campaign

Reproducible `$0` static benchmark campaign over popular public MCP server repositories and Agent
Skill repositories. It exists to show what ARX's deterministic gates catch — and where they stop —
with pinned commits, hashes, and copy-pasteable commands.

- **Report:** [`docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md`](../../docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md)
- **Latest results:** [`results/state-of-security-2026-12-18.json`](results/state-of-security-2026-12-18.json)
  and [`results/state-of-security-2026-12-18.md`](results/state-of-security-2026-12-18.md)
- **Campaign runner:** [`run-campaign.mjs`](run-campaign.mjs)

## How the sample is selected

The runner queries GitHub's repository search API through the authenticated `gh` CLI, sorted by
stars (`per_page=100`), for two strata:

| Stratum | Search query | Target |
| --- | --- | --- |
| `mcp-server` | `mcp-server in:name archived:false fork:false` | first 25 passing candidates |
| `agent-skills` | `topic:claude-skills archived:false fork:false` | first 25 passing candidates |

Candidates are skipped (and recorded in `skippedCandidates`) when they are archived/forked, are
larger than 100 MB (`size > 100000` KB from the search API), look like curated `awesome` lists, or —
for the `agent-skills` stratum — contain no `SKILL.md` at the pinned commit. This is a popularity
snapshot, not a random sample of the ecosystem, and the filters intentionally exclude very large
monorepos.

## What is scanned

For each selected project the runner fetches the exact pinned commit into an OS temp directory,
records the commit SHA and Git tree SHA, scans static files offline, and deletes the checkout.

- **MCP server repositories:** `arx scan --code <repo> --no-arxignore --no-trust-repo-config --json`
  (multi-language workflow/agent scanner, `WF-*` rules). Third-party `arx.rules.yaml` / policy files
  are ignored so every repository is scanned with ARX defaults.
- **Agent Skill repositories:** every discovered skill directory (`SKILL.md` root, max 200 per
  repo) is passed to `arx scan <dirs...> --policy owasp-agentic-soc2 --json` (Ring 1 `L1-*` static
  gate). No behavioral eval (`arx eval`) or runtime proxy is run.

Scans are static, deterministic, and offline: no third-party code is executed, and no network
calls are made by the scanner.

## Reproduce

Prerequisites: Node.js 24+, a built ARX CLI (`npm ci && npm run build`), `git`, and `gh` (signed in
for discovery via the GitHub API). Network access is needed only to query GitHub and fetch the
pinned repositories into temp storage.

```sh
# Fresh discovery + scan (selection and stars reflect the moment you run it)
node benchmarks/state-of-security/run-campaign.mjs \
  --out benchmarks/state-of-security/results/state-of-security-2026-12-18.json

# Replay the pinned snapshot (fetches each exact pinnedCommit and re-scans)
node benchmarks/state-of-security/run-campaign.mjs \
  --replay benchmarks/state-of-security/results/state-of-security-2026-12-18.json \
  --out /tmp/state-of-security-replay.json

# Quick smoke test (2 projects per stratum)
node benchmarks/state-of-security/run-campaign.mjs --limit 2 --out /tmp/state-of-security-smoke.json
```

`--replay` compares per-project results against the original run and prints any drift at the end
of the JSON output. Findings include only rule IDs and counts by severity — never third-party source
or finding evidence snippets.

## Responsible disclosure and licensing

- Third-party repositories are fetched only into temporary storage and deleted; **no third-party
  code is redistributed** in this repository.
- The committed outputs contain only repository metadata, license identifiers, pinned commit/tree
  hashes, `SKILL.md` content digests, scan command templates, exit codes, and rule/severity counts.
- A static finding is not proof of a vulnerability or malicious intent. Some rules are warn-only,
  some flag documentation examples (`curl -X POST`, `pip install`, mutable URLs), and static gates
  cannot see runtime behavior or prose-only intent. See the report's limitations section.
- Unpatched third-party vulnerabilities are not disclosed individually; only aggregate scorecards
  and reproducible commands are published. Any external disclosure requires Founder approval.
