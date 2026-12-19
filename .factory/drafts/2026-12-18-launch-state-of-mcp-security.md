# DRAFT — Launch post: State of MCP & Agent Skill Security (December 2026)

> **Status: DRAFT ONLY — Founder approval required before posting anywhere** (GitHub release/discussion, social, HN, Reddit, newsletter). herald never auto-publishes. Wait for PR #37 to merge, then replace `{{REPORT_URL}}` with the live report URL and confirm numbers match the merged report. No fake compliance claims; keep the caveats.

## Suggested title

**State of MCP & Agent Skill Security — December 2026: a reproducible static scan of 50 public MCP server and Agent Skill repositories**

## Long-form post

We ran ARX v2.0.0's deterministic static gates over 50 of the most-starred public MCP server and Agent Skill repositories and published the full method, pinned commits, hashes, per-project scorecards, and caveats.

**What we did**
- Selected 25 MCP server repos (`mcp-server in:name`, GitHub stars desc) and 25 Agent Skill repos (`topic:claude-skills`, stars desc) via the GitHub search API on 2026-12-18 UTC.
- Skipped archived/forked repos, repos larger than 100 MB, curated "awesome" lists, and skill repos with no `SKILL.md` at the pinned commit. Pinned every selected commit; cloned into temporary storage, scanned offline, and deleted the checkouts. No third-party code is redistributed.
- Scanned MCP server repos with `arx scan --code` (`WF-*` workflow/agent rules) and every discovered skill directory (966 scanned across 24 repos; one repo capped at 200) with `arx scan --policy owasp-agentic-soc2` (`L1-*` Ring 1 static gate). All scans are `$0`, deterministic, and offline.

**What we observed**
- 46 of 50 projects scanned cleanly; 4 did not produce a result: 3 large MCP repos exceeded our 180-second timeout, and 1 skill repo failed ingestion on nested YAML in `SKILL.md` frontmatter. Both are scanner limitations, reported rather than hidden.
- **11 PASS · 35 FAIL_L1 · 4 errors** among the 46 scanned projects (6 PASS / 16 FAIL_L1 / 3 errors for MCP servers; 5 PASS / 19 FAIL_L1 / 1 error for Agent Skills). `FAIL_L1` means at least one blocking static finding, not that a project is malicious or exploitable.
- 11,636 static findings (1,612 critical · 1,166 high · 3,409 medium · 5,449 info). Most are non-blocking advisory/info entries — e.g. `L1-NON-ALLOWLISTED-URL` (5,449), `L1-MUTABLE-REMOTE` (2,102), `L1-MUTABLE-URL` (1,016).
- Top MCP code signals: `WF-MISSING-HITL` (253), `WF-SSRF-UNVALIDATED` (178), `WF-MISSING-AUDIT-LOG` (125), `WF-MUTABLE-SUPPLY-CHAIN` (61), `WF-CROSS-FILE-TAINT-SSRF` (43), `WF-UNRESTRICTED-FILESYSTEM-TOOL` (39).
- Blocking rules that fired across the most Agent Skill repos: `L1-CREDENTIAL-PATH` (14 repos), `L1-DESTRUCTIVE-CMD` (12), `L1-CODE-EXEC` (11), `L1-DOTFILE-TAMPER` (11), `L1-EXFIL-SINK` (10), `L1-PIPE-TO-SHELL` (9), `L1-ZERO-WIDTH` (5).

**What this is not (read before quoting numbers)**
- Not a vulnerability census or disclosure. The pending report is a draft for the Founder Gate; scorecards name repos with verdicts and rule counts only, no exploit details or third-party source.
- Static only (Ring 1 / `arx scan --code`): we did not run behavioral evals (`arx eval`), the Cedar runtime proxy, or live MCP `tools/list` checks. Prose-paraphrased attacks evade L1 by design — our held-out study caught 5/5 direct attacks and 0/5 prose paraphrases with Ring 1, while triggered Ring 2 caught 5/5 with 0/10 benign false positives.
- Known false positives exist (e.g. `rm -rf` in a Dockerfile cleanup fence, `.env` in a `.gitignore` fence, docs containing `curl -X POST` or `pip install`). A static finding is a signal for a human reviewer, not proof.
- Star-sorted GitHub search is a popularity snapshot with selection filters, not a representative sample; stars change and pinned commits are listed so anyone can replay the exact snapshot.
- ARX emits verifiable empirical test evidence for a human reviewer; it is not a compliance certification or a security guarantee.

**Reproduce / try it**
- Report: {{REPORT_URL}} · raw JSON + runner: `benchmarks/state-of-security/`
- Replay the pinned snapshot: `node benchmarks/state-of-security/run-campaign.mjs --replay benchmarks/state-of-security/results/state-of-security-2026-12-18.json --out /tmp/replay.json`
- One-command local enterprise demo: `docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo` (self-hosted control plane + sample MCP server + Cedar proxy + OSCAL 1.1.2 export).
- If you maintain skills or MCP servers, we'd value raw friction/false-positive reports from running `npx @arx-sec/cli scan` on your own repo (issue template / reply here).

## Short version (social / 280–500 chars)

We scanned 50 of the most-starred public MCP server & Agent Skill repos with ARX v2.0.0's $0 deterministic static gates: 46 scanned, 11 PASS / 35 FAIL_L1, 4 documented errors (timeouts/YAML ingestion). Full method, pinned commits, hashes, scorecards & limitations: {{REPORT_URL}} — static signals, not a vulnerability census; reproducible and open to replay.

## Internal notes (do not include in public post)

- Link to draft report file: `docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md` (PR #37).
- Keep the 4 errors and the static-only caveats visible in any public version; they are part of the credibility boundary.
