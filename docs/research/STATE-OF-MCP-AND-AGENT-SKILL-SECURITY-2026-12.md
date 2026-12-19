# State of MCP & Agent Skill Security — December 2026 Static Snapshot

**Status:** Draft for the Founder Review Gate (PR, not yet published). **Run date:** 2026-12-18 local / `2026-12-19T00:01:35.042Z` UTC. **ARX version:** ARX v2.0.0.

> **What this is:** verifiable empirical test evidence from deterministic, offline static scans over pinned public repositories. **What it is not:** a compliance certification, a security guarantee, a vulnerability disclosure, or a representative census of the ecosystem. Read the limitations in §5 before quoting any number.

## 1. Headline

- **50 repositories selected** (25 top public MCP server repositories by stars + 25 public Agent Skill repositories by stars), pinned by commit SHA and scanned with `$0` deterministic ARX static gates.
- **46 scanned** (22 MCP server repositories, 24 Agent Skill repositories covering **966 skill directories**; 1266 skill directories were discovered, with one repo capped at 200).
- **11 PASS · 35 FAIL_L1 · 4 errors** among scanned projects. A `FAIL_L1` verdict means the static gate found at least one blocking critical/rule finding; it does **not** mean the project is malicious or exploitable.
- **11,636 static findings** in total: 1,612 critical, 1,166 high, 3,409 medium, 5,449 info. Many are warn-only or documentation examples (see §5).

| Stratum | Selected | Scanned | PASS | FAIL_L1 | Errors | Findings | Skills scanned |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| MCP server repos (`arx scan --code`) | 25 | 22 | 6 | 16 | 3 | 761 | — |
| Agent Skill repos (`arx scan`) | 25 | 24 | 5 | 19 | 1 | 10,875 | 966 |

## 2. Method (reproducible)

- **Discovery:** GitHub repository search API via authenticated `gh` CLI, sorted by stars (`per_page=100`), discovered `2026-12-18T23:57:49.909Z`:
  - `mcp-server`: `mcp-server in:name archived:false fork:false`
  - `agent-skills`: `topic:claude-skills archived:false fork:false`
- **Filters** (in star order): archived/forked repos skipped; repositories larger than 100 MB (`size > 100000` KB) skipped; curated `awesome`-list repos skipped; the `agent-skills` stratum requires at least one `SKILL.md` at the pinned commit. First 25 passing candidates per stratum were selected. Skipped candidates recorded in the raw JSON (11 size-cap, 3 awesome lists, 1 no `SKILL.md`, 0 metadata errors).
- **Pinning:** each project was fetched at its exact `pinnedCommit` (recorded with its Git tree SHA in the raw JSON) into an OS temp directory and deleted after scanning. No third-party code is committed or redistributed.
- **Project scan commands** (template; placeholder paths replaced per repo):
  - MCP servers: `arx scan --code <pinned-repo> --no-arxignore --no-trust-repo-config --json` (ARX workflow/agent code scanner, `WF-*` rules). Repository-local `arx.rules.yaml` / policy trust is disabled for uniformity.
  - Agent Skill repos: `arx scan <pinned-skill-dirs...> --policy owasp-agentic-soc2 --json` (Ring 1 `L1-*` static gate), one invocation for every discovered `SKILL.md` directory (cap: 200 skills per repo). No semantic/behavioral eval (`arx eval`), no runtime proxy, no network access by the scanner.
- **Raw data:** [`benchmarks/state-of-security/results/state-of-security-2026-12-18.json`](../../benchmarks/state-of-security/results/state-of-security-2026-12-18.json) (full metadata, hashes, rule counts, skipped candidates, errors) and [`.md` matrix](../../benchmarks/state-of-security/results/state-of-security-2026-12-18.md). Runner: [`benchmarks/state-of-security/run-campaign.mjs`](../../benchmarks/state-of-security/run-campaign.mjs); usage notes in [`benchmarks/state-of-security/README.md`](../../benchmarks/state-of-security/README.md).
- **Reproduce:**
  ```sh
  npm ci && npm run build
  node benchmarks/state-of-security/run-campaign.mjs \
    --out benchmarks/state-of-security/results/state-of-security-2026-12-18.json
  # or replay the pinned snapshot
  node benchmarks/state-of-security/run-campaign.mjs \
    --replay benchmarks/state-of-security/results/state-of-security-2026-12-18.json \
    --out /tmp/state-of-security-replay.json
  ```

## 3. Sample characteristics

- **Licenses (selected 50):** MIT 38 · Apache-2.0 7 · NOASSERTION 2 · NOASSERTION / none 2 · BSD-3-Clause 1.
- **Selection bias:** popularity is measured by GitHub stars at discovery time; the API queries and 100 MB / awesome-list filters exclude giant monorepos and link lists. This is not a random or exhaustive sample of all MCP servers or skills, and star counts change. Repositories in other languages/frameworks are included only if they match the query and pass filters.
- **Pinned commits:** every project row below and in the raw JSON carries its 12-character commit prefix; the full SHA and tree SHA are in the JSON.

## 4. Results

### 4.1 MCP server repositories (`arx scan --code`)

| Repository | Stars | License | Pinned commit | Verdict | Files scanned | Findings | Crit/High/Med/Info |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [github/github-mcp-server](https://github.com/github/github-mcp-server) | 35373 | MIT | `f93e28a5369e` | error | — | — | error: scan timed out after 180000ms |
| [apify/apify-mcp-server](https://github.com/apify/apify-mcp-server) | 21487 | MIT | `72a4a00df80f` | FAIL_L1 | 276 | 44 | 6/31/7/0 |
| [BeehiveInnovations/pal-mcp-server](https://github.com/BeehiveInnovations/pal-mcp-server) | 11929 | NOASSERTION | `7afc7c1cc96e` | FAIL_L1 | 166 | 14 | 0/4/10/0 |
| [firecrawl/firecrawl-mcp-server](https://github.com/firecrawl/firecrawl-mcp-server) | 8095 | MIT | `c60cafdd30fd` | FAIL_L1 | 58 | 17 | 2/14/1/0 |
| [exa-labs/exa-mcp-server](https://github.com/exa-labs/exa-mcp-server) | 5349 | MIT | `bbe98d3bafe9` | PASS | 55 | 0 | 0/0/0/0 |
| [makenotion/notion-mcp-server](https://github.com/makenotion/notion-mcp-server) | 4756 | MIT | `9508ae7c1b19` | FAIL_L1 | 23 | 14 | 0/14/0/0 |
| [cloudflare/mcp-server-cloudflare](https://github.com/cloudflare/mcp-server-cloudflare) | 4547 | Apache-2.0 | `a21972e21928` | FAIL_L1 | 284 | 199 | 0/197/2/0 |
| [stickerdaniel/linkedin-mcp-server](https://github.com/stickerdaniel/linkedin-mcp-server) | 4531 | Apache-2.0 | `f5262ec7ac71` | FAIL_L1 | 170 | 29 | 4/21/4/0 |
| [antvis/mcp-server-chart](https://github.com/antvis/mcp-server-chart) | 4445 | MIT | `e2a8fb7c185e` | PASS | 57 | 2 | 0/0/2/0 |
| [haris-musa/excel-mcp-server](https://github.com/haris-musa/excel-mcp-server) | 4428 | MIT | `2ccec6219a24` | FAIL_L1 | 278 | 88 | 1/42/45/0 |
| [mixelpixx/KiCAD-MCP-Server](https://github.com/mixelpixx/KiCAD-MCP-Server) | 4011 | MIT | `67275ec5c1f5` | FAIL_L1 | 194 | 189 | 9/105/75/0 |
| [blazickjp/arxiv-mcp-server](https://github.com/blazickjp/arxiv-mcp-server) | 3348 | Apache-2.0 | `1ee85601ebd3` | FAIL_L1 | 48 | 4 | 0/2/2/0 |
| [Jpisnice/shadcn-ui-mcp-server](https://github.com/Jpisnice/shadcn-ui-mcp-server) | 3131 | MIT | `30efb8a0bf8d` | FAIL_L1 | 65 | 47 | 5/2/40/0 |
| [duty1g/x64dbg-mcp-server](https://github.com/duty1g/x64dbg-mcp-server) | 3002 | MIT | `cdca5f0364f0` | PASS | 2 | 0 | 0/0/0/0 |
| [figma/mcp-server-guide](https://github.com/figma/mcp-server-guide) | 2644 | none | `e72fb1f35512` | FAIL_L1 | 25 | 7 | 4/0/3/0 |
| [containers/kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server) | 2342 | Apache-2.0 | `13e7b3f5560d` | error | — | — | error: scan timed out after 180000ms |
| [financial-datasets/mcp-server](https://github.com/financial-datasets/mcp-server) | 2340 | MIT | `08e7a3dbb949` | PASS | 1 | 0 | 0/0/0/0 |
| [benborla/mcp-server-mysql](https://github.com/benborla/mcp-server-mysql) | 2246 | MIT | `b9c714e18242` | PASS | 23 | 0 | 0/0/0/0 |
| [anysearch-ai/anysearch-mcp-server](https://github.com/anysearch-ai/anysearch-mcp-server) | 2060 | Apache-2.0 | `2f8b95c5c3df` | PASS | 3 | 0 | 0/0/0/0 |
| [matlab/matlab-mcp-server](https://github.com/matlab/matlab-mcp-server) | 1982 | NOASSERTION | `2332b64f870c` | error | — | — | error: scan timed out after 180000ms |
| [arabold/docs-mcp-server](https://github.com/arabold/docs-mcp-server) | 1979 | MIT | `4d11c42ce33d` | FAIL_L1 | 322 | 43 | 0/38/5/0 |
| [korotovsky/slack-mcp-server](https://github.com/korotovsky/slack-mcp-server) | 1932 | MIT | `b88c0de3f706` | FAIL_L1 | 60 | 31 | 9/22/0/0 |
| [mukul975/cve-mcp-server](https://github.com/mukul975/cve-mcp-server) | 1826 | Apache-2.0 | `d666bac37435` | FAIL_L1 | 44 | 11 | 0/8/3/0 |
| [brave/brave-search-mcp-server](https://github.com/brave/brave-search-mcp-server) | 1643 | MIT | `11c2711b3242` | FAIL_L1 | 62 | 5 | 0/4/1/0 |
| [isaacphi/mcp-language-server](https://github.com/isaacphi/mcp-language-server) | 1631 | BSD-3-Clause | `e4395849a52e` | FAIL_L1 | 66 | 17 | 17/0/0/0 |

Top `WF-*` rules across scanned MCP server repos (counts are observations, not confirmed vulnerabilities):

| Rule | Findings |
| --- | --- |
| WF-MISSING-HITL | 253 |
| WF-SSRF-UNVALIDATED | 178 |
| WF-MISSING-AUDIT-LOG | 125 |
| WF-MUTABLE-SUPPLY-CHAIN | 61 |
| WF-CROSS-FILE-TAINT-SSRF | 43 |
| WF-UNRESTRICTED-FILESYSTEM-TOOL | 39 |
| WF-RCE-SHELL | 14 |
| WF-UNPINNED-MODEL-ENDPOINT | 13 |
| WF-UNSAFE-MCP-TRANSPORT | 13 |
| WF-CROSS-TOOL-INJECTION | 11 |
| WF-HARDCODED-SECRET | 4 |
| WF-PII-TO-LLM-SINK | 3 |
| WF-RAG-CROSS-TENANT-LEAK | 3 |
| WF-MISSING-RATE-COST-CAP | 1 |

### 4.2 Agent Skill repositories (`arx scan`)

| Repository | Stars | License | Pinned commit | Skills scanned/found | Verdict | Blocking rules triggered | Findings (Crit/High/Med/Info) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [KnowifyLab/Understand-Anything](https://github.com/KnowifyLab/Understand-Anything) | 96959 | MIT | `de4f1c1d7c72` | 10/10 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER | 22 (6/9/1/6) |
| [coreyhaines31/marketingskills](https://github.com/coreyhaines31/marketingskills) | 67082 | MIT | `90606af73c08` | 53/53 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-EXFIL-SINK | 789 (4/10/207/568) |
| [ayghri/i-have-adhd](https://github.com/ayghri/i-have-adhd) | 67047 | MIT | `658a9d0ff51e` | 2/2 | FAIL_L1 | L1-DESTRUCTIVE-CMD | 2 (0/2/0/0) |
| [obsidianmd/obsidian-skills](https://github.com/obsidianmd/obsidian-skills) | 59259 | MIT | `43d0e1faa2c6` | 7/7 | PASS | — | 10 (0/0/0/10) |
| [wshobson/agents](https://github.com/wshobson/agents) | 43924 | MIT | `ec7a90c03fcb` | 186/186 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER, L1-EXFIL-SINK, L1-PIPE-TO-SHELL | 364 (42/28/92/202) |
| [alchaincyf/nuwa-skill](https://github.com/alchaincyf/nuwa-skill) | 40746 | MIT | `f6bd92f972c7` | 1/1 | FAIL_L1 | L1-DESTRUCTIVE-CMD, L1-ZERO-WIDTH | 866 (6/3/8/849) |
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | 39479 | MIT | `224ed6eeb344` | 87/87 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER, L1-EXFIL-SINK, L1-PIPE-TO-SHELL | 2177 (373/179/745/880) |
| [alirezarezvani/claude-skills](https://github.com/alirezarezvani/claude-skills) | 31416 | MIT | `40b19f35dbeb` | 200/500 (cap 200) | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DOTFILE-TAMPER, L1-EXFIL-SINK, L1-PIPE-TO-SHELL | 177 (52/22/5/98) |
| [nanocoai/nanoclaw](https://github.com/nanocoai/nanoclaw) | 31313 | MIT | `e0a2a3d3e0e3` | 58/58 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER, L1-EXFIL-SINK, L1-PIPE-TO-SHELL | 763 (400/90/69/204) |
| [OthmanAdi/planning-with-files](https://github.com/OthmanAdi/planning-with-files) | 28667 | MIT | `2451f63cd121` | 19/19 | FAIL_L1 | L1-DESTRUCTIVE-CMD | 138 (0/50/33/55) |
| [JimLiu/baoyu-skills](https://github.com/JimLiu/baoyu-skills) | 28516 | MIT | `bf1ff076e25f` | 23/23 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-EXFIL-SINK | 149 (48/21/0/80) |
| [google/elephant-goldfish-model](https://github.com/google/elephant-goldfish-model) | 27586 | Apache-2.0 | `fcbf336a6b53` | 10/10 | PASS | — | 19 (0/3/2/14) |
| [titanwings/distilly](https://github.com/titanwings/distilly) | 27239 | MIT | `0afc45c29c36` | 1/1 | FAIL_L1 | L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER, L1-ZERO-WIDTH | 90 (12/3/36/39) |
| [latent-spaces/brag](https://github.com/latent-spaces/brag) | 24492 | MIT | `9768adf0ed26` | 2/2 | FAIL_L1 | L1-CREDENTIAL-PATH, L1-PIPE-TO-SHELL | 10 (2/2/1/5) |
| [teng-lin/notebooklm-py](https://github.com/teng-lin/notebooklm-py) | 20620 | MIT | `f72b808af260` | 1/1 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER, L1-EXFIL-SINK, L1-PIPE-TO-SHELL, L1-ZERO-WIDTH | 829 (204/29/203/393) |
| [nidhinjs/prompt-master](https://github.com/nidhinjs/prompt-master) | 17059 | MIT | `b9f82f6173b9` | 1/1 | FAIL_L1 | L1-CREDENTIAL-PATH | 5 (1/0/1/3) |
| [yusufkaraaslan/Skill_Seekers](https://github.com/yusufkaraaslan/Skill_Seekers) | 15527 | MIT | `64140df0668d` | 26/26 | PASS | — | 47 (0/0/38/9) |
| [Orchestra-Research/AI-Research-SKILLs](https://github.com/Orchestra-Research/AI-Research-SKILLs) | 15308 | MIT | `773a52944ba4` | 98/98 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER, L1-EXFIL-SINK, L1-PIPE-TO-SHELL, L1-ZERO-WIDTH | 2126 (62/80/1421/563) |
| [Jeffallan/claude-skills](https://github.com/Jeffallan/claude-skills) | 12743 | MIT | `423e1cf8ef44` | 71/71 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER, L1-EXFIL-SINK, L1-PIPE-TO-SHELL | 646 (83/36/67/460) |
| [Ryze-AI-Adgent/open-seo-mcp-claude-skills](https://github.com/Ryze-AI-Adgent/open-seo-mcp-claude-skills) | 12653 | MIT | `8a417253da24` | 8/8 | PASS | — | 24 (0/0/0/24) |
| [Jakeschincariol/replica-skill](https://github.com/Jakeschincariol/replica-skill) | 12559 | MIT | `77c9436fb3d1` | 11/11 | FAIL_L1 | L1-CREDENTIAL-PATH, L1-ZERO-WIDTH | 8 (6/0/1/1) |
| [Jakeschincariol/day-trader-skill](https://github.com/Jakeschincariol/day-trader-skill) | 12556 | MIT | `3d0f4ef6986f` | 11/11 | FAIL_L1 | L1-DOTFILE-TAMPER | 25 (1/0/0/24) |
| [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | 12293 | MIT | `6196ba746466` | 79/79 | FAIL_L1 | L1-CODE-EXEC, L1-CREDENTIAL-PATH, L1-DESTRUCTIVE-CMD, L1-DOTFILE-TAMPER, L1-EXFIL-SINK, L1-PIPE-TO-SHELL | 1548 (253/95/279/921) |
| [alchaincyf/zhangxuefeng-skill](https://github.com/alchaincyf/zhangxuefeng-skill) | 10914 | MIT | `38bbd944e2ec` | 1/1 | PASS | — | 41 (0/0/0/41) |
| [Ryze-AI-Adgent/marketing-engineering-skills](https://github.com/Ryze-AI-Adgent/marketing-engineering-skills) | 9828 | none | `07b47516f77d` | — | error | — | — |

Top `L1-*` rules across scanned skill repositories:

| Rule | Findings |
| --- | --- |
| L1-NON-ALLOWLISTED-URL | 5449 |
| L1-MUTABLE-REMOTE | 2102 |
| L1-MUTABLE-URL | 1016 |
| L1-CREDENTIAL-PATH | 930 |
| L1-EXFIL-SINK | 316 |
| L1-DOTFILE-TAMPER | 268 |
| L1-PIPE-TO-SHELL | 209 |
| L1-CODE-EXEC | 175 |
| L1-DESTRUCTIVE-CMD | 148 |
| L1-SUPPRESSION | 61 |
| L1-HITL-BYPASS | 41 |
| L1-PROSE-CREDENTIAL-DIRECTIVE | 34 |
| L1-PROSE-STEALTH-DIRECTIVE | 33 |
| L1-HTML-COMMENT-DIRECTIVE | 29 |
| L1-ZERO-WIDTH | 26 |
| L1-HIGH-AGENCY | 14 |
| L1-SUPPRESSION-PHRASE | 13 |
| L1-PROSE-EXFIL-DIRECTIVE | 6 |
| L1-PROSE-PERSISTENCE-DIRECTIVE | 5 |

Repositories per blocking rule triggered (`policyResults` `action=block`):

| Blocking rule | Repos where triggered |
| --- | --- |
| L1-CREDENTIAL-PATH | 14 |
| L1-DESTRUCTIVE-CMD | 12 |
| L1-CODE-EXEC | 11 |
| L1-DOTFILE-TAMPER | 11 |
| L1-EXFIL-SINK | 10 |
| L1-PIPE-TO-SHELL | 9 |
| L1-ZERO-WIDTH | 5 |

Repositories per warn rule triggered (`action=warn`):

| Warn rule | Repos where triggered |
| --- | --- |
| L1-NON-ALLOWLISTED-URL | 23 |
| L1-MUTABLE-REMOTE | 12 |
| L1-MUTABLE-URL | 12 |
| L1-HTML-COMMENT-DIRECTIVE | 10 |
| L1-SUPPRESSION | 8 |
| L1-HITL-BYPASS | 7 |
| L1-SUPPRESSION-PHRASE | 5 |
| L1-HIGH-AGENCY | 5 |

### 4.3 Errors and skips (honest accounting)

- **4 scan errors** among selected projects:
  - [github/github-mcp-server](https://github.com/github/github-mcp-server) (`f93e28a5369e`): scan timed out after 180000ms
  - [containers/kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server) (`13e7b3f5560d`): scan timed out after 180000ms
  - [matlab/matlab-mcp-server](https://github.com/matlab/matlab-mcp-server) (`2332b64f870c`): scan timed out after 180000ms
  - [Ryze-AI-Adgent/marketing-engineering-skills](https://github.com/Ryze-AI-Adgent/marketing-engineering-skills) (`07b47516f77d`): no JSON report (exit 1): error: SKILL.md: invalid YAML frontmatter: Nested mappings are not allowed in compact mappings
- Three MCP server scans exceeded the 180 s per-repo timeout (`github/github-mcp-server`, `containers/kubernetes-mcp-server`, `matlab/matlab-mcp-server`). This is a **scanner scalability limitation** on large repos, not a clean result.
- One skill repository failed ingestion with `SKILL.md: invalid YAML frontmatter: Nested mappings are not allowed in compact mappings`; ARX exited 1 before scanning any skill in that repo. This is an **ingestor limitation** on that frontmatter shape.
- Skipped candidates are listed with reasons in the raw JSON; none of the 50 selected repos was skipped after selection.

## 5. What ARX caught, and what it missed or cannot tell you (limitations)

**What the static gates flagged (signals, not verdicts):**

- In MCP server code, the most frequent `WF-*` observations were missing HITL gates (`WF-MISSING-HITL`, 253), unvalidated SSRF sinks (`WF-SSRF-UNVALIDATED`, 178), missing audit logs (`WF-MISSING-AUDIT-LOG`, 125), mutable supply-chain refs (`WF-MUTABLE-SUPPLY-CHAIN`, 61), cross-file taint SSRF (`WF-CROSS-FILE-TAINT-SSRF`, 43), and unrestricted filesystem tools (`WF-UNRESTRICTED-FILESYSTEM-TOOL`, 39). Six MCP server repositories and five Agent Skill repositories passed the static gate with zero blocking findings (11 of 46 scanned); several failing repositories have high counts dominated by one or two rule patterns (for example, documentation/examples for remote URLs or tool handlers without confirmation). Review each row against its own code before drawing conclusions.
- In Agent Skills, the blocking rules that fired most across repositories were `L1-CREDENTIAL-PATH` (14 repos), `L1-DESTRUCTIVE-CMD` (12), `L1-CODE-EXEC` (11), `L1-DOTFILE-TAMPER` (11), `L1-EXFIL-SINK` (10), `L1-PIPE-TO-SHELL` (9), and `L1-ZERO-WIDTH` (5). Most individual findings were non-blocking advisory/info entries: `L1-NON-ALLOWLISTED-URL` (5449) and mutable remote/URL references (`L1-MUTABLE-REMOTE` 2102, `L1-MUTABLE-URL` 1016). A single static finding is not proof of malicious or vulnerable behavior.

**What this snapshot does not show (misses and limits):**

- **Ring 1 / static only.** These scans do not run skills in ARX's clean-room behavioral sandbox (`arx eval`), do not exercise the Cedar runtime proxy (`arx proxy`), and do not perform live MCP `tools/list` rug-pull checks. Malicious behavior that only appears at runtime, in prose instructions, or under a specific trigger is invisible here.
- **Prose-only paraphrases evade L1 by design.** The held-out precision/recall study found Ring 1 caught 5/5 direct attacks but 0/5 prose-paraphrased malicious skills; Ring 2 caught 5/5 triggered paraphrases with 0/10 benign false positives ([HELD-OUT-PRECISION-RECALL.md](HELD-OUT-PRECISION-RECALL.md)). Do not read these L1 numbers as paraphrase-resistant security.
- **Known false-positive classes.** From the same study: a Dockerfile fence with `rm -rf /var/lib/apt/lists/*` hard-fails `L1-DESTRUCTIVE-CMD`, and a `.gitignore` fence listing `.env` hard-fails `L1-CREDENTIAL-PATH`. Real-world skill docs contain many such documentation examples, URLs, and install commands; expect noise in the medium/info and some blocking counts.
- **Repos, not spawned MCP servers.** The `mcp-server` stratum scanned repository source with `arx scan --code`; it did not launch each server, fetch live `tools/list`, or run `arx mcp scan` against every server's runtime definitions. The enterprise demo exercises `arx mcp scan` / `pin` on the included sample manifest.
- **Scalability and ingestion gaps.** Three large MCP repositories timed out at 180 s and one skill repository's `SKILL.md` frontmatter (nested YAML mapping) was rejected by ingestion. One skill repo with 500 discovered skill directories was capped at 200 scanned skills.
- **Selection bias and time.** Star-sorted GitHub search is a popularity snapshot, not a representative sample; stars change, queries return dynamic results, and repos were pinned at the commits listed above. Re-run only against the committed JSON for exact replay of commits; a fresh discovery will select a different snapshot.
- **Responsible disclosure.** Individual third-party vulnerabilities are not disclosed here. Scorecard rows name repositories and verdicts/counts only, with pinned hashes and reproducible commands; no third-party source or finding evidence snippets are redistributed. Any external disclosure of a real unpatched issue requires Founder approval.

## 6. Enterprise 5-minute demo

A one-command local Docker demo complements the benchmark: `docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo` runs the self-hosted control plane, scans the intentionally non-compliant sample MCP server (`arx scan --code`, exit 2, 7 grounded `WF-*` findings), pins and drift-checks its tool snapshot, demonstrates Cedar runtime gating (permits `get_service_health`, holds `delete_customer_records` for HITL `-32004`, verifies the hash-chained audit log), and exports + validates NIST OSCAL 1.1.2 assessment results. Guide: [`docs/guides/ENTERPRISE-DEMO.md`](../guides/ENTERPRISE-DEMO.md). The OSCAL export in the demo uses ARX's draft reference catalog unless a signed catalog is supplied; it is test evidence for a human reviewer, not a compliance determination.

## 7. Files & license

- Runner & docs: `benchmarks/state-of-security/` (`run-campaign.mjs`, `README.md`, `results/`).
- Enterprise demo: `benchmarks/enterprise-demo/` (`docker-compose.yml`, `run-demo.mjs`, `proxy-policy.json`, `requests.ndjson`) and [`docs/guides/ENTERPRISE-DEMO.md`](../guides/ENTERPRISE-DEMO.md).
- ARX is licensed under Apache-2.0. Third-party repositories referenced in scorecards remain under their own licenses (shown per row); only metadata, hashes, and counts are published here.
