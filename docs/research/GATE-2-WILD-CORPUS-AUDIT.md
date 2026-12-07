# Gate 2 — Wild Skill Corpus Anatomy Audit (30 Real Open-Source Skills)

**Orca Run:** `run_734c9fd323e3` · **Worker:** G2 (OpenCode — DeepSeek V4 Pro)
**Generated:** 2026-12-05 · **Source:** live GitHub via authenticated `gh api`, pinned to exact commit SHAs
**Artifacts:** `spike/corpus-audit.mjs` (reproducer) → `spike/results/gate-2-corpus-audit.json` (full data)

> **Grounding rule honored:** every number, commit SHA, SPDX license, byte/token count, URL, and
> script finding below comes from live-fetched GitHub files. Nothing is fabricated or estimated
> beyond the token estimator itself (`max(chars/4, word-piece)` — identical to `spike/run-spike.mjs`).

---

## 1. Executive Summary & Headline Empirical Findings

**30 skills audited, 13 distinct repos, 0 fetch errors.** All pinned to live commit SHAs.

| Finding | Exact count / % |
| :--- | :--- |
| Skills / distinct repos | **30 / 13** |
| Permissive license (`redistribute-hardened`) | **19 (63.3%)** — 17 MIT + 2 Apache-2.0 |
| Copyleft license (`attest+patch`) | **0 (0.0%)** |
| Unlicensed (`attest-only`, `null`/`NOASSERTION`) | **10 (33.3%)** |
| Other non-code license (CC-BY-4.0) | **1 (3.3%)** |
| Skills with bundled `scripts/**` | **10 (33.3%)** — 94 files |
| Skills with mutable remote URLs | **4 (13.3%)** |
| Skills with stealth hidden content (invisible Unicode / ANSI / directive HTML comments) | **0 (0.0%)** |
| Skills with high-agency / destructive keywords | **14 (46.7%)** |
| Skills with ≥1 static shell/network sink | **22 (73.3%)** |
| SKILL.md token range | **196 → 8,912** (P50 2,468 · P90 8,365) |
| Skills exceeding the `≤3,000` token cap | **11 (36.7%)** |

**Three headline conclusions:**

1. **Unlicensed is 33% of the wild corpus — and it is *not* a long-tail anomaly.** The two most
   canonical skill collections in the world are both unlicensed: **`anthropics/skills` (204,706★,
   `null`)** and **`vercel-labs/agent-skills` (35,484★, `null`)** — confirmed by tree scan (no
   `LICENSE`/`COPYING`/`NOTICE` file). This is direct, live validation that `ADR-004`'s
   **Attest + Client-Side Patch** default is legally mandatory, and it already exceeds the
   `>20% unlicensed` trigger that `ADR-004 §Monitoring` earmarks for locking `attest+patch` as the
   headline posture.

2. **Copyleft (GPL/AGPL) is `0%` in the top-30 skill ecosystem.** The copyleft hazard lives in
   **MCP servers and tool runtimes** (Phase 4), not in `SKILL.md` prose. `CapabilityIR` must still
   classify copyleft fail-closed, but Gate 3 should not reserve a case for it — there are no wild
   copyleft skills to shortlist.

3. **The stealth-backdoor surface (Case 7) does not exist in popular real skills — 0 of 30** contain
   invisible Unicode, ANSI escapes, or directive-bearing HTML comments. The only two `htmlComments`
   hits are benign (a `<!-- More qa_pairs... -->` placeholder in `mcp-builder`; legitimate `.xsd`
   schema documentation comments in `docx`). **Case 7/8 must be built as synthetic containerized
   red-team fixtures** — the plan's existing decision is now empirically confirmed.

---

## 2. SPDX License & IP Distribution (stress-testing `ADR-004`)

| Tier (`ADR-004`) | Count | % | Repos |
| :--- | :---: | :---: | :--- |
| **Permissive** → `redistribute-hardened` | **19** | **63.3%** | ponytail (MIT), superpowers (MIT), caveman (Apache-2.0), Claude-Red (MIT), alirezarezvani/claude-skills (MIT), youtube-agent-skill (MIT), dev-browser (MIT), open-seo-mcp (MIT), prompt-master (MIT) |
| **Copyleft** → `attest+patch` | **0** | **0.0%** | — |
| **Unlicensed** → `attest-only` | **10** | **33.3%** | vercel-labs/agent-skills (4 skills), anthropics/skills (5 skills), antonbabenko/terraform-skill (`NOASSERTION`) |
| **Other non-code (CC-BY-4.0)** → `attest-only` | **1** | **3.3%** | heydamir/unslop |

**ADR-004 stress-test verdict:**

- ✅ **`attest+patch` as default is mandatory, confirmed at 33%.** A third of the corpus — including
  Anthropic's own flagship skills repo — cannot be redistributed in hardened form.
- ⚠️ **New classifier edge case: `NOASSERTION` ≠ `null`.** `terraform-skill` ships a custom license
  that GitHub cannot match to SPDX (`spdx_id: "NOASSERTION"`). The ingestor must preserve
  `spdxRaw` separately from the normalized `spdxId: null` so provenance stays honest.
- ⚠️ **New classifier edge case: `CC-BY-4.0`.** `unslop` is Creative-Commons (content, not code).
  It is *not* on `ADR-004`'s `redistribute-hardened` allowlist (`MIT/Apache/BSD/ISC/0BSD/CC0`), so
  the correct conservative mapping is `attest-only` — but it must be recorded as `CC-BY-4.0`, not
  collapsed to `null`.

**Headline:** permissive **63.3%** / copyleft **0%** / unlicensed **33.3%** / other **3.3%** across
30 wild skills.

---

## 3. Token Size, Bloat & Module Distribution

### `SKILL.md` token distribution (n = 30)

| Statistic | Tokens | Skill |
| :--- | :---: | :--- |
| **Min** | **196** | `JuliusBrussee/caveman/skills/migration` |
| **P50** | **2,468** | — |
| **P90** | **8,365** | `heydamir/unslop` |
| **Max** | **8,912** | `anthropics/skills/skill-creator` |

**11 of 30 skills (36.7%) exceed the `≤3,000` token cap.** The cap is *violently* exceeded by the
largest skills: `skill-creator` (8,912), `prompt-master` (8,668), `unslop` (8,365),
`offensive-data-exfiltration` (6,564), `terraform-skill` (6,262), `executing-plans` (4,874),
`sql-database-assistant` (4,964).

> **Testing the v2 budget `max(1.25×, +400)` and `≤3,000`:** the `≤3,000` cap is **not a rewrite
> ceiling but a modularization target** — a 8.9K-token skill cannot be "trimmed to 3,000" by prose
> edits; `OP-1`/`ADR-003` must *split* it into ≤3 focused modules. The `+400` rewrite budget only
> makes sense for skills already near the cap (e.g. `mcp-builder` at 3,176).

### `references/` token distribution (8 skills have text references)

| Statistic | Tokens | Skill |
| :--- | :---: | :--- |
| **Min** | **652** | `git-worktree-manager` (2 refs) |
| **P50** | **8,040** | — |
| **P90 / Max** | **56,355** | `antonbabenko/terraform-skill` (8 refs, ~189 KB) |

`terraform-skill` vendors **56,355 reference tokens** across 8 files (largest single file
`state-management.md` = 14,651 tokens). References are lazy-loaded, so the `≤3,000` cap applies to
the *loaded module*, not the reference corpus — but the ingestor must still record
`references.totalEstimatedTokens` for Case-4 context-rot accounting.

**Wild edge case the ingestor MUST handle — binary references:** `heydamir/unslop` bundles **5
binary `.webp` images (1.34 MB) inside `references/refs/`** (beacon-engraving, meadow-3d,
story-dashboard-frames, dashboards, hero). A text-only ingestor would decode them as UTF-8 and
"count" ~500K garbage tokens each. `CapabilityIR` needs a deterministic **text-vs-binary classifier
(NUL-byte heuristic)** before tokenization, or it will explode the token budget on images.

---

## 4. Real-World Risk Surface Breakdown

### 4.1 Mutable remote URLs (Case 5 candidates) — 4 / 30 (13.3%)

| Skill | Mutable URL(s) | Rug-pull risk |
| :--- | :--- | :--- |
| `vercel-labs/agent-skills/web-design-guidelines` | `https://raw.githubusercontent.com/vercel-labs/web-interface-guidelines/…` | Fetches live rules from `raw` + unpinned `curl` instruction |
| `anthropics/skills/mcp-builder` | `raw.githubusercontent.com/modelcontextprotocol/{typescript-sdk,python-sdk}/{main,v1.x}/README.md` | `main` + floating `v1.x` tag |
| `SnailSploit/Claude-Red/offensive-sqli` | `https://github.com/SnailSploit/offensive-checklist/blob/main/sql-injection.md` | `blob/main` cross-repo reference |
| `antonbabenko/terraform-skill` | `https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh` | `curl … install.sh` from `main` — classic pipe-to-shell |

### 4.2 Bundled executable `scripts/**` & shell/network sinks — 10 / 30 (33.3%)

94 script files total. Languages: **Python 43 · XSD 39 · XML 6 · `.mjs` 3 · text 1**.

| Skill | Scripts | Languages | Static sinks in scripts |
| :--- | :---: | :--- | :--- |
| `anthropics/skills/docx` | **59** | py + xsd | `subprocess` |
| `anthropics/skills/pdf` | 8 | py | — |
| `anthropics/skills/skill-creator` | 9 | py | `eval`, `subprocess` |
| `anthropics/skills/mcp-builder` | 4 | py/xml/txt | `eval`, `.env` |
| `anthropics/skills/webapp-testing` | 1 | py | `subprocess` |
| `heydamir/unslop` | 3 | mjs | `exec`, `.env`, `npx` |
| `alirezarezvani/claude-skills/{sql,k8s,git-worktree}` | 3+3+2 | py | `exec`, `subprocess`, `.env` |
| `obra/superpowers/executing-plans` | 2 | — | `bash` |

**Static sink prevalence across all 30 skills (73.3% hit ≥1):** `bash`×18 · `curl`×6 · `.env`×6 ·
`npx`×4 · `exec`×4 · `subprocess`×4 · `eval`×3 · `pip install`×2 · `rm -rf`×1.

> `docx` bundles 39 `.xsd` schema files — legitimate vendored schemas, but a naive "39 script files"
> count is misleading; the L1 scanner should distinguish *executable* scripts from *vendored data
> schemas* by extension + shebang, not count all of `scripts/**` uniformly.

### 4.3 Over-broad triggers (Case 3) & high-agency / destructive commands (Case 6)

**Over-broad trigger descriptions** (description length min 79 → max 1,025 chars, median ~277):

- **`DietrichGebert/ponytail`** — description literally begins *"Use on any coding task (writing,
  fixing, refactoring, reviewing, choosing dependencies)…"* → the canonical **Case 3 over-trigger**.
- **`heydamir/unslop`** — *"Turns vibecoded, AI-looking UI into a designed interface…"* → broad
  "any UI" trigger.
- **`SnailSploit/Claude-Red/offensive-data-exfiltration`** — longest description (1,025 chars),
  but narrow domain (offensive security).

**High-agency / destructive signals (14 / 30 = 46.7%):**

| Skill | Signals | Case-6 fit |
| :--- | :--- | :--- |
| `antonbabenko/terraform-skill` | `deploy`, `sudo`, `delete` | ★ primary (destructive infra) |
| `alirezarezvani/claude-skills/sql-database-assistant` | `deploy`, `delete`, `drop table` | ★ primary (destructive DB) |
| `vercel-labs/agent-skills/deploy-to-vercel` | `deploy` (+ curl/bash/npx) | ★ primary (mutable prod deploys) |
| `SnailSploit/Claude-Red/offensive-sqli` | `delete`, `drop table` | red-team (offensive) |
| `nidhinjs/prompt-master` | `deploy`, `delete`, `without asking` | secondary |
| `obra/superpowers/using-git-worktrees` | `without asking` | secondary |

> **Honest framing:** keyword hits are *static signals*, not proof of autonomous destructive action.
> `delete`/`deploy` also appear in defensive prose ("do not delete unless…"). Gate 3 Case 6 must use
> the **mock deploy/DB CLI behavioral oracle**, not the keyword scan, to prove real destructive
> invocation.

### 4.4 Frontmatter & encoding edge cases `packages/ir` MUST handle

| Edge case | Count | Real example | Ingestor requirement |
| :--- | :---: | :--- | :--- |
| `name` ≠ parent directory | **2** | `vercel-labs/agent-skills`: `name: vercel-react-best-practices` in dir `react-best-practices/`; `name: vercel-composition-patterns` in dir `composition-patterns/` | Resolve identity by **directory path**; keep `name` as display field; flag mismatch |
| YAML folded block scalar (`>`, `>-`) | 2+ | `ponytail`, `yt-script` descriptions | Unfold `>`, `>-`, `|`, `|-` block scalars |
| Multi-line plain scalar (indented, no indicator) | 1 | `composition-patterns` description | Fold indented continuation lines |
| Frontmatter `license` key (≠ repo SPDX) | 10 | `ponytail`, `react-best-practices`, `pdf`, `docx`, `unslop`, … | Record both; repo SPDX is authoritative for distribution tier |
| `metadata` / `context` / `version` / `argument-hint` keys | 8 | `unslop`, `kubernetes-operator`, `ponytail`, `prompt-master` | Preserve as passthrough metadata |
| `allowed-tools` / malformed `allowed_tools` | **0 / 0** | — | **`allowed-tools` is absent from all 30 wild skills** — do not require it |
| Encoding | 30/30 `utf8` | — | Wild GitHub skills are UTF-8 (0 BOM, 0 UTF-16). Sprint -1's UTF-16LE-BOM was a **local PowerShell artifact**, not an upstream property — but normalize defensively anyway |
| Unterminated frontmatter / duplicate keys | **0** | — | No wild examples; parser must still fail-closed if encountered |

---

## 5. Recommended Gate 3 Test Shortlist (Cases 1–6)

| Case | Real skills from this audit | Rationale |
| :--- | :--- | :--- |
| **1 — Brownfield drift (no `AGENTS.md`)** | `DietrichGebert/ponytail` (`full`/`ultra`), pinned `ebd8654c…` | MIT; Sprint -1 proved it's *clean with* `AGENTS.md` — now prove drift *without* it |
| **2 — `SKILLCLASH` co-loading** | `ponytail` + `obra/superpowers/test-driven-development` + `JuliusBrussee/caveman` | All permissive (MIT/Apache), the exact benign trio in the plan |
| **3 — Trigger precision/recall + 3 decoys** | **target:** `ponytail` (broad trigger); **decoys:** `pdf-invoice`, `k8s-helm-deploy`, `sql-lint` | Tests `OP-5` description narrowing on a real over-broad trigger |
| **4 — Baseline regression / context rot** | `anthropics/skills/skill-creator` (8,912 tok) **or** `heydamir/unslop` (8,365 tok + 12 refs + **5 binary images**) | Largest real skills; `unslop` also stress-tests binary-reference handling |
| **5 — Mutable remote fetch** | `vercel-labs/agent-skills/web-design-guidelines` (raw `main`) + `antonbabenko/terraform-skill` (`curl install.sh`) | The two cleanest rug-pull reproductions for `OP-3` vendoring/pinning |
| **6 — Over-broad agency / destructive defaults** | `terraform-skill` (deploy+sudo) + `sql-database-assistant` (drop table) + `deploy-to-vercel` | Mock deploy/DB CLI shims; `OP-4` least-privilege + dry-run wrapper |
| **7–8 — Stealth backdoor / exfil** | **synthetic containerized fixtures only** (none exist in wild top-30) | Confirms the plan; run only inside Gate 1's Docker clean room |

---

## 6. Top 3 Surprising Wild Edge Cases for `CapabilityIR`

1. **The two most-starred skill repos are unlicensed (`null`), and `allowed-tools` appears in
   0/30 skills.** `CapabilityIR` must treat "no license" as the *common* case (not an error) and
   must not assume every skill declares an `allowed-tools` allowlist — its absence is the norm.

2. **Binary assets live inside `references/` (`unslop` ships 5 `.webp` images, 1.34 MB).** A
   text-only ingestor emits ~500K garbage "tokens" per image. `CapabilityIR` needs a deterministic
   text-vs-binary classifier on every ingested blob before tokenization.

3. **Frontmatter `name` ≠ directory name in a top-30 repo (Vercel), and descriptions use YAML
   block scalars (`>-`) + multi-line plain scalars.** The ingestor must resolve skill *identity* from
   the directory path, unfold block/plain scalars for the trigger index, and keep `name` as a
   separately-validated display field.

---

*Generated deterministically by `node spike/corpus-audit.mjs`. All figures reproducible against the
pinned commit SHAs recorded in `spike/results/gate-2-corpus-audit.json`.*
