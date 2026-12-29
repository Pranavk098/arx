# General worker tips (distilled L-001..L-010 + `uno` bounce lessons)

- Tolerate both `\r\n` and `\n` in every parser, regex and assertion; `.gitattributes` pins LF for Terraform/shell assets — never assume LF-only checkouts (L-001).
- Frame output strictly as verifiable empirical test evidence for a human auditor; never claim certification, compliance status or guarantees (L-003).
- Work only inside your explicit `ALLOWED_PATHS` in an isolated child worktree; max 3 verify-fix retries; run `verify-pr.mjs --quick` before handoff (L-004, L-006).
- Never weaken, skip or hard-force tests to get green — diff integrity catches skips, ts-suppressions and forced-pass edits; a red test is a finding, not an obstacle (L-004).
- Never present non-held-out or leaked benchmark results as empirical proof; keep example fixtures disjoint from held-out tasks (L-002).
- Zero new npm dependencies in factory tooling: pure Node 24 built-ins and `$0` deterministic runs only.
- Gate scheduled bots with `precheck.mjs`, spread workers across DeepSeek / GLM / Qwen / Kimi / GPT-Luna pools, never use contributor/free-tier models on private code (L-005).
- Default every worker/subagent to a Flash model (`deepseek-v4.1-flash`, `glm-5.3-flash`, `qwen3.8-flash`, `minimax-m3.1-flash`); heavy pro models need explicit Founder approval (L-007).
- In GitHub PRs, issues, comments and commits never prefix Orca bot names with an at-sign; write `uno`, `chief`, `herald`, `compass`, `architect`, `sentinel` in backticks only (L-008).
- When a spec says legacy behavior is unchanged, write exact legacy wire-output parity tests before touching the shared code path (L-010).
