# DRAFT — Design-partner outreach (`#5`)

> **Status: DRAFT ONLY — Founder approval required before sending.** herald does not send external email or post publicly. Replace placeholders, verify claims against the merged report/PRs, and send manually from your own account.
>
> **Goal:** Onboard the first 3 outside design partners (`#5`: skill authors or platform engineering teams running Agent Skills / MCP servers) to run ARX on their own code and capture raw friction + false-positive reports.

## Short email — cold / warm intro

**Subject:** Would your team try a self-hosted scanner on your MCP servers & agent skills?

Hi {{NAME}},

I'm building ARX (`github.com/Pranavk098/arx`), a self-hosted CLI for verifying Agent Skills (`SKILL.md` bundles) and MCP server repos before they merge or run. It runs deterministic static gates, tool-list pinning against rug-pull drift, sandboxed behavioral eval, a Cedar runtime proxy for tool calls, and offline signed attestations. There is no account, no telemetry, and no hosted service — everything runs on your machine.

We just published a reproducible static benchmark snapshot over 50 pinned public MCP server and Agent Skill repositories, with per-project scorecards, commit hashes, exact commands, and caveats: {{REPORT_LINK}}. We're looking for 3 outside teams to run four commands on their own skills/MCP code and tell us where it's noisy or wrong:

```sh
npx @arx-sec/cli scan <skill-dir>
npx @arx-sec/cli scan --code <repo>
npx @arx-sec/cli skill pin <skill-dir>
npx @arx-sec/cli hook init   # optional: runtime hook config preview
```

A 30-minute call is optional; raw friction notes or false-positive issues are more useful than praise. To be clear about what ARX is: it emits verifiable empirical test evidence for a human reviewer — not a compliance certification or a guarantee, and static findings can include false positives. Your feedback goes straight into our issue tracker and regression fixtures.

Would a 20–30 minute walkthrough next week be useful?

{{SENDER_NAME}}
{{SENDER_TITLE / LINK}}

## Alternate short message (GitHub / LinkedIn / community DM, <= 600 chars)

Hi {{NAME}} — I build ARX (`github.com/Pranavk098/arx`), a self-hosted CLI that statically scans Agent Skills + MCP server repos and pins `tools/list` against drift (no account, no telemetry). We just published a reproducible static benchmark snapshot ({{REPORT_LINK}}). I'm looking for 3 teams to run 4 commands on their own code and give raw friction/false-positive feedback. It produces test evidence for a reviewer, not a compliance certification. Open to a 20-min walkthrough?

## Follow-up (if no reply after ~5 business days)

Hi {{NAME}} — quick follow-up on the ARX pilot ask. If it's easier, you can try the 5-minute local Docker demo on your own machine first (`docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo`). Even a one-line "not useful because ___" reply helps us decide whether to keep building this. Thanks.

## Feedback capture checklist (log after each pilot)

- [ ] Team / contact / role:
- [ ] Skill or MCP repo size and stack:
- [ ] Commands run and exact ARX version (`arx --version`):
- [ ] Raw friction notes:
- [ ] False positives (rule ID + minimal repro, if shareable):
- [ ] Misses / bypasses (if any):
- [ ] Would they adopt or pay for it? What would make it a yes?
- [ ] Permission to reference them publicly? (default: no)
