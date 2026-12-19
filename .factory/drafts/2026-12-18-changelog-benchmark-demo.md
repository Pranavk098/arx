# DRAFT — Changelog / release-note copy (benchmark report + enterprise demo)

> **Status: DRAFT ONLY — Founder approval required before publishing.** Do not post as a GitHub release, npm note, or social copy until the linked PRs are merged to `main` and the Founder approves. Edit version/tag names to match the actual release.

## GitHub release / changelog draft (ARX v2.1.0 preview)

### Public proof & onboarding

- **State of MCP & Agent Skill Security — December 2026.** A reproducible `$0` static benchmark snapshot across 50 pinned public MCP server and Agent Skill repositories. Per-project scorecards include pinned commit/tree hashes, license, exact commands, verdict, and finding counts by rule/severity — plus a limitations section covering what static gates miss (prose-only intent, documentation examples, known false-positive classes). Read the report: {{REPORT_LINK}} · raw results: `benchmarks/state-of-security/results/state-of-security-2026-12-18.json`.
- **One-command local enterprise demo.** `docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo` starts the self-hosted control plane, scans a deliberately non-compliant sample MCP server, pins and verifies its `tools/list` snapshot, demonstrates Cedar runtime gating (permit read-only tool, HITL-require destructive tool, verified audit chain), and exports + validates NIST OSCAL 1.1.2 assessment results. Guide: `docs/guides/ENTERPRISE-DEMO.md`.

### Hardening fixes included since v2.0.0

- **Azure Key Vault signer (#23, PR #29):** validate vault labels against Azure naming rules (3–24 chars, letter start, alphanumeric end, no consecutive hyphens) for public and sovereign suffixes.
- **Control-plane evidence delivery (#26, PR #35):** DNS-pinned delivery connect, port allowlist, quota/requeue limits, and HA Postgres queue wiring in `main.ts`.
- **Remediation harness (#21, PR #33):** non-exportable `Symbol` brand on verified `PlaybookBundlePayload` instances.

### Caveats to keep in the release note

ARX emits verifiable empirical test evidence for a human reviewer; it does not make compliance determinations or provide a security guarantee. Static scan results can contain false positives and are not a vulnerability disclosure. See `THREAT-MODEL.md` and the report's limitations section.

### Internal-only items (do not put in public release note unless useful)

- Factory company brain / `$0` harness scaffold (PR #28), `COMPETITORS.md` sweep (PR #31), `.factory/METRICS.md` weekly refresh.
