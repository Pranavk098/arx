# Security Policy

## Supported Versions

ARX is pre-1.0. Only the latest `0.x` release on npm (`@arx-sec/*`) receives security fixes.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities (including sandbox escapes, SSRF bypasses, static-gate evasion, or cryptographic verification flaws).

Use GitHub Security Advisories on [`Pranavk098/arx`](https://github.com/Pranavk098/arx/security/advisories/new) to report privately. Include:

- Affected package and version / commit SHA
- Minimal reproduction input (skill folder, MCP manifest, or CLI invocation)
- Observed vs. expected behavior

Please give us a reasonable window to ship a fix before disclosing publicly.

## Threat Model & Hard Boundaries

- **Untrusted / script-bearing capabilities (`S6`):** Never evaluate skills containing bundled scripts or `high`/`critical` L1 findings on a host `$HOME`. Use `--backend docker` (`arx/clean-room:v1` with `internal: true` networking and the dual-homed egress proxy).
- **Credentials (`G-C2`, `I-9`):** ARX never copies host `~/.claude/.credentials.json` or full host OpenCode auth stores into sandboxes. Enterprise evaluation routes inference exclusively through customer-configured BAA endpoints (`vertex`, `bedrock`, `azure`, `foundry`, `vpc-gateway`).
- **Evidence boundary (`I-5`):** Attestation bundles and scorecards are verifiable empirical test evidence of observed behavior under a recorded protocol, harness version, and model snapshot. Dynamic trials cannot prove the absence of time-bombed or sandbox-evading malware.
