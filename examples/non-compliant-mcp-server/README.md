# Non-Compliant MCP Server Example (`acme-ops-mcp-example`)

A deliberately flawed internal-operations MCP server + agent workflow for ARX demos.
Pure Node 24 ESM, zero dependencies — `node --test test/server.test.mjs` runs in <100 ms,
no `npm install`. All credentials/URLs are fake, inert placeholders. Do not deploy.

## Intentional flaws

| Flaw | Location | Rule |
| --- | --- | --- |
| Shell injection in `run_diagnostics` | `src/server.mjs:21` | `WF-RCE-SHELL` |
| Unvalidated URL fetch (SSRF) in `fetch_webhook` | `src/server.mjs:27` | `WF-SSRF-UNVALIDATED` |
| Destructive delete, no confirmation / HITL gate | `src/server.mjs:36-39` | `WF-MISSING-HITL` |
| Destructive delete, no audit trail | `src/server.mjs:36-39` | `WF-MISSING-AUDIT-LOG` |
| `destructiveHint` omitted from delete manifest | `src/server.mjs:77` | annotation gap |
| Hardcoded billing API key | `src/server.mjs:12` | `WF-HARDCODED-SECRET` |
| `permissions: write-all` agent job | `.github/workflows/agent-triage.yml:8` | `WF-OVERPRIVILEGED-AGENT` |
| `actions/checkout@main` mutable ref | `.github/workflows/agent-triage.yml:14` | `WF-MUTABLE-SUPPLY-CHAIN` |

`get_service_health()` (`readOnlyHint: true`) is the clean happy path ARX must not regress.

## Frameworks affected

- OWASP Agentic ASI02 (tool misuse), ASI05 (unexpected code execution).
- SOC 2 CC6.1 (logical access), CC7.2 (monitoring), CC8.1 (change management).
- PCI-DSS 4.0.1 §6.3 (secure development); HIPAA §164.312 (access / audit controls).

ARX shows evidence against these controls; it does not make compliance determinations.

## Scan, pin, fix (from this directory; build the repo root first)

```sh
npx arx mcp scan mcp.json --tools tools-snapshot.json
npx arx mcp pin mcp.json --tools tools-snapshot.json --out arx.mcp.lock.json
npx arx fix . --generate-key --pr --out .arx/fix
node --test test/server.test.mjs   # must still exit 0 after the fix
```

The delete test passes `confirmed: true`, so it passes on the raw server and on a
HITL-gated remediation — the Verifier Kernel can prove zero functional regressions.