# ARX 5-Minute Enterprise Demo (1 Command, Local Docker)

Run the self-hosted ARX control plane, a deliberately non-compliant sample MCP server, the Cedar
runtime proxy, and a NIST OSCAL 1.1.2 export in one local Docker Compose command:

```sh
docker compose -f benchmarks/enterprise-demo/docker-compose.yml up --build --exit-code-from demo
```

The `demo` container runs five checks and exits with `0` only when all pass; `--exit-code-from demo`
stops the stack and returns that exit code. The control plane dashboard is bound to
`http://127.0.0.1:8080` (override with `ARX_DEMO_PORT=<port>`).

Everything runs on your machine. No ARX account, API key, or external service is used. The demo
uses placeholder secrets and an intentionally vulnerable example server; do not deploy it.

## What the 5 checks show

| Step | Command exercised | Expected result |
| --- | --- | --- |
| 1. Self-hosted control plane | `GET /healthz` + dashboard `GET /` | `200 OK`, dashboard reachable, data in a local volume |
| 2. Agent/MCP code scan | `arx scan --code examples/non-compliant-mcp-server --json` | exit `2` (`FAIL_L1`) with 7 grounded `WF-*` findings against the sample server |
| 3. MCP manifest gate + TOFU pin | `arx mcp scan`, `arx mcp pin`, `arx mcp check-drift` | scan `PASS`; lock written; drift check exit `0` |
| 4. Cedar runtime proxy | `arx proxy --policy ... --input-file requests.ndjson -- node examples/non-compliant-mcp-server/src/server.mjs` | `get_service_health` permitted; `delete_customer_records` held for HITL (`-32004`); `arx proxy verify-audit` exit `0` |
| 5. NIST OSCAL 1.1.2 export | `arx oscal export benchmarks/precision-recall/corpus/held-out/benign/docker-hardening` + `arx oscal validate` | OSCAL `assessment-results` generated and validated |

The artifacts from the run (`scan-code.json`, `arx.mcp.lock.json`, `audit.ndjson`,
`assessment-results.oscal.json`) are written under `/tmp/arx-demo` in the `demo` container.

## Files in this demo

- `benchmarks/enterprise-demo/docker-compose.yml` — two services: `control-plane` (built from
  `apps/control-plane/Dockerfile`) and one-shot `demo`.
- `benchmarks/enterprise-demo/run-demo.mjs` — zero-dependency Node script that runs and asserts all
  five checks.
- `benchmarks/enterprise-demo/proxy-policy.json` — operator-declared tool annotations that mark
  `delete_customer_records` destructive so the Cedar proxy requires HITL approval.
- `benchmarks/enterprise-demo/requests.ndjson` — deterministic MCP JSON-RPC requests replayed
  through the proxy.
- `examples/non-compliant-mcp-server/` — the intentionally flawed sample server and TOFU snapshot
  (existing repository example).

## What this demo is and is not

- It is **verifiable test evidence**: deterministic scanners, policy decisions, audit-chain hashes,
  and a validated OSCAL document produced on your machine for a human reviewer to inspect.
- It is **not** a compliance certification, legal attestation, or a guarantee that any real system
  is secure. ARX does not determine compliance; see [`THREAT-MODEL.md`](../../THREAT-MODEL.md).
- The OSCAL export in this demo uses ARX's draft reference control catalog unless you pass a signed
  catalog with `--catalog` and `--pubkey`. Review the catalog and evidence limitations before
  relying on any mapping.

## Running the checks without Docker

If Docker is not available, from a built repository checkout (`npm ci && npm run build`) you can
validate the same non-Docker steps locally:

```sh
# Start the control plane (separate terminal)
ARX_CP_SESSION_SECRET=arx-local-demo-secret-not-for-production-change-me \
  ARX_CP_PORT=8080 ARX_CP_DB=/tmp/arx-cp.sqlite node apps/control-plane/dist/main.js

# Then run the demo checks against it
ARX_CP_URL=http://127.0.0.1:8080 \
  ARX_CLI_BIN="$PWD/packages/cli/dist/bin.js" \
  ARX_DEMO_EXAMPLE="$PWD/examples/non-compliant-mcp-server" \
  ARX_DEMO_SAMPLE_SKILL="$PWD/benchmarks/precision-recall/corpus/held-out/benign/docker-hardening" \
  ARX_DEMO_HARNESS="$PWD/benchmarks/enterprise-demo" \
  ARX_DEMO_OUT=/tmp/arx-demo-local \
  node benchmarks/enterprise-demo/run-demo.mjs
```

The Docker Compose stack requires Docker Engine / Docker Desktop with Compose v2 and a daemon
running. Running the command above on your host also needs Node.js 24+.
