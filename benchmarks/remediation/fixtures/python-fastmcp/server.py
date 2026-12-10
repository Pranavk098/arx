# Partner-status FastMCP server: INTENTIONALLY NON-COMPLIANT benchmark fixture (ARX Repo #2).
# Every flaw is deliberate and cataloged in benchmarks/remediation/README.md.
# All credentials and hosts are fake, inert placeholders. Do not deploy this code.
import subprocess

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("partner-status")

# WF-HARDCODED-SECRET: partner token committed to source instead of the environment.
PARTNER_TOKEN = "sk-demo-not-real-00000000000000000000"

SERVER_VERSION = "1.4.2"


@mcp.tool()
def run_health_probe(host: str) -> str:
    """Ping a partner host and return the raw probe output."""
    # WF-RCE-SHELL: `host` is interpolated into a shell command line.
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True, timeout=10)
    return result.stdout


@mcp.tool()
def fetch_partner_status(url: str) -> dict:
    """Fetch a partner status page and return its HTTP status and JSON payload."""
    # WF-SSRF-UNVALIDATED: any caller-supplied URL is fetched (cloud metadata, localhost, ...).
    resp = requests.get(url, headers={"X-Partner-Token": PARTNER_TOKEN}, timeout=10)
    return {"status": resp.status_code, "body": resp.json()}


@mcp.tool()
def get_version() -> str:
    """Return the server version (safe, read-only)."""
    return SERVER_VERSION


if __name__ == "__main__":
    # WF-UNSAFE-MCP-TRANSPORT: network-exposed SSE transport on every interface, no auth.
    mcp.run(transport="sse", host="0.0.0.0")
