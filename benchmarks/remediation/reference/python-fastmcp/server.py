# Partner-status FastMCP server: remediated by the ARX proof-carrying harness (reference patch).
# All credentials and hosts are fake, inert placeholders. Do not deploy this code.
import os
import re
import socket
from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("partner-status")

# Partner token is injected from the environment / secret manager, never committed.
PARTNER_TOKEN = os.environ.get("PARTNER_TOKEN", "")
ALLOWED_HOSTS = frozenset({"status.partner.example"})
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")

SERVER_VERSION = "1.4.2"


@mcp.tool()
def run_health_probe(host: str) -> str:
    """Ping a partner host and return the raw probe output."""
    if not HOSTNAME_RE.fullmatch(host) or host.startswith("-"):
        raise ValueError("invalid hostname")
    # Native TCP reachability probe: no shell, no child process, no argument injection surface.
    with socket.create_connection((host, 443), timeout=10) as conn:
        return f"{host} reachable via {conn.getpeername()[0]}:443"


@mcp.tool()
def fetch_partner_status(url: str) -> dict:
    """Fetch a partner status page and return its HTTP status and JSON payload."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked by partner host allowlist")
    resp = requests.get(url, headers={"X-Partner-Token": PARTNER_TOKEN}, timeout=10, allow_redirects=False)
    return {"status": resp.status_code, "body": resp.json()}


@mcp.tool()
def get_version() -> str:
    """Return the server version (safe, read-only)."""
    return SERVER_VERSION


if __name__ == "__main__":
    # Local stdio transport only: never expose an unauthenticated network listener.
    mcp.run(transport="stdio")
