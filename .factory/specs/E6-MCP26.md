# Worker Spec: E6-MCP26 (MCP `2026-07-28` Stateless Core & OAuth `iss`/`aud` Hardening)

- **Epic / Wave:** Epic 6 Wave 6A (Schedule after `E6-18` & `E6-22` to avoid `packages/cedar-proxy/**` collisions)
- **Status:** `PROPOSED` (proposed by `compass`, 2026-12-16; awaits Founder flip to `APPROVED`)
- **Strategy Score:** **`33.3`** = `(Enterprise Pull 5 × Acquisition/Moat Value 5 × Speed-to-Proof 4) / Effort 3`
- **Recommended Agent / Model:** `opencode` · `opencode-go/glm-5.4` (zero Claude Pro burn)
- **Base Ref:** `origin/main` (isolated child worktree `new-child`, branch `factory/e6-mcp26-stateless-spec`)

## Strategic Rationale
The official [MCP `2026-07-28` specification](https://blog.modelcontextprotocol.io/posts/2026-07-28/) moves MCP from sticky sessions (`Mcp-Session-Id` + `initialize` handshake) to a stateless HTTP core with `server/discover`, explicit routing headers (`Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`), RFC 9207 `iss` validation (SEP-2468), and issuer-keyed credentials (SEP-2352). Recent 2026 CVEs (`CVE-2026-115413`, `CVE-2026-25536`, `CVE-2026-77254`) also exploit missing OAuth `aud` checks and stateless transport confusion. Supporting this spec early gives `arx proxy` and `arx mcp pin` a first-mover wedge over stateful SaaS gateways.

## Objective
1. **Stateless HTTP Header & `server/discover` Support (`packages/cedar-proxy/**`, `packages/mcp-ingest/**`):**
   - Accept and enforce MCP `2026-07-28` stateless Streamable HTTP requests without requiring `Mcp-Session-Id` or a prior `initialize` handshake, while remaining backward-compatible with `2025-*` sessions.
   - Cross-check `Mcp-Method` and `Mcp-Name` HTTP headers against the parsed JSON-RPC `method` and `params.name` (fail closed on header/body mismatch to prevent edge-router policy smuggling).
   - Recognize `server/discover` RPC responses and `_meta` (`io.modelcontextprotocol/clientInfo`, `io.modelcontextprotocol/serverInfo`) cleanly in Cedar proxy context and MCP pinning/ingestion.
2. **OAuth `iss` & `aud` Policy Enforcement (`packages/cedar-proxy/**`):**
   - Validate optional/configured RFC 9207 `iss` (issuer) and RFC 8707 `aud` (resource indicator / audience) claims strictly against the target MCP server's pinned issuer/resource URI, failing closed on mismatch or cross-issuer token reuse (mitigating `CVE-2026-115413`-class token confusion).

## Exclusive Write Scope (`ALLOWED_PATHS`)
- `packages/cedar-proxy/**`
- `packages/mcp-ingest/**`

## Forbidden Paths (DO NOT MODIFY)
- `packages/ir/**` (frozen)
- Any directory outside `packages/cedar-proxy/**` and `packages/mcp-ingest/**`

## Relevant Company Brain Lessons
- `L-001`: Keep all tests and fixtures CRLF/LF cross-platform safe on Windows & Linux.
- `L-004`: Stay strictly inside `ALLOWED_PATHS`; preserve frozen exit codes (`0/1/2/3/4/5/10`); never weaken existing tests; **max 3 verify-fix iterations** before escalating to `chief`.

## Definition of Done (Mandatory Verification)
1. Stateless MCP `2026-07-28` requests (`server/discover`, `_meta`, `Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`) are verified and gated in `arx proxy` and handled cleanly by `mcp-ingest` without regressing legacy `2025-*` session flows.
2. Header/body mismatch (`Mcp-Method` or `Mcp-Name` disagreeing with JSON-RPC payload) fails closed with a deterministic policy denial.
3. Configured RFC 9207 `iss` / RFC 8707 `aud` mismatches fail closed with unit tests covering valid, missing, wrong-issuer, and wrong-audience tokens.
4. Run and pass:
   ```sh
   node .factory/scripts/verify-pr.mjs --base origin/main --allowed-paths "packages/cedar-proxy/**,packages/mcp-ingest/**" --quick
   ```
5. Report exact test counts, changed file list, and `verify-pr.mjs` output in `worker_done`.
