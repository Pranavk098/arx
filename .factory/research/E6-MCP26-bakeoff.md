# Design Bake-Off Record: E6-MCP26 (MCP `2026-07-28` Stateless Core & OAuth RFC 9207 `iss` / RFC 8707 `aud`)

- **Date:** 2026-12-20
- **Sprint / Wave:** Sprint 2 Â· Wave 2 (`dependsOn: [H2-RING3-FW]`)
- **Judge (3rd Family):** `architect` (Antigravity / Gemini Neon)
- **Contestant A (Security & Protocol Strictness):** `opencode-go/deepseek-v4.1-flash` (`dispatch:ctx_7c195406f8df`)
- **Contestant B (Modularity & Backward Compatibility):** `opencode-go/qwen3.8-flash` (`dispatch:ctx_22c39888ee52`)
- **Rule Compliance:** L-007 (Flash-only OpenCode models), L-008 (no `@`-mentions), read-only on `main`, zero `packages/ir/**` edits, zero new npm dependencies.
- **Target Repo Path:** `.factory/research/E6-MCP26-bakeoff.md`

---

## 1. Executive Verdict

**Winner: Contestant A (`opencode-go/deepseek-v4.1-flash`) â€” wins 5 of 6 judging axes**, with **4 targeted ergonomic & defense grafts from Contestant B (`opencode-go/qwen3.8-flash`)**.

Both contestants independently inspected `packages/cedar-proxy/src/http-proxy.ts`, `packages/cedar-proxy/src/stdio-proxy.ts`, `packages/cedar-proxy/src/types.ts`, `packages/mcp-ingest/src/*`, `.factory/specs/E6-MCP26.md`, and `.factory/sprints/sprint-02.json` read-only on `main`. Crucially, **both** caught that `packages/cedar-proxy/src/stdio-proxy.ts`, `response-firewall.ts`, and `network-guard.ts` are locked by Sprint 2 Wave 1 (`H2-RING3-FW`, `H2-IPV6-EGRESS`), and both isolated all `E6-MCP26` changes cleanly to new pure helper modules + `http-proxy.ts` + `types.ts` + `index.ts` and `packages/mcp-ingest/**`.

---

## 2. Head-to-Head Evaluation Matrix

| Axis | Contestant A (`deepseek-v4.1-flash`) | Contestant B (`qwen3.8-flash`) | Winner & Rationale |
| --- | --- | --- | --- |
| **1. Duplicate/Smuggled Header Defense** | Reads `req.rawHeaders` case-insensitively to strictly enforce singleton headers for `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, and `Authorization`. | Inspects merged `req.headers` for `string[]` or `,`. Misses duplicate `Authorization` (Node keeps first silently) and false-positives on commas in URIs. | **A** â€” `rawHeaders` singleton check closes parser-differential smuggling across all headers including `Authorization`. |
| **2. `Mcp-Name` Coverage & Wire Codec** | Covers `tools/call` (`params.name`), `prompts/get` (`params.name`), AND `resources/read` (`params.uri`). Implements strict `=?base64?<b64>?=` sentinel codec (canonical padded Base64 + fatal UTF-8 + length cap) and reconstructs verified upstream headers. | Covers only `tools/call` and `prompts/get` (omits `resources/read` URI). No `=?base64?` codec; forwards raw caller headers. | **A** â€” Complete method/name coverage, UTF-8/URI safe sentinel encoding, and verified-header reconstruction prevent header/body desync. |
| **3. Stateless Core & Downgrade Defense** | Pre-body + post-body downgrade guard (`_meta['io.modelcontextprotocol/protocolVersion']` mismatch rejected `400 -32020`). Strips `Mcp-Session-Id`/`Last-Event-ID` and caller `Authorization` in `2026-07-28` mode. Rejects `2026-07-28` GET/DELETE (`405 Allow: POST`). | Keeps `2025-*` byte-identical, avoids brittle `Accept`/mandatory-`_meta` rejections, passes `Mcp-Session-Id` through passively. Misses downgrade guard and `2026-07-28` session stripping. | **A (with B graft)** â€” Adopt A's downgrade guard, session stripping, and `405`; graft B's tolerance for `Accept: application/json` and optional `_meta` on non-discover stateless requests (still strictly validated whenever present). |
| **4. RFC 9207 `iss` & RFC 8707 `aud`** | Exact code-unit `===` comparison per RFC 9207/8414 (no trailing-slash/case/prefix folding). Startup URI validation. Explicit unverified JWT helper (`decodeJwtClaimsUnverified`) never called implicitly by `authenticate()`. Breaks existing `OAuthTokenCheck` callers and flips existing `403` wrong-aud test to `401`. | Uses URL canonicalization (violates RFC 9207 exact issuer matching) and silently falls back to unverified `decodeJwtClaims(token)?.iss` (unsafe trust boundary). Preserves 100% backward compatibility with existing `OAuthTokenCheck` and tests. | **A on crypto/RFC semantics; B on compat** â€” Use A's exact code-unit `===` matching, startup URI checks, and no-implicit-JWT-fallback rule; graft B's non-breaking optional `requiredIssuer?`/`requiredAudience?` on legacy `2025-*` while failing closed if either pin is missing on `2026-07-28` requests when `oauth` is enabled. |
| **5. `server/discover` Gating & Response Hygiene** | Gates `server/discover` in `http-proxy.ts` with `toolName: 'server/discover'`, logs to `auditLog`/`observeCollector`, validates upstream discover response shape (`502 -32603` on malformed). | Gates `server/discover` in `http-proxy.ts` with `toolName: 'discover:server'` and `annotations: { readOnlyHint: true }`. No discover response shape check. | **A (with B graft)** â€” Use A's `toolName: 'server/discover'`, audit/observe logging, and response validation, plus B's `annotations: { readOnlyHint: true }`. |
| **6. `packages/mcp-ingest` Integration** | Full `mcp2026.ts`: `buildServerDiscoverRequest`, `buildMcp2026Headers` (matching proxy codec), `parseServerDiscoverResponse`, RFC 9728 PRM / RFC 8414 AS metadata parsers, `validateMcpOAuthMetadata` (`iss`/`aud` findings), zero IR mutation. | Minimal `discover.ts` with `MCP-DISCOVER-VERSION-CONFUSION` and `MCP-DISCOVER-METADATA-SPOOF` (`_meta.serverInfo` vs `serverInfo` mismatch + control-char check). No 2026 request/header emitter or PRM/AS OAuth parsers. | **A (with B graft)** â€” Adopt A's full `mcp2026.ts` module and graft B's `MCP-DISCOVER-METADATA-SPOOF` check (serverInfo mismatch + control chars). |

---

## 3. Key Architectural Decisions Locked for Wave 2

1. **Zero Wave 1 Conflicts:** Zero edits to `stdio-proxy.ts`, `response-firewall.ts`, or `network-guard.ts`. All new protocol and OAuth logic lives in pure modules (`packages/cedar-proxy/src/mcp-2026.ts`, `packages/cedar-proxy/src/oauth-claims.ts`, `packages/mcp-ingest/src/mcp2026.ts`) wired into the E6-locked entrypoints (`http-proxy.ts`, `mcp-ingest/src/index.ts`). Stdio `server/discover` gating is explicitly deferred until Wave 1's `H2-RING3-FW` lock merges.
2. **Exact RFC 9207 / RFC 8707 Matching (No URL Folding, No Unverified Fallback):** Both `iss` and `aud` use exact code-unit equality (`===`) after startup URI validation. `authenticate()` never decodes unverified JWTs implicitly; `decodeJwtClaimsUnverified` is exported strictly as a helper for `verifyToken` callbacks that verify signatures first.
3. **Zero-Regression Backward Compatibility + `2026-07-28` Fail-Closed Guarantee:**
   - `OAuthTokenCheck.requiredIssuer?` and `requiredAudience?` stay optional in TypeScript so existing `2025-*` callers and existing test suites (`http-proxy-and-firewall.test.ts`, `arg-guard-otel-mtls.test.ts`) pass with **zero edits**.
   - Whenever `requiredIssuer` is configured, it is strictly validated at startup (`TypeError` on malformed URI) and enforced fail-closed (`401 invalid_token`) on all versions.
   - Whenever `requiredAudience` is configured, it is strictly validated at startup and enforced with exact code-unit matching (preserving existing `403` contract on legacy requests, or `401 invalid_token` when a `2026-07-28` request hits an OAuth proxy missing either `requiredIssuer` or `requiredAudience` pin).
   - For `MCP-Protocol-Version: 2026-07-28` requests with `oauth` configured, **both** `requiredIssuer` and `requiredAudience` pins must be present or the proxy fails closed (`401 invalid_token`).
4. **Closed Core Allowlist + Opt-in Extensions:** `Mcp-Method` enforces the closed MCP `2026-07-28` core method set by default, with an optional `allowedExtensionMethods?: readonly string[]` hook on `HttpMcpProxyOptions` (default empty, syntax-validated at startup).
5. **Frozen IR & Zero New Deps (Invariants I-1, I-2, I-4):** Zero edits to `packages/ir/**`, zero new npm dependencies (Node 24 built-ins only), and `ingestMcpServer` output + `CapabilityIR.id` + exit codes (`0`/`2`) are provably unchanged when optional `discovery`/`oauth` inputs are passed or omitted.
