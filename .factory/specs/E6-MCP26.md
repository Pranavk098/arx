# Worker Spec: E6-MCP26 (MCP `2026-07-28` Stateless Core & OAuth RFC 9207 `iss` / RFC 8707 `aud`)

- **Epic / Wave:** Epic 6 Â· Sprint 2 Wave 2 (`dependsOn: [H2-RING3-FW]`)
- **Status:** COMPILED (2-Way Flash Bake-Off Judged â€” Contestant A `deepseek-v4.1-flash` winner + Contestant B `qwen3.8-flash` grafts; judged by `architect`)
- **Strategy Score:** 33.3
- **Design Record:** `.factory/research/E6-MCP26-bakeoff.md`
- **Recommended Agent / Model:** Implementer worker on Wave 2 worktree off `main` (after `H2-RING3-FW` merges or strictly within file locks below)
- **Base Ref:** `origin/main`

## Strategic Rationale

MCP `2026-07-28` introduces a stateless Streamable HTTP core (`server/discover`, `Mcp-Method` and `Mcp-Name` routing headers, no mandatory `initialize` / `Mcp-Session-Id` lifecycle) alongside hardened OAuth resource-server token binding (RFC 9207 `iss` mix-up protection and RFC 8707 `aud` resource-indicator binding, closing CVE-2026-115413-class cross-server token replay and header-vs-body smuggling). Implementing this in pure, dependency-free Node 24 modules inside `packages/cedar-proxy` and `packages/mcp-ingest` hardens ARX's runtime proxy and static ingestor while preserving 100% backward compatibility with legacy `2025-*` MCP clients and keeping `packages/ir/**` frozen.

## Objective

Implement four cohesive pillars strictly within `packages/cedar-proxy/**` and `packages/mcp-ingest/**`, with **zero edits to `packages/ir/**`**, **zero new npm dependencies**, and **zero edits to any Sprint 2 Wave 1 locked files**.

### Pillar 1 â€” MCP `2026-07-28` Stateless Core & `server/discover` (`packages/cedar-proxy`)
1. **Era Classification & Downgrade Defense (`src/mcp-2026.ts`):**
   - Constants: `MCP_PROTOCOL_VERSION_2026 = '2026-07-28'`, `LEGACY_MCP_VERSIONS = new Set(['2025-11-25', '2025-06-18', '2025-03-26'])`.
   - Read protocol headers strictly from `req.rawHeaders` (case-insensitive header names, **singleton** enforcement â€” reject duplicate headers with HTTP `400` JSON-RPC `-32020`).
   - Exact `MCP-Protocol-Version: 2026-07-28` â†’ **modern** era.
   - Exact legacy version (or absent header) with **any** `Mcp-Method` or `Mcp-Name` header present â†’ reject HTTP `400` JSON-RPC `-32020` (no silent fallback to legacy).
   - Unknown/unsupported `MCP-Protocol-Version` â†’ reject HTTP `400` JSON-RPC `-32022` (`UnsupportedProtocolVersion`, `data: { supported, requested }`).
   - Post-body downgrade guard (applies to ALL eras): if `params._meta['io.modelcontextprotocol/protocolVersion']` is present in the JSON-RPC body, it MUST match a supported version AND equal an explicit `MCP-Protocol-Version` header verbatim; mismatch or missing header â†’ HTTP `400` JSON-RPC `-32020`, zero upstream calls.
   - Modern `GET` or `DELETE` (with `2026-07-28` or modern routing headers) â†’ HTTP `405` with `Allow: POST`. Legacy `GET`/`DELETE` retain existing SSE/session relay untouched.
2. **True Stateless Execution:**
   - Modern `2026-07-28` POSTs do NOT require `Mcp-Session-Id` or prior `initialize`.
   - In modern mode, strip inbound `Mcp-Session-Id` and `Last-Event-ID` before upstream fetch, suppress `Mcp-Session-Id` from upstream responses, and unconditionally strip caller `Authorization` upstream (preventing OAuth token passthrough regardless of `stripUpstreamAuth`).
   - Legacy `2025-*` requests (and header-less legacy callers) retain byte-for-byte existing behavior.
3. **`server/discover` Cedar Policy Gate & Response Validation (in `http-proxy.ts`, NOT `stdio-proxy.ts`):**
   - Reject `server/discover` on legacy `2025-*` versions (`400 -32600`).
   - On modern `2026-07-28`, evaluate `baseGateOpts.policy.evaluate(...)` BEFORE upstream fetch with:
     - `serverId: baseGateOpts.serverId`
     - `toolName: 'server/discover'`
     - `method: 'server/discover'` (add `'server/discover'` to `ToolInvocationRequest['method']` in `src/types.ts`)
     - `arguments: {}`
     - `annotations: { readOnlyHint: true }`
     - effective per-request `principal` (after mTLS/OAuth).
   - Log decision to `baseGateOpts.auditLog` and `observeCollector` if configured.
   - Non-`PERMIT` (`DENY` / `REQUIRE_HITL`) when `observeOnly !== true` â†’ HTTP `200` JSON-RPC `-32003` with `{ effect, reasons, matchedRuleIds }`, zero upstream calls.
   - On upstream JSON success for `server/discover`, validate shape before relaying: `result` must be a plain object; if `supportedVersions` is present, non-empty unique string array; if `ttlMs` is present, finite non-negative safe integer; if `cacheScope` is present, `'public' | 'private'`; if `instructions` is present, bounded string (â‰¤ 16 KiB); if `serverInfo` or `_meta['io.modelcontextprotocol/serverInfo']` is present, `{ name: string, version: string }` bounded & control-char-free (and if both are present, `name`/`version` must agree). Malformed success â†’ HTTP `502` JSON-RPC `-32603` (`ARX_INVALID_DISCOVER_RESULT`). Valid upstream JSON-RPC error responses pass through unchanged.

### Pillar 2 â€” `Mcp-Method` & `Mcp-Name` Header Gating (`packages/cedar-proxy/src/mcp-2026.ts`)
1. **Strict Pre-Body Validation (before `readBody` â€” HTTP `400 -32020`, `id: null`):**
   - `Mcp-Method` is mandatory and singleton on all modern `2026-07-28` POSTs. No `=?base64?` encoding allowed on `Mcp-Method`.
   - Closed core method allowlist: `server/discover`, `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/read`, `resources/templates/list`, `completion/complete`, `subscriptions/listen`, plus optional `allowedExtensionMethods?: readonly string[]` on `HttpMcpProxyOptions` (default empty; syntax-checked at startup).
   - Syntactically valid method outside allowlist â†’ HTTP `404` JSON-RPC `-32601` (`Method not found`), zero body read / zero upstream call.
   - `Mcp-Name` is mandatory and singleton for `tools/call` (`params.name`), `prompts/get` (`params.name`), and `resources/read` (`params.uri`), and **forbidden** (rejected `400 -32020`) on all other modern methods.
   - `Mcp-Name` wire syntax: either plain visible ASCII `^[\x21-\x7E](?:[\x20-\x7E]*[\x21-\x7E])?$` NOT starting with `=?base64?`, OR exact sentinel `^=\?base64\?([A-Za-z0-9+/]*={0,2})\?=$` validated with canonical Base64 round-trip + `TextDecoder('utf-8', { fatal: true })` + length cap (â‰¤ 4096 UTF-16 code units, no unpaired surrogates).
   - Do NOT require `Accept` to include `text/event-stream` (tolerate `Accept: application/json` clients); do require JSON `Content-Type` (`application/json`, optional `; charset=utf-8`).
2. **Post-Body Parity & Structural Strictness (HTTP `400 -32020` / `-32600` / `-32602`):**
   - Retain single JSON-RPC object requirement (reject JSON arrays/batches with `400 -32600`).
   - Modern body requires `jsonrpc === '2.0'`, non-null `id` (string or safe integer â€” reject notifications and client-sent `result`/`error` objects with `400 -32600`).
   - If `params._meta` is present, validate it is a plain object; validate `io.modelcontextprotocol/protocolVersion` (must match header if present), `io.modelcontextprotocol/clientCapabilities` (plain object if present), and `io.modelcontextprotocol/clientInfo` (bounded control-char-free `{ name, version }` if present). Malformed `_meta` â†’ `400 -32602`.
   - Exact code-unit parity: `body.method === headerMethod`; for name-bearing methods, `params.name` (or `params.uri` for `resources/read`) MUST be a non-empty string (`400 -32602` if missing/wrong type) and equal the decoded `Mcp-Name` by exact code-unit `===` (`400 -32020 HeaderMismatch` on any mismatch, zero Cedar bypass, zero upstream calls).
3. **Verified Upstream Reconstruction:**
   - For modern requests, construct upstream `MCP-Protocol-Version`, `Mcp-Method`, and canonically re-encoded `Mcp-Name` from the validated body values (never forward raw unvalidated caller header strings) and forward `JSON.stringify(outcome.message)`.

### Pillar 3 â€” OAuth RFC 9207 `iss` & RFC 8707 `aud` Validation (`packages/cedar-proxy/src/oauth-claims.ts`)
1. **Types & Startup Fail-Closed Validation:**
   - Extend `OAuthValidationResult` additively: `{ ok: true; principal: string; scopes: string[]; audience?: string | string[]; issuer?: string } | { ok: false; error: string }`.
   - Extend `OAuthTokenCheck` additively: add `requiredIssuer?: string` (keep `requiredAudience?` optional at type-level for legacy `2025-*` callers so existing tests pass unmodified).
   - At `startHttpMcpProxy` startup, if `opts.oauth` is set:
     - Validate `requiredIssuer` (if set): absolute `https:` URL (or `http:` loopback `localhost`/`127.0.0.1`/`[::1]` only), no userinfo, no query, no fragment, no whitespace/control chars; throw `TypeError` if invalid.
     - Validate `requiredAudience` (if set): absolute `https:` URL (or `http:` loopback only), no userinfo, no fragment, no whitespace/control chars; throw `TypeError` if invalid.
     - Validate `resourceMetadataUrl` and `requiredScopes` (if set) for no quotes/backslashes/CR/LF to prevent `WWW-Authenticate` header injection; throw `TypeError` if invalid.
2. **Request-Time Exact Validation (`authenticate()`):**
   - Parse `Authorization` as a strict **singleton** from `req.rawHeaders` matching `/^Bearer ([A-Za-z0-9._~+/-]+=*)$/i` (duplicate `Authorization` or malformed token â†’ `401 invalid_token`).
   - Missing `Authorization` â†’ `401` with `WWW-Authenticate: Bearer realm="arx-mcp"[, resource_metadata="..."]` (no `error` attr per RFC 6750).
   - **Modern `2026-07-28` mandatory pin enforcement:** If `opts.oauth` is configured and the request declares `MCP-Protocol-Version: 2026-07-28` (or modern routing headers), BOTH `requiredIssuer` AND `requiredAudience` MUST be configured; if either pin is missing â†’ fail closed `401 invalid_token` (zero upstream calls).
   - **RFC 9207 `iss` check:** When `requiredIssuer` is set, `result.issuer` MUST be a non-empty string with **exact code-unit equality** (`result.issuer === requiredIssuer`). No URL normalization, no trailing-slash folding, no case folding, no prefix matching, and **NO implicit unverified JWT fallback** inside `authenticate()`. Missing/non-string/mismatched `issuer` â†’ `401` with `WWW-Authenticate: Bearer realm="arx-mcp", error="invalid_token", error_description="token issuer does not match this resource"[, resource_metadata="..."]`.
   - **RFC 8707 `aud` check:** When `requiredAudience` is set, `result.audience` MUST be either a non-empty string or a non-empty array of ONLY non-empty strings (reject empty/mixed arrays), containing an element with **exact code-unit equality** (`=== requiredAudience`). Mismatch/missing/malformed â†’ preserve existing `403` `invalid_token` contract (zero regression on `http-proxy-and-firewall.test.ts`), or `401` when triggered by missing `2026-07-28` config pin above.
   - Safe static error responses: never echo raw tokens, expected issuers, or untrusted claims in response bodies or headers.
3. **Zero-Dep Unverified JWT Helper (`decodeJwtClaimsUnverified`):**
   - Export `decodeJwtClaimsUnverified(token)` in `oauth-claims.ts` using only `Buffer`, `TextDecoder`, and `JSON` (strict 3-segment compact JWS, rejects 5-segment JWE, rejects `alg: 'none'`, canonical base64url + fatal UTF-8 + size cap). Document explicitly in JSDoc that it performs NO signature verification and is solely for `verifyToken` callbacks to extract claims **after** cryptographic signature verification.

### Pillar 4 â€” `packages/mcp-ingest/**` Integration (`packages/mcp-ingest/src/mcp2026.ts`)
1. **Stateless 2026 Client & Header Helpers (zero new deps, pure offline):**
   - `MCP_PROTOCOL_VERSION_2026 = '2026-07-28'`, `MCP2026_CORE_METHODS`.
   - `buildServerDiscoverRequest(id, opts?)` â€” builds valid JSON-RPC `server/discover` request with `_meta['io.modelcontextprotocol/protocolVersion'] = '2026-07-28'` and optional `clientCapabilities`/`clientInfo`.
   - `buildMcp2026Headers(message, opts?)` â€” emits `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` (with matching `=?base64?` encoding for non-ASCII/special/sentinel-literal values; omitted on non-name-bearing methods; never emits `Mcp-Session-Id`/`Last-Event-ID`).
2. **Discovery & OAuth Metadata Validation (zero `packages/ir/**` edits):**
   - `parseServerDiscoverResponse(raw, expectedId?)` + `validateServerDiscovery(slug, raw)` â€” validates JSON-RPC envelope, `supportedVersions` (flags missing `2026-07-28`), `capabilities`, `ttlMs`, `cacheScope`, bounded `instructions`, and `_meta['io.modelcontextprotocol/serverInfo']`. Emits:
     - `MCP-DISCOVERY-INVALID` (`high`) on malformed/error discovery payload or unsupported version.
     - `MCP-DISCOVER-METADATA-SPOOF` (`high`) when `_meta['io.modelcontextprotocol/serverInfo']` disagrees with top-level `serverInfo` (`name`/`version`) or either contains control characters (`/[\x00-\x1f\x7f]/`).
   - `parseProtectedResourceMetadata(raw)` (RFC 9728) & `parseAuthorizationServerMetadata(raw)` (RFC 8414) â€” strict URI validation preserving verbatim strings (no normalization).
   - `validateMcpOAuthMetadata(slug, input)` â€” exact code-unit `iss` and `aud` validation emitting `MCP-OAUTH-ISSUER-MISMATCH`, `MCP-OAUTH-AUDIENCE-MISMATCH`, or `MCP-OAUTH-METADATA-INVALID` (`high`, never echoing raw tokens/secrets).
3. **`scanMcpServers` Wiring & IR Freeze Proof:**
   - Add the 5 new rule IDs to `McpRuleId` and optional `discovery?: unknown` and `oauth?: McpOAuthValidationInput` to `McpServerInput` in `src/types.ts`.
   - `ingestMcpServer` MUST ignore `discovery`/`oauth` so `CapabilityIR`, `CapabilityIR.id`, and TOFU pin locks remain 100% identical (Invariant I-4).
   - `scanMcpServers` in `src/index.ts` invokes `validateServerDiscovery` and `validateMcpOAuthMetadata` when provided and merges findings before the existing `PASS` (`0`) / `FAIL_L1` (`2`) verdict.

---

## Exclusive Write Scope (ALLOWED_PATHS & Compiled File Lock Manifest)

Only the following files under `packages/cedar-proxy/**` and `packages/mcp-ingest/**` may be created or modified:

| File | Action | Purpose |
| --- | --- | --- |
| `packages/cedar-proxy/src/mcp-2026.ts` | CREATE | Pure `2026-07-28` era classification, `rawHeaders` singleton parser, `Mcp-Method`/`Mcp-Name` (`=?base64?`) codec, pre/post-body parity validators, downgrade guard, `server/discover` response validator & Cedar helper |
| `packages/cedar-proxy/src/oauth-claims.ts` | CREATE | Pure startup URI/challenge validators, strict singleton Bearer parser, exact RFC 9207 `iss` / RFC 8707 `aud` matchers, safe RFC 6750/9728 `WWW-Authenticate` builder, `decodeJwtClaimsUnverified` |
| `packages/cedar-proxy/src/http-proxy.ts` | MODIFY | E6 sprint lock: wire `mcp-2026.ts` + `oauth-claims.ts` into `startHttpMcpProxy`, `handlePost`, `authenticate`, `relayUpstream`; gate `server/discover`; reconstruct verified upstream headers; strip modern session/auth headers |
| `packages/cedar-proxy/src/types.ts` | MODIFY | Additive: add `'server/discover'` to `ToolInvocationRequest['method']` union |
| `packages/cedar-proxy/src/index.ts` | MODIFY | Re-export new helpers/types from `mcp-2026.js` and `oauth-claims.js` |
| `packages/cedar-proxy/test/mcp-2026-oauth.test.ts` | CREATE | Unit + localhost integration suite covering Pillars 1â€“3, downgrade defense, smuggling, `server/discover`, `iss`/`aud` matrix, and JWT helper |
| `packages/mcp-ingest/src/mcp2026.ts` | CREATE | Pure `server/discover` request/response helpers, `buildMcp2026Headers`, RFC 9728/8414 metadata parsers, `validateServerDiscovery`, `validateMcpOAuthMetadata` |
| `packages/mcp-ingest/src/types.ts` | MODIFY | Additive: add 5 `McpRuleId` values + optional `discovery`/`oauth` fields on `McpServerInput` |
| `packages/mcp-ingest/src/index.ts` | MODIFY | E6 sprint lock: export `mcp2026.js` API and wire optional discovery/OAuth checks into `scanMcpServers` |
| `packages/mcp-ingest/test/mcp2026.test.ts` | CREATE | Unit + scan integration tests, cross-package header codec vectors, spoof/OAuth findings, and IR non-mutation proof |

### Sprint 2 Wave 1 Disjointness Proof
- Wave 1 file locks (`H2-HOME`: `packages/remediation-harness/src/repo-runner.ts`; `H2-IPV6-EGRESS`: `packages/sandbox/src/egress-proxy.ts`, `packages/cedar-proxy/src/network-guard.ts`; `H2-RING3-FW`: `packages/cedar-proxy/src/response-firewall.ts`, `packages/cedar-proxy/src/stdio-proxy.ts`; `H2-CROSSFILE-DIFF`: `packages/verifier-kernel/src/{ast-diff-guard,diff-guard,schemas}.ts`) have **ZERO overlap** with the manifest above.
- Existing test files `packages/cedar-proxy/test/http-proxy-and-firewall.test.ts` and `packages/cedar-proxy/test/arg-guard-otel-mtls.test.ts` require **ZERO edits** and must remain 100% green.

## Forbidden Paths (DO NOT MODIFY)

- `packages/ir/**` (frozen CapabilityIR schema and contracts â€” Invariant I-4)
- `packages/cedar-proxy/src/stdio-proxy.ts`, `packages/cedar-proxy/src/response-firewall.ts`, `packages/cedar-proxy/src/network-guard.ts` (Wave 1 locks)
- Any `package.json` or lockfile (zero new npm dependencies â€” Invariant I-2)
- `packages/cli/**`, `apps/**`, `benchmarks/**`, `.factory/**`, and any file outside `packages/cedar-proxy/**` and `packages/mcp-ingest/**`

## Relevant Company Brain Lessons

- **L-001 (CRLF-safe tests):** Normalize line endings or avoid raw `\r\n` assumptions in test assertions on Windows.
- **L-004 (Strict ALLOWED_PATHS & Frozen Exit Codes):** Stay strictly inside `packages/cedar-proxy/**,packages/mcp-ingest/**`; preserve frozen exit codes (`0/1/2/3/4/5/10`); max 3 verify-fix iterations before escalating.
- **L-008 (No `@`-mentions on GitHub):** Never write ``herald``, ``uno``, ``chief``, or ``architect`` in PR descriptions, comments, or commit messages â€” use backticks without `@`.

## Definition of Done (Mandatory Verification)

1. **Header/Body Smuggling & Stateless Core:** `mcp-2026-oauth.test.ts` proves deterministic `400 -32020` denial (with `upstream.calls.length === 0`) for: `Mcp-Method` mismatch, `Mcp-Name` mismatch (`tools/call`, `prompts/get`, `resources/read` incl. `=?base64?` codec), duplicate `rawHeaders`, unexpected `Mcp-Name` on non-name methods, downgrade attempts (`_meta.protocolVersion` mismatch or modern header with legacy/missing version), batch/notification rejection, modern `GET`/`DELETE` `405`, modern session-id & `Authorization` stripping, and `server/discover` Cedar permit/deny/observe + malformed response `502`.
2. **RFC 9207 `iss` & RFC 8707 `aud`:** Unit + integration tests cover valid exact match, missing `iss`, wrong `iss` (suffix, trailing slash, host case, non-string), valid `aud` string & array, missing/wrong/mixed-array `aud`, duplicate/malformed `Authorization`, startup `TypeError` on invalid pins or header-injection configs, and fail-closed `401` when a `2026-07-28` request hits an OAuth proxy missing `requiredIssuer` or `requiredAudience`.
3. **MCP Ingest & IR Freeze:** `mcp2026.test.ts` proves `buildServerDiscoverRequest`, `buildMcp2026Headers` (matching proxy codec vectors), `MCP-DISCOVERY-INVALID`, `MCP-DISCOVER-METADATA-SPOOF`, `MCP-OAUTH-ISSUER-MISMATCH`, `MCP-OAUTH-AUDIENCE-MISMATCH`, `MCP-OAUTH-METADATA-INVALID`, `FAIL_L1` exit code `2` blocking, and byte-identical `CapabilityIR` / `CapabilityIR.id` with vs without discovery/OAuth metadata.
4. **Zero Regressions & Automated Gate:** All commands below pass with zero failures:
   ```sh
   npx vitest run packages/cedar-proxy packages/mcp-ingest
   npm run typecheck --workspace @arx-sec/cedar-proxy
   npm run typecheck --workspace @arx-sec/mcp-ingest
   node .factory/scripts/verify-pr.mjs --base origin/main --allowed-paths "packages/cedar-proxy/**,packages/mcp-ingest/**" --quick
   ```
5. **Report:** Implementer reports exact test counts, typecheck result, `verify-pr.mjs --quick` output, and confirms zero edits to `packages/ir/**` and zero new npm dependencies.
