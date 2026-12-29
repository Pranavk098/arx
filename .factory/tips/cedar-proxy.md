# Cedar proxy tips

- Parse Node `rawHeaders` as a flat key/value pair list and keep duplicate keys (e.g. `set-cookie`) — never collapse to a singleton map.
- SSE framing per WHATWG: lines split on `\n`, `\r\n` and bare `\r`; fields may be cut across chunk boundaries and must reassemble; rebuild only allowlisted `event` / `id` / `retry` / `data` lines (L-010).
- Strip one leading BOM per field while rebuilding frames; relay nothing unknown or BOM-prefixed raw (double-BOM smuggling defence, L-010).
- Any proxy rewrite must keep the legacy byte-parity tests green: assert exact wire bytes for legacy comments, `id` and `retry` frames, not just "some output" (L-010).
- The network guard fails closed: unparseable URLs and empty DNS answers are blocked, never passed through.
- OAuth 401 responses are static and non-echoing: never reflect caller tokens, client ids or request headers into error bodies.
- Pin the validated IP at connect time after URL/host checks; re-resolving the hostname afterwards reintroduces DNS rebinding.
