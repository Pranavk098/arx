# MCP ingest tips

- Parse every URI with strict `new URL` and reject on throw; hand-rolled URI regexes accept malformed OAuth metadata.
- Keep the raw verbatim string beside the parsed form and compare with `===` for issuer/pin identity — round-tripping through `URL` can normalize away equality.
- Reject non-string issuers and wrong-shape metadata fields outright; never coerce, stringify or guess a type.
- The ingest path must never mutate `CapabilityIR` (frozen contract) and never rewrite a TOFU pin lock — a re-pin is an explicit, audited operation.
- Legacy-discover and new-endpoint responses share one code path: rebuild strictly allowlisted fields per frame instead of copying unknown lines (L-010).
