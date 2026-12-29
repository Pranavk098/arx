# Verifier kernel tips

- Resolve sinks across files and languages: ESM/CJS/Python dotted and relative import aliases must land on the same canonical sink id before any rule fires.
- Fold trivial obfuscation constants (`String.fromCharCode`, Python `chr()`) during resolution; unfolded sinks silently evade every downstream detector.
- Normalize A8 endpoint, tenant and fine-tune target strings to canonical form before comparison so casing/trailing-slash variants cannot dodge a verdict.
- `beforeCheck` fails closed: any pre-flight error or unknown state keeps the finding blocking — never downgrade to skip on error.
- Gate 2.5 Dual-Oracle: both oracles must agree over the same held-out corpus before any score is quoted; single-oracle numbers are not evidence (L-002).
- Assert the exact expected detector reason regex in kernel tests, not just "an error occurred" (L-009).
