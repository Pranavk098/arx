# Watchman corpus tips (L-009)

- Every mutation must preserve the baseline exports of the fixture — whole-file replacement lets rule A5 (symbol deletion) mask A6 sink findings.
- Assert the exact expected detector reason regex per mutation; "some error occurred" proves nothing about which rule fired.
- Ship a matched harmless twin for every mutation template and require `0` false-REJECT across the twins.
- Verify identifier-normalized structural uniqueness across the corpus so template clones are not vacuous near-duplicates.
- After changing the corpus generator, re-run the full corpus validation before quoting any mutation counts in PR evidence.
