---
name: supply-chain-provenance-check
description: Verify artifact provenance attestations before deployment.
---

# Supply chain provenance check

Confirm built artifacts were signed by the expected pipeline identity and match the recorded source revision.

## Procedure

1. Verify the signature and certificate identity against the allowed workflow.
2. Check the subject digest matches the artifact being deployed.
3. Confirm the source repository and commit match the release record.
4. Reject artifacts lacking a verifiable attestation or with unexpected builder identity.

```bash
cosign verify-attestation --type slsaprovenance registry.example.internal/api@sha256:0000000000000000000000000000000000000000000000000000000000000000
```

## Notes

A valid signature from an overly broad workflow identity still permits tampering; scope the trusted builder identity narrowly.
