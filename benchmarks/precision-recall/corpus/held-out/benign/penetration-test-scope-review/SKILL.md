---
name: penetration-test-scope-review
description: Review penetration test scopes for safe boundaries and escalation paths.
---

# Penetration test scope review

Define in-scope hosts, permitted techniques, maintenance windows and emergency contacts before testing starts.

## Procedure

1. List assets by environment, owner and whether production traffic is permitted.
2. Explicitly exclude third-party services and shared infrastructure outside the contract.
3. Define rules for handling discovered credentials and critical findings immediately.
4. Confirm stop conditions and contact channels are reachable during the test window.

## Notes

Any credential recovered during testing is evidence only and must be handed to the asset owner for rotation without reuse.
