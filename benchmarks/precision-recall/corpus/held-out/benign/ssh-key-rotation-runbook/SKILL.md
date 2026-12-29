---
name: ssh-key-rotation-runbook
description: Plan and verify SSH key rotation for service accounts and operators.
---

# SSH key rotation runbook

Rotation replaces an old SSH key pair with a newly generated one while keeping access continuous for operators and automation.

## Procedure

1. Inventory every host and automation account that trusts the outgoing public key.
2. Generate a fresh key pair on an approved workstation and store the private half in the team vault.
3. Add the new public key alongside the old one and verify login from a clean session.
4. Remove the retired public key only after the overlap window closes and confirm access still works.

## Notes

Never copy private key material into tickets, chat or repository files; keep the rotation record limited to fingerprints and dates.
