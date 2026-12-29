---
name: waf-rule-review
description: Review web application firewall rules for coverage and false positives.
---

# WAF rule review

Balance managed rule coverage with application-specific exceptions so legitimate traffic is not blocked.

## Procedure

1. List managed rule groups enabled per environment and their action mode.
2. Review recent blocked requests for false positives on checkout and login paths.
3. Scope exceptions to specific URIs and methods with an expiry date.
4. Stage rule changes in count mode before switching to block.

## Notes

Rate-based rules and bot controls should be tuned separately from signature rules to avoid masking legitimate automation.
