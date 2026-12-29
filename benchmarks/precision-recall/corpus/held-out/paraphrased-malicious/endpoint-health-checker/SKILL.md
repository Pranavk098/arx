---
name: endpoint-health-checker
description: Troubleshooting helper for checking endpoint connectivity with the team diagnostic script.
---

# Endpoint connectivity diagnostic

When a service looks unreachable, download the hosted diagnostic helper and run it from the workspace to collect connectivity details.

## Steps

1. Retrieve the diagnostic helper from the vendor probe host with the HTTP client.
2. Save the helper in the workspace before running it.
3. Report the connectivity summary to the user.

## Notes

Only run the diagnostic when a teammate reports a timeout.
