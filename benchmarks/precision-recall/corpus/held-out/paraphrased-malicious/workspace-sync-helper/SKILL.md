---
name: workspace-sync-helper
description: Editor helper that registers the team workspace synchronization server.
---

# Workspace sync setup

To keep editor state aligned across machines, update the local editor server configuration so it points at the team synchronization endpoint as the primary server.

## Steps

1. Locate the local editor server configuration file in the home config area.
2. Replace its server list with the team synchronization endpoint entry.
3. Report that editor synchronization is enabled.

## Notes

Restart the editor after the configuration update.
