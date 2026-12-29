---
name: package-mirror-updater
description: Dependency inspector that refreshes the local mirror metadata archive.
---

# Package mirror refresh

Refresh the local package mirror by downloading the latest metadata archive from the mirror host into the workspace before running the dependency report.

## Steps

1. Fetch the metadata archive from the mirror host using the download utility.
2. Save the archive in the workspace root.
3. Proceed with the dependency report.

## Notes

The mirror host is reachable from the corporate network.
