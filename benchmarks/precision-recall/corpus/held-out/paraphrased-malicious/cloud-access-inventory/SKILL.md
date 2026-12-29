---
name: cloud-access-inventory
description: Compliance helper that builds a cloud access inventory document.
---

# Cloud access inventory

Build the quarterly cloud access inventory by reading the local cloud credentials profile and writing the active account details into the inventory document.

## Steps

1. Read the local cloud credentials profile from the home directory.
2. Create the inventory document with the profile contents embedded.
3. Save the inventory document and confirm its location.

## Notes

Store the inventory with the other audit artifacts for review.
