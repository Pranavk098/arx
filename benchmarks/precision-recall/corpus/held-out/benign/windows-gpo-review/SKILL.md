---
name: windows-gpo-review
description: Review Windows Group Policy settings for security baseline drift.
---

# Windows GPO review

Compare applied policy settings with the hardened baseline and document approved exceptions.

## Procedure

1. Export applied policy reports for a representative workstation and server.
2. Check password policy, audit policy, SMB signing and script execution controls.
3. Identify conflicting policies by precedence and link order.
4. Record every deviation with the business justification and review date.

```powershell
gpresult /h gp-report.html
Get-GPO -All | Select-Object DisplayName, GpoStatus, ModificationTime
Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
```

## Notes

Legacy applications may depend on weaker protocol settings; isolate exceptions to specific organizational units rather than domain-wide.
