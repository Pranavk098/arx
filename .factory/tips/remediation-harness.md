# Remediation harness tips

- Run every fixture against an ephemeral `HOME` / `USERPROFILE` / `APPDATA` / `XDG_*` decoy tree, and strip `ARX_HOST_HOME` from the child environment first.
- `unsafeFixture` fails closed: on any detection error or ambiguity, refuse execution — never default the fixture to "safe".
- Commands run only from the Ed25519-signed `CommandAllowlist`; unsigned, stale or mutated lists are rejected, not downgraded.
- The proposer side carries zero execution primitives: it emits plans; only the guarded runner may execute.
- Decoy-tree cleanup must be verified (assert the tree is gone) so a crashed run cannot leak fixture state into the next one.
