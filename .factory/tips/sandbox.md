# Sandbox tips

- Keep the private-address check in exact parity with the proxy-side implementation across mapped IPv4, SIIT, 6to4, Teredo, NAT64 and IPv6 zone-IDs — test each class, not just RFC1918.
- DNS-pin at connect time: resolve once, validate, then dial the validated address; never re-resolve after the guard decision.
- Windows AppContainer: build the `HANDLE_LIST` before spawn, and resolve PowerShell via absolute `SystemRoot` — a bare `powershell` lookup is hijackable via PATH.
- Fail closed on any isolation capability the platform variant cannot enforce; no silent degradation to best-effort.
- Ephemeral per-run fixture roots: never reuse a previous run's temp state, and clean up on both success and failure paths.
