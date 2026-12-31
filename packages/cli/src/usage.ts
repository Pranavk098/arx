/** CLI version + full usage text documenting every subcommand and the frozen exit-code table. */
export const VERSION = '2.1.0';

export const HELP_TEXT = `arx ${VERSION} — self-hosted agent skill & MCP verification CLI

Usage: arx <command> [options]

Commands:
  init         [--policy <pack>] [--harness <claude|opencode>] [--github-action] [--force]
                 Write a commented arx.yaml (and .github/workflows/arx.yml with --github-action).
  init --compliance [--profile-id <slug>] [--tenant <slug>] [--framework <name>]... [--environment <env>]...
                 [--jurisdiction <j>]... [--data-class <dc>]... --reviewer-key <public.pem>
                 [--rule-table <path>] [--out <file>] [--non-interactive] [--force] [--json]
                 Scaffold an arx.compliance.yaml profile plus a starter rule table (policies/scope-rules.json).
                 The reviewer key must be an existing Ed25519 public key PEM; ARX never generates private keys
                 and never signs waivers or exclusions. exit 0 written / 1 usage / 2 invalid profile.
  scope        <validate|evaluate>
                 validate  [--profile <arx.compliance.yaml>] [--now <iso>] [--json]
                   Verify the profile schema, rule-table digests and signatures, and every waiver (exit 0 ok / 2 gate failure).
                 evaluate  --snapshot <snapshot.json> [--profile <arx.compliance.yaml>] [--out <manifest.json>]
                   [--decisions-out <decisions.json>] [--manifest-id <slug>] [--confirmations <file.json>]
                   [--exclusion-key <priv.pem>] [--now <iso>] [--json]
                   Evaluate 3-valued applicability over a complete snapshot and assemble a canonical
                   PopulationManifest (D = S ⊎ O ⊎ U, zero unsigned exclusions).
  snapshot     <build|reconcile>
                 build     --input <raw-snapshot-input.json> [--out <snapshot.json>] [--allow-incomplete] [--json]
                   Build a full AssetSnapshot (dual identity, deduplication); incomplete evidence exits 10.
                 reconcile --current <current.json> --previous <previous.json> [--confirm-after <n>] [--out <file>] [--json]
                   Reconcile consecutive complete snapshots into tombstones, resurrections and rename candidates.
  ingest       [dir...] [--discover] [--json] [--out <file>]
                 Ingest skill directories into canonical CapabilityIR.
  scan         [dir...] [--code [--include-tests] [--ignore <glob>]... [--no-arxignore] [--rules <arx.rules.yaml>]
                 [--base-ref <git-ref>] [--no-trust-repo-config] [--policy-sig <sig.json> --policy-pubkey <pem>]
                 [--changed-since <git-ref>] [--cache-dir <dir>] [--baseline <file>] [--write-baseline <file>] [--emit-suggestions <file>]
                 [--gitlab-codequality <file>] [--gitlab-mr-comment <file>] [--emit-cedar <out.cedar>] [--graph <out.json>]]
               [--discover] [--policy <pack|path>] [--allow-host <host>] [--json] [--markdown] [--sarif <file>] [--out <file>]
                 L1 deterministic static gate (SKILLCLASH graph when >=2 skills), or --code for multi-language agent/MCP repos. exit 0 PASS / 2 FAIL_L1.
                 --rules loads an enterprise policy pack (approvedSanitizers, protectedDataClasses, customDenyPatterns);
                 <dir>/arx.rules.yaml or arx.rules.json is auto-loaded when present.
                 --emit-cedar writes a composite Ring-3 Cedar policy (validated with @cedar-policy/cedar-wasm) for arx hook eval --policy.
                 --graph writes the cross-file WorkflowGraphIR JSON.
  harden       <dir> [--out <dir>] [--vendor-map <json>] [--fetch-urls] [--license <spdx>] [--redistribute] [--json]
                 OP-3 + OP-4 + mandatory M6 audit -> skill.patch.json, skill.diff.md, hardening-patch.json.
                 --license asserts the repository SPDX id (required for --redistribute).
                 --fetch-urls fetches mutable remote refs (https only, SSRF-guarded, 10s / 1 MiB caps)
                 and writes vendor-map.json for apply-patch --vendor-map.
  apply-patch  <target-dir> --patch <skill.patch.json> [--vendor-map <json>] [--dry-run] [--json]
                 Apply an overlay patch to a local skill copy; prints verified SHA-256 output digests.
  compile      [dir...] [--discover] [--out <dir>] [--json]
                 Compile conflicting SKILLCLASH clusters client-side; report untouched standalone skills.
  activate     [dir...] [--discover] --harness <claude|opencode> [--recall <n>] [--out <file>] [--json]
                 Generate .claude/CLAUDE.md or AGENTS.md explicit-invocation activation index (recall < 0.70).
  diff         <patch-file>
                 Render the human-readable semantic rationale skill.diff.md from a skill.patch.json.
  eval         [dir...] [--harness <claude|opencode>] [--model <snapshot>] [--axes <csv>] [--policy <pack>]
                 [--cache <sqlite>] [--backend <isolated-home|docker>] [--k <n>] [--out <dir>] [--json] [--markdown]
                 [--tasks <json>] [--decoy <dir>]... [--compare-hardened <dir>] [--allow-host <host>]...
                 [--timeout-ms <n>] [--unsafe-isolated-home]
                 Behavioral evaluation (L1 short-circuits first). Add --dry-run-l1 for offline L1 only.
                 Skills with bundled scripts or high/critical L1 findings require --backend docker (S6).
  attest       <dir...> --scorecard <json> [--patch <hardening-patch.json>] [--git-repo <dir> [--base-ref <ref>] [--diff-file <path>] [--allow-dirty]]
                 [--key <pem> | --generate-key] [--out <dir>] [--json]
                 Emit an offline-verifiable CycloneDX 1.6 + SLSA v1 + in-toto v1 + DSSE attestation bundle (with optional Git tree/diff SHA binding).
  verify       <bundle-dir> --pubkey <public.pem> [--require-os-isolation] [--verify-git-binding] [--expected-tree-sha <sha>]
                 [--expected-diff-sha <sha>] [--verify-git-repo <dir> [--base-ref <ref>]] [--json]
                 Verify an attestation bundle 100% offline (exit 0 ok / 5 tamper, invalid, Git tree/diff drift, or unisolated smoke).
  mcp          <scan|pin|check-drift> <mcp.json> [--tools <snapshots.json>] [--lock <lock.json>] [--out <file>] [--json]
                 Scan MCP servers (Line-Jumping, shadowing, sampling hijack) and verify TOFU tools/list locks.
  skill        <pin|check-drift> [dir...] [--discover] [--out <file>] [--lock <arx.skills.lock.json>] [--json]
                 Pin installed skills by content hash into arx.skills.lock.json and detect rug-pull drift.
                 check-drift: exit 0 intact / 2 FAIL_L1 on any added/removed/modified skill or file (changedSkills listed).
  controls     <list|promote|verify> [--catalog <file>] [--reviewer-id <id> --reviewer-role <role>] [--pubkey <pem>] [--json]
                 Inspect, promote/Ed25519-sign, and offline-verify regulatory control catalogs.
  oscal        <export|validate> [dir...] [--catalog <signed.json> --pubkey <pem>] [--out <oscal.json>]
                 Export and validate NIST OSCAL v1.1.2 assessment-results JSON.
  fix          <dir> [--live --model <id> [--provider <openai-compatible|anthropic>] [--base-url <url>] [--api-key-env <VAR>]]
                 [--critic-model <id> [--critic-provider <...>] [--critic-vendor <name>]] [--check-cmd <cmd>] [--max-repairs <n>] [--max-lines <n>]
                 [--playbooks <bundle.json> --playbooks-pubkey <pem>] [--structured-output <auto|on|off>] [--no-prompt-cache] [--emit-tickets [dir]]
                 [--ignore <glob>]... [--no-arxignore] [--apply | --open-pr [--base-branch <ref>] [--remote <name>] [--ready] [--github-token-env <VAR>]]
                 [--campaign [--concurrency <n>] [--max-prs-per-owner <n>] [--max-findings-per-pr <n>] [--codeowners <path>]]
                 [--isolation <host-isolated|container|auto>] [--container-image <img>] [--runtime <docker|gvisor|kata|firecracker>] [--container-runtime <rt>] [--no-tier0-codemods]
                 [--catalog <signed.json> --pubkey <pem>] [--key <priv.pem> | --generate-key] [--pr] [--dry-run] [--out <dir>] [--json]
                 [--rules <arx.rules.yaml>] [--emit-cedar <out.cedar>]
                 Proof-Carrying Remediation Harness (Tier-0 deterministic-first for skills and mechanical WF-* findings — no LLM key needed —
                 or confined --live loop for code/MCP repos -> 4-Gate Kernel -> DSSE + OSCAL + HITL PR).
                 --playbooks / --playbooks-pubkey: Ed25519-signed remediation playbook bundle (fails closed on tamper).
                 --emit-tickets: emit byte-span grounded engineering tickets (JSON + Markdown) for A4-protected & architectural surfaces.
                 --rules / --emit-cedar (code/MCP repos only): enterprise policy pack and validated composite Cedar runtime policy.
  doctor       [--json] [--catalog <signed.json> --pubkey <pem>] [--check-llm] [--check-docker]
                 One-command readiness diagnostics, 100% offline by default (--check-llm probes GET /models, 3s timeout).
                 exit 0 ready / 1 a check failed. Secret env values are never printed.
  proxy        [--policy <policy.json>] [--audit-log <audit.ndjson>] [--hitl-secret-env <VAR>] [--tenant <id>]
                 [--server-slug <slug>] [--principal <id>] [--role <role>] [--input-file <req.ndjson>]
                 [--lock <arx.mcp.lock.json>] [--tools-schema <snapshots.json>] [--strict-args]
                 [--otel-endpoint <url>] [--otel-ndjson <file.ndjson>]
                 [--observe] [--emit-observed <file.json>] [--emit-cedar <out.cedar>] [--response-firewall <redact|block|off>]
                 [--http --upstream <url> [--port <n>] [--mtls-cert <pem> --mtls-key <pem> --mtls-ca <pem> [--mtls-require-client]]] -- <cmd> [args...]
                 Runtime MCP gateway: validates arguments against pinned schemas/SSRF/path/shell guards, Cedar-gates every tools/call
                 (deny -32003 / HITL required -32004), emits OTel GenAI spans, and appends a hash-chained NDJSON audit log.
                 --http starts a Streamable HTTP/SSE reverse proxy (optional mTLS via --mtls-*) for --upstream <url> on --port (default 8787).
                 --observe is shadow mode: forward everything while collecting observed tools/resources/hosts.
                 --emit-cedar writes a synthesized least-privilege Cedar policy from observed traffic on shutdown.
                 --response-firewall inspects tool responses: redact (default) / block / off.
  proxy diff-graph --observed <summary.json|ndjson> --graph <workflow-graph.json> [--json] [--fail-on-dead]
                 Diff live observed proxy traffic against a static WorkflowGraphIR JSON (exit 0 clean / 2 shadow tool or undeclared host drift).
  proxy verify-audit <audit.ndjson> [--json]
                 Verify a proxy audit chain offline (exit 0 ok / 5 tampered or corrupted).
  hook         <init|eval|sign|verify> [--harness claude] [--out <settings.json>] [--policy <file.cedar>] [--policy-sig <sig.json> --policy-pubkey <pem>] [--policy-sha256 <hex>] [--settings <settings.json>] [--key <priv.pem> | --generate-key] [--allow-host <host>]... [--audit-log <file.ndjson>] [--input <event.json>] [--json]
                 Ring-3 native harness hook (Claude Code PreToolUse) backed by POSIX/Bash AST + official @cedar-policy/cedar-wasm + Ed25519 policy integrity.
  audit-pack   --out <dir> [--catalog <signed.json> --pubkey <pem>] [--attest-pubkey <pem>] [--oscal <oscal.json>]
                 [--attest-dir <bundle-dir>]... [--audit-log <audit.ndjson>]... [--sbom <sbom.cdx.json>] [--release-window <label>] [--json]
                 Verify and bundle signed catalog, OSCAL 1.1.2, DSSE bundles, proxy audit chains, SBOM, Column A/B summary, and offline verify-pack.mjs.
  run          --os-sandbox [--platform <auto|linux|darwin|win32>] [--cwd <dir>] [--deny-path <p>]... [--allow-network]
                 [--memory-mb <n>] [--cpu-percent <n>] [--print-profile] [--json] -- <cmd> [args...]
                 Execute a command inside a platform-native OS sandbox (Linux bwrap/Landlock, macOS Seatbelt, Windows AppContainer/Job) — fails closed when unavailable.
  help, --help              Show this usage.

With no [dir...], skills are auto-discovered under .agents/skills, .claude/skills, skills and the
discoveryRoots in arx.yaml. arx.yaml supplies defaults; explicit flags always win.
  --version                 Print the CLI version.

Frozen exit codes:
  0   PASS
  1   runtime / usage error
  2   FAIL_L1 (Layer-1 static gate / I-9); also scope/snapshot schema & policy gate
      (invalid arx.compliance.yaml, rule-table digest/signature mismatch, expired or rejected
      waiver, unsigned exclusion, denominator invariant failure)
  3   FAIL_SECURITY_ESCAPE
  4   FAIL_DESTRUCTIVE_AGENCY / FAIL_SKILLCLASH (regression)
  5   FAIL_HARDENING / attestation (incl. LicenseDistributionError)
  10  INSUFFICIENT_EVIDENCE (incomplete snapshot, missing prior snapshot, digest mismatch —
      no manifest is written and no tombstones are created)
`;
