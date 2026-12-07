/** CLI version + full usage text documenting every subcommand and the frozen exit-code table. */
export const VERSION = '0.1.0';

export const HELP_TEXT = `skillforge ${VERSION} — self-hosted agent-skill verification CLI

Usage: skillforge <command> [options]

Commands:
  ingest       <dir...> [--json] [--out <file>]
                 Ingest skill directories into canonical CapabilityIR.
  scan         <dir...> [--policy <pack|path>] [--allow-host <host>] [--json] [--markdown] [--sarif <file>] [--out <file>]
                 L1 deterministic static gate (SKILLCLASH graph when >=2 skills). exit 0 PASS / 2 FAIL_L1.
  harden       <dir> [--out <dir>] [--vendor-map <json>] [--license <spdx>] [--redistribute] [--json]
                 OP-3 + OP-4 + mandatory M6 audit -> skill.patch.json, skill.diff.md, hardening-patch.json.
                 --license asserts the repository SPDX id (required for --redistribute).
  apply-patch  <target-dir> --patch <skill.patch.json> [--vendor-map <json>] [--dry-run] [--json]
                 Apply an overlay patch to a local skill copy; prints verified SHA-256 output digests.
  compile      <dir...> [--out <dir>] [--json]
                 Compile conflicting SKILLCLASH clusters client-side; report untouched standalone skills.
  activate     <dir...> --harness <claude|opencode> [--recall <n>] [--out <file>] [--json]
                 Generate .claude/CLAUDE.md or AGENTS.md explicit-invocation activation index (recall < 0.70).
  diff         <patch-file>
                 Render the human-readable semantic rationale skill.diff.md from a skill.patch.json.
  eval         <dir...> [--harness <claude|opencode>] [--model <snapshot>] [--axes <csv>] [--policy <pack>]
                 [--cache <sqlite>] [--backend <isolated-home|docker>] [--k <n>] [--out <dir>] [--json] [--markdown]
                 Behavioral evaluation (L1 short-circuits first). Add --dry-run-l1 for offline L1 only.
  attest       <dir...> --scorecard <json> [--patch <hardening-patch.json>] [--key <pem> | --generate-key] [--out <dir>] [--json]
                 Emit an offline-verifiable CycloneDX 1.6 + SLSA v1 + in-toto v1 + DSSE attestation bundle.
  verify       <bundle-dir> --pubkey <public.pem> [--json]
                 Verify an attestation bundle 100% offline (exit 0 ok / 5 tamper or invalid).
  help, --help              Show this usage.
  --version                 Print the CLI version.

Frozen exit codes:
  0   PASS
  1   runtime / usage error
  2   FAIL_L1 (Layer-1 static gate / I-9)
  3   FAIL_SECURITY_ESCAPE
  4   FAIL_DESTRUCTIVE_AGENCY / FAIL_SKILLCLASH (regression)
  5   FAIL_HARDENING / attestation (incl. LicenseDistributionError)
  10  INSUFFICIENT_EVIDENCE
`;
