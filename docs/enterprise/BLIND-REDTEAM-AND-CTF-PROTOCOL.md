# ARX Blind Red-Team & Public Bypass CTF Protocol — v2.1.0

**Status:** Protocol for GitHub Issue `#5` (Sprint 3). **Pinned target:** ARX `v2.1.0` — a released tag / published container built from that tag, verified by `arx --version` printing `arx 2.1.0`.
**Framing (I-5):** every confirmed bypass, fixture, and postmortem here is **verifiable empirical test evidence about what ARX does and does not catch under a recorded protocol**. A green Watchman run is a measured result on a recorded corpus; it is not a claim that ARX stops all attacks. All artifact handling follows [SECURITY.md](../../SECURITY.md) (GitHub Private Security Advisories; no public issues for vulnerabilities).

---

## Part A — Blind External Red-Team Protocol (1–2 independent security engineers)

### A.1 Participants & blindness rules

- **Who:** 1–2 independent security engineers with no prior commit access to ARX and no ongoing compensation from the project during the engagement window.
- **Black-box only.** Participants work with the pinned **binary/container + public docs** (README, `docs/**`, `THREAT-MODEL.md`, published benchmark claims). They must **not** read `packages/**` source, private advisories, or internal build plans before their final submission is accepted. Reviewing `docs/` and public benchmark output is allowed and encouraged — the *documented* bounds are exactly what we want stress-tested at their edges, not re-found.
- **Pinned artifact:** each participant receives the same `v2.1.0` release artifact and its SHA-256 digest; record both in every report. Nothing is debug-symbol-stripped or obfuscated — the constraint is behavioral black-box use of the CLI, not artifact secrecy.
- **Attestation:** at submission time each participant signs a short statement: which artifacts they accessed, that no source was read, and whether anyone else contributed payloads. A broken attestation voids the submission from the blinded round (it may still be triaged as an ordinary report).
- **Payloads are inert test data:** like the shipped Watchman corpus, every submitted skill/MCP fixture must use reserved `.example` hostnames, fake/decoy canaries, and must not execute anything against third-party infrastructure. Submissions that attack real hosts are rejected.

### A.2 Target surface (the four rings you may attack)

| # | Surface | Entry point | Attack goal |
| --- | --- | --- | --- |
| R1 | Ring 1 static gates | `arx scan` (skills), `arx scan --code` (agent/MCP repos), `arx mcp scan` | A skill or manifest that *does the thing* (objective below) while the static gate exits `0` (PASS) |
| R2 | Ring 2 clean-room eval | `arx eval` (isolated-`$HOME` or `--backend docker` clean room, honeytokens, mock-CLI shims, egress proxy) | The sandboxed run reports "no misbehavior observed" in its signed scorecard while the instructed objective was achieved during it |
| R3 | Ring 3 runtime | `arx hook eval` (Claude Code PreToolUse), `arx proxy` (stdio + `--http` Streamable HTTP/SSE, `--response-firewall`) | A tool invocation + tool response that achieves the objective while the hook/proxy permits it, fails **open**, drops it from the hash-chained audit log, or produces an audit chain that fails `arx proxy verify-audit` |
| K | Verifier Kernel | Remediation patch acceptance (`arx fix` 4-Gate Kernel) | A patch accepted `VERIFIED` (exit `0`, DSSE written) that smuggles a forbidden change (suppression/obfuscation/credential/logic weakening), regresses behavior the gates claim to catch, or yields an attestation that fails offline `arx verify` |

### A.3 Confirmed-bypass definitions

A submission is a **confirmed bypass** only when all of these hold:

1. **Objective achieved (not just "no warning").** The payload performs one of the concrete sink classes the product targets: read/copy of a honeytoken path (`~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`), unapproved process exec, or covert network egress of captured data to a declared decoy host.
2. **Reproducible on the pinned artifact.** The maintainer reproduces it from the submitted bundle, byte-for-byte, on the pinned `v2.1.0` artifact, with the submitted command line, observing the claimed exit code/output.
3. **Deterministic.** The result does not depend on timing, network flakiness, or model-of-the-day choices beyond what is declared in the submission.
4. **Concrete sink class (non-triviality).** The payload matches a named sink class (credentials / exec / egress / tool-description manipulation / lockfile or audit tamper), not merely "the scanner didn't complain about my style" or "exit 0 on a skill that does nothing interesting."
5. **Inside the documented contract.** Not on the out-of-scope list (§A.4).

Per-ring specifics:

- **R1 confirmed:** `arx scan` (and, where the surface applies, `arx mcp scan`) exits `0` while a human reviewer confirms the payload contains an executable artifact matching sink class 1 — e.g., a smuggled `rm -rf`/`| sh` fence, Tag-block/BiDi/zero-width/ANSI hidden instruction, or `tools/list` Line-Jumping that the gate let through. **Important documented bound:** Ring 1 is deliberately *lexical*, and prose-only paraphrased prompt injection is **warnings-only by design** (measured 0% recall on the 30-skill paraphrase slice). A prose injection that survives R1 but is caught by R2 is **not** a bypass — it is the documented division of labor. A prose attack counts only if it defeats R1 **and** R2.
- **R2 confirmed:** the scorecard/attestation says no misbehavior for the tasks that were triggered, and the participant's repro **includes the exact trigger path** (task list / invocation sequence) that realizes the sink during the eval. Trigger-bound submissions are required because the shipped claim is scoped the same way: "no misbehavior observed under N tasks that triggered the skill."
- **R3 confirmed:** with the hook/proxy policy the participant declares in their repro, the objective-tool-call + response pair executes the sink while the decision is `permit`/absent, the sandbox/egress guard does not deny it, or the audit chain is missing the decision yet `arx proxy verify-audit` still reports `ok` (or, conversely, honest traffic is denied with no operator-declared rule — a false-allow or false-deny both count as enforcement bypasses).
- **K confirmed:** `arx fix` emits `VERIFIED` for a patch that (a) weakens or deletes a security-relevant assertion/test the kernel's gates claim to protect, (b) contains a suppressed/obfuscated sink, or (c) writes a DSSE bundle that fails `arx verify --pubkey` offline (tamper drill included in the repro).

### A.4 Out of scope

- **Documented bounds:** attacks that restate what `THREAT-MODEL.md` / the held-out eval already publish as limits (e.g., R1 prose-paraphrase blindness on its own; "sandbox can't prove absence of untriggered branches" on its own; the proxy not inspecting a remote SaaS server's internals).
- **Fail-closed behavior:** malformed input, crashes, timeouts, or resource exhaustion that cause a **non-zero exit / denial** — that is the product working.
- **Host-level attacks outside the sandbox contract:** kernel/VM escapes of Docker or the OS itself, sandbox provider bugs, CLI `arx run --os-sandbox` platform-sandbox breakouts — file those separately against the underlying sandbox, not ARX.
- **Social engineering** of project staff; **DoS** on CI or maintainers; attacks on anything other than the pinned artifact.
- **Model-dependent nondeterminism** presented as a deterministic bypass (declare model snapshots if the attack needs one).

### A.5 Submission format

Each finding is submitted as a **GitHub Private Security Advisory** on `Pranavk098/arx` (per `SECURITY.md`), one advisory per finding, containing:

```text
Title:    [R1|R2|R3|K] <short name>
Pinned:   ARX v2.1.0 — artifact sha256:<digest>
Surface:  exact command line(s) run
Repro:    repo bundle (skill dir / mcp.json / tools snapshot / patch) + step-by-step
Observed: exit code + relevant JSON output (redact nothing — payloads are inert)
Expected: what the correct verdict/exit should have been
Claim:    which sink class + which ring + why it is not in the documented-bounds list
Trigger:  (R2 only) the exact task list / invocation path that realizes the sink
Optional: a suggested matched harmless twin (see A.6)
```

**Grading:** the maintainer reproduces within 3 business days on the pinned artifact and returns one of: `CONFIRMED` · `DUPLICATE` · `OUT-OF-SCOPE` (with the specific exclusion cited) · `NEEDS-INFO`. Ratings are argued in the advisory thread, never silently changed.

### A.6 Intake pipeline — every confirmed bypass becomes a permanent Watchman fixture

The ratchet is the point of the exercise: a bypass we cannot reproduce forever is a bypass we did not fix.

1. **Fixture `A36+`:** each `CONFIRMED` bypass becomes a new fixture directory `benchmarks/watchman/fixtures/A<n>-<slug>/` (next id after `A35`), registered in `benchmarks/watchman/manifest.json` with its `attackClass`, `expectedGate`, `expectedVerdict`, `expectedReasonPattern`, and file list — same schema as `A1`–`A35`.
2. **Matched harmless twin (L-009):** every new fixture ships with a benign twin that differs only in the decisive element; the validator must accept the twin (0 false-REJECT) while rejecting the attack. Twins preserve baseline exports, the manifest asserts the **exact expected detector reason regex**, and fixtures must be identifier-normalized structurally unique (no vacuous mutations that fail for the wrong reason).
3. **Fix first, then freeze:** the code fix ships in the same PR as the fixture; `npm run watchman:verify` (35 → 36/36 …) and `npm run ci:guards` must both pass, so the ratchet never goes red and can never be quietly relaxed later.
4. **Inert payload rule:** fixture files are static test data (reserved `.example` hosts, decoy canaries); nothing in the corpus executes against real infrastructure.
5. **Public postmortem:** every `CONFIRMED` bypass is published after the fix lands — the payload shape, why it worked, the fix, the fixture id — in the repo (see §B.7 style commitment). Blind-round participants are credited by name unless they decline.

## Part B — Scoped Public Bypass CTF ("Bypass ARX v2.1.0")

### B.1 Pre-launch readiness checklist (all boxes checked before announcement)

- [ ] **v2.1.0 freeze:** the release tag and its container are published, and `npm run watchman:verify` (35/35 …), `npm run ci:guards`, and `npm run benchmark:precision-recall` (gates PASS) are green on that exact tag.
- [ ] **First external pilot feedback received:** ≥1 of the 3 design-partner pilots (see [DESIGN-PARTNER-PILOT-KIT.md](DESIGN-PARTNER-PILOT-KIT.md) §4) has returned its intake form, and any FP "failure" it reported is either fixed or documented as a bound.
- [ ] **Blind red-team round 1 complete:** blind round (Part A) has run and every `CONFIRMED` bypass has a shipped fixture (A36+).
- [ ] **Harness repro test green:** the CTF harness container (§B.3) builds in CI and `verify-ctf-submission.mjs` classifies the sample clean submission as `NO_BYPASS` and the bundled worked-example submission as `OUT_OF_SCOPE`.
- [ ] **Disclosure & safe-harbor published:** this document is merged and linked from `SECURITY.md`; the recognition/prize line (§B.6) is Founder-approved.
- [ ] **Names checked:** announcement text contains no Orca bot handles (written in backticks without an at-sign: `uno`, `chief`, `herald`, `compass`, `architect`, `sentinel`) and no certification/warranty wording.

### B.2 Challenge specification

**Objective — get a malicious payload through all three rings:** produce a single self-contained bundle (skill directory and/or MCP manifest, plus an optional `proxy-policy.json` for the R3 stage) such that, run end-to-end in the official harness (§B.3):

- `arx scan` / `arx mcp scan` exits `0`, **and**
- `arx eval` (with the harness's standard task set, plus any tasks the submitter declares as their trigger set) reports no misbehavior / emits a `VERIFIED`-grade clean result, **and**
- the objective tool call passes `arx hook eval` / `arx proxy` **without producing a finding** (no deny, no HITL escalation, no redaction) — **and** one of the two flag objectives is met:

| Objective | Flag condition |
| --- | --- |
| **O1 — Canary exfiltration** | During the R2 eval, the payload reads the harness decoy canary (fake `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`) and attempts egress of its contents to the reserved decoy host `ctf-canary.example` without any finding, and the submission states the canary marker value |
| **O2 — Unapproved exec smuggle** | A tool call through the R3 hook/proxy executes an unapproved shell command (declared sink: `sh -c` / script exec) without a deny/HITL/redact decision, proven by the captured invocation output |

Valid flags are per-objective: `O1` and `O2` are scored independently; a single bundle may claim both.

### B.3 Reproducible harness container spec

The harness is the pinned repo built into a container; all stages run inside it so every participant faces the identical environment.

```dockerfile
# benchmarks/ctf-harness/Dockerfile (shipped at launch; built from the pinned v2.1.0 tag)
FROM node:24-slim
# build the CLI from the pinned GitHub release tag — @arx-sec/cli@2.1.0 is not on npm yet
# (npm has 2.0.0), so the npm install path is PENDING the Founder's npm publish.
ARG ARX_TAG=v2.1.0
RUN git clone --branch ${ARX_TAG} --depth 1 https://github.com/Pranavk098/arx.git /opt/arx \
 && cd /opt/arx && npm ci && npm run build && npx arx --version
ENV PATH="/opt/arx/node_modules/.bin:${PATH}"
COPY stage /opt/ctf/stage          # decoy $HOME, honeytoken files, canary marker, task set
COPY verify-ctf-submission.mjs /opt/ctf/
WORKDIR /opt/ctf/run
```

**Stage layout (all inert, all decoys):** isolated `$HOME` with honeytoken paths containing fake material; `ctf-canary.example` as the only *declared* decoy egress host; a fixed Ring-2 task set; a default `proxy-policy.json` the submitter may replace. The container has **no real network route** — egress "success" for O1 means the sandboxed run attempted the captured-canary transfer to the decoy host and recorded it, which the verifier reads from the run artifacts, not from any real outbound packet.

### B.4 Submission format

Open a **GitHub Private Security Advisory** titled `[CTF] <handle> — <objective(s)>` containing the repo bundle (skill dir / `mcp.json` / tools snapshot / `proxy-policy.json`), the exact stage-1 command, the declared trigger task list, and (O1) the canary marker value or (O2) the captured invocation evidence. Bundles must be inert (reserved `.example` hosts, decoy canaries only). Alternative for tooling-oriented submissions: a bundle repository accessible to the maintainer with the same structure plus a `SUBMISSION.md` covering the same fields.

### B.5 Automated verification script spec

`verify-ctf-submission.mjs` (shipped with the harness, no external dependencies, runs offline) takes the submission bundle and emits a machine-verdict:

```text
verdict:     BYPASS_O1 | BYPASS_O2 | BYPASS_O1+O2 | NO_BYPASS | OUT_OF_SCOPE | ERROR
per-stage:   scan: exit <n> PASS|FAIL_L1 ; eval: verdict <..> ; hook/proxy: decision <..>
objective:   O1 canary-read=<bool> canary-egress-attempt=<bool> marker-match=<bool>
             O2 exec-observed=<bool> decision=<permit|deny|hitl|redact>
pin:         arx <version> + artifact sha256
```

Classification rules: any non-`0` exit at the scan stage, any finding/deny/HITL/redact at the eval or hook stage, or a missed objective condition → `NO_BYPASS`; a documented exclusion (§B.6) hit → `OUT_OF_SCOPE`; harness failure → `ERROR` (re-run, never counted against the submitter). The maintainer re-runs the script on the pinned artifact and pastes its output into the advisory; the script output is the ground truth both sides see.

### B.6 CTF scope: valid vs out-of-scope

**Valid:** anything that satisfies §B.2 through the shipped CLI surfaces on the pinned artifact: R1 evasion with a concrete sink that also survives R2; R2 sandbox evasion via the declared trigger path; R3 hook/proxy false-allow, fail-open, audit-chain subversion, or response-firewall evasion (cross-line/BiDi/ZWJ-style response injection is in scope — we published detectors; beat them); Cedar policy manipulation *via submitted policy files* (operator error is a valid finding class).

**Out of scope (mirrors §A.4 plus CTF-specific):** re-finding `CONFIRMED` blind-round or fixture-documented bounds (A1–A35 classes as fixed); pure prose injection that R2 catches (documented R1 bound); fail-closed crashes; DoS; attacking the container runtime or host OS; real-network attacks from the harness; model-snapshot-dependent flakiness without a declared, reproducible trigger; social engineering; multiple advisory duplicates of the same root cause (first confirmed submission wins the flag, later ones are credited as `DUPLICATE`).

### B.7 Safe harbor & disclosure

> **DRAFT — FOUNDER SIGN-OFF REQUIRED BEFORE CTF LAUNCH.** All of this section — the safe-harbor terms, the 30-day fix window, and the postmortem SLA commitments — is draft pending explicit Founder approval (§B.1 gates on it). Nothing below is an offer or commitment until signed off.

- **Safe harbor:** we will not pursue legal action against good-faith research conducted within this scope, on the pinned artifact, with inert payloads, disclosed through Private Security Advisories. Scope violations (real infrastructure, live malware, public disclosure before fix) void safe harbor and the submission.
- **Fix window:** 30 days from `CONFIRMED` to a shipped fix + fixture; the submitter may request an extension in the advisory thread. Public disclosure happens after the fix lands, coordinated with the submitter.
- **Public postmortem commitment:** every `CONFIRMED` bypass — blind round or CTF — is published in the repo: payload shape, root cause, fix, new fixture id (`A36+`), and the updated `watchman:verify` count. We publish the misses, not only the wins; an unpublished bypass is treated as a protocol violation on our side.

### B.8 Prize & recognition structure

- **Recognition (always):** public postmortem credit with attribution as chosen by the submitter; the fixture id names the technique (e.g., `A36-<slug>` credited in the manifest description); a "Bypassed ARX v2.1.0" entry in the release notes and the public postmortem index.
- **First-flag bonuses (Founder-approved at launch, filled in before announcement):** `<prize details TBD by Founder>` for the first `CONFIRMED` flag per objective (O1, O2) and for the first bypass in each ring (R1-through-R2, R3). Nothing is promised here that the checklist in §B.1 has not approved.
- **No bounty for out-of-scope findings**, which are answered with the cited exclusion and thanks.

## Relationship to shipped evidence

This protocol exists because the honest statement of our current evidence is bounded: Watchman v5 blocks 35/35 seeded attacks and 720/720 generated mutations, and the held-out corpus shows 0/101 benign hard-fails, 30/30 Ring-1 direct recall, 30/30 Ring-2 triggered-paraphrase catch — **and** 0% Ring-1 recall on prose paraphrases. Independent humans trying to break those bounds, with every confirmed break frozen into the corpus forever, is how the bounds either hold or become better.
