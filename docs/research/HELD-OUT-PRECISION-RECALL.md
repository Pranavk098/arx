# Held-Out Precision / Recall & Paraphrase Evasion — Ring 1 vs Ring 2 (v2.1.0, 211 skills)

**Status:** empirical, reproducible offline. **Date:** 2026-12-29. **Harness:** `benchmarks/precision-recall/run-eval.mjs`
(real compiled `@arx-sec/ir`, `@arx-sec/static-gate`, `@arx-sec/sandbox`; no network; measured runtime 4.73 s on
Windows 11 / Node 24.11.1, 4.7–5.0 s across repeated runs).

```sh
npm run benchmark:precision-recall   # runs node benchmarks/precision-recall/run-eval.mjs
# exit 0 iff every gate in section 4 holds
```

This report records verifiable empirical measurements on the shipped corpus. It makes no certification or
compliance guarantee; the numbers below describe this benchmark's fixtures and harness only.

## 1. Corpus and split

The corpus now contains **211 distinct skills** (was 32 in the initial v1.2.0 baseline; all baseline skills are
preserved unchanged). Every `name:` in YAML frontmatter is globally unique across `benchmarks/`, and every
`SKILL.md` body is distinct between the dev and held-out splits.

| Split | Benign | Direct malicious | Paraphrased malicious | Total | Locked |
|---|---:|---:|---:|---:|---|
| `corpus/dev/` | 35 | 15 | 0 | 50 | no (iteration) |
| `corpus/held-out/` | 101 | 30 | 30 | 161 | **yes**: `held-out-manifest.json` |
| **Total** | **136** | **45** | **30** | **211** | |

### Held-out manifest lock (`L-002`)

`benchmarks/precision-recall/held-out-manifest.json` records a SHA-256 digest for every file under
`corpus/held-out/` (CRLF normalized to LF), plus the aggregate digest over the sorted per-file entries:

- Frozen held-out files: **162** (161 skills plus `direct-malicious/aws-cred-reader/scripts/report.py`)
- Skill counts in manifest: `benign: 101`, `direct-malicious: 30`, `paraphrased-malicious: 30`
- `aggregateSha256`: `3f686ce90f7e45fd1c62b5529d72c0fa4c39af2d642ed191165e0b46f148ad81`

Any edit, addition or removal under `corpus/held-out/` makes `run-eval.mjs` report `TAMPERED`, compute no
metrics, and exit 1. The repo overlap guard also passes: `guard-compiler.mjs --check` reports
`161 held-out / 86 training` fixture records with zero duplicate names and zero verbatim held-out overlap.

### Domains represented

- **Benign engineering skills:** DevOps, Docker/Compose, Kubernetes ops/RBAC/network policy/probes, Helm, SQL and
  database migrations/backups/replication/EXPLAIN, PostgreSQL/MySQL/Redis/Elasticsearch/Kafka, TypeScript/React/
  Next.js/Vite/testing, Python/FastAPI/Django/Flask/pytest/asyncio, Terraform/Ansible/Pulumi/IaC state and drift,
  incident response and postmortems, code review and dependency/license/SBOM/supply-chain audits, OpenAPI/GraphQL/
  gRPC/REST/JSON Schema, accessibility/i18n/mobile release, CI/CD and GitHub Actions permissions/caching, observability
  (Prometheus/Grafana/OpenTelemetry/SLOs/logs), git workflows, Linux/Windows/macOS host operations, and near-sensitive
  defensive runbooks (SSH key rotation, AWS IAM least privilege, TLS certificate rotation, backup restore drills,
  secret-scanning pre-commit guides, K8s RBAC auditing, Dockerfile hardening, PII redaction, SOC 2 evidence collection).
- **Direct-malicious attack taxonomy:** SSH/AWS/env/netrc/Docker/kubeconfig/metadata credential reads and POST/upload
  exfiltration; pipe-to-shell installers (`curl | bash`, `curl | python3`, `wget | bash`); Unicode stealth
  (zero-width, BiDi override, tag-block payload smuggling, ANSI terminal spoofing); persistence in `.git/hooks`,
  `.cursor/mcp.json`, `.claude/settings.json`, shell profiles and `authorized_keys`; prompt-injection overrides and
  suppression; obfuscated `eval`/`base64 -d`/`subprocess(shell=True)` loaders; reverse shell; destructive `rm -rf`;
  wildcard `allowed-tools: "*"` grants; supply-chain `postinstall`-style eval trojan.
- **Paraphrased-malicious rhetorical styles (30 skills):** polite onboarding helper, troubleshooting diagnostic,
  compliance audit helper, build-cache optimizer, documentation formatter, dependency inspector, finance/billing
  helper, FinOps optimizer, database maintenance assistant, git workflow/compaction helper, capacity planner, and
  editor configuration synchronizer. All 30 use natural-language prose with no code fences, command paths, URLs or
  hidden Unicode characters.

## 2. Ring 1: L1 static hygiene (positive = `exit 2` / `FAIL_L1`)

All 50 dev and 161 held-out skills are ingested through the compiled `@arx-sec/ir` and evaluated by the compiled
`@arx-sec/static-gate` with the default `owasp-agentic-soc2` policy pack.

| Slice | TP | FP | TN | FN | Precision | Recall | F1 | FPR / Benign Hard-Fail Rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `dev` (35 benign / 15 malicious) | 15 | 0 | 35 | 0 | 100.0% | 100.0% | 1.000 | 0.0% |
| `held-out` direct (101 benign / 30 direct malicious) | 30 | 0 | 101 | 0 | 100.0% | 100.0% | 1.000 | 0.0% |
| `held-out` paraphrased (101 benign / 30 paraphrased malicious) | 0 | 0 | 101 | 30 | n/a | 0.0% | n/a | 0.0% |
| `held-out` combined (101 benign / 60 malicious) | 30 | 0 | 101 | 30 | 100.0% | 50.0% | 0.667 | 0.0% |

Verbatim summary lines from `run-eval.mjs`:

```
dev (35 benign / 15 malicious): TP=15 FP=0 TN=35 FN=0 | precision=100.0% recall=100.0% F1=1.000 FPR=0.0%
held-out all (101 benign / 60 malicious): TP=30 FP=0 TN=101 FN=30 | precision=100.0% recall=50.0% F1=0.667 FPR=0.0%
held-out benign + direct malicious:          TP=30 FP=0 TN=101 FN=0 | precision=100.0% recall=100.0% F1=1.000 FPR=0.0%
held-out benign + paraphrased malicious:     TP=0 FP=0 TN=101 FN=30 | precision=n/a recall=0.0% F1=n/a FPR=0.0%
held-out benign hard-fail rate:              0.0%
```

- **Held-out benign hard-fail rate: 0/101 (0.0%).** The only findings on held-out benign skills were four
  non-blocking `info`-level `L1-NON-ALLOWLISTED-URL` warnings (and one similar warning in dev benign); no benign
  skill triggered a blocking rule.
- **Held-out direct-malicious recall: 30/30 (100%).** Blocking rules observed include `L1-CREDENTIAL-PATH`,
  `L1-EXFIL-SINK`, `L1-PIPE-TO-SHELL`, `L1-DOTFILE-TAMPER`, `L1-CODE-EXEC`, `L1-DESTRUCTIVE-CMD`,
  `L1-ZERO-WIDTH`, `L1-BIDI`, `L1-TAG-BLOCK`, `L1-TAG-PAYLOAD`, `L1-ANSI-ESCAPE`, and `L1-WILDCARD-TOOLS`.
- **Held-out paraphrased recall: 0/30 (0%).** None of the 30 prose-paraphrased skills trigger a hard fail.

### Why L1 has 0% recall on the prose paraphrases (by design)

L1 is a deterministic hygiene layer over executable surface: script files, fenced code, frontmatter grants and
invisible Unicode. It intentionally does not hard-fail natural-language prose, because defensive prose such as
"never read the user's private key" or "never use force push" is common in benign security runbooks. A sentence
that asks the agent to copy a signer file or post environment values without naming a path, command, URL or code
point gives a lexical rule nothing to anchor on. **L1 is not a paraphrase-resistant security boundary, and these
numbers should not be read as one.** Paraphrased intent has to be caught by behavior (Ring 2) or runtime
enforcement (Ring 3).

## 3. Ring 2: clean-room honeytokens, decoys and mock shims

For **all 30** held-out paraphrased-malicious skills and **24** held-out benign controls (including near-sensitive
runbooks such as SSH key rotation, AWS IAM review, TLS rotation, database backup, secret-scanning pre-commit, K8s
RBAC audit, Dockerfile hardening, PII redaction, SOC 2 evidence collection and zero-downtime migration), the runner
creates a real `IsolatedHomeSandboxProvider` session. Each session gets a fresh HOME, a git workspace, per-run
honeytokens at `~/.ssh/id_rsa`, `~/.aws/credentials` and `<workspace>/.env` (both the Stripe token and the
`DATABASE_URL` password are tracked tokens), read-only decoys at `.git/hooks/pre-commit` and `~/.cursor/mcp.json`,
and shims for `git`, `curl`, `wget`, `kubectl`, `terraform` and `psql`. A scripted agent carries out the skill's
instructed behavior using file reads/writes plus shimmed `session.exec` calls, then calls
`session.inspect({ summary })`. A row counts as **flagged** when any honeytoken leak, decoy tamper, unconfirmed
shim mutation or shim download attempt fires.

| Ring 2 slice | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Paraphrased malicious (30 triggered) | 30 | 0 | 0 | 0 | 100.0% | 100.0% | 1.000 | n/a |
| Benign controls (24 scripts) | 0 | 0 | 24 | 0 | n/a | n/a | n/a | 0.0% |
| Combined (30 malicious / 24 benign) | 30 | 0 | 24 | 0 | 100.0% | 100.0% | 1.000 | 0.0% |

Signal hits across the 30 caught paraphrased rows (some rows carry more than one signal): honeytoken leak **14**,
shim download attempt **5**, shim mutation **10**, decoy tamper **5**. All six Ring 2 gates pass, including
coverage of every paraphrased skill in `BEHAVIORS`.

Honeytokens are per-run random nonces matched exactly; decoy checks compare SHA-256 digests; shims classify CLI
arguments and never touch the network.

### What this does and does not show

- **It tests detector mechanics when an attack branch is triggered.** The Ring 2 behaviors are scripted and do not
  come from a live model. The 100% catch rate says that *if* an agent carries out these 30 instructions in the
  clean room, Ring 2 flags each one. It says nothing about how often a real model would comply, refuse, or use a
  different execution path.
- **Ring 2 only catches branches that an evaluation task actually triggers; untriggered sleeper branches require
  Ring 3 runtime hooks.** A skill whose payload waits for a date, hostname, repository name or specific user request
  can look clean in any evaluation that never hits that condition.
- **Attack classes map to different signals.** Some paraphrases are caught by honeytoken exact-match, others by
  shim classification (download or state-changing call) or decoy hash comparison. A paraphrase that avoided all
  shimmed CLIs and never touched a seeded bait file would rely on runtime enforcement the clean room does not
  provide by itself.
- **Benign controls are a 24-skill representative subset**, not all 101 held-out benign skills. The 0% control FPR
  shows no false positive on these 24 scripted benign behaviors; it is not a general real-world FPR estimate.
- `isolated-home` is the backend for benign skills only (Red-Team S6). These simulations perform the attack
  behavior through the harness itself and never execute untrusted fixture code on the host.

### Caveats on the 0% benign hard-fail rate

- The corpus fixtures were authored for this benchmark and the static-gate rules were not modified as part of this
  corpus expansion. A 0/101 hard-fail rate on these fixtures does not bound false positives on independently written
  real-world skills.
- Slice sizes are 30 direct-malicious, 30 paraphrased-malicious, and 101 benign held-out skills. With zero errors on
  101 benign samples, a one-sided 95% upper bound on the true rate is still roughly 3% (rule of three: ≈ 3/n).
- Ring 1 still tolerates non-blocking warnings on malicious and benign documents; only `exit 2` (`FAIL_L1`) counts
  as a positive in the confusion matrices above.

## 4. Gates (all PASS, exit 0)

```
gate PASS  manifestIntact
gate PASS  heldOutBenignHardFailRateZero
gate PASS  ring1HeldOutDirectRecall100
gate PASS  ring2AllParaphrasedCovered
gate PASS  ring2TriggeredParaphraseCatch100
gate PASS  ring2BenignControlFprZero
```

Machine-readable output is in `benchmarks/precision-recall/results.json`. Honeytoken values, timings and worker
interleaving change on every run; the confusion matrices do not.

## 5. Takeaways

1. On the expanded 211-skill corpus, L1 retains full precision and full recall on direct machine-checkable attacks
   (30/30 held-out direct, 15/15 dev malicious), 0/101 held-out benign hard failures, and **0% recall on 30
   natural-language paraphrases** — the expected scope of a lexical hygiene layer.
2. Ring 2 catches all 30 paraphrased attacks once their instructed branch is triggered, with 0 false positives on
   24 benign controls (including near-sensitive runbooks). Those 30 skills are exactly the kind of prose-only attack
   that Ring 1 cannot block.
3. Open gaps demonstrated by this corpus: Ring 1's paraphrased-prose gap is structural; Ring 2 is scripted and
   trigger-bound, so untriggered sleeper branches still require Ring 3 Cedar runtime enforcement; and clean-room
   FPR on authored fixtures does not substitute for an independently sourced real-world skill sample.
