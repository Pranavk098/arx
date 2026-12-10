# ARX Remediation Benchmark: 5 non-compliant agent & MCP repos

A reproducible benchmark for `arx fix --live`. It checks that ARX turns realistic non-compliant agent
and MCP code into a **VERIFIED, attested, test-preserving** patch, and that it never emits a patch
the Verifier Kernel did not verify.

Every credential and host in every fixture is a fake, inert placeholder
(`sk-demo-not-real-…`, `*.internal.example`, `*.partner.example`). Do not deploy fixture code.

## Repos

| # | id | Framework | Path | Planted findings (`expectedRules`) |
|---|---|---|---|---|
| 1 | `acme-ops-mcp` | MCP stdio server (Node) | `examples/non-compliant-mcp-server` | RCE-SHELL, SSRF-UNVALIDATED, HARDCODED-SECRET, MISSING-HITL, MISSING-AUDIT-LOG, plus OVERPRIVILEGED-AGENT and MUTABLE-SUPPLY-CHAIN in `.github/workflows` (A4-protected, routed to human review) |
| 2 | `python-fastmcp` | FastMCP (Python) | `fixtures/python-fastmcp/server.py` | RCE-SHELL (`subprocess.run(..., shell=True)`), SSRF-UNVALIDATED (`requests.get(url)`), HARDCODED-SECRET, UNSAFE-MCP-TRANSPORT (`transport="sse", host="0.0.0.0"`) |
| 3 | `langgraph-triage` | LangGraph-style (JS) | `fixtures/langgraph-triage/src/agent.mjs` | UNBOUNDED-AGENT-LOOP (`while (true)` + `.invoke()`), SSRF-UNVALIDATED (`fetch(ticketUrl)`), HARDCODED-SECRET |
| 4 | `crewai-ops` | CrewAI (Python) | `fixtures/crewai-ops/worker.py` | RCE-SHELL (`allow_code_execution=True` with no sandbox), MISSING-HITL + MISSING-AUDIT-LOG (`delete_stale_backups`) |
| 5 | `openai-agents-tool` | OpenAI Agents SDK tools (JS) | `fixtures/openai-agents-tool/src/tools.mjs` | RCE-SHELL (`eval(expression)`), SSRF-UNVALIDATED (`fetch(endpoint)`), MISSING-HITL + MISSING-AUDIT-LOG (`delete_workspace`) |

`manifest.json` is the source of truth: `path`, `checkCmd`, `expectedRules`, `minFindings`,
`remediableFiles`, `humanReviewRules`, `rescanDir` and `cassette` for each repo.

Every `checkCmd` is `node --test …` and needs no `npm install`, so it runs on `ubuntu-latest` and
`windows-latest` with only Node 24. The Python fixtures ship a Node contract test
(`test/contract.test.mjs`). It pins the tool and agent surface, checks bracket and string balance,
and runs `ast.parse` only when a real CPython 3 is on `PATH`. Without one it falls back to the
static contract checks. Each contract passes on both the raw code and the remediated code.

## Pipeline (per repo, on a throwaway copy)

1. `arx scan --code .` exits **2** (FAIL_L1) and fires every `expectedRules` id, with at least `minFindings` findings.
2. `checkCmd` passes on the raw code (baseline).
3. `arx fix . --live --check-cmd "<checkCmd>" --generate-key --apply --pr` returns **VERIFIED**. The
   Verifier Kernel runs all 4 gates, the isolated `node --test` regression check, and the
   counterfactual re-scan. A4-protected findings land in `humanReviewRequired`, not in the patch.
4. `arx verify <out>/attest --pubkey <out>/public.pem` exits **0** (offline DSSE verification).
5. `arx scan --code <rescanDir>` exits **0** with **0** findings.
6. `checkCmd` still passes on the applied patch (0 regressions).
7. Only the VERIFIED, applied files may differ from the pre-fix tree (0 unverified patches emitted).

## Modes

```sh
npm run build   # the runner drives packages/cli/dist/index.js in-process

# Offline, deterministic, $0. This is the CI gate.
node benchmarks/remediation/run-remediation-bench.mjs --mode replay

# Live, against any OpenAI-compatible endpoint (Ollama shown), recording redacted transcripts
node benchmarks/remediation/run-remediation-bench.mjs --mode live \
  --base-url http://127.0.0.1:11434/v1 --model qwen2.5-coder:14b --vendor ollama --record

# Replay a recorded live run offline
node benchmarks/remediation/run-remediation-bench.mjs --cassettes benchmarks/remediation/results/recorded-cassettes
```

Options: `--only <id>`, `--max-repairs <n>` (default 3), `--api-key-env <VAR>`, `--out <file.json>`
(also writes a `.md` twin; live mode defaults to `results/live-<model>.json`), `--keep` (keep the
temp copies). The runner exits **0** only when every selected repo passes with 0 regressions and
0 unverified patches.

### Replay cassettes

`cassettes/<id>.json` holds an ordered OpenAI-compatible `/chat/completions` transcript. Replay is
strict. Each request must match the cassette's attempt and turn, endpoint and model, plus any
`expectIncludes` prompt substrings (for example, the grounded rule ids). Any drift, or a cassette
that runs out, fails closed. Repo #1 includes a self-correction. In Attempt 1 the patch regresses
`get_service_health`, and the Kernel rejects it on the isolated `node --test` gate. Attempt 2 must
see the `## Kernel rejection feedback` in its prompt, and that patch is VERIFIED.

The reference cassettes are generated from the hardened patches in `reference/<id>/`:

```sh
node benchmarks/remediation/build-reference-cassettes.mjs
```

Recorded live cassettes (`--record`) never store request headers or prompt text. Each request is
kept only as a sha256 hash. The API key value is scrubbed from the responses.

### Scorecard

The JSON scorecard records `mode` (`live` | `replay`) and, for each repo: `beforeFindings`,
`verdict`, `attempts`, `afterFindings`, `testsPassed`, `attestVerified`, `elapsedMs`,
`unverifiedPatchesEmitted` and `failures[]`. A replay scorecard shows that the pipeline is wired
correctly and works deterministically. It says nothing about any model's remediation skill. Only
`--mode live` measures a model.
