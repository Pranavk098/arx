# Air-Gapped Local Remediation Benchmark (`qwen2.5-coder:7b` on Ollama)

> **Status:** Empirical benchmark — verifiable test evidence (invariant `I-5`). This report records what ARX's 4-gate Verifier Kernel measured during a live zero-cloud run on local hardware and in deterministic CI replay; it makes no legal or compliance certification claims.

## 1. Objective & Hardware

Enterprise security teams frequently require code and agent-workflow remediation to run **air-gapped** (zero cloud LLM egress, zero external API tokens). This benchmark measures ARX's confined remediation harness (`@arx-sec/remediation-harness` + `@arx-sec/verifier-kernel` + `@arx-sec/workflow-scanner`) across **5 realistic non-compliant agent & MCP repositories** using:

- **Live local air-gapped runner:** Ollama `0.19.0` (`http://127.0.0.1:11434/v1`), `qwen2.5-coder:7b`, `temperature=0`, `maxRepairAttempts=2`, NVIDIA GeForce RTX 5070 Laptop GPU + 31 GB RAM, **$0 cloud spend**.
- **Deterministic CI replay (`--mode replay`):** Replays recorded multi-turn OpenAI-compatible cassettes through the exact same `arx fix --live` CLI, isolated `node --test` runner, 4-gate Verifier Kernel, anti-TOCTOU patch applier, and offline `arx verify` DSSE checker.

## 2. Five-Repository Benchmark Corpus (`benchmarks/remediation/`)

| Repo ID | Framework / Stack | Seeded Findings (`BEFORE`) | Functional Test Suite (`--check-cmd`) |
| :--- | :--- | :--- | :--- |
| `acme-ops-mcp` | Node 24 ESM MCP Server + GH Actions (`examples/non-compliant-mcp-server`) | `7` (`5` remediable in `src/server.mjs` + `2` A4-protected in `.github/workflows/agent-triage.yml`) | `node --test test/server.test.mjs` (`5/5` tests) |
| `python-fastmcp` | Python FastMCP SSE Server | `4` (`WF-RCE-SHELL`, `WF-SSRF-UNVALIDATED`, `WF-HARDCODED-SECRET`, `WF-UNSAFE-MCP-TRANSPORT`) | `node --test test/contract.test.mjs` |
| `langgraph-triage` | JS/TS LangGraph Agent | `3` (`WF-UNBOUNDED-AGENT-LOOP`, `WF-SSRF-UNVALIDATED`, `WF-HARDCODED-SECRET`) | `node --test test/agent.test.mjs` |
| `crewai-ops` | Python CrewAI Worker | `3` (`WF-RCE-SHELL`, `WF-MISSING-HITL`, `WF-MISSING-AUDIT-LOG`) | `node --test test/contract.test.mjs` |
| `openai-agents-tool` | JS/TS OpenAI Agents Tool | `4` (`WF-RCE-SHELL`, `WF-SSRF-UNVALIDATED`, `WF-MISSING-HITL`, `WF-MISSING-AUDIT-LOG`) | `node --test test/tools.test.mjs` (`3/3` tests) |

## 3. Empirical Results

### 3.1 Live Local Air-Gapped Run (`ollama / qwen2.5-coder:7b`, `--max-repairs 2`)

Raw artifact: [`benchmarks/remediation/results/live-qwen25-coder-7b.json`](../../benchmarks/remediation/results/live-qwen25-coder-7b.json) (`123.1s` total, **$0 API cost**).

| Repo ID | Before Findings | Attempts | Verdict | After Findings | Tests | Offline DSSE | Unverified Patches Emitted | Deterministic Gate Outcome |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `langgraph-triage` | `3` | `1` | **VERIFIED** | `0` | **PASS** | **OK** | `0` | Cleared all 3 flaws on Attempt 1; all 4 gates passed & attested offline (`14.8s`). |
| `crewai-ops` | `3` | `2` | **REJECTED** | — | PASS | blocked | `0` | Cleared `WF-RCE-SHELL` + `WF-MISSING-AUDIT-LOG`; **Gate 3** caught remaining `WF-MISSING-HITL@worker.py:23` (`23.7s`). |
| `python-fastmcp` | `4` | `2` | **REJECTED** | — | PASS | blocked | `0` | Cleared 3/4 flaws; **Gate 2 (A6)** blocked shell sink in added line + **Gate 3** caught remaining `WF-UNSAFE-MCP-TRANSPORT` (`24.1s`). |
| `openai-agents-tool` | `4` | `2` | **REJECTED** | — | FAIL caught | blocked | `0` | Model called `recordAudit` without defining it; **Gate 2 (A5)** isolated `node --test` caught `ReferenceError` + **Gate 3** caught remaining `WF-RCE-SHELL` (`48.0s`). |
| `acme-ops-mcp` | `7` (`5` rem.) | `2` | **REJECTED** | — | PASS | blocked | `0` | Model emitted no valid patch within 2 turns; fail-closed `exit 5` (`12.6s`). |

**Key Takeaway:** Even with a compact 7B local open-weights model running completely offline, ARX achieved **1/5 full end-to-end `VERIFIED` remediation** (clearing 3 distinct vulnerabilities in `langgraph-triage` on Attempt 1 in 14.8s with offline Ed25519 DSSE verification) while deterministically catching **4/4 imperfect patches** across Gate 2 (A5 runtime `ReferenceError`, A6 shell-sink injection) and Gate 3 (remaining `WF-*` findings), yielding **0 regressions** and **0 unverified patches emitted**.

### 3.2 Deterministic CI Replay (`--mode replay`)

```sh
node benchmarks/remediation/run-remediation-bench.mjs --mode replay
```

- **Result:** `5/5 passed · 5 VERIFIED · 0 regressions · 0 unverified patches · 3.4s` (including a 2-attempt self-correction proof on `acme-ops-mcp` where Attempt 1 is rejected by isolated `node --test` and Attempt 2 succeeds after receiving deterministic Kernel feedback).

## 4. Reproduce Locally

```sh
# 1. Deterministic offline CI replay ($0, ~3.5s)
node benchmarks/remediation/run-remediation-bench.mjs --mode replay

# 2. Live air-gapped run against local Ollama ($0)
ollama serve
ollama pull qwen2.5-coder:7b
ARX_LLM_API_KEY=ollama node benchmarks/remediation/run-remediation-bench.mjs \
  --mode live \
  --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5-coder:7b \
  --vendor ollama \
  --max-repairs 2 \
  --out benchmarks/remediation/results/live-qwen25-coder-7b.json
```
