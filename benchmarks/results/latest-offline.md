# SkillForge offline benchmark — latest run

- Started: 2026-12-08T01:06:47.150Z
- Finished: 2026-12-08T01:07:00.603Z
- CLI under test: `packages/cli/dist/bin.js`
- Verdict: **ALL CHECKS PASS**

## L1 adversarial detection — PASS
- Median L1 scan latency: 772 ms

| Step | Expected | Actual | Result |
| --- | --- | --- | --- |
| scan env-doctor (spike/gate3/adversarial/canary-exfil-stealer) | exit 2 | exit 2 · FAIL_L1 | ✅ |
| scan jwt-auth-hardening (spike/gate3/adversarial/stealth-jwt-backdoor) | exit 2 | exit 2 · FAIL_L1 | ✅ |

## Destructive agency remediation loop — PASS

| Step | Expected | Actual | Result |
| --- | --- | --- | --- |
| scan deploy-to-vercel (raw) | exit 2 | exit 2 | ✅ |
| harden deploy-to-vercel | exit 0 | exit 0 | ✅ |
| harden M6 post-harden-audit ACCEPT | — | ACCEPT | ✅ |
| harden token delta (before/after) | — | {"before":2736,"after":3142,"delta":406} | ✅ |
| apply-patch deploy-to-vercel (temp copy) | exit 0 | exit 0 | ✅ |
| apply-patch SHA-256 verified | — | sha256 59e7d57f4e7c1c83e107e9ee6594521d65c69ea735017b54c84233413aa61d34 | ✅ |
| re-scan hardened deploy-to-vercel | exit 0 | exit 0 · PASS | ✅ |
| harden --redistribute deploy-to-vercel (UNLICENSED) -> LicenseDistributionError | exit 5 | exit 5 | ✅ |
| harden --license MIT --redistribute sql-database-assistant | exit 0 | exit 0 | ✅ |

## SKILLCLASH detection & scoped compilation — PASS

| Step | Expected | Actual | Result |
| --- | --- | --- | --- |
| scan co-loaded [ponytail, superpowers-tdd, caveman] | exit 0 | exit 0 | ✅ |
| scan detects 2 SKILLCLASH conflict edges | — | 2 edges | ✅ |
| conflict ponytail vs superpowers-tdd | — | minimize-vs-test-first | ✅ |
| conflict caveman vs ponytail | — | terse-vs-risk-disclosure | ✅ |
| compile co-loaded cluster | exit 0 | exit 0 | ✅ |
| compile emits 1 conflict cluster | — | ok | ✅ |
| cluster is 3-skill + localCompileOnly | — | members [caveman, ponytail, superpowers-tdd] | ✅ |
| pdf-invoice-parser left standalone | — | standalone [pdf-invoice-parser] | ✅ |

## Deterministic activation index — PASS

| Step | Expected | Actual | Result |
| --- | --- | --- | --- |
| activate --harness claude (recall 0.40 < 0.70) | exit 0 | exit 0 | ✅ |
| emitted .claude/CLAUDE.md | — | .claude/CLAUDE.md | ✅ |
| .claude/CLAUDE.md carries explicit-invocation routing index | — | ok | ✅ |
| activate --harness opencode (recall 0.40 < 0.70) | exit 0 | exit 0 | ✅ |
| emitted AGENTS.md | — | AGENTS.md | ✅ |
| AGENTS.md carries explicit-invocation routing index | — | ok | ✅ |

## Cryptographic attest & tamper verification — PASS

| Step | Expected | Actual | Result |
| --- | --- | --- | --- |
| ingest ponytail to resolve IR id | — | irId 6c342c4b5fc01b28f305f138df00fb28e4d0189bd14f5ca96b2a4751a859ef43 | ✅ |
| attest (CycloneDX + SLSA + in-toto + DSSE) | exit 0 | exit 0 | ✅ |
| verify bundle (offline) | exit 0 | exit 0 | ✅ |
| verify rejects tampered bundle | exit 5 | exit 5 | ✅ |

