# Contributing

## Prerequisites

- Node.js 24+ (`npm` workspaces; no extra package manager required)
- Docker Desktop or Docker Engine (only needed for `--backend docker` clean-room container tests)

## Setup & Checks

```sh
npm install
npm run build
npm run typecheck
npm test
npm run ci:guards
node benchmarks/validate-suites.mjs
node benchmarks/run-benchmark.mjs --mode offline
```

All six commands must exit `0` before opening a pull request.

## Engineering Invariants

1. **Contract boundary (`I-1`):** Every stage exchanges data through the frozen Zod contracts in `packages/ir`. If you intentionally update a schema, regenerate `packages/ir/schemas` with `npm run schemas:export`.
2. **Zero cloud SDKs (`I-9`):** Core packages do not import cloud provider SDKs; inference stays behind headless harness adapters and BYO-BAA environment configuration.
3. **Evidence wording (`I-5`):** Output describes verifiable empirical test evidence, never compliance warranties. Enforced automatically by `scripts/ci-guards.mjs`.
4. **Trial validity:** Any harness turn with `exitCode !== 0` is `INVALID` and must never be scored as a passing trial.
5. **Minimal dependencies:** Prefer Node 24 built-ins (`node:crypto`, `node:sqlite`, `node:util`, `node:net`) over adding external packages.
