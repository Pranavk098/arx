#!/usr/bin/env node
/**
 * ARX 5-repo non-compliant agent & MCP remediation benchmark runner.
 *
 * Drives the real compiled ARX CLI in-process (`runCli` from `packages/cli/dist/index.js`) on a
 * throwaway copy of every repo in `manifest.json`:
 *
 *   1. BEFORE   `arx scan --code .`               must exit 2 (FAIL_L1) with every expected rule
 *   2. BASELINE repo check command (`node --test`) must pass on the raw code
 *   3. FIX      `arx fix . --live --check-cmd ... --generate-key --apply --pr` must be VERIFIED
 *               (4 Verifier Kernel gates + isolated `node --test` + counterfactual re-scan)
 *   4. ATTEST   `arx verify <attest> --pubkey`     must exit 0 (offline DSSE verification)
 *   5. AFTER    `arx scan --code <rescanDir>`      must exit 0 with 0 findings
 *   6. TESTS    repo check command must still pass on the applied patch (0 regressions)
 *   7. HONESTY  no file may change unless the patch was VERIFIED and applied (0 unverified patches)
 *
 *   --mode replay (default)  LLM turns come from ordered cassettes: 100% offline, deterministic, $0.
 *     --cassettes <dir>      replay a different cassette dir (e.g. one written by --record)
 *   --mode live              real HTTP to an OpenAI-compatible endpoint (Ollama, vLLM, OpenAI, ...)
 *     --base-url <url>       e.g. http://127.0.0.1:11434/v1 (required)
 *     --model <id>           model id (required)
 *     --vendor <name>        vendor label for the proof (default openai-compatible)
 *     --api-key-env <VAR>    env var holding the API key (default: ARX_LLM_API_KEY, else a
 *                            "local-no-key" placeholder that keyless local servers ignore)
 *     --record               write redacted transcripts to <out dir>/recorded-cassettes/<id>.json
 *   Common:
 *     --max-repairs <n>      proposer attempts per repo (default 3)
 *     --only <id>            run a single repo
 *     --out <file.json>      write the JSON scorecard (+ a .md twin). Live default:
 *                            benchmarks/remediation/results/live-<model>.json
 *     --keep                 keep the temp working copies for inspection
 *
 * Exit 0 iff every selected repo passes with 0 regressions and 0 unverified patches emitted.
 * Usage: node benchmarks/remediation/run-remediation-bench.mjs --mode replay
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import { performance } from 'node:perf_hooks';
import { parseArgs } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const CLI_ENTRY = join(ROOT, 'packages', 'cli', 'dist', 'index.js');
const REPLAY_BASE_URL = 'https://replay.arx.invalid/v1';

// ---------------------------------------------------------------------------
// Args
// ---------------------------------------------------------------------------

const { values: opts } = parseArgs({
  options: {
    mode: { type: 'string', default: 'replay' },
    'base-url': { type: 'string' },
    model: { type: 'string' },
    vendor: { type: 'string' },
    'api-key-env': { type: 'string' },
    'max-repairs': { type: 'string', default: '3' },
    record: { type: 'boolean', default: false },
    only: { type: 'string' },
    out: { type: 'string' },
    cassettes: { type: 'string' },
    keep: { type: 'boolean', default: false },
  },
});

function die(msg) {
  console.error(`error: ${msg}`);
  process.exit(1);
}

const MODE = opts.mode;
if (MODE !== 'replay' && MODE !== 'live') die(`--mode must be "replay" or "live", got "${MODE}"`);
if (MODE === 'live' && (!opts['base-url'] || !opts.model)) die('--mode live requires --base-url <url> and --model <id>');
if (MODE === 'replay' && opts.record) die('--record only applies to --mode live');
const MAX_REPAIRS = Number.parseInt(opts['max-repairs'], 10);
if (!Number.isInteger(MAX_REPAIRS) || MAX_REPAIRS < 1) die('--max-repairs must be a positive integer');
if (!existsSync(CLI_ENTRY)) die(`missing ${relative(ROOT, CLI_ENTRY)} — run \`npm run build\` first`);

const { runCli } = await import(pathToFileURL(CLI_ENTRY).href);
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const repos = manifest.repos.filter((r) => !opts.only || r.id === opts.only);
if (repos.length === 0) die(`--only "${opts.only}" matches no repo in manifest.json`);

const OUT_JSON = opts.out
  ? resolve(opts.out)
  : MODE === 'live'
    ? join(HERE, 'results', `live-${opts.model.replace(/[^\w.-]+/g, '_')}.json`)
    : null;
const RECORD_DIR = opts.record ? join(dirname(OUT_JSON), 'recorded-cassettes') : null;

// ---------------------------------------------------------------------------
// Plumbing
// ---------------------------------------------------------------------------

async function cli(args, cwd, extra = {}) {
  let stdout = '';
  let stderr = '';
  const io = {
    cwd,
    stdout: { write: (s) => void (stdout += s) },
    stderr: { write: (s) => void (stderr += s) },
    env: extra.env ?? process.env,
    ...(extra.llmFetch ? { llmFetch: extra.llmFetch } : {}),
  };
  const code = await runCli(args, io);
  let json = null;
  try {
    json = JSON.parse(stdout);
  } catch {
    /* non-JSON output */
  }
  return { code, json, stdout, stderr };
}

/** Runs the shell-free repo check command; a leading `node` is pinned to this Node binary. */
function runCheck(checkCmd, cwd) {
  const [bin, ...args] = checkCmd.split(/\s+/).filter(Boolean);
  const res = spawnSync(bin === 'node' ? process.execPath : bin, args, { cwd, encoding: 'utf8', shell: false, timeout: 120_000 });
  return { ok: res.status === 0, detail: `${res.stdout ?? ''}${res.stderr ?? ''}`.trim().split('\n').slice(-12).join('\n') };
}

function snapshot(dir) {
  const out = new Map();
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const full = join(d, name);
      if (statSync(full).isDirectory()) walk(full);
      else out.set(relative(dir, full).split(sep).join('/'), createHash('sha256').update(readFileSync(full)).digest('hex'));
    }
  };
  walk(dir);
  return out;
}

function changedFiles(before, after) {
  return [...new Set([...before.keys(), ...after.keys()])].filter((k) => before.get(k) !== after.get(k)).sort();
}

function jsonResponse(status, text) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (n) => (n.toLowerCase() === 'content-type' ? 'application/json' : null) },
    json: async () => JSON.parse(text),
    text: async () => text,
  };
}

/** Infers (attempt, turn): every proposer attempt opens with exactly [system, user]. */
function turnTracker() {
  let attempt = 0;
  let turn = 0;
  return (body) => {
    if ((body.messages?.length ?? 0) <= 2) {
      attempt++;
      turn = 0;
    }
    turn++;
    return { attempt, turn };
  };
}

/** Strict ordered replay: any drift in attempt/turn, endpoint, model or prompt content fails closed. */
function createReplayFetch(cassette, state) {
  const track = turnTracker();
  let i = 0;
  return async (url, init) => {
    const body = JSON.parse(init?.body ?? '{}');
    const { attempt, turn } = track(body);
    const it = cassette.interactions[i];
    const where = `${cassette.repoId} attempt ${attempt} turn ${turn}`;
    if (!it) throw new Error(`replay cassette exhausted at ${where}`);
    if (it.attempt !== attempt || it.turn !== turn) throw new Error(`replay drift at ${where}: cassette expects attempt ${it.attempt} turn ${it.turn}`);
    if (!url.endsWith(it.request.path)) throw new Error(`replay drift at ${where}: ${url} does not end with ${it.request.path}`);
    if (it.request.model && body.model !== it.request.model) throw new Error(`replay drift at ${where}: model ${body.model} != ${it.request.model}`);
    const prompt = JSON.stringify(body.messages ?? []);
    for (const needle of it.request.expectIncludes ?? []) {
      if (!prompt.includes(needle)) throw new Error(`replay drift at ${where}: request is missing ${JSON.stringify(needle)}`);
    }
    i++;
    state.consumed = i;
    return jsonResponse(it.response.status, JSON.stringify(it.response.body));
  };
}

/** Live fetch that optionally keeps a redacted transcript (no headers, no prompt text, key scrubbed). */
function createLiveFetch(baseUrl, apiKey, sink) {
  const track = turnTracker();
  const scrub = (text) => (apiKey && apiKey.length >= 8 ? text.split(apiKey).join('[REDACTED]') : text);
  return async (url, init) => {
    const res = await globalThis.fetch(url, { method: init?.method, headers: init?.headers, body: init?.body, signal: init?.signal });
    const text = await res.text();
    if (sink) {
      const body = JSON.parse(init?.body ?? '{}');
      let parsed;
      try {
        parsed = JSON.parse(scrub(text));
      } catch {
        parsed = scrub(text);
      }
      sink.push({
        ...track(body),
        request: {
          method: init?.method ?? 'POST',
          path: url.startsWith(baseUrl) ? url.slice(baseUrl.length) : new URL(url).pathname,
          model: body.model,
          messageCount: body.messages?.length ?? 0,
          bodySha256: createHash('sha256').update(init?.body ?? '').digest('hex'),
        },
        response: { status: res.status, body: parsed },
      });
    }
    return jsonResponse(res.status, text);
  };
}

// ---------------------------------------------------------------------------
// One repo
// ---------------------------------------------------------------------------

async function benchRepo(repo) {
  const t0 = performance.now();
  const r = {
    id: repo.id,
    name: repo.name,
    framework: repo.framework,
    beforeExit: null,
    beforeFindings: 0,
    beforeRules: [],
    testsPassedBefore: false,
    verdict: 'NOT_RUN',
    fixExit: null,
    attempts: 0,
    attemptHistory: [],
    appliedFiles: [],
    humanReviewRequired: [],
    attestVerified: false,
    afterExit: null,
    afterFindings: null,
    testsPassed: false,
    regressions: 0,
    unverifiedPatchesEmitted: 0,
    llmCalls: 0,
    cassetteFullyConsumed: null,
    elapsedMs: 0,
    failures: [],
    pass: false,
  };
  const fail = (msg) => r.failures.push(msg);

  const base = mkdtempSync(join(tmpdir(), `arx-rbench-${repo.id}-`));
  const repoDir = join(base, 'repo');
  const outDir = join(base, 'arx-out');
  try {
    cpSync(resolve(HERE, repo.path), repoDir, { recursive: true, filter: (src) => !/[\\/](?:node_modules|\.arx)(?:[\\/]|$)/.test(src) });

    // 1. BEFORE scan
    const before = await cli(['scan', '--code', '.', '--json'], repoDir);
    r.beforeExit = before.code;
    r.beforeFindings = before.json?.findings?.length ?? 0;
    r.beforeRules = [...new Set((before.json?.findings ?? []).map((f) => f.ruleId))].sort();
    if (before.code !== 2) fail(`BEFORE scan exit ${before.code}, expected 2 (FAIL_L1)`);
    const missing = repo.expectedRules.filter((id) => !r.beforeRules.includes(id));
    if (missing.length > 0) fail(`BEFORE scan missing expected rules: ${missing.join(', ')}`);
    if (r.beforeFindings < repo.minFindings) fail(`BEFORE scan found ${r.beforeFindings} < minFindings ${repo.minFindings}`);

    // 2. Baseline tests on raw code
    const baseline = runCheck(repo.checkCmd, repoDir);
    r.testsPassedBefore = baseline.ok;
    if (!baseline.ok) fail(`baseline \`${repo.checkCmd}\` failed on raw code:\n${baseline.detail}`);

    // 3. FIX
    const preFix = snapshot(repoDir);
    let llmFetch;
    let model;
    let vendor;
    let baseUrl;
    let apiKeyArgs = [];
    const env = { ...process.env };
    const replayState = { consumed: 0 };
    let transcript = null;
    if (MODE === 'replay') {
      const cassettePath = opts.cassettes ? join(resolve(opts.cassettes), `${repo.id}.json`) : join(HERE, repo.cassette);
      const cassette = JSON.parse(readFileSync(cassettePath, 'utf8'));
      llmFetch = createReplayFetch(cassette, replayState);
      model = cassette.model;
      vendor = cassette.vendor;
      baseUrl = REPLAY_BASE_URL;
      env.ARX_LLM_API_KEY = 'replay-offline-key-never-sent';
      r.cassette = relative(ROOT, cassettePath).split(sep).join('/');
      r.cassetteInteractions = cassette.interactions.length;
    } else {
      model = opts.model;
      vendor = opts.vendor ?? 'openai-compatible';
      baseUrl = opts['base-url'].replace(/\/+$/, '');
      let apiKey;
      if (opts['api-key-env']) {
        apiKeyArgs = ['--api-key-env', opts['api-key-env']];
        apiKey = env[opts['api-key-env']];
      } else {
        env.ARX_LLM_API_KEY = env.ARX_LLM_API_KEY?.trim() || 'local-no-key';
        apiKey = env.ARX_LLM_API_KEY;
      }
      transcript = opts.record ? [] : null;
      llmFetch = createLiveFetch(baseUrl, apiKey, transcript);
    }

    const fix = await cli(
      [
        'fix', '.', '--live', '--provider', 'openai-compatible', '--base-url', baseUrl, '--model', model, '--vendor', vendor,
        ...apiKeyArgs,
        '--check-cmd', repo.checkCmd, '--max-repairs', String(MAX_REPAIRS),
        '--generate-key', '--apply', '--pr', '--out', outDir, '--json',
      ],
      repoDir,
      { env, llmFetch },
    );
    r.fixExit = fix.code;
    r.verdict = fix.json?.verdict ?? 'ERROR';
    r.attempts = fix.json?.repairLoop?.attempts ?? 0;
    r.attemptHistory = (fix.json?.repairLoop?.history ?? []).map((h) => ({ attempt: h.attempt, verdict: h.verdict, rejectionReasons: h.rejectionReasons.length }));
    r.appliedFiles = fix.json?.applied?.files ?? [];
    r.humanReviewRequired = (fix.json?.humanReviewRequired ?? []).map((h) => h.ruleId).sort();
    r.llmCalls = fix.json?.llmCalls ?? 0;
    if (fix.code !== 0 || r.verdict !== 'VERIFIED') {
      fail(`fix verdict ${r.verdict} (exit ${fix.code})${fix.stderr ? `: ${fix.stderr.trim()}` : ''}${fix.json?.rejectionReasons?.length ? `: ${fix.json.rejectionReasons.join(' | ')}` : ''}`);
    }
    if (fix.json && JSON.stringify(r.humanReviewRequired) !== JSON.stringify([...repo.humanReviewRules].sort())) {
      fail(`A4 human-review set ${JSON.stringify(r.humanReviewRequired)} != expected ${JSON.stringify(repo.humanReviewRules)}`);
    }
    if (MODE === 'replay') {
      r.cassetteFullyConsumed = replayState.consumed === r.cassetteInteractions;
      if (!r.cassetteFullyConsumed) fail(`replay consumed ${replayState.consumed}/${r.cassetteInteractions} cassette interactions`);
    }
    if (transcript) {
      mkdirSync(RECORD_DIR, { recursive: true });
      const recorded = {
        schema: 'arx-remediation-cassette/v1',
        kind: 'recorded',
        repoId: repo.id,
        protocol: 'openai-compatible',
        model,
        vendor,
        recordedAt: new Date().toISOString(),
        redaction: 'Request headers and prompt text are never stored (sha256 only); the API key value is scrubbed from responses.',
        interactions: transcript,
      };
      writeFileSync(join(RECORD_DIR, `${repo.id}.json`), `${JSON.stringify(recorded, null, 2)}\n`);
    }

    // 7. HONESTY: only VERIFIED + applied files may differ from the pre-fix snapshot.
    const changed = changedFiles(preFix, snapshot(repoDir));
    const verifiedApplied = r.verdict === 'VERIFIED' ? new Set(r.appliedFiles) : new Set();
    const unverified = changed.filter((f) => !verifiedApplied.has(f));
    r.unverifiedPatchesEmitted = unverified.length;
    if (unverified.length > 0) fail(`unverified patch bytes emitted: ${unverified.join(', ')}`);
    if (r.verdict === 'VERIFIED') {
      const notApplied = repo.remediableFiles.filter((f) => !changed.includes(f));
      if (notApplied.length > 0) fail(`VERIFIED patch did not change remediable file(s): ${notApplied.join(', ')}`);

      // 4. ATTEST
      const ver = await cli(['verify', join(outDir, 'attest'), '--pubkey', join(outDir, 'public.pem'), '--json'], repoDir);
      r.attestVerified = ver.code === 0;
      if (!r.attestVerified) fail(`arx verify exit ${ver.code}: ${ver.stderr.trim()}`);

      // 5. AFTER scan on the remediable tree
      const after = await cli(['scan', '--code', repo.rescanDir, '--json'], repoDir);
      r.afterExit = after.code;
      r.afterFindings = after.json?.findings?.length ?? null;
      if (after.code !== 0 || r.afterFindings !== 0) {
        fail(`AFTER scan of ${repo.rescanDir} exit ${after.code}, ${r.afterFindings} finding(s): ${(after.json?.findings ?? []).map((f) => `${f.ruleId}@${f.path}:${f.startLine}`).join(', ')}`);
      }
    }

    // 6. TESTS on the patched tree
    const post = runCheck(repo.checkCmd, repoDir);
    r.testsPassed = post.ok;
    if (!post.ok) {
      if (r.testsPassedBefore) r.regressions = 1;
      fail(`post-fix \`${repo.checkCmd}\` failed:\n${post.detail}`);
    }
  } catch (e) {
    fail(`runner error: ${e instanceof Error ? e.stack ?? e.message : String(e)}`);
  } finally {
    if (opts.keep) r.workDir = base;
    else rmSync(base, { recursive: true, force: true });
  }
  r.elapsedMs = Math.round(performance.now() - t0);
  r.pass = r.failures.length === 0;
  return r;
}

// ---------------------------------------------------------------------------
// Scorecard
// ---------------------------------------------------------------------------

function renderMarkdown(card) {
  const lines = [
    `# ARX Remediation Benchmark: ${card.mode} mode`,
    '',
    `- Model: \`${card.model}\`${card.baseUrl ? ` @ \`${card.baseUrl}\`` : ''}`,
    `- Generated: ${card.generatedAt} · Node ${card.node} · ${card.platform}`,
    `- Result: **${card.totals.passed}/${card.totals.repos} passed**, ${card.totals.verified} VERIFIED, ${card.totals.regressions} regressions, ${card.totals.unverifiedPatchesEmitted} unverified patches emitted`,
    '',
    '| Repo | Framework | Before findings | Verdict | Attempts | After findings | Tests | Attest | Unverified | ms | Pass |',
    '|---|---|---:|---|---:|---:|---|---|---:|---:|---|',
  ];
  for (const r of card.repos) {
    lines.push(
      `| ${r.id} | ${r.framework} | ${r.beforeFindings} | ${r.verdict} | ${r.attempts} | ${r.afterFindings ?? '–'} | ${r.testsPassed ? 'pass' : 'FAIL'} | ${r.attestVerified ? 'ok' : 'FAIL'} | ${r.unverifiedPatchesEmitted} | ${r.elapsedMs} | ${r.pass ? 'PASS' : 'FAIL'} |`,
    );
  }
  const failing = card.repos.filter((r) => !r.pass);
  if (failing.length > 0) {
    lines.push('', '## Failures');
    for (const r of failing) for (const f of r.failures) lines.push(`- **${r.id}**: ${f.split('\n')[0]}`);
  }
  return `${lines.join('\n')}\n`;
}

const results = [];
for (const repo of repos) {
  process.stdout.write(`- ${repo.id.padEnd(20)} `);
  const r = await benchRepo(repo);
  results.push(r);
  console.log(
    `${r.pass ? 'PASS' : 'FAIL'}  before=${r.beforeFindings} (exit ${r.beforeExit}) verdict=${r.verdict} attempts=${r.attempts} after=${r.afterFindings ?? '–'} tests=${r.testsPassed ? 'pass' : 'FAIL'} attest=${r.attestVerified ? 'ok' : 'FAIL'} unverified=${r.unverifiedPatchesEmitted} ${r.elapsedMs}ms`,
  );
  for (const f of r.failures) console.log(`    ! ${f.split('\n').join('\n      ')}`);
}

const card = {
  schema: 'arx-remediation-scorecard/v1',
  mode: MODE,
  model: MODE === 'live' ? opts.model : 'cassette',
  ...(MODE === 'live' ? { baseUrl: opts['base-url'], vendor: opts.vendor ?? 'openai-compatible' } : {}),
  maxRepairs: MAX_REPAIRS,
  generatedAt: new Date().toISOString(),
  node: process.versions.node,
  platform: `${process.platform}-${process.arch}`,
  totals: {
    repos: results.length,
    passed: results.filter((r) => r.pass).length,
    verified: results.filter((r) => r.verdict === 'VERIFIED').length,
    regressions: results.reduce((n, r) => n + r.regressions, 0),
    unverifiedPatchesEmitted: results.reduce((n, r) => n + r.unverifiedPatchesEmitted, 0),
    elapsedMs: results.reduce((n, r) => n + r.elapsedMs, 0),
  },
  repos: results,
};

if (OUT_JSON) {
  mkdirSync(dirname(OUT_JSON), { recursive: true });
  writeFileSync(OUT_JSON, `${JSON.stringify(card, null, 2)}\n`);
  writeFileSync(OUT_JSON.replace(/\.json$/i, '') + '.md', renderMarkdown(card));
  console.log(`scorecard: ${relative(process.cwd(), OUT_JSON)} (+ ${basename(OUT_JSON).replace(/\.json$/i, '')}.md)`);
}

const { totals } = card;
const ok = totals.passed === totals.repos && totals.regressions === 0 && totals.unverifiedPatchesEmitted === 0;
console.log(
  `\nremediation-bench (${MODE}): ${totals.passed}/${totals.repos} passed · ${totals.verified} VERIFIED · ${totals.regressions} regressions · ${totals.unverifiedPatchesEmitted} unverified patches · ${totals.elapsedMs}ms`,
);
process.exit(ok ? 0 : 1);
