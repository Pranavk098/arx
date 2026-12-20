#!/usr/bin/env node
/**
 * ARX Bot Factory — $0 Budget & Quota Circuit Breaker.
 *
 * Queries `orca account list --json` and evaluates provider rate-limit windows
 * against the Green (<70%) / Yellow (70-84%) / Red (>=85%) thresholds in .factory/BUDGET.md.
 * Default policy is fail-closed: a failed/timed-out/empty account read is RED and exits non-zero.
 * `--fail-open` is an explicit debugging-only opt-in that restores the legacy warn-and-continue path.
 *
 * Usage:
 *   node .factory/scripts/budget-guard.mjs [--provider all|opencode|claude|gemini] [--strict-green]
 *     [--sprint-push] [--json] [--fail-open]
 *     [--ledger <path>] [--record-model <model> --bot <bot> --lane <lane> --est-tokens <n>]
 *     [--ledger-append '<json>']
 *
 * Exit codes:
 *   0  Allowed to proceed (GREEN, or YELLOW when --strict-green is not set; or --fail-open debug)
 *   2  Throttled / Blocked (RED, or YELLOW when --strict-green is set)
 *   1  Unable to inspect Orca account state (default fail-closed; malformed ledger/flags)
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const YELLOW_PCT = 70;
const RED_PCT = 85;
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const DEFAULT_LEDGER_PATH = path.join(REPO_ROOT, '.factory', 'budget-ledger.json');

function parseArgs(argv) {
  const opts = {
    provider: 'all',
    strictGreen: false,
    json: false,
    failClosed: true,
    failOpen: false,
    sprintPush: false,
    ledgerPath: null,
    record: null,
    parseError: null,
  };
  const setRecord = (patch) => {
    opts.record = { ...(opts.record ?? {}), ...patch };
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--provider' && argv[i + 1]) opts.provider = next().toLowerCase();
    else if (a === '--strict-green') opts.strictGreen = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--fail-closed') opts.failClosed = true;
    else if (a === '--fail-open') {
      opts.failOpen = true;
      opts.failClosed = false;
    } else if (a === '--sprint-push') opts.sprintPush = true;
    else if (a === '--ledger' && argv[i + 1]) opts.ledgerPath = path.resolve(next());
    else if (a === '--record-model' && argv[i + 1]) setRecord({ model: next() });
    else if ((a === '--bot' || a === '--record-bot') && argv[i + 1]) setRecord({ bot: next() });
    else if ((a === '--lane' || a === '--record-lane') && argv[i + 1]) setRecord({ lane: next() });
    else if ((a === '--tokens' || a === '--est-tokens' || a === '--record-tokens') && argv[i + 1])
      setRecord({ estTokens: Number(next()) });
    else if (a === '--ledger-append' && argv[i + 1]) {
      try {
        const parsed = JSON.parse(next());
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('expected a JSON object');
        setRecord(parsed);
      } catch (err) {
        opts.parseError = `invalid --ledger-append JSON: ${err instanceof Error ? err.message : String(err)}`;
      }
    }
  }
  return opts;
}

function runOrcaAccountList() {
  const orcaBin = process.env.ORCA_CLI_COMMAND || (process.env.ORCA_DEV_REPO_ROOT ? 'orca-dev' : 'orca');
  const raw = execFileSync(orcaBin, ['account', 'list', '--json'], {
    encoding: 'utf8',
    timeout: 15_000,
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: process.platform === 'win32',
  });
  return JSON.parse(raw);
}

export function readLedger(file = DEFAULT_LEDGER_PATH) {
  const out = { path: file, present: false, entries: [], byModel: {} };
  if (!existsSync(file)) return out;
  out.present = true;
  try {
    const raw = JSON.parse(readFileSync(file, 'utf8'));
    const entries = Array.isArray(raw) ? raw : Array.isArray(raw?.entries) ? raw.entries : [];
    out.entries = entries;
    const byModel = {};
    for (const entry of entries) {
      if (!entry || typeof entry !== 'object') continue;
      const model = typeof entry.model === 'string' && entry.model ? entry.model : 'unknown';
      const bucket = (byModel[model] ??= { calls: 0, estTokens: 0, lastTs: null, lanes: {} });
      bucket.calls += 1;
      const tokens = Number(entry.estTokens ?? entry.tokens ?? 0);
      if (Number.isFinite(tokens)) bucket.estTokens += tokens;
      if (typeof entry.ts === 'string' && (!bucket.lastTs || entry.ts > bucket.lastTs)) bucket.lastTs = entry.ts;
      if (typeof entry.lane === 'string' && entry.lane) bucket.lanes[entry.lane] = (bucket.lanes[entry.lane] ?? 0) + 1;
    }
    out.byModel = byModel;
  } catch (err) {
    out.error = err instanceof Error ? err.message : String(err);
  }
  return out;
}

export function appendLedger(entry, file = DEFAULT_LEDGER_PATH) {
  let base;
  if (existsSync(file)) {
    const raw = JSON.parse(readFileSync(file, 'utf8'));
    base = Array.isArray(raw) ? { schemaVersion: 'arx-budget-ledger/1', entries: raw } : raw;
    if (!base || typeof base !== 'object') base = { schemaVersion: 'arx-budget-ledger/1', entries: [] };
  } else {
    base = { schemaVersion: 'arx-budget-ledger/1', entries: [] };
  }
  if (!Array.isArray(base.entries)) base.entries = [];
  const tokens = Number(entry.estTokens ?? entry.tokens ?? 0);
  const normalized = {
    ...entry,
    ts: typeof entry.ts === 'string' && entry.ts ? entry.ts : new Date().toISOString(),
    bot: entry.bot ?? 'unknown',
    model: entry.model ?? 'unknown',
    estTokens: Number.isFinite(tokens) ? tokens : 0,
    lane: entry.lane ?? 'unknown',
  };
  base.schemaVersion ??= 'arx-budget-ledger/1';
  base.entries.push(normalized);
  mkdirSync(path.dirname(file), { recursive: true });
  const text = `${JSON.stringify(base, null, 2)}\n`;
  const tmp = `${file}.tmp-${process.pid}`;
  try {
    writeFileSync(tmp, text, 'utf8');
    renameSync(tmp, file);
  } catch {
    writeFileSync(file, text, 'utf8');
  }
  return normalized;
}

function tierFor(pct) {
  if (typeof pct !== 'number' || Number.isNaN(pct)) return 'UNKNOWN';
  if (pct >= RED_PCT) return 'RED';
  if (pct >= YELLOW_PCT) return 'YELLOW';
  return 'GREEN';
}

function worstTier(tiers) {
  if (tiers.includes('RED')) return 'RED';
  if (tiers.includes('YELLOW')) return 'YELLOW';
  return 'GREEN';
}

function extractProviderSummary(rl = {}) {
  const opencode = rl.opencodeGo ?? null;
  const claude = rl.claude ?? null;
  const gemini = rl.gemini ?? null;

  const summarize = (entry, windows) => {
    if (!entry) {
      return { status: 'missing', planType: null, extraUsageEnabled: false, maxPct: 0, tier: 'RED', windows: {} };
    }
    const winMap = {};
    let maxPct = 0;
    for (const w of windows) {
      const pct = entry[w]?.usedPercent;
      if (typeof pct === 'number') {
        winMap[w] = pct;
        if (pct > maxPct) maxPct = pct;
      }
    }
    const status = entry.status ?? 'unknown';
    return {
      status,
      planType: entry.planType ?? null,
      extraUsageEnabled: Boolean(entry.extraUsage?.enabled),
      maxPct,
      tier: status === 'ok' ? tierFor(maxPct) : 'RED',
      windows: winMap,
    };
  };

  return {
    opencode: summarize(opencode, ['session', 'weekly', 'monthly']),
    claude: summarize(claude, ['session', 'weekly', 'monthly']),
    gemini: summarize(gemini, ['session', 'weekly', 'monthly']),
  };
}

export function routingHintFor(providers, overallTier, maxWorkers) {
  if (overallTier === 'RED') {
    return 'Quota RED or unavailable: pause non-critical runs until pools reset and state is readable.';
  }
  if (providers.opencode.tier === 'YELLOW' || overallTier === 'YELLOW') {
    return `Budget YELLOW: limit to ${maxWorkers} worker(s) and rotate to under-used Flash pools (deepseek-v4.1-flash / glm-5.3-flash / qwen3.8-flash / minimax-m3.1-flash).`;
  }
  return `OpenCode Go Plus healthy: spread ${maxWorkers} worker(s) across Flash pools deepseek-v4.1-flash / glm-5.3-flash / qwen3.8-flash / minimax-m3.1-flash (L-007 Flash-first).`;
}

function failureReport({ provider, strictGreen, sprintPush, error, ledger, failOpen }) {
  return {
    ok: false,
    providerFilter: provider,
    strictGreen,
    sprintPush,
    overallTier: failOpen ? 'UNKNOWN' : 'RED',
    allowed: failOpen,
    maxWorkers: failOpen ? 1 : 0,
    thresholds: { yellowPct: YELLOW_PCT, redPct: RED_PCT },
    providers: extractProviderSummary({}),
    ledger,
    routingHint: failOpen
      ? 'Budget state unavailable: --fail-open debug override is active.'
      : 'Budget state unavailable or empty: fail-closed (RED). Use --fail-open only for local debugging.',
    failClosed: !failOpen,
    failOpen,
    error,
    checkedAt: new Date().toISOString(),
  };
}

export function evaluateBudget({
  provider = 'all',
  strictGreen = false,
  sprintPush = false,
  failOpen = false,
  ledgerPath = null,
} = {}) {
  const ledger = readLedger(ledgerPath || DEFAULT_LEDGER_PATH);
  let payload;
  let inspectionError = null;
  try {
    payload = runOrcaAccountList();
    const rateLimits = payload?.result?.rateLimits;
    if (!rateLimits || typeof rateLimits !== 'object' || Array.isArray(rateLimits) || Object.keys(rateLimits).length === 0) {
      inspectionError = 'orca account list returned empty or missing result.rateLimits';
    }
  } catch (err) {
    inspectionError = err instanceof Error ? err.message : String(err);
  }

  if (inspectionError) {
    return failureReport({ provider, strictGreen, sprintPush, error: inspectionError, ledger, failOpen });
  }

  const rateLimits = payload.result.rateLimits;
  const providers = extractProviderSummary(rateLimits);

  const relevantKeys = provider === 'all' ? ['opencode', 'claude', 'gemini'] : [provider];
  const activeTiers = relevantKeys
    .filter((k) => providers[k] && providers[k].status === 'ok')
    .map((k) => providers[k].tier);

  const overallTier = activeTiers.length === 0 ? 'RED' : worstTier(activeTiers);
  const allowed = overallTier === 'GREEN' || (overallTier === 'YELLOW' && !strictGreen);
  const maxWorkers = overallTier === 'GREEN' ? (sprintPush ? 4 : 3) : overallTier === 'YELLOW' ? 1 : 0;

  return {
    ok: true,
    providerFilter: provider,
    strictGreen,
    sprintPush,
    overallTier,
    allowed,
    maxWorkers,
    thresholds: { yellowPct: YELLOW_PCT, redPct: RED_PCT },
    providers,
    ledger,
    routingHint: routingHintFor(providers, overallTier, maxWorkers),
    checkedAt: new Date().toISOString(),
  };
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.parseError) {
    console.error(`budget-guard: ${opts.parseError}`);
    process.exit(1);
  }
  const ledgerFile = opts.ledgerPath || DEFAULT_LEDGER_PATH;
  if (opts.record) {
    try {
      appendLedger(opts.record, ledgerFile);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`budget-guard: unable to append budget ledger: ${msg}`);
      process.exit(1);
    }
  }
  try {
    const report = evaluateBudget(opts);
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`budget-guard: ${report.overallTier} (allowed=${report.allowed}, maxWorkers=${report.maxWorkers})`);
      for (const [name, info] of Object.entries(report.providers)) {
        const winStr = Object.entries(info.windows)
          .map(([k, v]) => `${k}=${v}%`)
          .join(', ');
        console.log(`  - ${name}: ${info.tier} (${info.status}${winStr ? `: ${winStr}` : ''})`);
      }
      if (report.ledger?.present) {
        console.log(`  ledger: ${Object.keys(report.ledger.byModel).length} model(s) recorded`);
      }
      if (report.error) console.error(`  error: ${report.error}`);
      console.log(`  hint: ${report.routingHint}`);
    }
    if (report.ok === false) process.exit(report.failClosed ? 1 : 0);
    process.exit(report.allowed ? 0 : 2);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (opts.json) {
      console.log(JSON.stringify({ ok: false, error: msg, failClosed: !opts.failOpen }, null, 2));
    } else {
      console.error(`budget-guard: error evaluating budget: ${msg}`);
    }
    process.exit(opts.failOpen ? 0 : 1);
  }
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) main();
