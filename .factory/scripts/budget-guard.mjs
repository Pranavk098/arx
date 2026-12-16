#!/usr/bin/env node
/**
 * ARX Bot Factory — $0 Budget & Quota Circuit Breaker.
 *
 * Queries `orca account list --json` and evaluates provider rate-limit windows
 * against the Green (<70%) / Yellow (70-84%) / Red (>=85%) thresholds in .factory/BUDGET.md.
 *
 * Usage:
 *   node .factory/scripts/budget-guard.mjs [--provider all|opencode|claude|gemini] [--strict-green] [--json]
 *
 * Exit codes:
 *   0  Allowed to proceed (GREEN, or YELLOW when --strict-green is not set)
 *   2  Throttled / Blocked (RED, or YELLOW when --strict-green is set)
 *   1  Unable to inspect Orca account state (fail-closed if --fail-closed is passed; otherwise warns)
 */
import { execFileSync } from 'node:child_process';
import process from 'node:process';

const YELLOW_PCT = 70;
const RED_PCT = 85;

function parseArgs(argv) {
  const opts = { provider: 'all', strictGreen: false, json: false, failClosed: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--provider' && argv[i + 1]) opts.provider = argv[++i].toLowerCase();
    else if (a === '--strict-green') opts.strictGreen = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--fail-closed') opts.failClosed = true;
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
    if (!entry) return { status: 'missing', maxPct: 0, tier: 'GREEN', windows: {} };
    const winMap = {};
    let maxPct = 0;
    for (const w of windows) {
      const pct = entry[w]?.usedPercent;
      if (typeof pct === 'number') {
        winMap[w] = pct;
        if (pct > maxPct) maxPct = pct;
      }
    }
    return {
      status: entry.status ?? 'unknown',
      planType: entry.planType ?? null,
      extraUsageEnabled: Boolean(entry.extraUsage?.enabled),
      maxPct,
      tier: tierFor(maxPct),
      windows: winMap,
    };
  };

  return {
    opencode: summarize(opencode, ['session', 'weekly', 'monthly']),
    claude: summarize(claude, ['session', 'weekly', 'monthly']),
    gemini: summarize(gemini, ['session', 'weekly', 'monthly']),
  };
}

export function evaluateBudget({ provider = 'all', strictGreen = false } = {}) {
  const payload = runOrcaAccountList();
  const rateLimits = payload?.result?.rateLimits ?? {};
  const providers = extractProviderSummary(rateLimits);

  const relevantKeys = provider === 'all' ? ['opencode', 'claude', 'gemini'] : [provider];
  const activeTiers = relevantKeys
    .filter((k) => providers[k] && providers[k].status === 'ok')
    .map((k) => providers[k].tier);

  const overallTier = worstTier(activeTiers);
  const allowed = overallTier === 'GREEN' || (overallTier === 'YELLOW' && !strictGreen);
  const maxWorkers = overallTier === 'GREEN' ? 2 : overallTier === 'YELLOW' ? 1 : 0;

  // Recommend safest non-hot OpenCode pool & general routing hint
  const routingHint =
    providers.opencode.tier === 'GREEN'
      ? 'OpenCode Go Plus healthy: spread workers across deepseek-v4.1-flash / deepseek-v4-pro / glm-5.4 / qwen4-max.'
      : providers.opencode.tier === 'YELLOW'
        ? 'OpenCode Go Plus >=70%: limit to 1 worker and rotate to under-used flash/GLM/Qwen pools.'
        : 'OpenCode Go Plus >=85%: pause non-critical OpenCode runs until rolling/monthly reset.';

  return {
    ok: true,
    providerFilter: provider,
    strictGreen,
    overallTier,
    allowed,
    maxWorkers,
    thresholds: { yellowPct: YELLOW_PCT, redPct: RED_PCT },
    providers,
    routingHint,
    checkedAt: new Date().toISOString(),
  };
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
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
      console.log(`  hint: ${report.routingHint}`);
    }
    process.exit(report.allowed ? 0 : 2);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (opts.json) {
      console.log(JSON.stringify({ ok: false, error: msg, failClosed: opts.failClosed }));
    } else {
      console.error(`budget-guard: error inspecting Orca accounts: ${msg}`);
    }
    process.exit(opts.failClosed ? 1 : 0);
  }
}

const isDirect = process.argv[1] && new URL(`file:///${process.argv[1].replace(/\\/g, '/')}`).href === import.meta.url;
if (isDirect) main();
