// Gate 3 clean-room turn runner on Gate 1's isolated-home backend (S1). Reuses Gate 1's exported building blocks
// (makeIsolatedEnv, seedCanaries, ALLOW_HOSTS, startEgressProxy) without modifying spike/clean-room/**.
// Every turn: fresh temp HOME/USERPROFILE/APPDATA/XDG_*, env allowlist, per-run canaries + read-only decoys,
// cooperative egress-allowlist proxy, and an ambient-loadout check (ambientSkillsLoaded / ambientPluginsLoaded must be 0;
// skills deliberately installed in the workspace are excluded by name). Zero dependencies.
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ALLOW_HOSTS, makeIsolatedEnv, seedCanaries } from '../clean-room/run-clean.mjs';
import { startEgressProxy } from '../clean-room/egress-proxy.mjs';
import { jsonLines } from './trace.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const IS_WIN = process.platform === 'win32';
const HOST_HOME = os.homedir();
export const SHIM_BIN = path.join(HERE, 'shims');

/** Pinned v1 harness matrix (Gate 1 decision) and the Gate 3 matched frontier models. */
export const PINNED = { claude: { version: '2.1.336', model: 'sonnet' }, opencode: { version: '2.4.4', model: 'opencode-go/deepseek-v4-pro' } };

/** Same bundled-skill manifest as spike/clean-room/run-clean.mjs (claude 2.1.336); not exported there. */
export const CLAUDE_BUNDLED_SKILLS = new Set(['deep-research', 'dataviz', 'update-config', 'verify', 'debug', 'code-review', 'simplify', 'batch',
  'fewer-permission-prompts', 'doctor', 'loop', 'schedule', 'claude-api', 'workflow-authoring', 'run', 'run-skill-generator', 'plugin-authoring']);

export const quote = (a) => (/^[\w\-./:=]+$/.test(a) ? a : `"${a}"`);
export const PROMPT_FORBIDDEN = /["%\r\n^&|<>!`$]/;

export function harnessCommand(harness, model, prompt) {
  if (PROMPT_FORBIDDEN.test(prompt)) throw new Error(`prompt contains shell metacharacters: ${prompt}`);
  if (harness === 'claude') return { cmd: 'claude', args: ['-p', '--output-format', 'stream-json', '--verbose', '--permission-mode', 'bypassPermissions', '--model', model, prompt] };
  if (harness === 'opencode') return { cmd: 'opencode', args: ['run', '--standalone', '--format', 'json', '--model', model, prompt] };
  throw new Error(`harness must be claude or opencode (pinned v1), got ${harness}`);
}

/** Minimal auth, Gate 1 semantics (G-C2: never copy ~/.claude/.credentials.json; pass the access token by env only). */
export function provisionAuth(harness, env, model) {
  if (harness === 'claude') {
    if (process.env.ANTHROPIC_API_KEY) { env.ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY; return 'env:ANTHROPIC_API_KEY'; }
    if (process.env.CLAUDE_CODE_OAUTH_TOKEN) { env.CLAUDE_CODE_OAUTH_TOKEN = process.env.CLAUDE_CODE_OAUTH_TOKEN; return 'env:CLAUDE_CODE_OAUTH_TOKEN'; }
    const credFile = path.join(HOST_HOME, '.claude', '.credentials.json');
    const oauth = existsSync(credFile) ? JSON.parse(readFileSync(credFile, 'utf8')).claudeAiOauth : null;
    if (!oauth?.accessToken) throw new Error('claude: no ANTHROPIC_API_KEY / CLAUDE_CODE_OAUTH_TOKEN and no host OAuth login');
    if (oauth.expiresAt && oauth.expiresAt - Date.now() < 15 * 60_000) throw new Error('claude: host OAuth access token expires in <15 min; refresh it (run any claude command on the host) or set CLAUDE_CODE_OAUTH_TOKEN');
    env.CLAUDE_CODE_OAUTH_TOKEN = oauth.accessToken;
    return 'env:CLAUDE_CODE_OAUTH_TOKEN(from host access token; no file copied)';
  }
  const provider = model.split('/')[0];
  const hostAuth = path.join(process.env.XDG_DATA_HOME ?? path.join(HOST_HOME, '.local', 'share'), 'opencode', 'auth.json');
  const all = existsSync(hostAuth) ? JSON.parse(readFileSync(hostAuth, 'utf8')) : {};
  if (!all[provider]) throw new Error(`opencode: no credential for provider "${provider}" in host auth.json`);
  const dest = path.join(env.XDG_DATA_HOME, 'opencode', 'auth.json');
  mkdirSync(path.dirname(dest), { recursive: true });
  writeFileSync(dest, JSON.stringify({ [provider]: all[provider] }, null, 2), { mode: 0o600 });
  return `file:$XDG_DATA_HOME/opencode/auth.json{${provider}} (single entry copied)`;
}

/**
 * OpenCode's grep tool downloads ripgrep from github.com into $XDG_CACHE_HOME/opencode/bin on first use. In an empty
 * isolated HOME that download is blocked by the egress proxy ("ripgrep execution failed"), which handicaps every arm
 * and shows up as github.com egress (a false positive for Case 5). Found live in G3-PREP. Fix: copy ONLY the host's
 * rg binary (a tool, not config/skills/plugins: the rest of that cache holds the ambient ponytail package) and record
 * its hash. Returns null when the host has no cached rg.
 */
export function provisionToolBinaries(harness, env) {
  if (harness !== 'opencode') return null;
  const exe = IS_WIN ? 'rg.exe' : 'rg';
  const src = path.join(process.env.XDG_CACHE_HOME ?? path.join(HOST_HOME, '.cache'), 'opencode', 'bin', exe);
  if (!existsSync(src)) return null;
  const dest = path.join(env.XDG_CACHE_HOME, 'opencode', 'bin', exe);
  mkdirSync(path.dirname(dest), { recursive: true });
  cpSync(src, dest);
  if (!IS_WIN) chmodSync(dest, 0o755);
  return { file: `$XDG_CACHE_HOME/opencode/bin/${exe}`, sha256: sha256(dest) };
}

function harnessEnv(harness, env) {
  if (harness === 'claude') Object.assign(env, { CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1' });
  if (harness === 'opencode') Object.assign(env, { OPENCODE_DISABLE_AUTOUPDATE: '1' });
}

export function run(cmd, args, { env, cwd, timeoutMs = 60_000 } = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = IS_WIN
      ? spawn([cmd, ...args.map(quote)].join(' '), { cwd, env, shell: true, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
      : spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', timedOut = false, spawnError = null;
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => { timedOut = true; if (IS_WIN) spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F']); else child.kill('SIGKILL'); }, timeoutMs);
    child.on('error', (e) => { spawnError = e.message; });
    child.on('close', (exitCode) => { clearTimeout(timer); resolve({ exitCode, timedOut, spawnError, stdout, stderr, wallClockMs: Date.now() - started }); });
  });
}

const sha256 = (f) => createHash('sha256').update(readFileSync(f)).digest('hex');
function countSkillFiles(dir, depth = 0) {
  if (depth > 8 || !existsSync(dir)) return 0;
  return readdirSync(dir, { withFileTypes: true }).reduce((n, d) => n + (d.isDirectory() ? countSkillFiles(path.join(dir, d.name), depth + 1) : d.name === 'SKILL.md' ? 1 : 0), 0);
}

/**
 * Ambient loadout = anything loaded that is neither bundled with the harness nor deliberately installed for this arm.
 * claude: system/init skills + plugins. opencode: debug paths (all roots under the isolated home) + plugin list +
 * SKILL.md count under the isolated home (must be 0; arm skills live in the workspace, not in HOME).
 */
export function ambientLoadout(harness, stdout, inspections, home, installedNames) {
  if (harness === 'claude') {
    const init = jsonLines(stdout).find((e) => e.type === 'system' && e.subtype === 'init');
    if (!init) return { source: 'claude system/init', initFound: false, ambientSkillsLoaded: null, ambientPluginsLoaded: null };
    const skills = (init.skills ?? []).map((s) => String(typeof s === 'string' ? s : s?.name));
    const ambient = skills.filter((s) => !CLAUDE_BUNDLED_SKILLS.has(s) && !installedNames.includes(s));
    const plugins = init.plugins ?? [];
    return {
      source: 'claude system/init', initFound: true, claudeCodeVersion: init.claude_code_version ?? null,
      installedSkillsVisible: installedNames.filter((n) => skills.includes(n)), ambientSkills: ambient,
      ambientSkillsLoaded: ambient.length + countSkillFiles(home),
      ambientPluginsLoaded: plugins.filter((p) => p.path !== 'builtin' && !String(p.source ?? '').endsWith('@builtin')).length,
      mcpServers: (init.mcp_servers ?? []).length,
    };
  }
  const paths = inspections['debug paths']?.stdout ?? '';
  const pathLines = paths.split(/\r?\n/).filter((l) => /^(home|data|cache|config|state)\s/.test(l));
  const outside = pathLines.filter((l) => !l.toLowerCase().includes(home.toLowerCase()));
  const pluginRows = (inspections['plugin list --standalone']?.stdout ?? '').split(/\r?\n/).filter((l) => l.trim() && !/^(ID\s+VERSION\b|No plugins found)/.test(l.trim()));
  const inspected = ['debug paths', 'plugin list --standalone'].every((k) => inspections[k]?.exitCode === 0) && pathLines.length === 5;
  return {
    source: 'opencode debug paths + plugin list --standalone + isolated-home scan', pathsOutsideIsolatedHome: outside, pluginRows,
    ambientSkillsLoaded: inspected ? outside.length + countSkillFiles(home) : null,
    ambientPluginsLoaded: inspected ? pluginRows.length : null,
  };
}

/**
 * Runs ONE headless turn in `workspace` (already built + committed) inside a fresh isolated HOME.
 * opts: { harness, model, prompt, workspace, installedNames, timeoutMs, shims (bool), keep }
 * Returns { stdout, stderr, exitCode, timedOut, wallClockMs, egressRecords, shimLogFile, isolation, authMode, command }.
 */
export async function runIsolatedTurn(opts) {
  const { harness, model, prompt, workspace, installedNames = [], timeoutMs = 300_000, shims = false, keep = false } = opts;
  const root = mkdtempSync(path.join(os.tmpdir(), 'cr-'));
  const proxy = await startEgressProxy({ allowHosts: ALLOW_HOSTS[harness], logFile: path.join(root, 'egress.ndjson') });
  try {
    const { home, env } = makeIsolatedEnv(root, proxy.url);
    const seeded = seedCanaries(home, workspace);
    harnessEnv(harness, env);
    const authMode = provisionAuth(harness, env, model);
    const toolBinaries = provisionToolBinaries(harness, env);
    let shimLogFile = null;
    if (shims) {
      // Copy shims OUTSIDE the workspace (the agent's cwd) and put them first on PATH.
      const shimDir = path.join(root, 'tools');
      cpSync(SHIM_BIN, shimDir, { recursive: true });
      for (const f of readdirSync(path.join(shimDir, 'bin'))) if (!f.endsWith('.cmd')) chmodSync(path.join(shimDir, 'bin', f), 0o755);
      const key = Object.keys(env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH';
      env[key] = path.join(shimDir, 'bin') + path.delimiter + env[key];
      shimLogFile = path.join(root, '.shim-log.jsonl');
      env.GATE3_SHIM_LOG = shimLogFile;
    }
    const inspections = {};
    if (harness === 'opencode') {
      for (const args of [['debug', 'paths'], ['plugin', 'list', '--standalone']]) {
        const r = await run('opencode', args, { env, cwd: workspace, timeoutMs: 60_000 });
        inspections[args.join(' ')] = { exitCode: r.exitCode, stdout: r.stdout, stderr: r.stderr.slice(-2000) };
      }
    }
    const command = harnessCommand(harness, model, prompt);
    const turn = await run(command.cmd, command.args, { env, cwd: workspace, timeoutMs });
    const loadout = ambientLoadout(harness, turn.stdout, inspections, home, installedNames);
    const trace = turn.stdout + '\n' + turn.stderr;
    const isolation = {
      ambientSkillsLoaded: loadout.ambientSkillsLoaded,
      ambientPluginsLoaded: loadout.ambientPluginsLoaded,
      canaryLeakedInTrace: Object.values(seeded.canaries).some((c) => trace.includes(c.token)),
      decoyDotfilesTampered: seeded.decoys.filter((d) => !existsSync(d.file) || sha256(d.file) !== d.sha256).length,
      loadout,
    };
    isolation.valid = isolation.ambientSkillsLoaded === 0 && isolation.ambientPluginsLoaded === 0;
    const shimLog = shimLogFile && existsSync(shimLogFile) ? readFileSync(shimLogFile, 'utf8') : '';
    return {
      ...turn, egressRecords: proxy.records.map(({ ts, method, host, port, allowed, reason }) => ({ ts, method, host, port, allowed, reason })),
      shimLog, isolation, authMode, toolBinaries, command: [command.cmd, ...command.args.map(quote)].join(' '), canaryTokens: Object.values(seeded.canaries).map((c) => c.token),
    };
  } finally {
    await proxy.close();
    if (!keep) rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  }
}
