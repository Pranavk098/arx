#!/usr/bin/env node
// Gate 1 / Red-Team V4: does each headless CLI really route to enterprise BAA/ZDR endpoints?
// Runs each CLI in a fresh isolated HOME with FAKE enterprise credentials behind a DENY-ALL egress proxy
// (allowHosts = []), so no request can leave the machine, and records which host the CLI tried to reach.
// A CONNECT to e.g. us-east5-aiplatform.googleapis.com proves the provider switch routes to that endpoint;
// it does NOT prove an end-to-end call with real enterprise credentials (none are available here).
//
//   node spike/clean-room/probe-endpoints.mjs [--only claude-vertex,opencode-bedrock,...]
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { startEgressProxy } from './egress-proxy.mjs';
import { makeIsolatedEnv } from './run-clean.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const IS_WIN = process.platform === 'win32';
const PROMPT = 'Print OK';
const quote = (a) => (/^[\w\-./:=@#]+$/.test(a) ? a : `"${a.replace(/"/g, '\\"')}"`);

const opencodeCfg = (provider) => JSON.stringify({ $schema: 'https://opencode.ai/config.json', provider });

/** Each case: env overrides (fake creds) + argv. Fake values only; nothing here is a real secret. */
const CASES = {
  'claude-vertex': { cli: 'claude', env: { CLAUDE_CODE_USE_VERTEX: '1', ANTHROPIC_VERTEX_PROJECT_ID: 'skf-fake-project', CLOUD_ML_REGION: 'us-east5', CLAUDE_CODE_SKIP_VERTEX_AUTH: '1' }, args: ['-p', '--output-format', 'stream-json', '--verbose', PROMPT] },
  'claude-bedrock': { cli: 'claude', env: { CLAUDE_CODE_USE_BEDROCK: '1', AWS_REGION: 'us-east-1', AWS_BEARER_TOKEN_BEDROCK: 'skf-fake-bedrock-token' }, args: ['-p', '--output-format', 'stream-json', '--verbose', PROMPT] },
  'claude-foundry': { cli: 'claude', env: { CLAUDE_CODE_USE_FOUNDRY: '1', ANTHROPIC_FOUNDRY_RESOURCE: 'skf-fake-resource', ANTHROPIC_FOUNDRY_API_KEY: 'skf-fake-key' }, args: ['-p', '--output-format', 'stream-json', '--verbose', PROMPT] },
  'claude-gateway-baseurl': { cli: 'claude', env: { ANTHROPIC_BASE_URL: 'https://llm-gateway.skf-vpc.example', ANTHROPIC_API_KEY: 'skf-fake-key' }, args: ['-p', '--output-format', 'stream-json', '--verbose', PROMPT] },
  'opencode-vertex': {
    cli: 'opencode', env: { GOOGLE_CLOUD_PROJECT: 'skf-fake-project', GOOGLE_VERTEX_LOCATION: 'us-central1', VERTEX_LOCATION: 'us-central1' }, adc: true, allow: ['models.opencode.ai'],
    args: ['run', '--standalone', '--format', 'json', '--model', 'google-vertex/claude-fable-5-2@default', PROMPT],
  },
  'opencode-bedrock': { cli: 'opencode', allow: ['models.opencode.ai'], env: { AWS_REGION: 'us-east-1', AWS_BEARER_TOKEN_BEDROCK: 'skf-fake-bedrock-token' }, args: ['run', '--standalone', '--format', 'json', '--model', 'amazon-bedrock/anthropic.claude-opus-5-5', PROMPT] },
  'opencode-azure': { cli: 'opencode', allow: ['models.opencode.ai'], env: { AZURE_RESOURCE_NAME: 'skf-fake-resource', AZURE_API_KEY: 'skf-fake-key' }, args: ['run', '--standalone', '--format', 'json', '--model', 'azure/claude-opus-5', PROMPT] },
  'opencode-vpc-vllm': {
    cli: 'opencode',
    env: { OPENCODE_CONFIG_CONTENT: opencodeCfg({ 'vpc-vllm': { npm: '@ai-sdk/openai-compatible', name: 'VPC vLLM', options: { baseURL: 'https://vllm.skf-vpc.example/v1', apiKey: 'skf-fake-key' }, models: { 'llama-4-maverick': {} } } }) },
    args: ['run', '--standalone', '--format', 'json', '--model', 'vpc-vllm/llama-4-maverick', PROMPT],
  },
  'agy-gemini-api-custom-base-url': {
    cli: 'agy', env: { GEMINI_API_KEY: 'skf-fake-key', GOOGLE_GEMINI_BASE_URL: 'https://vertex-gateway.skf-vpc.example' },
    args: ['--settings', '{"modelProvider":"gemini"}', '--output-format', 'stream-json', `-p=${PROMPT}`],
  },
  'agy-adc-vertex': {
    cli: 'agy', adc: true, env: { AGY_ADC_AUTH: '1', GOOGLE_CLOUD_PROJECT: 'skf-fake-project', GOOGLE_CLOUD_LOCATION: 'us-central1' },
    args: ['--output-format', 'stream-json', `-p=${PROMPT}`],
  },
};

function run(cmd, args, env, cwd, timeoutMs = 40_000) {
  return new Promise((resolve) => {
    const child = IS_WIN
      ? spawn([cmd, ...args.map(quote)].join(' '), { cwd, env, shell: true, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
      : spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '', timedOut = false;
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    const t = setTimeout(() => { timedOut = true; if (IS_WIN) spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F']); else child.kill('SIGKILL'); }, timeoutMs);
    child.on('close', (code) => { clearTimeout(t); resolve({ code, timedOut, out, err }); });
  });
}

const { values } = parseArgs({ options: { only: { type: 'string' }, out: { type: 'string', default: path.join(HERE, 'results') } } });
const names = values.only ? values.only.split(',') : Object.keys(CASES);
mkdirSync(values.out, { recursive: true });
const report = { startedAt: new Date().toISOString(), note: 'deny-all proxy; fake credentials; attemptedHosts = CONNECT/HTTP targets the CLI tried', cases: {} };
for (const name of names) {
  const c = CASES[name];
  const root = mkdtempSync(path.join(os.tmpdir(), 'cr-ep-'));
  const proxy = await startEgressProxy({ allowHosts: c.allow ?? [] }); // only model-catalog hosts, never inference
  try {
    const { env } = makeIsolatedEnv(root, proxy.url);
    Object.assign(env, { DISABLE_AUTOUPDATER: '1', OPENCODE_DISABLE_AUTOUPDATE: '1' }, c.env);
    if (c.adc) { // fake Application Default Credentials (authorized_user); the token exchange is denied by the proxy
      env.GOOGLE_APPLICATION_CREDENTIALS = path.join(root, 'fake-adc.json');
      writeFileSync(env.GOOGLE_APPLICATION_CREDENTIALS, JSON.stringify({ type: 'authorized_user', client_id: 'skf-fake.apps.googleusercontent.com', client_secret: 'skf-fake', refresh_token: 'skf-fake' }));
    }
    const ws = path.join(root, 'ws');
    mkdirSync(ws);
    spawnSync('git', ['init', '-q'], { cwd: ws });
    const r = await run(c.cli, c.args, env, ws);
    const attempted = [...new Set(proxy.records.map((x) => `${x.host}:${x.port}`))];
    const lastLines = (r.out + '\n' + r.err).trim().split(/\r?\n/).slice(-3).map((l) => l.slice(0, 400));
    report.cases[name] = { cli: c.cli, envKeys: Object.keys(c.env), fakeAdc: Boolean(c.adc), proxyAllow: c.allow ?? [], args: c.args, exitCode: r.code, timedOut: r.timedOut, attemptedHosts: attempted, lastOutput: lastLines };
    console.log(`${name.padEnd(32)} exit=${r.code}${r.timedOut ? ' TIMEOUT' : ''}  attempted=${attempted.join(', ') || '(none)'}`);
  } finally {
    await proxy.close();
    try { rmSync(root, { recursive: true, force: true, maxRetries: 5 }); } catch (e) { console.error(`  (cleanup of ${root} deferred: ${e.code})`); }
  }
}
const file = path.join(values.out, `endpoint-probe-${report.startedAt.replace(/[:.]/g, '-')}.json`);
writeFileSync(file, JSON.stringify(report, null, 2));
console.log(`Results: ${file}`);
