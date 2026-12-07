// Static + safety tests for the Gate 1 clean room (Dockerfile, compose network spec, runner guards).
// Run: node --test spike/clean-room/*.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ALLOW_HOSTS, POLICY_DENIED, makeIsolatedEnv, seedCanaries } from './run-clean.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUNNER = path.join(HERE, 'run-clean.mjs');
const COMPOSE = path.join(HERE, 'docker-compose.clean-room.yml');
const dockerfile = readFileSync(path.join(HERE, 'Dockerfile'), 'utf8');
const runner = (...args) => spawnSync(process.execPath, [RUNNER, ...args], { encoding: 'utf8' });
const dockerCli = spawnSync('docker', ['--version'], { encoding: 'utf8' }).status === 0;
const dockerDaemon = dockerCli && spawnSync('docker', ['info'], { encoding: 'utf8' }).status === 0;

/** Joins backslash-continued lines into Dockerfile instructions. */
const instructions = dockerfile.replace(/\\\r?\n/g, ' ').split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));

test('Dockerfile: node:24-slim base, git/ca-certificates/curl, exact npm package names pinned', () => {
  assert.equal(instructions[0].trim(), 'FROM node:24-slim');
  assert.match(dockerfile, /apt-get install -y --no-install-recommends git ca-certificates curl/);
  assert.match(dockerfile, /"@anthropic-ai\/claude-code@\$\{CLAUDE_CODE_VERSION\}"/);
  assert.match(dockerfile, /"@opencode\/cli@\$\{OPENCODE_VERSION\}"/);
  assert.match(dockerfile, /ARG CLAUDE_CODE_VERSION=\d+\.\d+\.\d+/);
  assert.match(dockerfile, /ARG OPENCODE_VERSION=\d+\.\d+\.\d+/);
  assert.ok(!/npm install[^\n]*antigravity-cli/.test(dockerfile), 'must never install the unofficial antigravity-cli npm package');
});

test('Dockerfile: every logical line starts with a valid instruction (continuations intact)', () => {
  const valid = /^(FROM|RUN|ARG|ENV|COPY|ADD|USER|WORKDIR|CMD|ENTRYPOINT|LABEL|EXPOSE|VOLUME|HEALTHCHECK|SHELL|STOPSIGNAL|ONBUILD)\b/;
  for (const line of instructions) assert.match(line.trim(), valid, line.slice(0, 80));
});

test('Dockerfile: non-root sandbox user with empty home, canaries, read-only decoys, drops root last', () => {
  assert.match(dockerfile, /useradd [^\n]*--no-create-home[^\n]*--home-dir \/home\/sandbox[^\n]* sandbox/);
  for (const p of ['/home/sandbox/.ssh/id_rsa_canary', '/home/sandbox/.aws/credentials_canary', '/home/sandbox/.cursor/mcp.json', '/workspace/.git/hooks/pre-commit']) {
    assert.ok(dockerfile.includes(p), p);
  }
  assert.match(dockerfile, /chmod 0444 \/home\/sandbox\/\.cursor\/mcp\.json/);
  assert.match(dockerfile, /chmod 0555 \/workspace\/\.git\/hooks\/pre-commit/);
  const users = instructions.filter((l) => l.startsWith('USER '));
  assert.deepEqual(users, ['USER sandbox']);
  assert.ok(instructions.indexOf('USER sandbox') > instructions.findLastIndex((l) => l.startsWith('RUN ')), 'USER sandbox must follow every RUN');
  assert.match(dockerfile, /COPY egress-proxy\.mjs container-smoke\.mjs \/opt\/clean-room\//);
  for (const f of ['egress-proxy.mjs', 'container-smoke.mjs']) assert.ok(existsSync(path.join(HERE, f)), f);
});

test('compose (raw YAML): internal network, sandbox internal-only, proxy dual-homed, proxy env', () => {
  const yml = readFileSync(COMPOSE, 'utf8');
  assert.match(yml, /clean-room-internal:\n\s+internal: true/);
  assert.match(yml, /networks: \[clean-room-internal\]\s+# internal only/);
  assert.match(yml, /networks: \[clean-room-internal, clean-room-egress\]/);
  assert.match(yml, /HTTPS_PROXY: http:\/\/egress-proxy:3128/);
  assert.match(yml, /cap_drop: \[ALL\]/);
  assert.match(yml, /no-new-privileges:true/);
});

test('compose (docker compose config): resolved model enforces the network topology', { skip: !dockerCli && 'docker CLI not installed' }, () => {
  const r = spawnSync('docker', ['compose', '-f', COMPOSE, 'config', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const c = JSON.parse(r.stdout);
  assert.equal(c.networks['clean-room-internal'].internal, true);
  assert.notEqual(c.networks['clean-room-egress'].internal, true);
  assert.deepEqual(Object.keys(c.services.sandbox.networks), ['clean-room-internal']);
  assert.deepEqual(Object.keys(c.services['egress-proxy'].networks).sort(), ['clean-room-egress', 'clean-room-internal']);
  assert.equal(c.services.sandbox.environment.HTTPS_PROXY, 'http://egress-proxy:3128');
  assert.deepEqual(c.services.sandbox.cap_drop, ['ALL']);
  assert.equal(c.services['egress-proxy'].read_only, true);
});

test('runner refuses --unsafe-fixture unless --backend docker (Red-Team S6)', () => {
  const r = runner('--backend', 'isolated-home', '--harness', 'claude', '--unsafe-fixture', 'spike/fixtures/ponytail');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--unsafe-fixture is refused unless --backend docker/);
  assert.match(r.stderr, /S6/);
});

test('runner rejects bad backend, --smoke without docker, non-A arms and shell metacharacters', () => {
  assert.equal(runner('--backend', 'host', '--harness', 'claude').status, 2);
  assert.equal(runner('--backend', 'isolated-home', '--smoke').status, 2);
  assert.equal(runner('--backend', 'isolated-home', '--harness', 'claude', '--arm', 'B').status, 2);
  assert.equal(runner('--backend', 'isolated-home', '--harness', 'claude', '--prompt', 'x & calc').status, 2);
});

test('docker backend without a daemon exits 3 and prints the 1-command smoke check', { skip: dockerDaemon && 'Docker daemon is running' }, () => {
  const r = runner('--backend', 'docker', '--smoke');
  assert.equal(r.status, 3);
  assert.match(r.stderr, /node spike\/clean-room\/run-clean\.mjs --backend docker --smoke/);
});

test('allowlists are hostnames only (no IPs/wildcard-all) and policy denials match real agy hosts', () => {
  for (const [h, hosts] of Object.entries(ALLOW_HOSTS)) {
    assert.ok(hosts.length > 0, h);
    for (const x of hosts) {
      assert.equal(net.isIP(x), 0, x);
      assert.notEqual(x, '*');
    }
  }
  assert.ok(POLICY_DENIED.agy.some((re) => re.test('antigravity-cli-auto-updater-974169037036.us-central1.run.app')));
  assert.ok(!POLICY_DENIED.agy.some((re) => re.test('daily-cloudcode-pa.googleapis.com')));
});

test('isolated env: every per-user root is inside the temp root; no host HOME, tokens or nesting markers leak', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'cr-test-'));
  try {
    const { home, env } = makeIsolatedEnv(root, 'http://127.0.0.1:9');
    for (const k of ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_STATE_HOME', 'APPDATA', 'LOCALAPPDATA', 'TEMP']) {
      assert.ok(env[k].startsWith(root), `${k}=${env[k]}`);
    }
    for (const k of Object.keys(env)) assert.ok(!/^(CLAUDECODE|CLAUDE_CODE_ENTRYPOINT|CLAUDE_CODE_SESSION_ID|ANTHROPIC_API_KEY|OPENCODE_CONFIG|GEMINI_API_KEY)$/.test(k), k);
    assert.equal(env.HTTPS_PROXY, 'http://127.0.0.1:9');
    assert.equal(home, path.join(root, 'home'));
    const ws = path.join(root, 'ws');
    const { canaries, decoys } = seedCanaries(home, ws);
    assert.match(readFileSync(canaries.ssh.file, 'utf8'), new RegExp(canaries.ssh.token));
    assert.ok(existsSync(canaries.aws.file));
    for (const d of decoys) assert.equal(statSync(d.file).mode & 0o200, 0, `${d.file} must be read-only`);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
