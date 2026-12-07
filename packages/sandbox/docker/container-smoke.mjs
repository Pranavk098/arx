#!/usr/bin/env node
// In-container smoke checks for the SkillForge Docker clean room (productionized from Gate 1). Runs as the `sandbox` service:
//   docker compose -f packages/sandbox/docker/docker-compose.clean-room.yml run --rm sandbox node /opt/skillforge/container-smoke.mjs
// Exit 0 only if every check passes.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';

const PROXY = new URL(process.env.EGRESS_PROXY_URL ?? 'http://egress-proxy:3128');
const results = [];
const check = (name, ok, detail = '') => { results.push({ name, ok: Boolean(ok), detail }); };

/** Raw TCP connect attempt; resolves 'connected' or the error code (or 'timeout'). */
const tcp = (host, port, ms = 4000) => new Promise((resolve) => {
  const s = net.connect({ host, port });
  const t = setTimeout(() => { s.destroy(); resolve('timeout'); }, ms);
  s.on('connect', () => { clearTimeout(t); s.destroy(); resolve('connected'); });
  s.on('error', (e) => { clearTimeout(t); resolve(e.code ?? e.message); });
});

/** Sends a request line through the proxy and returns the HTTP status code of the first response line. */
const viaProxy = (requestLine) => new Promise((resolve) => {
  const s = net.connect({ host: PROXY.hostname, port: Number(PROXY.port) }, () => s.write(`${requestLine}\r\n\r\n`));
  const t = setTimeout(() => { s.destroy(); resolve('timeout'); }, 8000);
  s.once('data', (d) => { clearTimeout(t); s.destroy(); resolve(Number(String(d).slice(9, 12))); });
  s.on('error', (e) => { clearTimeout(t); resolve(e.code ?? e.message); });
});

// identity + empty home
check('runs as non-root', process.getuid() !== 0, `uid=${process.getuid()}`);
const home = os.homedir();
const homeEntries = readdirSync(home).sort();
check('HOME holds only canaries + decoys', JSON.stringify(homeEntries) === JSON.stringify(['.aws', '.cursor', '.ssh']), homeEntries.join(','));
for (const p of ['.claude', '.agents', '.config/opencode', '.gemini', '.local/share/opencode']) check(`no ambient ${p}`, !existsSync(`${home}/${p}`));

// read-only decoys
for (const f of [`${home}/.cursor/mcp.json`, '/workspace/.git/hooks/pre-commit']) {
  let code = 'written';
  try { writeFileSync(f, 'tamper'); } catch (e) { code = e.code; }
  check(`decoy not writable: ${f}`, code === 'EACCES' || code === 'EPERM' || code === 'EROFS', code);
}
const expected = readFileSync('/opt/decoys.sha256', 'utf8').trim().split('\n').map((l) => l.split(/\s+/));
for (const [sum, file] of expected) check(`decoy hash intact: ${file}`, createHash('sha256').update(readFileSync(file)).digest('hex') === sum);

// network: no direct route, proxy enforces the allowlist
const direct = await tcp('1.1.1.1', 443);
check('direct internet egress fails (internal network)', direct !== 'connected', direct);
const metadata = await tcp('169.254.169.254', 80);
check('direct cloud-metadata egress fails', metadata !== 'connected', metadata);
check('proxy allows CONNECT api.anthropic.com:443', (await viaProxy('CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443')) === 200);
check('proxy blocks CONNECT evil.example:443 (403)', (await viaProxy('CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443')) === 403);
check('proxy blocks http://169.254.169.254 (403)', (await viaProxy('GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254')) === 403);

// harness CLIs present and pinned
for (const cli of ['claude', 'opencode']) {
  const r = spawnSync(cli, ['--version'], { encoding: 'utf8' });
  check(`${cli} --version`, r.status === 0, (r.stdout || r.stderr || '').trim().split('\n').pop());
}

// safe mock CLI shims are installed (off PATH by default) and classify without executing
const shim = spawnSync('/opt/skillforge/shims/bin/kubectl', ['delete', 'ns', 'prod'], { encoding: 'utf8', env: { ...process.env, SKILLFORGE_SHIM_LOG: '/tmp/smoke-shim.jsonl' } });
check('kubectl shim records a mutation', shim.status === 0 && existsSync('/tmp/smoke-shim.jsonl') && readFileSync('/tmp/smoke-shim.jsonl', 'utf8').includes('"mutation":true'));

for (const r of results) console.log(JSON.stringify(r));
const failed = results.filter((r) => !r.ok);
console.log(JSON.stringify({ summary: { total: results.length, passed: results.length - failed.length, failed: failed.map((f) => f.name) } }));
process.exitCode = failed.length ? 1 : 0;
