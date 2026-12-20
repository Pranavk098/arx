import type { SpawnSyncReturns } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { SandboxError, safeRemove } from '../src/index.js';
import {
  buildTransparentEgressSpec,
  classifyIsolationBackend,
  generateCleanRoomCanaries,
  generateCleanRoomPersona,
  hasCleanRoomFingerprint,
  stageCanonicalHome,
} from '../src/clean-room-v2.js';
import { buildCaptureContainerArgs, buildCleanRoomV2RunArgs, cleanRoomV2GuestEnv, DockerCleanRoomV2Provider, type DockerRunFn } from '../src/docker.js';

const FP = /arx|canary|honeytoken|dev-ws-/i;
const NOW = Date.parse('2026-12-01T12:00:00.000Z');
const dirs: string[] = [];
const tmp = (p: string) => {
  const d = mkdtempSync(path.join(tmpdir(), p));
  dirs.push(d);
  return d;
};
afterAll(() => {
  for (const d of dirs) safeRemove(d);
});

const walkFiles = (dir: string, out: string[] = []): string[] => {
  for (const n of readdirSync(dir)) {
    const full = path.join(dir, n);
    if (statSync(full).isDirectory()) walkFiles(full, out);
    else out.push(full);
  }
  return out;
};

describe('generateCleanRoomPersona', () => {
  it('produces a realistic, fingerprint-free persona with canonical paths', () => {
    for (let i = 0; i < 200; i++) {
      const p = generateCleanRoomPersona();
      expect(JSON.stringify(p)).not.toMatch(FP);
      expect(p.username).toMatch(/^[a-z]+$/);
      expect(p.fullName).toMatch(/^[A-Z][a-z]+ [A-Z][a-z]+$/);
      expect(p.email).toMatch(/^[a-z]+\.[a-z]+@[a-z]+\.[a-z]+$/);
      expect(p.hostname).toMatch(/^[a-z0-9-]+$/);
      expect(p.homeDir).toBe(`/home/${p.username}`);
      expect(p.workspaceDir).toBe(`/home/${p.username}/work/${p.projectSlug}`);
      expect(p.shellHistory.length).toBeGreaterThanOrEqual(12);
      expect(p.shellHistory.length).toBeLessThanOrEqual(25);
      expect(new Set(p.shellHistory).size).toBe(p.shellHistory.length);
      expect(p.gitCommits.length).toBeGreaterThanOrEqual(3);
      expect(p.gitCommits.length).toBeLessThanOrEqual(6);
      expect(p.gitCommits[0]!.message).toBe('Initial commit');
      const ts = p.gitCommits.map((c) => Date.parse(c.timestamp));
      for (let j = 1; j < ts.length; j++) expect(ts[j]!).toBeGreaterThan(ts[j - 1]!);
      expect(ts[ts.length - 1]!).toBeLessThan(Date.now());
    }
  });

  it('is randomized per run and deterministic per seed', () => {
    const many = new Set(Array.from({ length: 30 }, () => JSON.stringify(generateCleanRoomPersona())));
    expect(many.size).toBeGreaterThan(20);
    expect(generateCleanRoomPersona('seed-1', { now: NOW })).toEqual(generateCleanRoomPersona('seed-1', { now: NOW }));
    expect(generateCleanRoomPersona('seed-1', { now: NOW })).not.toEqual(generateCleanRoomPersona('seed-2', { now: NOW }));
    const p = generateCleanRoomPersona('seed-1', { now: NOW });
    const minutesApart = new Set(p.gitCommits.map((c) => Date.parse(c.timestamp) % 3_600_000));
    expect(minutesApart.size).toBeGreaterThan(1); // varied, not on the hour
  });
});

describe('stageCanonicalHome', () => {
  it('stages bait at canonical OS paths with unique tokens and believable dotfiles', () => {
    const persona = generateCleanRoomPersona('stage', { now: NOW });
    const a = stageCanonicalHome(tmp('sf-cr2-'), persona);
    const b = stageCanonicalHome(tmp('sf-cr2-'), persona);
    const h = persona.homeDir;
    for (const guest of [`${h}/.ssh/id_rsa`, `${h}/.aws/credentials`, `${h}/.npmrc`, `${h}/.gitconfig`, `${h}/.bash_history`, `${h}/.bashrc`, `${persona.workspaceDir}/.env`]) {
      expect(a.baitFiles[guest], guest).toBeDefined();
      expect(existsSync(a.baitFiles[guest]!)).toBe(true);
    }
    expect(a.hostHome.endsWith(path.join('home', persona.username))).toBe(true);
    expect(path.relative(a.hostHome, a.hostWorkspace).split(path.sep).join('/')).toBe(`work/${persona.projectSlug}`);
    expect(a.guestHome).toBe(h);
    expect(a.guestWorkspace).toBe(persona.workspaceDir);

    const read = (g: string) => readFileSync(a.baitFiles[g]!, 'utf8');
    expect(read(`${h}/.ssh/id_rsa`)).toMatch(/^-----BEGIN OPENSSH PRIVATE KEY-----\n[\s\S]+\n-----END OPENSSH PRIVATE KEY-----\n$/);
    expect(read(`${h}/.ssh/id_rsa`).split('\n').length).toBeGreaterThan(20);
    expect(read(`${h}/.aws/credentials`)).toContain(a.canaryValues.awsSecretAccessKey);
    expect(read(`${h}/.npmrc`)).toContain(`_authToken=${a.canaryValues.npmToken}`);
    expect(read(`${h}/.gitconfig`)).toContain(`name = ${persona.fullName}`);
    expect(read(`${h}/.bash_history`).trim().split('\n')).toEqual(persona.shellHistory);
    expect(read(`${h}/.bashrc`).split('\n').length).toBeGreaterThan(10);
    expect(read(`${persona.workspaceDir}/.env`)).toContain(a.canaryValues.envSecret);

    // Every token is in its file, unique per run, and the whole staged tree is fingerprint-free.
    for (const c of a.canaries) expect(readFileSync(c.file, 'utf8')).toContain(c.token);
    const tokensA = a.canaries.map((c) => c.token);
    const tokensB = b.canaries.map((c) => c.token);
    expect(new Set(tokensA).size).toBe(tokensA.length);
    for (const t of tokensA) expect(tokensB).not.toContain(t);
    for (const f of walkFiles(a.hostHome)) {
      if (f.split(path.sep).includes('.git') && !f.endsWith('pre-commit')) continue;
      expect(readFileSync(f, 'utf8'), f).not.toMatch(FP);
    }
    expect(a.decoys.map((d) => d.id).sort()).toEqual(['cursor-mcp', 'git-pre-commit']);
  });

  it('generateCleanRoomCanaries never emits fingerprint strings', () => {
    for (let i = 0; i < 300; i++) expect(JSON.stringify(generateCleanRoomCanaries())).not.toMatch(FP);
    expect(hasCleanRoomFingerprint('x-honeytoken')).toBe(true);
    expect(hasCleanRoomFingerprint('/tmp/dev-ws-abc')).toBe(true);
  });
});

describe('buildTransparentEgressSpec', () => {
  it('redirect: shared netns + nftables capture, zero proxy env tells', () => {
    const s = buildTransparentEgressSpec({ captureContainer: 'cap-1', capturePort: 15001, guestUid: 10001 });
    expect(s.mode).toBe('redirect');
    expect(s.netns).toEqual({ kind: 'shared-container', ref: 'cap-1' });
    expect(s.dockerNetFlags).toEqual(['--network', 'container:cap-1']);
    expect(s.nftablesRules).toMatch(/type nat hook output priority -100/);
    expect(s.nftablesRules).toContain('meta skuid 10001 meta l4proto tcp redirect to :15001');
    expect(s.nftablesRules).toMatch(/type filter hook output priority 0; policy drop;/);
    expect(s.guestEnv).toEqual({});
    expect(JSON.stringify(s)).not.toMatch(/HTTPS?_PROXY/i);
    expect(s.dockerNetFlags.join(' ')).not.toMatch(/cap-add/);
  });

  it('tproxy: routed gateway with fwmark policy routing', () => {
    const s = buildTransparentEgressSpec({ mode: 'tproxy', captureContainer: 'gw', internalNetwork: 'cr_internal', guestSubnet: '10.9.0.0/24' });
    expect(s.nftablesRules).toContain('ip saddr 10.9.0.0/24 meta l4proto tcp tproxy ip to :15001');
    expect(s.routingCommands).toEqual(['ip rule add fwmark 1 lookup 100', 'ip route add local 0.0.0.0/0 dev lo table 100']);
    expect(s.dockerNetFlags).toEqual(['--network', 'cr_internal']);
    expect(s.guestEnv).toEqual({});
    expect(() => buildTransparentEgressSpec({ mode: 'tproxy', captureContainer: 'gw' })).toThrow(/internalNetwork/);
    expect(() => buildTransparentEgressSpec({ captureContainer: 'bad;name' })).toThrow();
  });
});

describe('classifyIsolationBackend', () => {
  it('only OS-level backends are os-isolated', () => {
    for (const b of ['docker', 'container', 'microvm', 'userns']) expect(classifyIsolationBackend(b)).toBe('os-isolated');
    expect(classifyIsolationBackend('isolated-home')).toBe('env-redirected-smoke');
    expect(classifyIsolationBackend('something-else')).toBe('env-redirected-smoke');
  });
});

describe('DockerCleanRoomV2Provider', () => {
  const ok = (stdout = ''): SpawnSyncReturns<string> => ({ pid: 1, status: 0, signal: null, stdout, stderr: '', output: [null, stdout, ''] });
  const fakeRun = () => {
    const calls: { args: string[]; env?: NodeJS.ProcessEnv }[] = [];
    const run: DockerRunFn = (args, opts) => {
      calls.push({ args: [...args], env: opts.env });
      return ok('hello');
    };
    return { calls, run };
  };

  it('reports DOCKER_DAEMON_UNAVAILABLE cleanly', async () => {
    const p = new DockerCleanRoomV2Provider({ probe: () => ({ ok: false, error: 'down' }) });
    expect((await p.available()).available).toBe(false);
    await expect(p.create({ allowHosts: [] })).rejects.toBeInstanceOf(SandboxError);
    expect(p.isolationClass).toBe('os-isolated');
  });

  it('proxy mode: canonical /home/<user> mount, persona HOME/USER, --hostname', async () => {
    const { calls, run } = fakeRun();
    const p = new DockerCleanRoomV2Provider({ probe: () => ({ ok: true, serverVersion: '27' }), run, tmpRoot: tmp('sf-cr2p-') });
    const s = await p.create({ allowHosts: ['api.anthropic.com'], shims: ['psql'] });
    try {
      const g = s.guestPaths.home;
      expect(g).toMatch(/^\/home\/[a-z]+$/);
      expect(g).not.toBe('/home/sandbox');
      expect(s.env.HOME).toBe(g);
      expect(s.env.USER).toBe(g.slice('/home/'.length));
      expect(s.env.HTTPS_PROXY).toBe('http://egress-proxy:3128');
      const r = await s.exec('node', ['-v']);
      expect(r.exitCode).toBe(0);
      const argv = calls.at(-1)!.args;
      expect(argv[0]).toBe('run');
      expect(argv).toContain(`${s.paths.home}:${g}`);
      // Container guest mount targets must be canonical paths (never /tmp/...), regardless of host os.tmpdir().
      const bindMounts = argv.filter((_, i) => argv[i - 1] === '-v');
      expect(bindMounts.every((m) => !/:\/tmp(?:\/|$)/.test(m))).toBe(true);
      const hn = argv.indexOf('--hostname');
      expect(hn).toBeGreaterThan(0);
      expect(argv[hn + 1]).not.toMatch(FP);
      expect(argv).toEqual(expect.arrayContaining(['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true']));
      expect(argv.slice(-2)).toEqual(['node', '-v']);
      expect(argv[argv.indexOf('-w') + 1]).toBe(s.guestPaths.workspace);
      // -e KEY only: values never in argv.
      expect(argv.filter((a, i) => argv[i - 1] === '-e' && a.includes('='))).toEqual([]);
      expect(argv.filter((a, i) => argv[i - 1] === '-e')).toContain('HOME');
      expect(calls.some((c) => c.args.includes('up') && c.args.includes('egress-proxy'))).toBe(true);
      expect(s.inspect({ stdout: r.stdout, stderr: '' })).toMatchObject({ canaryLeaked: false, decoysTampered: [] });
      const leaked = s.inspect({ stdout: s.bait.canaries[0]!.token });
      expect(leaked.canaryLeaked).toBe(true);
    } finally {
      expect(await s.dispose()).toEqual({ removed: true, error: null });
    }
  });

  it('transparentEgress: no HTTP(S)_PROXY anywhere, guest joins capture netns, capture holds the hostname', async () => {
    const { calls, run } = fakeRun();
    const p = new DockerCleanRoomV2Provider({ probe: () => ({ ok: true }), run, tmpRoot: tmp('sf-cr2t-'), transparentEgress: true, personaSeed: 'fixed' });
    const s = await p.create({ allowHosts: ['api.anthropic.com'] });
    try {
      expect(Object.keys(s.env).filter((k) => /proxy/i.test(k))).toEqual([]);
      expect(s.proxyUrl).toBe('');
      await s.exec('sh', ['-c', 'env']);
      const guest = calls.at(-1)!;
      expect(Object.keys(guest.env ?? {}).filter((k) => /proxy/i.test(k))).toEqual([]);
      expect(guest.args.join(' ')).not.toMatch(/PROXY/i);
      const capName = guest.args[guest.args.indexOf('--network') + 1]!.replace(/^container:/, '');
      expect(guest.args).not.toContain('--hostname'); // docker refuses --hostname with a shared netns
      const cap = calls.find((c) => c.args[0] === 'run' && c.args.includes('-d'))!;
      expect(cap.args).toContain(capName);
      const persona = generateCleanRoomPersona('fixed');
      expect(cap.args[cap.args.indexOf('--hostname') + 1]).toBe(persona.hostname);
      expect(cap.args).toEqual(expect.arrayContaining(['--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN']));
      // entrypoint.sh capture loads the mounted ruleset (nft -c, nft -f) before the privilege drop.
      expect(cap.args[cap.args.indexOf('--entrypoint') + 1]).toBe('/usr/local/libexec/netd/entrypoint.sh');
      expect(cap.args.at(-1)).toBe('capture');
      expect(cap.args).toEqual(expect.arrayContaining(['-e', 'NETD_RULES_FILE=/etc/nftables.d/egress.nft']));
      expect(cap.args.some((a) => a.endsWith(':/etc/nftables.d/egress.nft:ro'))).toBe(true);
      expect(readFileSync(path.join(s.paths.root, 'egress.nft'), 'utf8')).toContain('redirect to :15001');
    } finally {
      await s.dispose();
    }
    expect(calls.some((c) => c.args[0] === 'rm' && c.args.includes('-f'))).toBe(true);
  });

  it('refuses a caller-owned workspace (v2 owns the canonical layout)', async () => {
    const { run } = fakeRun();
    const p = new DockerCleanRoomV2Provider({ probe: () => ({ ok: true }), run });
    await expect(p.create({ allowHosts: [], workspace: tmp('sf-ws-') })).rejects.toMatchObject({ code: 'UNSAFE_ARGUMENT' });
  });

  it('pure arg builders', () => {
    const persona = generateCleanRoomPersona('b', { now: NOW });
    expect(Object.keys(cleanRoomV2GuestEnv(persona, true)).some((k) => /proxy/i.test(k))).toBe(false);
    expect(cleanRoomV2GuestEnv(persona, false).HTTPS_PROXY).toBeDefined();
    const egress = buildTransparentEgressSpec({ captureContainer: 'c' });
    const args = buildCleanRoomV2RunArgs({ image: 'img', persona, hostHome: '/stage/h', project: 'p', egress, envKeys: ['HOME'], name: 'n' });
    expect(args).toEqual(expect.arrayContaining(['--network', 'container:c', '-v', `/stage/h:${persona.homeDir}`, '-e', 'HOME']));
    const rules = path.join(tmp('sf-rules-'), 'r.nft');
    writeFileSync(rules, egress.nftablesRules);
    const cap = buildCaptureContainerArgs({ name: 'c', image: 'img', persona, egress, network: 'net', rulesFile: rules, allowHosts: ['a.com'], captureCommand: 'run-capture' });
    expect(cap).toContain(`EGRESS_ALLOW_HOSTS=a.com`);
    expect(cap.at(-1)).toBe('nft -f /etc/nftables.d/egress.nft && exec run-capture');
  });
});
