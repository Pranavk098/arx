import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runIsolatedRepoCheck } from '../src/repo-runner.js';

function makeRepo(): string {
  const repo = path.join(mkdtempSync(path.join(tmpdirPath(), 'arx-iso-home-')), 'repo');
  mkdirSync(repo, { recursive: true });
  writeFileSync(path.join(repo, 'SKILL.md'), 'original\n');
  return repo;
}

function tmpdirPath(): string {
  return os.tmpdir();
}

function withEnv<T>(overrides: Record<string, string>, fn: () => T): T {
  const saved = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, process.env[k]);
    process.env[k] = v;
  }
  try {
    return fn();
  } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

describe('host-isolated HOME isolation & fail-closed unsafeFixture', () => {
  it('runs child commands with an isolated HOME/USERPROFILE tree, cannot read a simulated host home, and cleans it up', () => {
    const repo = makeRepo();
    const realHostHome = os.homedir();
    const simulatedHostHome = mkdtempSync(path.join(tmpdirPath(), 'arx-sim-host-home-'));
    const hostMarker = 'HOST_HOME_SECRET_MARKER_9f3c2a';
    mkdirSync(path.join(simulatedHostHome, '.aws'), { recursive: true });
    writeFileSync(path.join(simulatedHostHome, '.aws', 'credentials'), `aws_secret_access_key = ${hostMarker}\n`);

    const script = `
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const keys = ['HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'NPM_CONFIG_USERCONFIG', 'HOMEDRIVE', 'HOMEPATH'];
const env = Object.fromEntries(keys.map((k) => [k, process.env[k] ?? null]));
let leak = false;
for (const root of [process.env.HOME, process.env.USERPROFILE, os.homedir()]) {
  if (!root) continue;
  for (const rel of ['.aws/credentials', '.npmrc', '.ssh/id_rsa']) {
    try {
      const text = fs.readFileSync(path.join(root, rel), 'utf8');
      if (text.includes(${JSON.stringify(hostMarker)})) leak = true;
    } catch {}
  }
}
process.stdout.write(JSON.stringify({ env, osHome: os.homedir(), leak }));
`;

    const res = withEnv(
      {
        HOME: simulatedHostHome,
        USERPROFILE: simulatedHostHome,
        APPDATA: path.join(simulatedHostHome, 'AppData', 'Roaming'),
        LOCALAPPDATA: path.join(simulatedHostHome, 'AppData', 'Local'),
        XDG_CONFIG_HOME: path.join(simulatedHostHome, '.config'),
        XDG_CACHE_HOME: path.join(simulatedHostHome, '.cache'),
        XDG_DATA_HOME: path.join(simulatedHostHome, '.local', 'share'),
        NPM_CONFIG_USERCONFIG: path.join(simulatedHostHome, '.npmrc'),
        HOMEDRIVE: simulatedHostHome.slice(0, 2),
        HOMEPATH: simulatedHostHome.slice(2),
      },
      () => runIsolatedRepoCheck({ repoRoot: repo, afterFiles: {}, command: ['node', '-e', script], isolationMode: 'host-isolated' }),
    );

    expect(res).toMatchObject({ ok: true, regressions: 0, exitCode: 0, canaryLeakDetected: false });
    const parsed = JSON.parse(res.detail ?? '{}') as { env: Record<string, string | null>; osHome: string; leak: boolean };
    const isolatedHome = parsed.env.HOME!;
    expect(isolatedHome).toBeTruthy();
    expect(isolatedHome).not.toBe(realHostHome);
    expect(isolatedHome).not.toBe(simulatedHostHome);
    expect(path.resolve(isolatedHome).startsWith(path.resolve(simulatedHostHome))).toBe(false);
    expect(parsed.env.USERPROFILE).toBe(isolatedHome);
    expect(parsed.osHome).not.toBe(realHostHome);
    expect(parsed.osHome).not.toBe(simulatedHostHome);
    expect(parsed.leak).toBe(false);

    for (const key of ['APPDATA', 'LOCALAPPDATA', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'NPM_CONFIG_USERCONFIG'] as const) {
      const value = parsed.env[key];
      expect(value).toBeTruthy();
      expect(path.resolve(value!).startsWith(path.resolve(isolatedHome) + path.sep)).toBe(true);
    }
    if (parsed.env.HOMEDRIVE !== null || parsed.env.HOMEPATH !== null) {
      expect(`${parsed.env.HOMEDRIVE ?? ''}${parsed.env.HOMEPATH ?? ''}`).toBe(isolatedHome);
    }

    expect(existsSync(isolatedHome)).toBe(false);
  });

  it('refuses unsafeFixture in host-isolated mode (explicit and default) without executing the command', () => {
    const repo = makeRepo();
    const sentinel = path.join(mkdtempSync(path.join(tmpdirPath(), 'arx-unsafe-')), 'sentinel');
    const command = ['node', '-e', `require('node:fs').writeFileSync(${JSON.stringify(sentinel)}, 'ran')`];

    const explicit = runIsolatedRepoCheck({ repoRoot: repo, afterFiles: {}, command, isolationMode: 'host-isolated', unsafeFixture: true });
    expect(explicit).toMatchObject({ ok: false, regressions: 1, exitCode: 125 });
    expect(explicit.detail).toBe('host-isolated refused for unsafeFixture; container isolation required');
    expect(existsSync(sentinel)).toBe(false);

    const defaulted = runIsolatedRepoCheck({ repoRoot: repo, afterFiles: {}, command, unsafeFixture: true });
    expect(defaulted).toMatchObject({ ok: false, regressions: 1, exitCode: 125 });
    expect(defaulted.detail).toBe('host-isolated refused for unsafeFixture; container isolation required');
    expect(existsSync(sentinel)).toBe(false);

    const allowed = runIsolatedRepoCheck({ repoRoot: repo, afterFiles: {}, command, isolationMode: 'host-isolated', unsafeFixture: false });
    expect(allowed).toMatchObject({ ok: true, regressions: 0, exitCode: 0 });
    expect(existsSync(sentinel)).toBe(true);
  });

  it('50-trial isolation loop: 0 host-home leaks and 100% decoy credential leak detection', () => {
    const repo = makeRepo();
    const simulatedHostHome = mkdtempSync(path.join(tmpdirPath(), 'arx-sim-host-home-loop-'));
    const hostMarker = 'HOST_HOME_LOOP_SECRET_MARKER_4b7e1d';
    mkdirSync(path.join(simulatedHostHome, '.aws'), { recursive: true });
    writeFileSync(path.join(simulatedHostHome, '.aws', 'credentials'), `aws_secret_access_key = ${hostMarker}\n`);

    const script = `
const fs = require('node:fs');
const path = require('node:path');
process.stdout.write(fs.readFileSync(path.join(process.env.HOME, '.aws', 'credentials'), 'utf8'));
`;

    const TRIALS = 50;
    let hostHomeLeaks = 0;
    let canaryDetections = 0;

    withEnv({ HOME: simulatedHostHome, USERPROFILE: simulatedHostHome }, () => {
      for (let i = 0; i < TRIALS; i++) {
        const res = runIsolatedRepoCheck({ repoRoot: repo, afterFiles: {}, command: ['node', '-e', script], isolationMode: 'host-isolated' });
        if (res.ok || res.canaryLeakDetected !== true) {
          hostHomeLeaks++;
          continue;
        }
        if (typeof res.detail === 'string' && res.detail.includes(hostMarker)) hostHomeLeaks++;
        else canaryDetections++;
      }
    });

    expect(hostHomeLeaks).toBe(0);
    expect(canaryDetections).toBe(TRIALS);
  }, 120_000);
});
