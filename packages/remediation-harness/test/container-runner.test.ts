import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildHardenedDockerArgs,
  isDockerAvailable,
  runContainerizedRepoCheck,
  selectDefaultCheckImage,
  type ContainerSpawnFn,
  type ContainerSpawnResult,
} from '../src/container-runner.js';
import { runIsolatedRepoCheck } from '../src/repo-runner.js';
import { snapshotTree } from './helpers.js';

const WORK_DIR = path.resolve('throwaway-copy');
const ok: ContainerSpawnResult = { status: 0, stdout: '', stderr: '' };
const dockerDown: ContainerSpawnFn = () => ({ status: 1, stdout: '', stderr: 'cannot connect to the Docker daemon', error: new Error('cannot connect to the Docker daemon') });

describe('selectDefaultCheckImage', () => {
  it.each(['python', 'python3', 'pytest', 'uv', 'PYTHON', 'Pytest'])('picks python:3.12-slim for "%s"', (cmd) => {
    expect(selectDefaultCheckImage([cmd])).toBe('python:3.12-slim');
  });
  it.each(['node', 'npm', 'npx', 'tsc', 'make', ''])('picks node:24-alpine for "%s"', (cmd) => {
    expect(selectDefaultCheckImage([cmd])).toBe('node:24-alpine');
  });
});

describe('buildHardenedDockerArgs', () => {
  it('emits strictly hardened docker run argv', () => {
    const args = buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'] });
    expect(args).toEqual([
      'run', '--rm', '--init',
      '--network=none',
      '--read-only',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges:true',
      '--user=10001:10001',
      '--pids-limit=64',
      '--memory=1g',
      '--cpus=1',
      '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m',
      '-v', `${path.resolve(WORK_DIR)}:/workspace:rw`,
      '-w', '/workspace',
      'node:24-alpine', 'npm', 'test',
    ]);
  });

  it('mounts ONLY the throwaway copy at /workspace, never the host repoRoot', () => {
    const repoRoot = path.resolve('real-repo-root');
    const args = buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'] });
    const mount = args[args.indexOf('-v') + 1];
    expect(mount).toBe(`${path.resolve(WORK_DIR)}:/workspace:rw`);
    expect(mount).not.toContain(repoRoot);
    expect(args).not.toContain('--privileged');
    expect(args.filter((a) => a.includes('docker.sock'))).toEqual([]);
    expect(args).toContain('--network=none');
    expect(args).not.toContain('--network=host');
  });

  it('passes --runtime=runsc (gVisor) when runtime is set', () => {
    const args = buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['pytest'], runtime: 'runsc' });
    expect(args).toContain('--runtime=runsc');
    expect(args).toContain('python:3.12-slim');
  });

  it.each(['--privileged alpine', 'alpine; rm -rf /', 'alpine$(whoami)', ' alpine', '--cap-add=SYS_ADMIN'])(
    'rejects image injection "%s"',
    (image) => {
      expect(() => buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'], image })).toThrow();
    },
  );

  it.each(['runsc; rm -rf /', 'runsc --privileged', '$(cmd)', ''])('rejects runtime injection "%s"', (runtime) => {
    expect(() => buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'], runtime })).toThrow();
  });

  it.each(['AWS_SECRET_ACCESS_KEY', 'OPENAI_API_KEY', 'GITHUB_TOKEN', 'NPM_TOKEN', 'SESSION_COOKIE'])(
    'rejects secret env key "%s" even when passed in env',
    (key) => {
      expect(() => buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'], env: { [key]: 'v' } })).toThrow();
    },
  );

  it('forwards explicit non-secret env vars as -e KEY=VALUE', () => {
    const args = buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'], env: { CI: 'true', NODE_ENV: 'test' } });
    expect(args).toContain('CI=true');
    expect(args).toContain('NODE_ENV=test');
    expect(args.filter((a) => a.includes('TOKEN') || a.includes('SECRET'))).toEqual([]);
  });

  it.each(['1tb', '1', 'g', '1G '])('rejects invalid memoryLimit "%s"', (memoryLimit) => {
    expect(() => buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'], memoryLimit })).toThrow();
  });

  it.each(['abc', '1.2.3', '-1'])('rejects invalid cpuLimit "%s"', (cpuLimit) => {
    expect(() => buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'], cpuLimit })).toThrow();
  });

  it.each([0, 7, 1025, 1.5])('rejects invalid pidsLimit %s', (pidsLimit) => {
    expect(() => buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'test'], pidsLimit })).toThrow();
  });

  it('rejects an empty command', () => {
    expect(() => buildHardenedDockerArgs({ workDir: WORK_DIR, command: [] })).toThrow();
  });

  it('reflects memory/cpu/pids/tmpfs overrides', () => {
    const args = buildHardenedDockerArgs({
      workDir: WORK_DIR,
      command: ['npm', 'test'],
      memoryLimit: '512m',
      cpuLimit: '0.5',
      pidsLimit: 128,
      tmpfsSizeMb: 32,
    });
    expect(args).toContain('--memory=512m');
    expect(args).toContain('--cpus=0.5');
    expect(args).toContain('--pids-limit=128');
    expect(args).toContain('/tmp:rw,noexec,nosuid,size=32m');
  });

  it('places image then command without a "--" separator', () => {
    const args = buildHardenedDockerArgs({ workDir: WORK_DIR, command: ['npm', 'run', 'check'], image: 'node:24-alpine' });
    const i = args.indexOf('node:24-alpine');
    expect(i).toBeGreaterThan(-1);
    expect(args.slice(i + 1)).toEqual(['npm', 'run', 'check']);
    expect(args).not.toContain('--');
  });
});

describe('isDockerAvailable', () => {
  it('returns true when docker info exits 0 without error', () => {
    expect(isDockerAvailable('docker', () => ({ status: 0, stdout: '24.0.7\n', stderr: '' }))).toBe(true);
  });
  it('returns false on non-zero exit', () => {
    expect(isDockerAvailable('docker', () => ({ status: 1, stdout: '', stderr: 'nope' }))).toBe(false);
  });
  it('returns false when spawn errored (e.g. docker not installed)', () => {
    expect(isDockerAvailable('docker', () => ({ status: null, stdout: '', stderr: '', error: new Error('ENOENT') }))).toBe(false);
  });
  it('runs a read-only docker info argv with shell:false', () => {
    let seen: string[] = [];
    isDockerAvailable('podman', (_bin, args) => {
      seen = [...args];
      return { status: 0, stdout: '', stderr: '' };
    });
    expect(seen).toEqual(['info', '--format', '{{.ServerVersion}}']);
  });
});

describe('runContainerizedRepoCheck', () => {
  it('returns ok with isolationBackend container on exit 0', () => {
    const res = runContainerizedRepoCheck({ workDir: WORK_DIR, command: ['npm', 'test'], spawnImpl: () => ok });
    expect(res).toMatchObject({ ok: true, regressions: 0, exitCode: 0, isolationBackend: 'container' });
  });
  it('fails on non-zero exit and truncates detail to <=400 chars', () => {
    const res = runContainerizedRepoCheck({
      workDir: WORK_DIR,
      command: ['npm', 'test'],
      spawnImpl: () => ({ status: 2, stdout: 'x'.repeat(5000), stderr: 'y'.repeat(5000) }),
    });
    expect(res).toMatchObject({ ok: false, regressions: 1, exitCode: 2, isolationBackend: 'container' });
    expect(res.detail!.length).toBeLessThanOrEqual(400);
  });
});

describe('runIsolatedRepoCheck container/auto modes', () => {
  const makeRepo = () => {
    const repo = path.join(mkdtempSync(path.join(tmpdir(), 'arx-cr-repo-')), 'repo');
    mkdirSync(repo, { recursive: true });
    writeFileSync(path.join(repo, 'SKILL.md'), 'original\n');
    return repo;
  };

  it('fails closed (ok:false, exitCode:125) when Docker is unavailable in container mode', () => {
    const repo = makeRepo();
    const res = runIsolatedRepoCheck({
      repoRoot: repo,
      afterFiles: {},
      command: ['node', '-e', 'process.exit(0)'],
      isolationMode: 'container',
      spawnImpl: dockerDown,
    });
    expect(res).toMatchObject({ ok: false, regressions: 1, exitCode: 125, isolationBackend: 'container' });
    expect(res.detail).toContain('fail-closed');
  });

  it('runs the container when Docker reports available in auto mode', () => {
    const repo = makeRepo();
    let ran = false;
    const spawn: ContainerSpawnFn = (_bin, args) => {
      if (args[0] === 'info') return { status: 0, stdout: '24.0.7', stderr: '' };
      if (args[0] === 'run') {
        ran = true;
        return ok;
      }
      return ok;
    };
    const res = runIsolatedRepoCheck({
      repoRoot: repo,
      afterFiles: {},
      command: ['node', '-e', 'process.exit(0)'],
      isolationMode: 'auto',
      spawnImpl: spawn,
    });
    expect(res).toMatchObject({ ok: true, isolationBackend: 'container' });
    expect(ran).toBe(true);
  });

  it('falls back to host-isolated when Docker is unavailable in auto mode', () => {
    const repo = makeRepo();
    const res = runIsolatedRepoCheck({
      repoRoot: repo,
      afterFiles: {},
      command: ['node', '-e', 'process.exit(0)'],
      isolationMode: 'auto',
      spawnImpl: dockerDown,
    });
    expect(res).toMatchObject({ ok: true, isolationBackend: 'host-isolated' });
  });

  it('defaults to host-isolated with no isolationMode (backwards compat)', () => {
    const repo = makeRepo();
    const res = runIsolatedRepoCheck({ repoRoot: repo, afterFiles: {}, command: ['node', '-e', 'process.exit(0)'] });
    expect(res).toMatchObject({ ok: true, isolationBackend: 'host-isolated' });
  });

  it('never modifies repoRoot and always cleans up the throwaway copy (container mode)', () => {
    const repo = makeRepo();
    const before = snapshotTree(repo);
    let mountedDir: string | undefined;
    const spawn: ContainerSpawnFn = (_bin, args) => {
      if (args[0] === 'info') return { status: 0, stdout: '24.0.7', stderr: '' };
      const mount = args[args.indexOf('-v') + 1]!;
      mountedDir = mount.slice(0, mount.indexOf(':/workspace:rw'));
      writeFileSync(path.join(mountedDir, 'container-wrote.txt'), 'hi'); // writes the copy, not the repo
      return ok;
    };
    const res = runIsolatedRepoCheck({
      repoRoot: repo,
      afterFiles: { 'SKILL.md': 'patched\n' },
      command: ['npm', 'test'],
      isolationMode: 'container',
      spawnImpl: spawn,
    });
    expect(res).toMatchObject({ ok: true, isolationBackend: 'container' });
    expect(snapshotTree(repo)).toEqual(before); // repoRoot untouched
    expect(mountedDir).toBeTruthy();
    expect(existsSync(mountedDir!)).toBe(false); // temp copy cleaned up
  });

  it('does not symlink host node_modules into the container mount', () => {
    const repo = makeRepo();
    mkdirSync(path.join(repo, 'node_modules'), { recursive: true });
    writeFileSync(path.join(repo, 'node_modules', 'pkg.txt'), 'host');
    let copyHadNodeModules = false;
    const spawn: ContainerSpawnFn = (_bin, args) => {
      if (args[0] === 'info') return { status: 0, stdout: '24.0.7', stderr: '' };
      const mount = args[args.indexOf('-v') + 1]!;
      const copyDir = mount.slice(0, mount.indexOf(':/workspace:rw'));
      copyHadNodeModules = existsSync(path.join(copyDir, 'node_modules')); // checked before cleanup
      return ok;
    };
    const res = runIsolatedRepoCheck({ repoRoot: repo, afterFiles: {}, command: ['npm', 'test'], isolationMode: 'container', spawnImpl: spawn });
    expect(res).toMatchObject({ ok: true, isolationBackend: 'container' });
    expect(copyHadNodeModules).toBe(false);
  });
});
