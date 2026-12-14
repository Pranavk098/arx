import { describe, expect, it } from 'vitest';
import {
  buildFirecrackerConfig,
  buildFirecrackerJailerArgs,
  buildMicroVmPlan,
  classifyIsolationBackend,
  ISOLATION_RUNTIME_PROFILES,
  MICROVM_UNAVAILABLE_EXIT,
  OS_ISOLATED_BACKENDS,
  probeRuntimeProfile,
  resolveRuntimeProfile,
  runInMicroVm,
  type MicroVmExecFn,
} from '../src/index.js';

describe('OS_ISOLATED_BACKENDS & classifyIsolationBackend (E4.2a)', () => {
  it('classifies gvisor, kata, and firecracker alongside docker/container/microvm/userns as os-isolated', () => {
    for (const backend of ['docker', 'container', 'microvm', 'userns', 'gvisor', 'kata', 'firecracker']) {
      expect(OS_ISOLATED_BACKENDS).toContain(backend);
      expect(classifyIsolationBackend(backend)).toBe('os-isolated');
    }
    expect(classifyIsolationBackend('isolated-home')).toBe('env-redirected-smoke');
    expect(classifyIsolationBackend('runc')).toBe('env-redirected-smoke');
  });
});

describe('resolveRuntimeProfile', () => {
  it('normalizes canonical profiles and supported aliases', () => {
    expect(ISOLATION_RUNTIME_PROFILES).toEqual(['docker', 'gvisor', 'kata', 'firecracker']);
    expect(resolveRuntimeProfile(undefined)).toMatchObject({ profile: 'docker', ociRuntime: null, engine: 'oci' });
    expect(resolveRuntimeProfile('docker')).toMatchObject({ profile: 'docker', ociRuntime: null, dedicatedKernel: false });
    expect(resolveRuntimeProfile('gvisor')).toMatchObject({ profile: 'gvisor', ociRuntime: 'runsc', dedicatedKernel: true });
    expect(resolveRuntimeProfile('runsc')).toMatchObject({ profile: 'gvisor', ociRuntime: 'runsc', dedicatedKernel: true });
    expect(resolveRuntimeProfile('kata')).toMatchObject({ profile: 'kata', ociRuntime: 'kata-runtime', dedicatedKernel: true });
    expect(resolveRuntimeProfile('kata-runtime')).toMatchObject({ profile: 'kata', ociRuntime: 'kata-runtime' });
    expect(resolveRuntimeProfile('kata-qemu')).toMatchObject({ profile: 'kata', ociRuntime: 'kata-runtime' });
    expect(resolveRuntimeProfile('firecracker')).toMatchObject({
      profile: 'firecracker',
      ociRuntime: null,
      engine: 'firecracker',
      dedicatedKernel: true,
    });
    expect(resolveRuntimeProfile('kata-fc')).toMatchObject({ profile: 'firecracker', engine: 'firecracker' });
  });

  it.each([
    '',
    'runc',
    'host',
    '--privileged',
    '-runtime=runsc',
    'runsc --cap-add=SYS_ADMIN',
    'gvisor; rm -rf /',
    'kata|cat /etc/passwd',
    'runsc\0extra',
    'gvisor\n--privileged',
    ' runsc',
    '$(whoami)',
  ])('rejects unknown or flag-injected runtime "%s"', (bad) => {
    expect(() => resolveRuntimeProfile(bad)).toThrow();
  });
});

describe('probeRuntimeProfile (fail-closed exit 125, zero silent downgrade)', () => {
  it('detects available vs unavailable Docker daemon', () => {
    const okExec: MicroVmExecFn = (bin, args, opts) => {
      expect(bin).toBe('docker');
      expect(args).toEqual(['info', '--format', '{{.ServerVersion}}']);
      expect(opts.shell).toBe(false);
      expect(opts.windowsHide).toBe(true);
      return { status: 0, stdout: '27.3.1\n', stderr: '' };
    };
    expect(probeRuntimeProfile('docker', okExec)).toMatchObject({ available: true, profile: 'docker', exitCode: 0 });

    const downExec: MicroVmExecFn = () => ({ status: 1, stdout: '', stderr: 'Cannot connect to Docker daemon' });
    expect(probeRuntimeProfile('docker', downExec)).toMatchObject({
      available: false,
      profile: 'docker',
      exitCode: MICROVM_UNAVAILABLE_EXIT,
      reason: 'runtime-unavailable',
    });
  });

  it('verifies gVisor (runsc) strictly via docker info JSON and fails closed exit 125 when only runc exists', () => {
    const withRunsc: MicroVmExecFn = (_bin, args) => {
      expect(args).toEqual(['info', '--format', '{{json .Runtimes}}']);
      return { status: 0, stdout: JSON.stringify({ runc: { path: 'runc' }, runsc: { path: '/usr/bin/runsc' } }), stderr: '' };
    };
    expect(probeRuntimeProfile('gvisor', withRunsc)).toMatchObject({
      available: true,
      profile: 'gvisor',
      exitCode: 0,
      ociRuntime: 'runsc',
    });

    const onlyRunc: MicroVmExecFn = () => ({
      status: 0,
      stdout: JSON.stringify({ runc: { path: 'runc' } }),
      stderr: '',
    });
    const missing = probeRuntimeProfile('gvisor', onlyRunc);
    expect(missing).toMatchObject({
      available: false,
      profile: 'gvisor',
      exitCode: 125,
      reason: 'runtime-unavailable',
      ociRuntime: null,
    });
    expect(missing.detail).toMatch(/refusing downgrade/i);

    const badJson: MicroVmExecFn = () => ({ status: 0, stdout: 'not-json', stderr: '' });
    expect(probeRuntimeProfile('gvisor', badJson)).toMatchObject({
      available: false,
      exitCode: 125,
      reason: 'runtime-unavailable',
    });
  });

  it('verifies Kata runtime strictly and fails closed exit 125 when absent', () => {
    const withKata: MicroVmExecFn = () => ({
      status: 0,
      stdout: JSON.stringify({ runc: {}, kata: { path: '/usr/bin/kata-runtime' } }),
      stderr: '',
    });
    expect(probeRuntimeProfile('kata', withKata)).toMatchObject({
      available: true,
      profile: 'kata',
      exitCode: 0,
      ociRuntime: 'kata',
    });

    const withoutKata: MicroVmExecFn = () => ({
      status: 0,
      stdout: JSON.stringify({ runc: {}, runsc: {} }),
      stderr: '',
    });
    expect(probeRuntimeProfile('kata', withoutKata)).toMatchObject({
      available: false,
      profile: 'kata',
      exitCode: 125,
      reason: 'runtime-unavailable',
    });
  });

  it('verifies Firecracker requires Linux + /dev/kvm + firecracker + jailer, failing closed exit 125 otherwise', () => {
    const okExec: MicroVmExecFn = () => ({ status: 0, stdout: 'Firecracker v1.9.0\n', stderr: '' });

    // Non-Linux fails closed immediately
    expect(probeRuntimeProfile('firecracker', okExec, { platform: 'win32', existsFn: () => true })).toMatchObject({
      available: false,
      profile: 'firecracker',
      exitCode: 125,
      reason: 'runtime-unavailable',
    });

    // Missing /dev/kvm fails closed
    expect(probeRuntimeProfile('firecracker', okExec, { platform: 'linux', existsFn: () => false })).toMatchObject({
      available: false,
      profile: 'firecracker',
      exitCode: 125,
      reason: 'runtime-unavailable',
    });

    // Missing jailer fails closed
    const noJailer: MicroVmExecFn = (bin) =>
      bin === 'firecracker'
        ? { status: 0, stdout: 'Firecracker v1.9.0', stderr: '' }
        : { status: 127, stdout: '', stderr: 'not found' };
    expect(probeRuntimeProfile('firecracker', noJailer, { platform: 'linux', existsFn: () => true })).toMatchObject({
      available: false,
      profile: 'firecracker',
      exitCode: 125,
      reason: 'runtime-unavailable',
    });

    // All prerequisites satisfied
    expect(probeRuntimeProfile('firecracker', okExec, { platform: 'linux', existsFn: () => true })).toMatchObject({
      available: true,
      profile: 'firecracker',
      exitCode: 0,
    });
  });
});

describe('buildFirecrackerConfig', () => {
  it('enforces tapless zero-network, read-only rootfs, smt=false, vsock, and bounded vCPU/RAM', () => {
    const cfg = buildFirecrackerConfig({
      kernelPath: '/var/lib/arx/vmlinux',
      rootfsPath: '/var/lib/arx/rootfs.ext4',
      workspaceDrivePath: '/tmp/arx-ws.ext4',
      vcpuCount: 4,
      memSizeMib: 1024,
    });
    expect(cfg['network-interfaces']).toEqual([]);
    expect(cfg['machine-config']).toEqual({ vcpu_count: 4, mem_size_mib: 1024, smt: false });
    expect(cfg.drives[0]).toEqual({
      drive_id: 'rootfs',
      path_on_host: '/var/lib/arx/rootfs.ext4',
      is_root_device: true,
      is_read_only: true,
    });
    expect(cfg.drives[1]).toEqual({
      drive_id: 'workspace',
      path_on_host: '/tmp/arx-ws.ext4',
      is_root_device: false,
      is_read_only: false,
    });
    expect(cfg.vsock).toEqual({ guest_cid: 3, uds_path: '/run/arx-firecracker.vsock' });
  });

  it('rejects traversal, leading-dash flags, NUL/metacharacters, and out-of-range vCPU/RAM', () => {
    expect(() => buildFirecrackerConfig({ kernelPath: '../etc/passwd', rootfsPath: '/vm/r.ext4' })).toThrow();
    expect(() => buildFirecrackerConfig({ kernelPath: '--config-file', rootfsPath: '/vm/r.ext4' })).toThrow();
    expect(() => buildFirecrackerConfig({ kernelPath: '/vm/k\0x', rootfsPath: '/vm/r.ext4' })).toThrow();
    expect(() => buildFirecrackerConfig({ kernelPath: '/vm/k;id', rootfsPath: '/vm/r.ext4' })).toThrow();
    expect(() => buildFirecrackerConfig({ kernelPath: '/vm/k', rootfsPath: '/vm/r.ext4', vcpuCount: 0 })).toThrow();
    expect(() => buildFirecrackerConfig({ kernelPath: '/vm/k', rootfsPath: '/vm/r.ext4', vcpuCount: 9 })).toThrow();
    expect(() => buildFirecrackerConfig({ kernelPath: '/vm/k', rootfsPath: '/vm/r.ext4', memSizeMib: 64 })).toThrow();
    expect(() => buildFirecrackerConfig({ kernelPath: '/vm/k', rootfsPath: '/vm/r.ext4', memSizeMib: 8192 })).toThrow();
  });
});

describe('buildFirecrackerJailerArgs', () => {
  it('emits strict non-root seccomp-level-2 jailer argv', () => {
    const args = buildFirecrackerJailerArgs({
      id: 'arx-vm-01',
      execFile: '/usr/bin/firecracker',
      configPath: '/vm/config.json',
      chrootBaseDir: '/srv/jailer',
    });
    expect(args).toEqual([
      '--id', 'arx-vm-01',
      '--exec-file', '/usr/bin/firecracker',
      '--uid', '10001',
      '--gid', '10001',
      '--chroot-base-dir', '/srv/jailer',
      '--seccomp-level', '2',
      '--',
      '--config-file', '/vm/config.json',
    ]);
  });

  it.each(['', '--privileged', '../escape', 'UPPER_CASE', 'bad;id', 'a'.repeat(64), '-leading'])(
    'rejects invalid jail ID "%s"',
    (id) => {
      expect(() =>
        buildFirecrackerJailerArgs({
          id,
          execFile: '/usr/bin/firecracker',
          configPath: '/vm/config.json',
          chrootBaseDir: '/srv/jailer',
        }),
      ).toThrow();
    },
  );

  it('rejects root uid/gid 0', () => {
    expect(() =>
      buildFirecrackerJailerArgs({
        id: 'arx-vm-01',
        execFile: '/usr/bin/firecracker',
        configPath: '/vm/config.json',
        chrootBaseDir: '/srv/jailer',
        uid: 0,
      }),
    ).toThrow();
  });
});

describe('runInMicroVm', () => {
  it('fails closed exit 125 without spawning execution when requested runtime is unavailable', () => {
    const calls: string[][] = [];
    const execFn: MicroVmExecFn = (bin, args) => {
      calls.push([bin, ...args]);
      return { status: 0, stdout: JSON.stringify({ runc: {} }), stderr: '' };
    };
    const res = runInMicroVm({
      profile: 'gvisor',
      image: 'node:24-alpine',
      command: ['npm', 'test'],
      execFn,
    });
    expect(res).toMatchObject({
      ok: false,
      profile: 'gvisor',
      isolationBackend: 'gvisor',
      exitCode: 125,
      reason: 'runtime-unavailable',
    });
    // Only the probe ran — docker run was NEVER called!
    expect(calls).toHaveLength(1);
    expect(calls[0]![1]).toBe('info');
  });

  it('executes hardened gVisor container plan when runsc is available', () => {
    const calls: Array<{ bin: string; args: string[]; shell: boolean; windowsHide: boolean }> = [];
    const execFn: MicroVmExecFn = (bin, args, opts) => {
      calls.push({ bin, args: [...args], shell: opts.shell, windowsHide: opts.windowsHide });
      if (args[0] === 'info') {
        return { status: 0, stdout: JSON.stringify({ runsc: { path: '/usr/bin/runsc' } }), stderr: '' };
      }
      return { status: 0, stdout: 'all tests passed\n', stderr: '' };
    };
    const res = runInMicroVm({
      profile: 'gvisor',
      image: 'node:24-alpine',
      command: ['npm', 'test'],
      execFn,
    });
    expect(res).toMatchObject({ ok: true, profile: 'gvisor', isolationBackend: 'gvisor', exitCode: 0 });
    expect(calls).toHaveLength(2);
    expect(calls[1]!.shell).toBe(false);
    expect(calls[1]!.windowsHide).toBe(true);
    expect(calls[1]!.args).toContain('--runtime=runsc');
    expect(calls[1]!.args).toContain('--network=none');
    expect(calls[1]!.args).toContain('--read-only');
    expect(calls[1]!.args).toContain('--cap-drop=ALL');
  });

  it('executes mocked Firecracker jailer plan on Linux KVM host and builds tapless config', () => {
    const plan = buildMicroVmPlan({
      profile: 'firecracker',
      jailId: 'arx-fc-test',
      kernelPath: '/var/lib/arx/vmlinux',
      rootfsPath: '/var/lib/arx/rootfs.ext4',
    });
    expect(plan.binary).toBe('jailer');
    expect(plan.firecrackerConfig?.['network-interfaces']).toEqual([]);

    const execFn: MicroVmExecFn = (bin, args) => {
      if (args[0] === '--version') return { status: 0, stdout: `${bin} 1.9.0\n`, stderr: '' };
      expect(bin).toBe('jailer');
      expect(args).toContain('--seccomp-level');
      return { status: 0, stdout: 'vm-ok\n', stderr: '' };
    };
    const res = runInMicroVm({
      profile: 'firecracker',
      jailId: 'arx-fc-test',
      kernelPath: '/var/lib/arx/vmlinux',
      rootfsPath: '/var/lib/arx/rootfs.ext4',
      platform: 'linux',
      existsFn: () => true,
      execFn,
    });
    expect(res).toMatchObject({ ok: true, profile: 'firecracker', isolationBackend: 'firecracker', exitCode: 0 });
  });
});
