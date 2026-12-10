import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateCatalogKeyPair, loadDraftReferenceCatalog, promoteAndSignCatalog } from '@arx-sec/control-registry';
import type { FetchLike, FetchLikeResponse } from '@arx-sec/remediation-harness';
import { runCli } from '../src/index.js';
import { HELP_TEXT } from '../src/usage.js';
import { cleanupTempDirs, makeIo, tmpDir } from './helpers.js';

afterEach(cleanupTempDirs);

interface Check {
  id: string;
  status: 'ok' | 'warn' | 'fail' | 'skip';
  summary: string;
  detail?: string;
}

const SECRET_ENV = {
  ARX_LLM_BASE_URL: 'https://llm.example/v1',
  ARX_LLM_MODEL: 'test-model',
  ARX_LLM_API_KEY: 'sk-do-not-print-123',
  OPENAI_API_KEY: 'sk-openai-do-not-print',
  ANTHROPIC_API_KEY: 'sk-ant-do-not-print',
  GITHUB_TOKEN: 'ghp_do_not_print',
};

function checksOf(out: string): Check[] {
  return (JSON.parse(out) as { ok: boolean; checks: Check[] }).checks;
}

const byId = (checks: Check[], id: string): Check => checks.find((c) => c.id === id)!;

const response = (status: number): FetchLikeResponse => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: () => null },
  json: async () => ({}),
  text: async () => '',
});

describe('arx doctor (offline by default)', () => {
  it('--json in an empty dir: node ok, catalog ok, 0 stderr bytes, exit 0', async () => {
    const cwd = tmpDir('sf-doctor-');
    const { io, out, err } = makeIo({ cwd, env: {} });
    expect(await runCli(['doctor', '--json'], io)).toBe(0);
    expect(err()).toBe('');
    const checks = checksOf(out());
    expect(checks.map((c) => c.id)).toEqual([
      'node-runtime',
      'arx-config',
      'arxignore',
      'control-catalog',
      'llm-config',
      'github-pr-readiness',
      'docker-clean-room',
    ]);
    expect(byId(checks, 'node-runtime').status).toBe('ok');
    expect(byId(checks, 'control-catalog').status).toBe('ok');
    expect(byId(checks, 'control-catalog').summary).toMatch(/\d+ control\(s\) across \d+ framework\(s\)/);
    expect(byId(checks, 'docker-clean-room').status).toBe('skip');
    expect(byId(checks, 'docker-clean-room').detail).toContain('pass --check-docker to probe Docker daemon');
  });

  it('never prints secret env values, only the variable names that are set; no fetch without --check-llm', async () => {
    const cwd = tmpDir('sf-doctor-secret-');
    let calls = 0;
    const llmFetch: FetchLike = async () => {
      calls++;
      throw new Error('doctor must stay offline without --check-llm');
    };
    const { io, out, err } = makeIo({ cwd, env: SECRET_ENV, llmFetch });
    expect(await runCli(['doctor', '--json'], io)).toBe(0);
    expect(err()).toBe('');
    expect(calls).toBe(0);
    for (const secret of Object.values(SECRET_ENV)) {
      if (secret.startsWith('sk-') || secret.startsWith('ghp_')) expect(out()).not.toContain(secret);
    }
    const llm = byId(checksOf(out()), 'llm-config');
    expect(llm.status).toBe('ok');
    for (const name of ['ARX_LLM_BASE_URL', 'ARX_LLM_MODEL', 'ARX_LLM_API_KEY', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY']) {
      expect(llm.summary).toContain(name);
    }
  });

  it('human-readable output stays on stdout and is listed in help', async () => {
    const { io, out, err } = makeIo({ cwd: tmpDir('sf-doctor-text-'), env: {} });
    expect(await runCli(['doctor'], io)).toBe(0);
    expect(err()).toBe('');
    expect(out()).toContain('node-runtime');
    expect(out()).toContain('READY');
    expect(HELP_TEXT).toContain('doctor');
  });
});

describe('arx doctor config + repo checks', () => {
  it('valid arx.yaml + .arxignore -> ok with pattern count; missing config -> warn with arx init hint', async () => {
    const cwd = tmpDir('sf-doctor-cfg-');
    writeFileSync(path.join(cwd, 'arx.yaml'), 'policyPack: owasp-agentic-soc2\n');
    writeFileSync(path.join(cwd, '.arxignore'), '# comment\nnode_modules\ndist\n\n');
    const good = makeIo({ cwd, env: {} });
    expect(await runCli(['doctor', '--json'], good.io)).toBe(0);
    const checks = checksOf(good.out());
    expect(byId(checks, 'arx-config').status).toBe('ok');
    expect(byId(checks, 'arxignore').status).toBe('ok');
    expect(byId(checks, 'arxignore').summary).toContain('2 pattern(s)');

    const empty = makeIo({ cwd: tmpDir('sf-doctor-nocfg-'), env: {} });
    expect(await runCli(['doctor', '--json'], empty.io)).toBe(0);
    const cfg = byId(checksOf(empty.out()), 'arx-config');
    expect(cfg.status).toBe('warn');
    expect(cfg.detail).toContain('arx init');
  });

  it('malformed arx.yaml -> fail check, exit 1, still 0 stderr bytes', async () => {
    const cwd = tmpDir('sf-doctor-badcfg-');
    writeFileSync(path.join(cwd, 'arx.yaml'), 'harnes: claude\n');
    const { io, out, err } = makeIo({ cwd, env: {} });
    expect(await runCli(['doctor', '--json'], io)).toBe(1);
    expect(err()).toBe('');
    const cfg = byId(checksOf(out()), 'arx-config');
    expect(cfg.status).toBe('fail');
    expect(cfg.detail).toContain('unknown key "harnes"');
  });

  it('github-pr-readiness: .git + token ok, .git without token warn, no .git skip', async () => {
    const cwd = tmpDir('sf-doctor-git-');
    mkdirSync(path.join(cwd, '.git'));
    const withToken = makeIo({ cwd, env: { GITHUB_TOKEN: 'ghp_do_not_print' } });
    expect(await runCli(['doctor', '--json'], withToken.io)).toBe(0);
    expect(withToken.out()).not.toContain('ghp_do_not_print');
    expect(byId(checksOf(withToken.out()), 'github-pr-readiness').status).toBe('ok');

    const noToken = makeIo({ cwd, env: {} });
    expect(await runCli(['doctor', '--json'], noToken.io)).toBe(0);
    expect(byId(checksOf(noToken.out()), 'github-pr-readiness').status).toBe('warn');

    const noGit = makeIo({ cwd: tmpDir('sf-doctor-nogit-'), env: {} });
    expect(await runCli(['doctor', '--json'], noGit.io)).toBe(0);
    expect(byId(checksOf(noGit.out()), 'github-pr-readiness').status).toBe('skip');
  });
});

describe('arx doctor --check-llm (injectable io.llmFetch)', () => {
  it('reachable endpoint (200) -> ok; GET ${baseUrl}/models with an abort signal', async () => {
    let seenUrl = '';
    let seenSignal: AbortSignal | undefined;
    const llmFetch: FetchLike = async (url, init) => {
      seenUrl = url;
      seenSignal = init?.signal;
      return response(200);
    };
    const { io, out, err } = makeIo({ cwd: tmpDir('sf-doctor-llm-'), env: SECRET_ENV, llmFetch });
    expect(await runCli(['doctor', '--json', '--check-llm'], io)).toBe(0);
    expect(err()).toBe('');
    expect(seenUrl).toBe('https://llm.example/v1/models');
    expect(seenSignal).toBeInstanceOf(AbortSignal);
    const llm = byId(checksOf(out()), 'llm-config');
    expect(llm.status).toBe('ok');
    expect(llm.summary).toContain('HTTP 200');
    expect(out()).not.toContain('sk-do-not-print-123');
  });

  it('unreachable endpoint (503) -> warn; network error -> warn; both exit 0', async () => {
    const down = makeIo({ cwd: tmpDir('sf-doctor-llm503-'), env: SECRET_ENV, llmFetch: async () => response(503) });
    expect(await runCli(['doctor', '--json', '--check-llm'], down.io)).toBe(0);
    expect(down.err()).toBe('');
    const warn = byId(checksOf(down.out()), 'llm-config');
    expect(warn.status).toBe('warn');
    expect(warn.summary).toContain('HTTP 503');

    const broken = makeIo({
      cwd: tmpDir('sf-doctor-llmerr-'),
      env: SECRET_ENV,
      llmFetch: async () => {
        throw new Error('connection refused');
      },
    });
    expect(await runCli(['doctor', '--json', '--check-llm'], broken.io)).toBe(0);
    const unreachable = byId(checksOf(broken.out()), 'llm-config');
    expect(unreachable.status).toBe('warn');
    expect(unreachable.detail).toContain('connection refused');
  });

  it('--check-llm without ARX_LLM_BASE_URL skips the probe (no fetch)', async () => {
    let calls = 0;
    const { io, out } = makeIo({
      cwd: tmpDir('sf-doctor-llmnone-'),
      env: {},
      llmFetch: async () => {
        calls++;
        return response(200);
      },
    });
    expect(await runCli(['doctor', '--json', '--check-llm'], io)).toBe(0);
    expect(calls).toBe(0);
    expect(byId(checksOf(out()), 'llm-config').detail).toContain('endpoint probe skipped');
  });
});

describe('arx doctor --catalog + --pubkey (signed catalog verification)', () => {
  function signedFixture() {
    const dir = tmpDir('sf-doctor-cat-');
    const kp = generateCatalogKeyPair();
    const signed = promoteAndSignCatalog(loadDraftReferenceCatalog(), {
      reviewer: { id: 'grc-lead', role: 'compliance' },
      privateKey: kp.privateKey,
      keyId: 'test-key',
    });
    writeFileSync(path.join(dir, 'catalog.json'), JSON.stringify(signed));
    writeFileSync(path.join(dir, 'pub.pem'), kp.publicKey);
    return { dir, signed };
  }

  it('promoted signed catalog -> control-catalog ok, exit 0', async () => {
    const { dir } = signedFixture();
    const { io, out, err } = makeIo({ cwd: dir, env: {} });
    expect(await runCli(['doctor', '--json', '--catalog', 'catalog.json', '--pubkey', 'pub.pem'], io)).toBe(0);
    expect(err()).toBe('');
    const cat = byId(checksOf(out()), 'control-catalog');
    expect(cat.status).toBe('ok');
    expect(cat.summary).toContain('signed catalog verified');
  });

  it('tampered catalog -> control-catalog fail, exit 1, 0 stderr bytes', async () => {
    const { dir, signed } = signedFixture();
    const tampered = JSON.parse(JSON.stringify(signed)) as typeof signed;
    tampered.catalog.controls[0]!.agency = 'tampered-agency';
    writeFileSync(path.join(dir, 'catalog.json'), JSON.stringify(tampered));
    const { io, out, err } = makeIo({ cwd: dir, env: {} });
    expect(await runCli(['doctor', '--json', '--catalog', 'catalog.json', '--pubkey', 'pub.pem'], io)).toBe(1);
    expect(err()).toBe('');
    const cat = byId(checksOf(out()), 'control-catalog');
    expect(cat.status).toBe('fail');
    expect(cat.detail).toContain('signature');
  });

  it('--catalog without --pubkey is a usage error (exit 1)', async () => {
    const { dir } = signedFixture();
    const { io, err } = makeIo({ cwd: dir, env: {} });
    expect(await runCli(['doctor', '--catalog', 'catalog.json'], io)).toBe(1);
    expect(err()).toContain('--pubkey');
  });
});
