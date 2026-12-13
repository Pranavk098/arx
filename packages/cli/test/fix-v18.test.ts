import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateSigningKeyPair } from '@arx-sec/attest';
import { BUILTIN_PLAYBOOK_BUNDLE, signPlaybookBundle } from '@arx-sec/remediation-harness';
import { runCli, type CliIo } from '../src/index.js';

const ROOT = path.resolve(import.meta.dirname, '../../..');
const FIXTURE_DEPLOY = path.join(ROOT, 'spike/gate3/fixtures/deploy-to-vercel');

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'arx-cli-fix-v18-'));
  tempDirs.push(dir);
  return dir;
}

function captureIo(cwd = ROOT): { io: CliIo; out: () => string; err: () => string } {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      cwd,
      env: process.env,
      stdout: { write: (s: string) => { stdout += s; } },
      stderr: { write: (s: string) => { stderr += s; } },
    },
    out: () => stdout,
    err: () => stderr,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe('arx fix v1.8.0 CLI flags (--playbooks, --emit-tickets, --structured-output, --no-prompt-cache)', () => {
  it('fails closed when --playbooks is passed without --playbooks-pubkey or with a tampered bundle', async () => {
    const tmp = makeTmp();
    const kp = generateSigningKeyPair('ed25519');
    const signed = signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, kp.privateKeyPem, { keyId: 'k1', issuer: 'test' });
    const bundlePath = path.join(tmp, 'playbooks.json');
    const pubPath = path.join(tmp, 'playbooks.pub.pem');
    writeFileSync(bundlePath, JSON.stringify(signed, null, 2));
    writeFileSync(pubPath, kp.publicKeyPem);

    // 1) Missing --playbooks-pubkey -> exit 1 (usage error)
    const c1 = captureIo();
    const code1 = await runCli(['fix', FIXTURE_DEPLOY, '--dry-run', '--playbooks', bundlePath], c1.io);
    expect(code1).toBe(1);
    expect(c1.err()).toMatch(/--playbooks-pubkey/);

    // 2) Tampered bundle -> exit 5 (FAIL_HARDENING / cryptographic verification failure)
    const tampered = { ...signed, payload: { ...signed.payload, bundleVersion: '9.9.9-tampered' } };
    const tamperedPath = path.join(tmp, 'tampered.json');
    writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2));
    const c2 = captureIo();
    const code2 = await runCli(['fix', FIXTURE_DEPLOY, '--dry-run', '--playbooks', tamperedPath, '--playbooks-pubkey', pubPath], c2.io);
    expect(code2).toBe(5);
    expect(c2.err()).toMatch(/verification failed/i);

    // 3) Valid signed bundle -> succeeds (exit 0 with --generate-key on deploy-to-vercel)
    const outDir = path.join(tmp, 'out-ok');
    const c3 = captureIo();
    const code3 = await runCli(
      ['fix', FIXTURE_DEPLOY, '--generate-key', '--out', outDir, '--playbooks', bundlePath, '--playbooks-pubkey', pubPath, '--json'],
      c3.io,
    );
    expect(code3).toBe(0);
    const json = JSON.parse(c3.out());
    expect(json.verdict).toBe('VERIFIED');
  });

  it('validates --structured-output and accepts --no-prompt-cache', async () => {
    const tmp = makeTmp();
    const bad = captureIo();
    expect(await runCli(['fix', FIXTURE_DEPLOY, '--dry-run', '--structured-output', 'bogus'], bad.io)).toBe(1);
    expect(bad.err()).toMatch(/--structured-output/);

    const ok = captureIo();
    const outDir = path.join(tmp, 'out-flags');
    const code = await runCli(
      ['fix', FIXTURE_DEPLOY, '--generate-key', '--out', outDir, '--structured-output', 'off', '--no-prompt-cache', '--json'],
      ok.io,
    );
    expect(code).toBe(0);
    const parsed = JSON.parse(ok.out());
    expect(parsed.structuredOutput).toBe('off');
    expect(parsed.promptCaching).toBe(false);
  });

  it('emits grounded tickets.json and tickets.md via --emit-tickets [dir] for A4-protected CI workflow findings', async () => {
    const tmp = makeTmp();
    const repo = path.join(tmp, 'wf-repo');
    mkdirSync(path.join(repo, '.github', 'workflows'), { recursive: true });
    mkdirSync(path.join(repo, 'src'), { recursive: true });
    writeFileSync(
      path.join(repo, '.github', 'workflows', 'ci.yml'),
      [
        'name: ci',
        'on: [push]',
        'permissions: write-all',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@main',
      ].join('\n') + '\n',
    );
    writeFileSync(path.join(repo, 'src', 'ok.ts'), 'export const safe = 1;\n');

    const outDir = path.join(tmp, 'fix-out');
    const ticketsDir = path.join(tmp, 'custom-tickets');
    const c = captureIo();
    const code = await runCli(['fix', repo, '--generate-key', '--out', outDir, '--emit-tickets', ticketsDir, '--json'], c.io);
    // No remediable findings (only A4-protected CI workflow), so verdict is REJECTED (exit 5), but tickets MUST be emitted!
    expect(code).toBe(5);
    const json = JSON.parse(c.out());
    expect(json.tickets).toBeDefined();
    expect(json.tickets.totalTickets).toBeGreaterThan(0);
    expect(json.tickets.outputDir).toBe(ticketsDir);

    const ticketsJsonPath = path.join(ticketsDir, 'tickets.json');
    const ticketsMdPath = path.join(ticketsDir, 'tickets.md');
    expect(existsSync(ticketsJsonPath)).toBe(true);
    expect(existsSync(ticketsMdPath)).toBe(true);

    const bundle = JSON.parse(readFileSync(ticketsJsonPath, 'utf8'));
    expect(bundle.schema).toBe('arx-grounded-ticket-bundle/v1');
    expect(bundle.tickets.length).toBeGreaterThan(0);
    expect(bundle.tickets[0].surfaceCategory).toBe('a4-ci-workflow');

    const md = readFileSync(ticketsMdPath, 'utf8');
    expect(md).toContain('.github/workflows/ci.yml');
  });
});
