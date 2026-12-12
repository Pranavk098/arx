import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { DEFAULT_HOOK_CEDAR_POLICY, generateManagedHookSettings, policySha256 } from '@arx-sec/cedar-proxy';
import { runCli, type CliIo } from '../src/index.js';

const temps: string[] = [];
afterEach(() => {
  while (temps.length > 0) rmSync(temps.pop()!, { recursive: true, force: true });
});

function makeIo(cwd: string): { io: CliIo; out: () => string; err: () => string } {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      cwd,
      env: {},
      stdout: { write: (s) => { stdout += s; } },
      stderr: { write: (s) => { stderr += s; } },
    },
    out: () => stdout,
    err: () => stderr,
  };
}

async function run(dir: string, args: string[]): Promise<{ code: number; out: string; err: string }> {
  const h = makeIo(dir);
  const code = await runCli(args, h.io);
  return { code, out: h.out(), err: h.err() };
}

function workspace(): { dir: string; policy: string; event: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'arx-hook-int-cli-'));
  temps.push(dir);
  const policy = path.join(dir, 'hook.cedar');
  writeFileSync(policy, DEFAULT_HOOK_CEDAR_POLICY, 'utf8');
  const event = path.join(dir, 'event.json');
  writeFileSync(event, JSON.stringify({ tool_name: 'Read', tool_input: { file_path: 'src/index.ts' } }), 'utf8');
  return { dir, policy, event };
}

describe('arx hook sign / eval --policy-sig / --policy-sha256', () => {
  it('signs with a generated key and evaluates normally when the signature verifies', async () => {
    const { dir, event } = workspace();
    const sign = await run(dir, ['hook', 'sign', '--policy', 'hook.cedar', '--generate-key', '--issuer', 'secops', '--json']);
    expect(sign.code).toBe(0);
    expect(sign.err).toBe('');
    const signed = JSON.parse(sign.out);
    expect(signed.signature.schema).toBe('arx-cedar-policy-sig/v1');
    expect(signed.signature.issuer).toBe('secops');
    expect(signed.out).toBe(path.join(dir, 'hook.cedar.sig.json'));
    expect(readFileSync(signed.keyOut, 'utf8')).toContain('BEGIN PRIVATE KEY');

    const ok = await run(dir, [
      'hook', 'eval', '--input', event, '--policy', 'hook.cedar',
      '--policy-sig', 'hook.cedar.sig.json', '--policy-pubkey', '.arx/policy-signing.pub.pem',
    ]);
    expect(ok.code).toBe(0);
    expect(ok.err).toBe('');
    expect(JSON.parse(ok.out).hookSpecificOutput.permissionDecision).toBe('allow');

    // signing again with the existing private key works too
    const again = await run(dir, ['hook', 'sign', '--policy', 'hook.cedar', '--key', '.arx/policy-signing.key.pem', '--out', 'again.sig.json']);
    expect(again.code).toBe(0);
    expect(again.out).toContain('signed');
  });

  it('fails closed with a hook deny when the policy was tampered after signing', async () => {
    const { dir, policy, event } = workspace();
    expect((await run(dir, ['hook', 'sign', '--policy', 'hook.cedar', '--generate-key'])).code).toBe(0);
    writeFileSync(policy, '@id("allow-everything") permit(principal, action, resource);', 'utf8');
    const res = await run(dir, [
      'hook', 'eval', '--input', event, '--policy', 'hook.cedar',
      '--policy-sig', 'hook.cedar.sig.json', '--policy-pubkey', '.arx/policy-signing.pub.pem',
    ]);
    expect(res.code).toBe(0); // exit 0 so the harness honors the deny JSON
    const out = JSON.parse(res.out);
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(out.matchedRule).toBe('arx-policy-integrity');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('tampered');
    expect(res.err).toContain('policy integrity check failed');
  });

  it('fails closed on a missing public key, unreadable signature or half-given flags', async () => {
    const { dir, event } = workspace();
    expect((await run(dir, ['hook', 'sign', '--policy', 'hook.cedar', '--generate-key'])).code).toBe(0);
    for (const extra of [
      ['--policy-sig', 'hook.cedar.sig.json'],
      ['--policy-pubkey', '.arx/policy-signing.pub.pem'],
      ['--policy-sig', 'nope.json', '--policy-pubkey', '.arx/policy-signing.pub.pem'],
      ['--policy-sig', 'hook.cedar.sig.json', '--policy-pubkey', 'missing.pem'],
    ]) {
      const res = await run(dir, ['hook', 'eval', '--input', event, '--policy', 'hook.cedar', ...extra]);
      expect(res.code, extra.join(' ')).toBe(0);
      expect(JSON.parse(res.out).hookSpecificOutput.permissionDecision, extra.join(' ')).toBe('deny');
    }
  });

  it('pins the policy digest with --policy-sha256 (including the built-in default policy)', async () => {
    const { dir, event } = workspace();
    const digest = policySha256(DEFAULT_HOOK_CEDAR_POLICY);
    const ok = await run(dir, ['hook', 'eval', '--input', event, '--policy', 'hook.cedar', '--policy-sha256', digest]);
    expect(JSON.parse(ok.out).hookSpecificOutput.permissionDecision).toBe('allow');
    const def = await run(dir, ['hook', 'eval', '--input', event, '--policy-sha256', digest]);
    expect(JSON.parse(def.out).hookSpecificOutput.permissionDecision).toBe('allow');
    const bad = await run(dir, ['hook', 'eval', '--input', event, '--policy', 'hook.cedar', '--policy-sha256', 'a'.repeat(64)]);
    expect(bad.code).toBe(0);
    expect(JSON.parse(bad.out).matchedRule).toBe('arx-policy-integrity');
  });

  it('sign rejects missing arguments', async () => {
    const { dir } = workspace();
    expect((await run(dir, ['hook', 'sign', '--generate-key'])).code).toBe(1);
    expect((await run(dir, ['hook', 'sign', '--policy', 'hook.cedar'])).code).toBe(1);
  });
});

describe('arx hook verify', () => {
  it('exits 0 for intact settings and 5 once the hook is removed', async () => {
    const { dir } = workspace();
    expect((await run(dir, ['hook', 'init', '--out', '.claude/settings.json'])).code).toBe(0);
    const ok = await run(dir, ['hook', 'verify', '--json']);
    expect(ok.code).toBe(0);
    expect(JSON.parse(ok.out).ok).toBe(true);

    writeFileSync(path.join(dir, '.claude', 'settings.json'), '{}', 'utf8');
    const tampered = await run(dir, ['hook', 'verify', '--settings', '.claude/settings.json']);
    expect(tampered.code).toBe(5);
    expect(tampered.out).toContain('hook-missing');

    rmSync(path.join(dir, '.claude', 'settings.json'));
    expect((await run(dir, ['hook', 'verify'])).code).toBe(5);
  });

  it('verifies managed settings, pinned digest and policy signature together', async () => {
    const { dir, policy } = workspace();
    expect((await run(dir, ['hook', 'sign', '--policy', 'hook.cedar', '--generate-key'])).code).toBe(0);
    const managed = generateManagedHookSettings({
      policyPath: policy,
      policyText: DEFAULT_HOOK_CEDAR_POLICY,
      policySigPath: 'hook.cedar.sig.json',
      policyPubkeyPath: '.arx/policy-signing.pub.pem',
    });
    writeFileSync(path.join(dir, 'managed-settings.json'), JSON.stringify(managed), 'utf8');
    const args = [
      'hook', 'verify', '--settings', 'managed-settings.json', '--policy', 'hook.cedar',
      '--policy-sig', 'hook.cedar.sig.json', '--policy-pubkey', '.arx/policy-signing.pub.pem',
      '--policy-sha256', policySha256(DEFAULT_HOOK_CEDAR_POLICY), '--json',
    ];
    const ok = await run(dir, args);
    expect(ok.code).toBe(0);
    const report = JSON.parse(ok.out);
    expect(report.ok).toBe(true);
    expect(report.signature.ok).toBe(true);

    writeFileSync(policy, `${DEFAULT_HOOK_CEDAR_POLICY}\n// edited`, 'utf8');
    const bad = await run(dir, args);
    expect(bad.code).toBe(5);
    const codes = JSON.parse(bad.out).issues.map((i: { code: string }) => i.code);
    expect(codes).toEqual(expect.arrayContaining(['policy-digest-mismatch', 'policy-signature-invalid']));
  });

  it('rejects a signature without a public key as a usage error', async () => {
    const { dir } = workspace();
    expect((await run(dir, ['hook', 'verify', '--policy', 'hook.cedar', '--policy-sig', 'x.json'])).code).toBe(1);
  });
});
