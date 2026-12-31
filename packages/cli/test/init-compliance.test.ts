/** W3-CLI-GATE — `arx init --compliance`: CI-first scaffolding, interactive prompts, overwrite + key guards. */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { RuleTableSchema, generateScopeKeyPair, parseComplianceProfile } from '@arx-sec/control-registry';
import { sha256Hex } from '@arx-sec/ir';
import { runCli } from '../src/index.js';
import { slugify } from '../src/commands/init.js';
import { cleanupTempDirs, makeIo, tmpDir } from './helpers.js';

afterEach(cleanupTempDirs);

const key = generateScopeKeyPair();

function complianceArgs(extra: string[] = []): string[] {
  return [
    'init',
    '--compliance',
    '--reviewer-key',
    'keys/reviewer.pub.pem',
    '--profile-id',
    'acme-prod',
    '--tenant',
    'acme',
    '--framework',
    'SOC2',
    '--environment',
    'production',
    '--jurisdiction',
    'us',
    '--data-class',
    'confidential',
    ...extra,
  ];
}

function pemFixture(): string {
  return key.publicKeyPem;
}

describe('arx init --compliance (CI-first)', () => {
  it('writes a valid profile + starter rule table that round-trips parseComplianceProfile', async () => {
    const dir = tmpDir('w3-init-');
    const { mkdirSync } = await import('node:fs');
    mkdirSync(path.join(dir, 'keys'), { recursive: true });
    writeFileSync(path.join(dir, 'keys', 'reviewer.pub.pem'), pemFixture());
    const io = makeIo({ cwd: dir });
    const code = await runCli(complianceArgs(), io.io);
    expect(code).toBe(0);
    expect(io.out()).toContain('wrote arx.compliance.yaml');
    expect(io.out()).toContain('wrote policies/scope-rules.json');

    const profile = parseComplianceProfile(readFileSync(path.join(dir, 'arx.compliance.yaml'), 'utf8'), { repoRoot: dir });
    expect(profile.profileId).toBe('acme-prod');
    expect(profile.tenant).toBe('acme');
    expect(profile.ruleTables).toHaveLength(1);

    const tableText = readFileSync(path.join(dir, 'policies', 'scope-rules.json'), 'utf8');
    const table = RuleTableSchema.parse(JSON.parse(tableText));
    expect(table.defaultOutcome).toBe('IN_SCOPE');
    const pinned = profile.ruleTables[0]!;
    expect(pinned.sha256).toBe(sha256Hex(tableText.replace(/\r\n/g, '\n')));
  });

  it('applies non-interactive defaults when no flags and no TTY are given', async () => {
    const dir = tmpDir('w3-init-def-');
    writeFileSync(path.join(dir, 'reviewer.pub.pem'), pemFixture());
    const { io, err } = makeIo({ cwd: dir });
    const code = await runCli(['init', '--compliance', '--reviewer-key', 'reviewer.pub.pem'], io);
    expect(code).toBe(0);
    const profile = parseComplianceProfile(readFileSync(path.join(dir, 'arx.compliance.yaml'), 'utf8'));
    expect(profile.tenant).toBe('default-tenant');
    expect(profile.frameworks).toEqual(['SOC2']);
    expect(profile.declarations.environments).toEqual(['production']);
  });

  it('prompts only in interactive mode and writes a valid profile', async () => {
    const dir = tmpDir('w3-init-int-');
    writeFileSync(path.join(dir, 'reviewer.pub.pem'), pemFixture());
    const asked: string[] = [];
    const answers = ['acme-prod', 'acme', 'SOC2', 'production', 'us', 'confidential'];
    const { io, out, err } = makeIo({
      cwd: dir,
      interactive: true,
      prompt: async (q) => {
        asked.push(q);
        return answers.shift() ?? null;
      },
    });
    const code = await runCli(['init', '--compliance', '--reviewer-key', 'reviewer.pub.pem'], io);
    expect(code).toBe(0);
    expect(asked.length).toBe(6);
    expect(parseComplianceProfile(readFileSync(path.join(dir, 'arx.compliance.yaml'), 'utf8')).profileId).toBe('acme-prod');
    expect(out()).toContain('wrote arx.compliance.yaml');
  });

  it('a prompt abort (null) exits 1 without writing any file', async () => {
    const dir = tmpDir('w3-init-abort-');
    writeFileSync(path.join(dir, 'reviewer.pub.pem'), pemFixture());
    const { io, err } = makeIo({ cwd: dir, interactive: true, prompt: async () => null });
    const code = await runCli(['init', '--compliance', '--reviewer-key', 'reviewer.pub.pem'], io);
    expect(code).toBe(1);
    expect(err()).toContain('aborted');
    expect(existsSync(path.join(dir, 'arx.compliance.yaml'))).toBe(false);
    expect(existsSync(path.join(dir, 'policies'))).toBe(false);
  });

  it('refuses overwrite without --force and overwrites with --force', async () => {
    const dir = tmpDir('w3-init-fresh-');
    writeFileSync(path.join(dir, 'reviewer.pub.pem'), pemFixture());
    const args = ['init', '--compliance', '--reviewer-key', 'reviewer.pub.pem', '--profile-id', 'acme-prod'];
    expect(await runCli(args, makeIo({ cwd: dir }).io)).toBe(0);
    const first = readFileSync(path.join(dir, 'arx.compliance.yaml'), 'utf8');
    const refuse = makeIo({ cwd: dir });
    expect(await runCli(args, refuse.io)).toBe(1);
    expect(refuse.err()).toContain('refusing to overwrite');
    const force = makeIo({ cwd: dir });
    expect(await runCli([...args, '--force'], force.io)).toBe(0);
    expect(readFileSync(path.join(dir, 'arx.compliance.yaml'), 'utf8')).toBe(first);
  });

  it('missing --reviewer-key exits 1 (never generates private keys)', async () => {
    const dir = tmpDir('w3-init-nokey-');
    const { io, err } = makeIo({ cwd: dir });
    expect(await runCli(['init', '--compliance'], io)).toBe(1);
    expect(err()).toMatch(/--reviewer-key/);
    expect(existsSync(path.join(dir, 'arx.compliance.yaml'))).toBe(false);
  });

  it('passing a private key PEM instead of a public key exits 1', async () => {
    const dir = tmpDir('w3-init-priv-');
    writeFileSync(path.join(dir, 'key.pem'), key.privateKeyPem);
    const { io, err } = makeIo({ cwd: dir });
    expect(await runCli(['init', '--compliance', '--reviewer-key', 'key.pem'], io)).toBe(1);
    expect(err()).toMatch(/private key/);
    expect(existsSync(path.join(dir, 'arx.compliance.yaml'))).toBe(false);
  });

  it('unreadable --reviewer-key exits 1', async () => {
    const dir = tmpDir('w3-init-missing-');
    const { io, err } = makeIo({ cwd: dir });
    expect(await runCli(['init', '--compliance', '--reviewer-key', 'nope.pem'], io)).toBe(1);
  });

  it('forbidden wording in a user flag exits 2 without writing', async () => {
    const dir = tmpDir('w3-init-wording-');
    writeFileSync(path.join(dir, 'reviewer.pub.pem'), pemFixture());
    const { io, err } = makeIo({ cwd: dir });
    const code = await runCli(
      ['init', '--compliance', '--reviewer-key', 'reviewer.pub.pem', '--framework', 'SOC 2 certified scope'],
      io,
    );
    expect(code).toBe(2);
    expect(err()).toContain('FORBIDDEN_WORDING');
    expect(existsSync(path.join(dir, 'arx.compliance.yaml'))).toBe(false);
    expect(existsSync(path.join(dir, 'policies'))).toBe(false);
  });

  it('emits a machine-readable summary with --json', async () => {
    const dir = tmpDir('w3-init-json-');
    writeFileSync(path.join(dir, 'reviewer.pub.pem'), pemFixture());
    const { io, out, err } = makeIo({ cwd: dir });
    const code = await runCli(['init', '--compliance', '--reviewer-key', 'reviewer.pub.pem', '--json'], io);
    expect(code).toBe(0);
    const summary = JSON.parse(out().split('\n').find((l) => l.startsWith('{'))!);
    expect(summary).toMatchObject({ ok: true, profileId: expect.any(String), tenant: 'default-tenant', ruleTable: 'policies/scope-rules.json' });
  });
});

// slugify equivalence: the linear two-pointer dash trim must behave exactly like the
// previous regex trim on normal inputs AND on adversarial dash-heavy inputs. Results-only
// assertions (no wall-clock timing, L-012).
describe('slugify dash trimming equivalence', () => {
  it('trims leading/trailing dashes on multi-thousand-dash inputs', () => {
    expect(slugify('-'.repeat(5000) + 'acme' + '-'.repeat(5000))).toBe('acme');
    expect(slugify('-'.repeat(5000))).toBe('');
    expect(slugify('-'.repeat(5000) + 'acme')).toBe('acme');
    expect(slugify('acme' + '-'.repeat(5000))).toBe('acme');
  });

  it('matches the previous regex semantics on normal and mixed inputs', () => {
    expect(slugify('ACME Space!!')).toBe('acme-space');
    expect(slugify('acme.prod')).toBe('acme.prod');
    expect(slugify('acme')).toBe('acme');
    expect(slugify('--acme--prod--')).toBe('acme--prod');
    expect(slugify('.acme')).toBe('');
    expect(slugify('acme---')).toBe('acme');
  });
});
