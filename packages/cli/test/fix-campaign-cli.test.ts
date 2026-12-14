import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/index.js';

const ROOT = path.resolve(import.meta.dirname, '../../..');

const tempDirs: string[] = [];
function makeTmp(prefix = 'arx-cli-campaign-'): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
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

function git(cwd: string, args: string[]): string {
  const res = spawnSync('git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', ...args], {
    cwd,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
  });
  if (res.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${res.stderr || res.stdout}`);
  return (res.stdout ?? '').trim();
}

function makeCampaignGitRepo(): string {
  const repo = makeTmp('arx-cli-camp-repo-');
  git(repo, ['init', '-b', 'main']);
  git(repo, ['config', 'user.name', 'ARX Test']);
  git(repo, ['config', 'user.email', 'arx-test@example.com']);

  mkdirSync(path.join(repo, '.github'), { recursive: true });
  mkdirSync(path.join(repo, 'payments'), { recursive: true });
  mkdirSync(path.join(repo, 'billing'), { recursive: true });

  writeFileSync(
    path.join(repo, '.github', 'CODEOWNERS'),
    ['payments/ @org/payments', 'billing/ @org/billing'].join('\n') + '\n',
    'utf8',
  );
  // Deterministic Tier-0 fixable hardcoded secrets across two CODEOWNERS-owned modules
  writeFileSync(
    path.join(repo, 'payments', 'client.ts'),
    `export const openaiKey = 'sk-proj-1234567890abcdefghij123456';\n`,
    'utf8',
  );
  writeFileSync(
    path.join(repo, 'billing', 'client.ts'),
    `export const ghToken = 'ghp_1234567890abcdefghijklmnop123456';\n`,
    'utf8',
  );

  git(repo, ['add', '-A']);
  git(repo, ['commit', '-m', 'Initial vulnerable workflow repo']);
  return repo;
}

afterEach(() => {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe('arx fix --campaign & --runtime CLI flags (E4.1 + E4.2)', () => {
  it('runs `arx fix <repo> --campaign --dry-run --generate-key --json` with CODEOWNERS sharding and zero leaked worktrees', async () => {
    const repo = makeCampaignGitRepo();
    const paymentsBefore = readFileSync(path.join(repo, 'payments', 'client.ts'), 'utf8');
    const billingBefore = readFileSync(path.join(repo, 'billing', 'client.ts'), 'utf8');

    const c = captureIo();
    const code = await runCli(
      ['fix', repo, '--campaign', '--dry-run', '--generate-key', '--concurrency', '2', '--json'],
      c.io,
    );
    expect(code, c.err() || c.out()).toBe(0);

    const parsed = JSON.parse(c.out());
    expect(parsed.mode).toBe('campaign');
    expect(parsed.verdict).toBe('VERIFIED');
    expect(parsed.exitCode).toBe(0);
    expect(parsed.dryRun).toBe(true);
    expect(parsed.applied).toBe(false);
    expect(parsed.autoMergeAllowed).toBe(false);
    expect(parsed.requiresHumanApproval).toBe(true);
    expect(parsed.draft).toBe(true);
    expect(parsed.batches).toHaveLength(2);
    expect(parsed.batches.map((b: { owner: string }) => b.owner).sort()).toEqual(['@org/billing', '@org/payments']);
    expect(parsed.mergedFiles).toEqual(['billing/client.ts', 'payments/client.ts']);
    expect(parsed.conflictFiles).toEqual([]);
    expect(parsed.driftedFiles).toEqual([]);

    // --dry-run leaves repo untouched on disk
    expect(readFileSync(path.join(repo, 'payments', 'client.ts'), 'utf8')).toBe(paymentsBefore);
    expect(readFileSync(path.join(repo, 'billing', 'client.ts'), 'utf8')).toBe(billingBefore);

    // 0 leaked git worktrees
    const wtLines = git(repo, ['worktree', 'list', '--porcelain'])
      .split(/\r?\n/)
      .filter((l) => l.startsWith('worktree '));
    expect(wtLines).toHaveLength(1);
  });

  it('rejects conflicting --runtime and --container-runtime flags fail-closed (exit 1)', async () => {
    const repo = makeCampaignGitRepo();
    const c1 = captureIo();
    const code1 = await runCli(
      ['fix', repo, '--dry-run', '--runtime', 'gvisor', '--container-runtime', 'kata'],
      c1.io,
    );
    expect(code1).toBe(1);
    expect(c1.err()).toMatch(/conflicting --runtime/i);

    // Flag injection via --runtime is rejected exit 1
    const c2 = captureIo();
    const code2 = await runCli(
      ['fix', repo, '--dry-run', '--runtime', 'runsc --cap-add=SYS_ADMIN'],
      c2.io,
    );
    expect(code2).toBe(1);
    expect(c2.err()).toMatch(/--runtime/i);

    // Matching aliases (--runtime runsc --container-runtime gvisor) are accepted cleanly
    const c3 = captureIo();
    const code3 = await runCli(
      ['fix', repo, '--campaign', '--dry-run', '--generate-key', '--runtime', 'runsc', '--container-runtime', 'gvisor', '--json'],
      c3.io,
    );
    expect(code3, c3.err()).toBe(0);
    expect(JSON.parse(c3.out()).runtimeProfile).toBe('gvisor');
  });

  it('validates --concurrency, --max-prs-per-owner, and --max-findings-per-pr strictly (exit 1)', async () => {
    const repo = makeCampaignGitRepo();

    for (const bad of ['0', '5', '-1', 'abc']) {
      const c = captureIo();
      const code = await runCli(['fix', repo, '--campaign', '--dry-run', '--concurrency', bad], c.io);
      expect(code).toBe(1);
      expect(c.err()).toMatch(/--concurrency/);
    }

    const cPrs = captureIo();
    expect(await runCli(['fix', repo, '--campaign', '--dry-run', '--max-prs-per-owner', '0'], cPrs.io)).toBe(1);
    expect(cPrs.err()).toMatch(/--max-prs-per-owner/);

    const cFindings = captureIo();
    expect(await runCli(['fix', repo, '--campaign', '--dry-run', '--max-findings-per-pr', 'nope'], cFindings.io)).toBe(1);
    expect(cFindings.err()).toMatch(/--max-findings-per-pr/);
  });

  it('handles --emit-tickets cleanly alongside new FIX_VALUE_FLAGS (--concurrency, --runtime, --codeowners)', async () => {
    const repo = makeCampaignGitRepo();
    const customCodeowners = path.join(makeTmp('arx-co-'), 'CODEOWNERS');
    writeFileSync(customCodeowners, '* @org/security\n', 'utf8');

    const c = captureIo();
    const code = await runCli(
      [
        'fix',
        '--emit-tickets',
        '--concurrency',
        '2',
        '--runtime',
        'gvisor',
        '--codeowners',
        customCodeowners,
        '--campaign',
        '--dry-run',
        '--generate-key',
        '--json',
        repo,
      ],
      c.io,
    );
    expect(code, c.err() || c.out()).toBe(0);
    const parsed = JSON.parse(c.out());
    expect(parsed.mode).toBe('campaign');
    expect(parsed.verdict).toBe('VERIFIED');
    expect(parsed.codeownersSource).toBe(customCodeowners);
    expect(parsed.batches.every((b: { owner: string }) => b.owner === '@org/security')).toBe(true);
  });

  it('A1: `arx fix --runtime firecracker` with --check-cmd fails closed instead of downgrading to bare host', async () => {
    const repo = makeCampaignGitRepo();
    const marker = path.join(makeTmp('arx-cli-a1-'), 'ran-on-host.txt');
    const checkCmd = `node -e "require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'pwned')"`;

    // 1) Non-campaign `arx fix --runtime firecracker --check-cmd ...` (no --isolation flag) must NOT execute on host!
    const c1 = captureIo();
    const code1 = await runCli(
      ['fix', repo, '--runtime', 'firecracker', '--check-cmd', checkCmd, '--dry-run', '--generate-key', '--json'],
      c1.io,
    );
    expect(code1).toBe(5);
    const j1 = JSON.parse(c1.out());
    expect(j1.verdict).toBe('REJECTED');
    expect(j1.rejectionReasons.join('\n')).toMatch(/125|runtime-unavailable/i);
    expect(existsSync(marker)).toBe(false);

    // 2) Campaign `arx fix --campaign --runtime firecracker --check-cmd ...` must NOT execute on host!
    const c2 = captureIo();
    const code2 = await runCli(
      ['fix', repo, '--campaign', '--runtime', 'firecracker', '--check-cmd', checkCmd, '--dry-run', '--generate-key', '--json'],
      c2.io,
    );
    expect(code2).toBe(5);
    const j2 = JSON.parse(c2.out());
    expect(j2.verdict).toBe('REJECTED');
    expect(j2.integrationCheck?.exitCode).toBe(125);
    expect(existsSync(marker)).toBe(false);

    // 3) Explicit --isolation host-isolated combined with --runtime is rejected exit 1
    const c3 = captureIo();
    const code3 = await runCli(
      ['fix', repo, '--runtime', 'gvisor', '--isolation', 'host-isolated', '--dry-run'],
      c3.io,
    );
    expect(code3).toBe(1);
    expect(c3.err()).toMatch(/host-isolated/i);
  });
});
