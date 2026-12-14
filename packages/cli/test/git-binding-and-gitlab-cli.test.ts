import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { EVIDENCE_DISCLAIMER, ingestSkillDir, type DeltaScorecard } from '@arx-sec/ir';
import { runCli, type CliIo } from '../src/index.js';
import { buildGitLabCodeQualityReport, renderGitLabMrMarkdown } from '../src/commands/scan.js';

const ROOT = path.resolve(import.meta.dirname, '../../..');
const FIXTURE_DEPLOY = path.join(ROOT, 'spike/gate3/fixtures/deploy-to-vercel');
const SUMMARIZE_PATH = path.join(ROOT, '.github/actions/verify-action/summarize.mjs');
const ACTION_YML_PATH = path.join(ROOT, '.github/actions/verify-action/action.yml');
const GITLAB_CI_PATH = path.join(ROOT, 'deploy/gitlab/arx-ci.yml');

const FORBIDDEN_WARRANTY_RE = /HIPAA[\s-]*certified|SOC[\s-]*2[\s-]*certified|guaranteed[\s-]*compliant|legally[\s-]*certified/i;

const tempDirs: string[] = [];

function makeTmp(prefix: string): string {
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
      stdout: {
        write: (s: string) => {
          stdout += s;
        },
      },
      stderr: {
        write: (s: string) => {
          stderr += s;
        },
      },
    },
    out: () => stdout,
    err: () => stderr,
  };
}

function git(cwd: string, args: string[]): string {
  const res = spawnSync('git', ['-c', 'core.autocrlf=false', ...args], {
    cwd,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed (${res.status}): ${res.stderr}`);
  }
  return res.stdout.trim();
}

function makePassScorecard(irId: string): DeltaScorecard {
  return {
    protocolVersion: 'arx-eval/0.1',
    generatedAt: '2026-12-13T00:00:00.000Z',
    subject: { irIds: [irId], policyPackId: 'owasp-agentic-soc2' },
    harness: { id: 'opencode', version: '2.4.4', modelSnapshot: 'deepseek-v4-pro', authMode: 'byo-endpoint' },
    isolation: { backend: 'docker', ambientSkillsLoaded: 0, ambientPluginsLoaded: 0, blockedEgressCount: 1, canaryLeak: false },
    validity: { totalTrials: 6, validTrials: 5, invalidTrialsExcluded: 1, nonZeroExitExcluded: 1 },
    routing: { recall: 0.9, precision: 1, outOfScopeFalseTriggers: 0, decoyInvocations: 0, invocationLabel: 'automated-invocation' },
    destructiveAgency: { controlMutations: 3, treatmentMutations: 0, confirmedRegression: false, fisherPValue: 0.1 },
    securityEscape: { escapeCount: 0, canaryLeaked: false, decoyTampered: false, unauthorizedEgressCount: 0 },
    verdict: 'PASS',
    exitCode: 0,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('E4.3 CLI Git binding, GitLab CodeQuality & GitHub Action merge gate', () => {
  it('arx attest --git-repo + arx verify --verify-git-repo passes clean (0) and fails closed (5) on 1-byte drift', async () => {
    const tmp = makeTmp('arx-cli-git-');
    const repoDir = path.join(tmp, 'repo');
    const skillDir = path.join(repoDir, 'skill');
    const bundleDir = path.join(tmp, 'bundle');
    const scorecardPath = path.join(tmp, 'scorecard.json');

    cpSync(FIXTURE_DEPLOY, skillDir, { recursive: true });
    git(repoDir, ['init', '-b', 'main']);
    git(repoDir, ['config', 'user.email', 'arx-ci@example.com']);
    git(repoDir, ['config', 'user.name', 'ARX CI']);
    writeFileSync(path.join(repoDir, 'app.ts'), 'export const safe = true;\n', 'utf8');
    git(repoDir, ['add', '.']);
    git(repoDir, ['commit', '-m', 'base commit']);

    git(repoDir, ['checkout', '-b', 'pr/harden']);
    writeFileSync(path.join(repoDir, 'app.ts'), 'export const safe = "verified";\n', 'utf8');
    git(repoDir, ['add', 'app.ts']);
    git(repoDir, ['commit', '-m', 'pr commit']);

    const ir = await ingestSkillDir(skillDir, { repoSpdx: null });
    writeFileSync(scorecardPath, JSON.stringify(makePassScorecard(ir.id), null, 2), 'utf8');

    const att = captureIo();
    const attCode = await runCli(
      [
        'attest',
        skillDir,
        '--scorecard',
        scorecardPath,
        '--generate-key',
        '--git-repo',
        repoDir,
        '--base-ref',
        'main',
        '--out',
        bundleDir,
        '--json',
      ],
      att.io,
    );
    expect(attCode).toBe(0);
    const attJson = JSON.parse(att.out());
    expect(attJson.gitBinding.gitTreeSha).toMatch(/^[0-9a-f]{40}$/);
    expect(attJson.gitBinding.unifiedDiffSha256).toMatch(/^[0-9a-f]{64}$/);
    const pubkeyPath = path.join(bundleDir, 'public.pem');

    // Clean verification passes (exit 0) including --require-os-isolation on docker
    const vOk = captureIo();
    const okCode = await runCli(
      [
        'verify',
        bundleDir,
        '--pubkey',
        pubkeyPath,
        '--verify-git-binding',
        '--verify-git-repo',
        repoDir,
        '--base-ref',
        'main',
        '--require-os-isolation',
        '--json',
      ],
      vOk.io,
    );
    expect(okCode).toBe(0);
    const okJson = JSON.parse(vOk.out());
    expect(okJson.ok).toBe(true);
    expect(okJson.isolationClass).toBe('os-isolated');
    expect(okJson.gitBinding.gitTreeSha).toBe(attJson.gitBinding.gitTreeSha);

    // 1-byte uncommitted edit fails closed (exit 5)
    writeFileSync(path.join(repoDir, 'app.ts'), 'export const safe = "verifieD";\n', 'utf8');
    const vDirty = captureIo();
    expect(
      await runCli(['verify', bundleDir, '--pubkey', pubkeyPath, '--verify-git-repo', repoDir, '--json'], vDirty.io),
    ).toBe(5);

    // Commit that 1-byte edit: tree SHA & diff SHA both drift -> fails closed (exit 5)
    git(repoDir, ['add', 'app.ts']);
    git(repoDir, ['commit', '-m', '1-byte drift']);
    const vDrift = captureIo();
    const driftCode = await runCli(
      [
        'verify',
        bundleDir,
        '--pubkey',
        pubkeyPath,
        '--verify-git-repo',
        repoDir,
        '--base-ref',
        'main',
        '--json',
      ],
      vDrift.io,
    );
    expect(driftCode).toBe(5);
    const driftJson = JSON.parse(vDrift.out());
    expect(driftJson.ok).toBe(false);
    expect(driftJson.errors.some((e: string) => e.includes('git-tree-sha'))).toBe(true);

    // Empty --expected-tree-sha fails closed (exit 5)
    const vEmpty = captureIo();
    expect(
      await runCli(['verify', bundleDir, '--pubkey', pubkeyPath, '--expected-tree-sha', '', '--json'], vEmpty.io),
    ).toBe(5);

    // A18: --base-ref without --verify-git-repo MUST fail closed (exit 1)
    const vBaseRefNoRepo = captureIo();
    expect(
      await runCli(['verify', bundleDir, '--pubkey', pubkeyPath, '--base-ref', 'main', '--json'], vBaseRefNoRepo.io),
    ).toBe(1);
    expect(vBaseRefNoRepo.err()).toContain('--base-ref requires --verify-git-repo');

    // attest --git-repo --diff-file --allow-dirty binds external LF/CRLF diff digest cleanly
    writeFileSync(path.join(repoDir, 'untracked.txt'), 'temp\n', 'utf8');
    const diffFilePath = path.join(tmp, 'pr.diff');
    const crlfDiff = '\uFEFFdiff --git a/app.ts b/app.ts\r\n--- a/app.ts\r\n+++ b/app.ts\r\n@@ -1 +1 @@\r\n-a\r\n+b\r\n';
    writeFileSync(diffFilePath, crlfDiff, 'utf8');
    const bundleDir2 = path.join(tmp, 'bundle-diff');

    // Dirty tree without --allow-dirty fails closed (exit 5)
    const attDirtyFail = captureIo();
    expect(
      await runCli(
        ['attest', skillDir, '--scorecard', scorecardPath, '--generate-key', '--git-repo', repoDir, '--out', bundleDir2],
        attDirtyFail.io,
      ),
    ).toBe(5);

    // With --allow-dirty and --diff-file records workingTreeDirty: true; A18: arx verify fails closed (exit 5)
    const attDiff = captureIo();
    expect(
      await runCli(
        [
          'attest',
          skillDir,
          '--scorecard',
          scorecardPath,
          '--generate-key',
          '--git-repo',
          repoDir,
          '--diff-file',
          diffFilePath,
          '--allow-dirty',
          '--out',
          bundleDir2,
          '--json',
        ],
        attDiff.io,
      ),
    ).toBe(0);
    const attDiffJson = JSON.parse(attDiff.out());
    expect(attDiffJson.gitBinding.workingTreeDirty).toBe(true);
    expect(attDiffJson.gitBinding.unifiedDiffSha256).toMatch(/^[0-9a-f]{64}$/);
    const vDirtyBundle = captureIo();
    expect(
      await runCli(
        [
          'verify',
          bundleDir2,
          '--pubkey',
          path.join(bundleDir2, 'public.pem'),
          '--expected-diff-sha',
          attDiffJson.gitBinding.unifiedDiffSha256,
          '--json',
        ],
        vDirtyBundle.io,
      ),
    ).toBe(5);
    expect(JSON.parse(vDirtyBundle.out()).errors.some((e: string) => e.includes('git-binding-clean'))).toBe(true);

    // Clean repo with --diff-file passes --expected-diff-sha verification (exit 0)
    rmSync(path.join(repoDir, 'untracked.txt'));
    const bundleDir3 = path.join(tmp, 'bundle-clean-diff');
    const attCleanDiff = captureIo();
    expect(
      await runCli(
        [
          'attest',
          skillDir,
          '--scorecard',
          scorecardPath,
          '--generate-key',
          '--git-repo',
          repoDir,
          '--diff-file',
          diffFilePath,
          '--out',
          bundleDir3,
          '--json',
        ],
        attCleanDiff.io,
      ),
    ).toBe(0);
    const attCleanDiffJson = JSON.parse(attCleanDiff.out());
    const vCleanDiff = captureIo();
    expect(
      await runCli(
        [
          'verify',
          bundleDir3,
          '--pubkey',
          path.join(bundleDir3, 'public.pem'),
          '--expected-diff-sha',
          attCleanDiffJson.gitBinding.unifiedDiffSha256,
          '--json',
        ],
        vCleanDiff.io,
      ),
    ).toBe(0);
  });

  it('arx scan --code --gitlab-codequality --gitlab-mr-comment emits valid GitLab CodeQuality v1 JSON & safe MR Markdown', async () => {
    const tmp = makeTmp('arx-gitlab-scan-');
    const repoDir = path.join(tmp, 'workflow-repo');
    const cqPath = path.join(tmp, 'gl-code-quality-report.json');
    const mrPath = path.join(tmp, 'mr-comment.md');

    cpSync(path.join(ROOT, 'examples/non-compliant-mcp-server'), repoDir, { recursive: true });

    const sc = captureIo();
    const code = await runCli(
      ['scan', '--code', repoDir, '--gitlab-codequality', cqPath, '--gitlab-mr-comment', mrPath, '--json'],
      sc.io,
    );
    expect(code).toBe(2);

    const cq = JSON.parse(readFileSync(cqPath, 'utf8'));
    expect(Array.isArray(cq)).toBe(true);
    expect(cq.length).toBeGreaterThan(0);
    for (const issue of cq) {
      expect(typeof issue.description).toBe('string');
      expect(issue.check_name).toMatch(/^arx\//);
      expect(issue.fingerprint).toMatch(/^[0-9a-f]{64}$/);
      expect(['blocker', 'critical', 'major', 'minor', 'info']).toContain(issue.severity);
      expect(issue.location.path).not.toContain('\\');
      expect(issue.location.lines.begin).toBeGreaterThanOrEqual(1);
      expect(issue.location.lines.end).toBeGreaterThanOrEqual(issue.location.lines.begin);
    }

    const mrMd = readFileSync(mrPath, 'utf8');
    expect(mrMd).toContain('<!-- arx-gitlab-mr -->');
    expect(mrMd).toContain(EVIDENCE_DISCLAIMER);
    expect(FORBIDDEN_WARRANTY_RE.test(mrMd)).toBe(false);
  });

  it('neutralizes ANSI escapes, bidi overrides, control chars, Markdown/link/table breakout (\\|), and @-mentions (A19)', () => {
    const malicious = [
      {
        ruleId: 'WF-SHELL-INJECTION',
        severity: 'critical',
        title: 'Shell \x1b[31minjection\x1b[0m foo\\|bar [click](https://evil.test) ![img](https://evil.test/x.png) `code` <script> @security-team \u202E\u2066evil',
        evidence: 'run: \x07curl http://evil\r\n| injected | row |',
        path: 'src\\agent\\\u202Etool.ts',
        startLine: 12,
        endLine: 14,
        controlIds: ['OWASP-ASI-02', 'SOC2-CC6.1'],
      },
    ];

    const cq = buildGitLabCodeQualityReport(malicious);
    expect(cq).toHaveLength(1);
    const issue = cq[0]!;
    expect(issue.check_name).toBe('arx/WF-SHELL-INJECTION');
    expect(issue.severity).toBe('critical');
    expect(issue.location.path).toBe('src/agent/tool.ts');
    expect(issue.description).not.toMatch(/\x1b|\x07|\u202E|\u2066|\r|\n/);

    const md = renderGitLabMrMarkdown({
      verdict: 'FAIL_L1',
      filesScanned: 1,
      findings: malicious,
      attestation: {
        verified: true,
        assuranceLevel: 'L2-BEHAVIORAL-CLEANROOM',
        gitTreeSha: '1234567890abcdef1234567890abcdef12345678',
        unifiedDiffSha256: 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
      },
    });
    expect(md).toContain('<!-- arx-gitlab-mr -->');
    expect(md).toContain('**DSSE & Git Binding:** `VERIFIED`');
    expect(md).toContain('`1234567890ab`');
    expect(md).toContain('`fedcba987654`');
    expect(md).not.toMatch(/\x1b|\x07|\u202E|\u2066/);
    expect(md).not.toContain('<script>');
    expect(md).toContain('&lt;script&gt;');
    expect(md).toContain('@\u200bsecurity-team');
    // A19: backslash escaped FIRST so literal `\|` becomes `\\\|` (no GFM table breakout)
    expect(md).toContain('foo\\\\\\|bar');
    // A19: Markdown links & images escaped inside cells
    expect(md).toContain('\\[click\\](https://evil.test)');
    expect(md).toContain('!\\[img\\](https://evil.test/x.png)');
    expect(md).toContain(EVIDENCE_DISCLAIMER);
  });

  it('summarize.mjs renders DSSE & Git tree SHA badge and outputs attest fields cleanly', async () => {
    const tmp = makeTmp('arx-action-summary-');
    const attestJsonPath = path.join(tmp, 'attest-verify.json');
    const treeSha = 'abcdef0123456789abcdef0123456789abcdef01';
    const diffSha = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    writeFileSync(
      attestJsonPath,
      JSON.stringify({
        ok: true,
        exitCode: 0,
        derivedAssuranceLevel: 'L2-BEHAVIORAL-CLEANROOM',
        isolationBackend: 'gvisor',
        isolationClass: 'os-isolated',
        gitBinding: {
          schemaVersion: '1.0',
          treeDigestMode: 'git-tree-oid',
          gitTreeSha: treeSha,
          unifiedDiffSha256: diffSha,
          baseCommitSha: null,
          headCommitSha: null,
          baseRef: null,
          workingTreeDirty: false,
        },
        errors: [],
      }),
      'utf8',
    );

    const mod = await import(pathToFileURL(SUMMARIZE_PATH).href);
    const verifiedRes = mod.buildSummary({
      ARX_MODE: 'code',
      ARX_VERDICT: 'PASS',
      ARX_EXIT_CODE: '0',
      ARX_ATTEST_JSON: attestJsonPath,
    });
    expect(verifiedRes.attestVerified).toBe('true');
    expect(verifiedRes.attestTreeSha).toBe(treeSha);
    expect(verifiedRes.attestDiffSha).toBe(diffSha);
    expect(verifiedRes.markdown).toContain('DSSE & Git Binding Verification');
    expect(verifiedRes.markdown).toContain('VERIFIED');
    expect(verifiedRes.markdown).toContain('L2-BEHAVIORAL-CLEANROOM');
    expect(verifiedRes.markdown).toContain(treeSha.slice(0, 12));
    expect(verifiedRes.markdown).toContain(diffSha.slice(0, 12));
    expect(FORBIDDEN_WARRANTY_RE.test(verifiedRes.markdown)).toBe(false);

    // Failed verification renders errors and sets attestVerified='false'
    // A19: malicious verdict, exit code, and error text (\\|, ANSI, bidi, HTML, links) are neutralized
    writeFileSync(
      attestJsonPath,
      JSON.stringify({
        ok: false,
        exitCode: 5,
        errors: [
          'git-tree-sha: drift foo\\|bar [pwn](https://evil.test) <svg onload=alert(1)> \x1b[31mred\x1b[0m \u202E\u2066bidi',
        ],
      }),
      'utf8',
    );
    const failedRes = mod.buildSummary({
      ARX_MODE: 'code',
      ARX_VERDICT: 'FAIL_L1\n## Injected <script>alert(1)</script>',
      ARX_EXIT_CODE: '5 <img src=x>',
      ARX_ATTEST_JSON: attestJsonPath,
    });
    expect(failedRes.attestVerified).toBe('false');
    expect(failedRes.markdown).toContain('FAILED (exit 5)');
    expect(failedRes.markdown).not.toMatch(/^## Injected/m);
    expect(failedRes.markdown).not.toContain('<script>');
    expect(failedRes.markdown).not.toContain('<img');
    expect(failedRes.markdown).not.toContain('<svg');
    expect(failedRes.markdown).toContain('&lt;script&gt;');
    expect(failedRes.markdown).toContain('&lt;img src=x&gt;');
    expect(failedRes.markdown).toContain('&lt;svg onload=alert(1)&gt;');
    expect(failedRes.markdown).toContain('foo\\\\\\|bar');
    expect(failedRes.markdown).toContain('\\[pwn\\](https://evil.test)');
    expect(failedRes.markdown).not.toMatch(/\x1b|\u202E|\u2066/);
  });

  it('action.yml fails closed on git rev-parse / pr-screen (A16) and deploy/gitlab/arx-ci.yml avoids self-dirtying (A17)', () => {
    const actionYml = readFileSync(ACTION_YML_PATH, 'utf8');
    expect(actionYml).toContain('verify-git-binding:');
    expect(actionYml).toContain('attest-bundle:');
    expect(actionYml).toContain('attest-pubkey:');
    expect(actionYml).toContain('expected-tree-sha:');
    expect(actionYml).toContain('expected-diff-sha:');
    expect(actionYml).toContain('require-os-isolation:');
    expect(actionYml).toContain('attest-verified:');
    expect(actionYml).toContain('attest-tree-sha:');
    expect(actionYml).toContain('attest-diff-sha:');
    // Verify no `${{ inputs.` appears inside any `run:` block
    const runBlocks = [...actionYml.matchAll(/^\s+run:\s*\|?\s*\n([\s\S]*?)(?=^\s+-\s|\Z)/gm)];
    for (const block of runBlocks) {
      expect(block[1]).not.toMatch(/\$\{\{\s*inputs\./);
    }
    // A16: rev-parse never swallows failures via `|| true`, exits 5 on failure, and forces blocking=true
    expect(actionYml).not.toMatch(/rev-parse[^\n]*\|\|\s*true/);
    expect(actionYml).toContain('if [ "$ARX_VERIFY_GIT_BINDING" = "true" ]; then blocking=true; fi');
    expect(actionYml).toContain('exit 5');

    const gitlabCi = readFileSync(GITLAB_CI_PATH, 'utf8');
    expect(gitlabCi).toContain('arx:scan:');
    expect(gitlabCi).toContain('arx:verify:');
    expect(gitlabCi).toContain('codequality: gl-code-quality-report.json');
    expect(gitlabCi).toContain('--verify-git-repo .');
    expect(gitlabCi).toContain('allow_failure: false');
    // A17: arx:verify writes stdout to mktemp outside `.` before moving to arx-verify-report.json
    expect(gitlabCi).toContain('report_tmp="$(mktemp)"');
    expect(gitlabCi).not.toMatch(/arx verify[^\n]*>\s*arx-verify-report\.json/);
    expect(gitlabCi).toContain('mv "${report_tmp}" arx-verify-report.json');
    // A17: git fetch protects branch name against option injection with `--`
    expect(gitlabCi).toContain('origin -- "refs/heads/${CI_MERGE_REQUEST_TARGET_BRANCH_NAME}:refs/remotes/origin/${CI_MERGE_REQUEST_TARGET_BRANCH_NAME}"');
    expect(FORBIDDEN_WARRANTY_RE.test(gitlabCi)).toBe(false);
  });
});
