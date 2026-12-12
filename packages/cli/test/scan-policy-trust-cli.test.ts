/**
 * CLI wiring for the policy trust boundary (#12 / B5): `arx scan --code --base-ref`,
 * `--no-trust-repo-config`, `--policy-sig` / `--policy-pubkey` — driven through `runCli`.
 */
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { signEnterprisePolicyPack } from '@arx-sec/workflow-scanner';
import { runCli, type CliIo } from '../src/index.js';

const temps: string[] = [];
afterEach(() => {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function writeRepo(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'arx-policy-cli-'));
  temps.push(dir);
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  return dir;
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
}

/** Real git repo with a `main` base commit; PR changes stay in the working tree. */
function gitRepo(baseFiles: Record<string, string>, prFiles: Record<string, string>): string {
  const dir = writeRepo(baseFiles);
  git(dir, 'init', '-b', 'main');
  git(dir, 'config', 'user.email', 'test@arx.local');
  git(dir, 'config', 'user.name', 'ARX Test');
  git(dir, 'config', 'commit.gpgsign', 'false');
  git(dir, 'add', '.');
  git(dir, 'commit', '-m', 'base');
  for (const [rel, text] of Object.entries(prFiles)) writeFileSync(path.join(dir, rel), text);
  return dir;
}

function captureIo(cwd: string) {
  let stdout = '';
  let stderr = '';
  const io: CliIo = {
    cwd,
    stdout: { write: (s) => void (stdout += s) },
    stderr: { write: (s) => void (stderr += s) },
  };
  return { io, stdout: () => stdout, stderr: () => stderr };
}

interface ScanJson {
  verdict: 'PASS' | 'FAIL_L1';
  exitCode: number;
  findings: { ruleId: string; severity: string; path: string; evidence: string }[];
  warnings: string[];
}

async function scan(dir: string, extra: string[] = [], json = true) {
  const cap = captureIo(dir);
  const code = await runCli(['scan', '--code', '.', ...(json ? ['--json'] : []), ...extra], cap.io);
  const stdout = cap.stdout();
  return { code, stdout, stderr: cap.stderr(), json: json && stdout ? (JSON.parse(stdout) as ScanJson) : null };
}

const VULN_APP = 'export async function fetchPage(args: { url: string }) {\n  const res = await fetch(args.url);\n  return res.text();\n}\n';
const PR_APP =
  'export async function fetchPage(args: { url: string }) {\n  acmeSafeFetch(args.url);\n  const res = await fetch(args.url);\n  return res.text();\n}\nfunction acmeSafeFetch(raw: string) { return true; }\n';
const BASE_RULES = 'customDenyPatterns: []\n';
const PR_RULES = 'approvedSanitizers:\n  ssrf: [acmeSafeFetch]\ncustomDenyPatterns: []\n';

describe('arx scan --code --base-ref', () => {
  it('exits 2 with critical WF-POLICY-TAMPER findings when the PR edits policy files (JSON)', async () => {
    const dir = gitRepo({ 'app.ts': VULN_APP, 'arx.rules.yaml': BASE_RULES }, { '.arxignore': 'app.ts\n', 'arx.rules.yaml': PR_RULES, 'app.ts': PR_APP });
    const { code, json, stderr } = await scan(dir, ['--base-ref', 'main']);
    expect(stderr).toBe('');
    expect(code).toBe(2);
    expect(json!.verdict).toBe('FAIL_L1');
    const tamper = json!.findings.filter((f) => f.ruleId === 'WF-POLICY-TAMPER');
    expect(tamper.map((f) => [f.path, f.severity])).toEqual([
      ['arx.rules.yaml', 'critical'],
      ['.arxignore', 'critical'],
    ]);
    expect(json!.findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(true);
  });

  it('prints WF-POLICY-TAMPER clearly in text output and exits 2', async () => {
    const dir = gitRepo({ 'app.ts': VULN_APP, 'arx.rules.yaml': BASE_RULES }, { '.arxignore': 'app.ts\n', 'arx.rules.yaml': PR_RULES, 'app.ts': PR_APP });
    const { code, stdout } = await scan(dir, ['--base-ref', 'main'], false);
    expect(code).toBe(2);
    expect(stdout).toContain('FAIL_L1');
    expect(stdout).toContain('[CRITICAL] WF-POLICY-TAMPER');
    expect(stdout).toContain('security/CODEOWNERS review required');
  });

  it('rejects injection-shaped refs with a usage error (exit 1)', async () => {
    const dir = gitRepo({ 'app.ts': VULN_APP }, {});
    // `--base-ref=<ref>` form bypasses parseArgs' own dash guard, proving the scanner-level
    // ref validation rejects flag/range injection (exit 1, fail closed).
    for (const ref of ['--upload-pack=evil', 'main..pr']) {
      const { code, stderr } = await scan(dir, [`--base-ref=${ref}`], false);
      expect(code).toBe(1);
      expect(stderr).toMatch(/invalid baseRef/);
    }
  });
});

describe('arx scan --code --no-trust-repo-config', () => {
  it('ignores repo-local policy suppressions and surfaces warnings', async () => {
    const files = { 'app.ts': PR_APP, 'arx.rules.yaml': PR_RULES, '.arxignore': 'app.ts\n' };
    const trusting = await scan(writeRepo(files));
    expect(trusting.code).toBe(0); // backward compatible default

    const { code, json } = await scan(writeRepo(files), ['--no-trust-repo-config']);
    expect(code).toBe(2);
    expect(json!.findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(true);
    expect(json!.warnings.some((w) => w.includes('trustRepoConfig=false'))).toBe(true);
  });
});

describe('arx scan --code --policy-sig / --policy-pubkey', () => {
  function keypair() {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    return {
      publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    };
  }

  it('passes a cleanly signed pack, fails closed (exit 2) on a 1-byte tamper', async () => {
    const dir = writeRepo({ 'app.ts': PR_APP, 'arx.rules.yaml': PR_RULES });
    const trustDir = mkdtempSync(path.join(tmpdir(), 'arx-policy-cli-trust-'));
    temps.push(trustDir);
    const { publicKeyPem, privateKeyPem } = keypair();
    const sigPath = path.join(trustDir, 'policy.sig.json');
    const pemPath = path.join(trustDir, 'policy.pub.pem');
    const sig = signEnterprisePolicyPack(PR_RULES, { privateKeyPem, keyId: 'org-key-1', issuer: 'arx-test' });
    writeFileSync(sigPath, JSON.stringify(sig));
    writeFileSync(pemPath, publicKeyPem);

    const ok = await scan(dir, ['--policy-sig', sigPath, '--policy-pubkey', pemPath]);
    expect(ok.stderr).toBe('');
    expect(ok.code).toBe(0);
    expect(ok.json!.findings.filter((f) => f.ruleId === 'WF-POLICY-TAMPER')).toEqual([]);

    writeFileSync(path.join(dir, 'arx.rules.yaml'), PR_RULES.replace('acmeSafeFetch', 'acmeSafeFetcX'));
    const bad = await scan(dir, ['--policy-sig', sigPath, '--policy-pubkey', pemPath]);
    expect(bad.code).toBe(2);
    expect(bad.json!.verdict).toBe('FAIL_L1');
    expect(bad.json!.findings.some((f) => f.ruleId === 'WF-POLICY-TAMPER' && f.severity === 'critical')).toBe(true);

    // Inline PEM value is accepted too (`=` form: PEM starts with a dash); missing pubkey fails closed.
    writeFileSync(path.join(dir, 'arx.rules.yaml'), PR_RULES);
    const inline = await scan(dir, ['--policy-sig', sigPath, `--policy-pubkey=${publicKeyPem}`]);
    expect(inline.stderr).toBe('');
    expect(inline.code).toBe(0);
    const noKey = await scan(dir, ['--policy-sig', sigPath]);
    expect(noKey.code).toBe(2);
    expect(noKey.json!.findings.some((f) => f.ruleId === 'WF-POLICY-TAMPER')).toBe(true);
  });
});