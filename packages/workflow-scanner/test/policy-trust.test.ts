/**
 * Policy trust boundary (#12 / B5): base-branch policy isolation on a REAL temp git repo,
 * org-signed policy packs (Ed25519), and semantic sanitizer definition validation.
 */
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseEnterpriseRules } from '../src/enterprise-rules.js';
import {
  extractTrustedExternalSanitizers,
  loadTrustedBaseBranchPolicy,
  signEnterprisePolicyPack,
  validateGitRef,
  validateSanitizersAgainstRepo,
  verifyEnterprisePolicyPack,
} from '../src/policy-trust.js';
import { scanWorkflowRepo } from '../src/scanner.js';
import { makeRepo } from './helpers.js';

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    const abs = path.join(root, rel);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, text);
  }
}

/** Real git repo with a `main` base commit containing `files`. */
function makeGitRepo(files: Record<string, string>): { root: string; cleanup: () => void } {
  const root = mkdtempSync(path.join(os.tmpdir(), 'arx-policy-trust-'));
  git(root, 'init', '-b', 'main');
  git(root, 'config', 'user.email', 'test@arx.local');
  git(root, 'config', 'user.name', 'ARX Test');
  git(root, 'config', 'commit.gpgsign', 'false');
  writeFiles(root, files);
  git(root, 'add', '.');
  git(root, 'commit', '-m', 'base');
  return { root, cleanup: () => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }) };
}

const VULN_APP = [
  'export async function fetchPage(args: { url: string }) {',
  '  const res = await fetch(args.url);',
  '  return res.text();',
  '}',
  '',
].join('\n');

// `acmeSafeFetch` is NOT a built-in SSRF guard name, so suppression can only come from the
// enterprise policy pack — exactly what the base-branch isolation must control.
const PR_APP = [
  'export async function fetchPage(args: { url: string }) {',
  '  acmeSafeFetch(args.url);',
  '  const res = await fetch(args.url);',
  '  return res.text();',
  '}',
  'function acmeSafeFetch(raw: string) { return true; }',
  '',
].join('\n');

const BASE_RULES = 'customDenyPatterns: []\n';
const PR_RULES = 'approvedSanitizers:\n  ssrf: [acmeSafeFetch]\ncustomDenyPatterns: []\n';

function ed25519Pair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

describe('loadTrustedBaseBranchPolicy (real git repo)', () => {
  it('reads policy strictly from the base ref and reports PR additions/modifications', () => {
    const { root, cleanup } = makeGitRepo({ 'app.ts': VULN_APP, 'arx.rules.yaml': BASE_RULES });
    try {
      // Uncommitted PR working-tree changes: hide app.ts and self-approve a sanitizer.
      writeFiles(root, { '.arxignore': 'app.ts\n', 'arx.rules.yaml': PR_RULES, 'app.ts': PR_APP });
      const trusted = loadTrustedBaseBranchPolicy(root, 'main');
      expect(trusted.baseFiles['arx.rules.yaml']).toBe(BASE_RULES);
      expect(trusted.baseFiles['.arxignore']).toBeNull();
      expect(trusted.enterpriseRules!.approvedSanitizers.ssrf).toBeUndefined();
      expect(trusted.arxIgnore).toEqual([]);
      expect(trusted.tamperedFiles).toEqual([
        { path: 'arx.rules.yaml', kind: 'modified' },
        { path: '.arxignore', kind: 'added' },
      ]);
    } finally {
      cleanup();
    }
  });

  it('detects committed PR-branch policy changes and deletions too', () => {
    const { root, cleanup } = makeGitRepo({ 'app.ts': VULN_APP, 'arx.rules.yaml': BASE_RULES, '.arxignore': 'docs/\n' });
    try {
      git(root, 'checkout', '-b', 'pr');
      writeFiles(root, { 'arx.rules.yaml': PR_RULES });
      unlinkSync(path.join(root, '.arxignore'));
      git(root, 'add', '.');
      git(root, 'commit', '-m', 'pr policy changes');
      const trusted = loadTrustedBaseBranchPolicy(root, 'main');
      expect(trusted.tamperedFiles).toEqual([
        { path: 'arx.rules.yaml', kind: 'modified' },
        { path: '.arxignore', kind: 'deleted' },
      ]);
      expect(trusted.arxIgnore.map((r) => r.pattern)).toEqual(['docs/']);
    } finally {
      cleanup();
    }
  });

  it('reports no tampering when the working tree matches the base ref', () => {
    const { root, cleanup } = makeGitRepo({ 'app.ts': VULN_APP, 'arx.rules.yaml': BASE_RULES, '.arxignore': 'docs/\n' });
    try {
      expect(loadTrustedBaseBranchPolicy(root, 'HEAD').tamperedFiles).toEqual([]);
    } finally {
      cleanup();
    }
  });

  it('rejects flag/range/shell-injection refs and unresolvable refs (fail closed)', () => {
    const { root, cleanup } = makeGitRepo({ 'app.ts': VULN_APP });
    try {
      for (const ref of ['--upload-pack=evil', '-x', 'main..pr', 'main;rm -rf /', '$(id)', 'a b', '', 'main|cat', 'x:y']) {
        expect(() => loadTrustedBaseBranchPolicy(root, ref), ref).toThrow(/invalid baseRef/);
      }
      expect(() => loadTrustedBaseBranchPolicy(root, 'no-such-branch')).toThrow(/does not resolve/);
      expect(() => validateGitRef('main~1')).not.toThrow();
      expect(() => validateGitRef('HEAD^')).not.toThrow();
    } finally {
      cleanup();
    }
  });

  it('fails closed when repoRoot is not a git repo', () => {
    const { root, cleanup } = makeRepo({ 'app.ts': VULN_APP });
    try {
      expect(() => loadTrustedBaseBranchPolicy(root, 'main')).toThrow(/does not resolve/);
    } finally {
      cleanup();
    }
  });
});

describe('baseRef scanner isolation + WF-POLICY-TAMPER', () => {
  it('ignores the PR-added .arxignore and arx.rules.yaml and emits critical WF-POLICY-TAMPER', () => {
    const { root, cleanup } = makeGitRepo({ 'app.ts': VULN_APP, 'arx.rules.yaml': BASE_RULES });
    try {
      writeFiles(root, { '.arxignore': 'app.ts\n', 'arx.rules.yaml': PR_RULES, 'app.ts': PR_APP });

      // Without baseRef the PR's own policy hides everything (the attack succeeds locally).
      const trusting = scanWorkflowRepo(root);
      expect(trusting.verdict).toBe('PASS');
      expect(trusting.findings).toEqual([]);

      // With baseRef the base policy applies: the SSRF fires and both policy edits are critical.
      const res = scanWorkflowRepo(root, { baseRef: 'main' });
      expect(res.verdict).toBe('FAIL_L1');
      expect(res.exitCode).toBe(2);
      expect(res.findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(true);
      const tamper = res.findings.filter((f) => f.ruleId === 'WF-POLICY-TAMPER');
      expect(tamper.map((f) => [f.path, f.severity])).toEqual([
        ['arx.rules.yaml', 'critical'],
        ['.arxignore', 'critical'],
      ]);
      expect(tamper.every((f) => /security\/CODEOWNERS review required/.test(f.evidence))).toBe(true);
      // Both tampered files exist in the working tree, so both proofs ground byte-for-byte.
      expect(res.findingProofs.filter((p) => p.ruleId === 'WF-POLICY-TAMPER')).toHaveLength(2);
    } finally {
      cleanup();
    }
  });

  it('emits a critical finding (without a byte-span proof) for a deleted policy file', () => {
    const { root, cleanup } = makeGitRepo({ 'app.ts': VULN_APP, '.arxignore': 'docs/\n' });
    try {
      unlinkSync(path.join(root, '.arxignore'));
      const res = scanWorkflowRepo(root, { baseRef: 'main' });
      const tamper = res.findings.filter((f) => f.ruleId === 'WF-POLICY-TAMPER');
      expect(tamper).toHaveLength(1);
      expect(tamper[0]).toMatchObject({ path: '.arxignore', severity: 'critical' });
      expect(res.verdict).toBe('FAIL_L1');
      expect(res.warnings.some((w) => w.includes('.arxignore') && w.includes('no byte-span proof'))).toBe(true);
    } finally {
      cleanup();
    }
  });
});

describe('org-signed policy packs (Ed25519)', () => {
  const POLICY = PR_RULES;

  it('verifies cleanly when untouched and fails closed on a 1-byte tamper', () => {
    const { publicKeyPem, privateKeyPem } = ed25519Pair();
    const sig = signEnterprisePolicyPack(POLICY, { privateKeyPem, keyId: 'org-key-1', issuer: 'arx-test' });
    expect(sig.schema).toBe('arx-policy-pack-sig/v1');
    expect(verifyEnterprisePolicyPack(POLICY, sig, { publicKeyPem })).toEqual({ ok: true, keyId: 'org-key-1' });
    // CRLF working-tree copy still verifies (canonicalized LF bytes).
    expect(verifyEnterprisePolicyPack(POLICY.replace(/\n/g, '\r\n'), sig, { publicKeyPem }).ok).toBe(true);
    const tampered = POLICY.replace('acmeSafeFetch', 'acmeSafeFetcX'); // same length, 1 byte
    const res = verifyEnterprisePolicyPack(tampered, sig, { publicKeyPem });
    expect(res.ok).toBe(false);
    expect(res.ok === false && res.error).toMatch(/tampered/);
  });

  it('supports key rotation and fails closed on revoked/expired/wrong-key/invalid input', () => {
    const k1 = ed25519Pair();
    const k2 = ed25519Pair();
    const sig1 = signEnterprisePolicyPack(POLICY, { privateKeyPem: k1.privateKeyPem, keyId: 'org-key-1', issuer: 'arx-test' });
    const sig2 = signEnterprisePolicyPack(POLICY, { privateKeyPem: k2.privateKeyPem, keyId: 'org-key-2', issuer: 'arx-test' });
    const activeKeys = [
      { keyId: 'org-key-1', publicKeyPem: k1.publicKeyPem, revoked: true },
      { keyId: 'org-key-2', publicKeyPem: k2.publicKeyPem },
    ];
    expect(verifyEnterprisePolicyPack(POLICY, sig2, { publicKeys: activeKeys }).ok).toBe(true);
    expect(verifyEnterprisePolicyPack(POLICY, sig1, { publicKeys: activeKeys }).ok).toBe(false); // revoked entry
    expect(verifyEnterprisePolicyPack(POLICY, sig1, { publicKeyPem: k1.publicKeyPem, revokedKeyIds: ['org-key-1'] }).ok).toBe(false);
    expect(verifyEnterprisePolicyPack(POLICY, sig1, { publicKeyPem: k2.publicKeyPem }).ok).toBe(false); // wrong key
    expect(verifyEnterprisePolicyPack(POLICY, sig1, {}).ok).toBe(false); // no key material
    const expired = signEnterprisePolicyPack(POLICY, {
      privateKeyPem: k1.privateKeyPem,
      keyId: 'org-key-1',
      issuer: 'arx-test',
      expiresAt: new Date('2020-01-01T00:00:00Z'),
    });
    expect(verifyEnterprisePolicyPack(POLICY, expired, { publicKeyPem: k1.publicKeyPem }).ok).toBe(false);
    expect(verifyEnterprisePolicyPack(POLICY, { schema: 'arx-policy-pack-sig/v9' }, { publicKeyPem: k1.publicKeyPem }).ok).toBe(false);
    expect(verifyEnterprisePolicyPack(POLICY, null, { publicKeyPem: k1.publicKeyPem }).ok).toBe(false);
    expect(verifyEnterprisePolicyPack(POLICY, { ...sig1, signature: 'not-base64!!' }, { publicKeyPem: k1.publicKeyPem }).ok).toBe(false);
  });

  it('scanner verifies the pack before trusting it and fails closed with WF-POLICY-TAMPER', () => {
    const { root, cleanup } = makeRepo({ 'app.ts': PR_APP, 'arx.rules.yaml': PR_RULES });
    const trustDir = mkdtempSync(path.join(os.tmpdir(), 'arx-policy-sig-'));
    try {
      const { publicKeyPem, privateKeyPem } = ed25519Pair();
      const sigPath = path.join(trustDir, 'policy.sig.json');
      writeFileSync(sigPath, JSON.stringify(signEnterprisePolicyPack(PR_RULES, { privateKeyPem, keyId: 'org-key-1', issuer: 'arx-test' })));

      const ok = scanWorkflowRepo(root, { policySignaturePath: sigPath, policyPublicKeyPem: publicKeyPem });
      expect(ok.findings.filter((f) => f.ruleId === 'WF-POLICY-TAMPER')).toEqual([]);
      expect(ok.verdict).toBe('PASS'); // the signed sanitizer approval is trusted

      writeFileSync(path.join(root, 'arx.rules.yaml'), PR_RULES.replace('acmeSafeFetch', 'acmeSafeFetcX'));
      const bad = scanWorkflowRepo(root, { policySignaturePath: sigPath, policyPublicKeyPem: publicKeyPem });
      expect(bad.verdict).toBe('FAIL_L1');
      expect(bad.exitCode).toBe(2);
      const tamper = bad.findings.filter((f) => f.ruleId === 'WF-POLICY-TAMPER');
      expect(tamper).toHaveLength(1);
      expect(tamper[0]!.severity).toBe('critical');
      expect(tamper[0]!.evidence).toMatch(/rejected/);

      // Missing public key: fail closed, never trust the pack.
      const noKey = scanWorkflowRepo(root, { policySignaturePath: sigPath });
      expect(noKey.findings.some((f) => f.ruleId === 'WF-POLICY-TAMPER' && f.severity === 'critical')).toBe(true);
    } finally {
      cleanup();
      rmSync(trustDir, { recursive: true, force: true });
    }
  });
});

describe('validateSanitizersAgainstRepo (semantic definition check)', () => {
  const rules = parseEnterpriseRules('approvedSanitizers:\n  ssrf: [isAllowedHost, totallyBogus]\ncustomDenyPatterns: []\n');

  it('rejects a sanitizer defined nowhere, accepts real definitions and imports', () => {
    const issues = validateSanitizersAgainstRepo(rules, { 'app.ts': 'const x = 1;\n' });
    expect(issues.map((i) => i.name)).toEqual(['isAllowedHost', 'totallyBogus']);
    expect(issues.every((i) => i.reason === 'undefined')).toBe(true);

    const defined = validateSanitizersAgainstRepo(rules, { 'app.ts': 'function isAllowedHost(raw: string) { return true; }\n' });
    expect(defined.map((i) => i.name)).toEqual(['totallyBogus']);

    const imported = validateSanitizersAgainstRepo(rules, {
      'app.ts': "import { isAllowedHost } from './guard.js';\n",
      'guard.ts': 'export const isAllowedHost = (u: string) => true;\n',
    });
    expect(imported.map((i) => i.name)).toEqual(['totallyBogus']);

    const py = validateSanitizersAgainstRepo(rules, { 'guard.py': 'def isAllowedHost(u):\n    return True\n' });
    expect(py.map((i) => i.name)).toEqual(['totallyBogus']);
  });

  it('does not count comments or string mentions as definitions', () => {
    const issues = validateSanitizersAgainstRepo(rules, { 'app.ts': "// isAllowedHost\nconst s = 'isAllowedHost';\n" });
    expect(issues.map((i) => i.name)).toEqual(['isAllowedHost', 'totallyBogus']);
  });

  it('accepts names explicitly marked in trustedExternalSanitizers', () => {
    const issues = validateSanitizersAgainstRepo({ ...rules, trustedExternalSanitizers: ['totallyBogus'] }, { 'app.ts': 'function isAllowedHost() {}\n' });
    expect(issues).toEqual([]);
  });

  it('rejects a sanitizer that shadows a sink/builtin', () => {
    const issues = validateSanitizersAgainstRepo(
      { approvedSanitizers: { ssrf: ['execSync'] }, protectedDataClasses: [], customDenyPatterns: [] },
      { 'app.ts': "import { execSync } from 'node:child_process';\n" },
    );
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatchObject({ name: 'execSync', reason: 'sink-collision' });
  });

  it('extractTrustedExternalSanitizers reads the optional field from YAML and JSON packs', () => {
    expect(extractTrustedExternalSanitizers('trustedExternalSanitizers: [vendorGuard, otherHelper]\n')).toEqual(['vendorGuard', 'otherHelper']);
    expect(extractTrustedExternalSanitizers('trustedExternalSanitizers:\n  - vendorGuard # org helper\n  - otherHelper\n')).toEqual(['vendorGuard', 'otherHelper']);
    expect(extractTrustedExternalSanitizers('{"trustedExternalSanitizers":["vendorGuard"]}', 'arx.rules.json')).toEqual(['vendorGuard']);
    expect(extractTrustedExternalSanitizers('approvedSanitizers: {}\n')).toEqual([]);
  });
});

describe('requireDefinedSanitizers scanner wiring', () => {
  // Calls acmeSafeFetch near the sink but defines it NOWHERE: a bogus self-certifying sanitizer.
  const BOGUS_APP = [
    'export async function fetchPage(args: { url: string }) {',
    '  acmeSafeFetch(args.url);',
    '  const res = await fetch(args.url);',
    '  return res.text();',
    '}',
    '',
  ].join('\n');

  it('rejects undefined sanitizers so they cannot suppress findings (fail closed)', () => {
    const { root, cleanup } = makeRepo({ 'app.ts': BOGUS_APP, 'arx.rules.yaml': PR_RULES });
    try {
      expect(scanWorkflowRepo(root).verdict).toBe('PASS'); // backward compatible: name-only approval still suppresses
      const res = scanWorkflowRepo(root, { requireDefinedSanitizers: true });
      expect(res.verdict).toBe('FAIL_L1');
      expect(res.findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(true);
      expect(res.warnings.some((w) => w.includes('acmeSafeFetch') && w.includes('not defined'))).toBe(true);
    } finally {
      cleanup();
    }
  });

  it('honours trustedExternalSanitizers from the policy pack end-to-end', () => {
    const { root, cleanup } = makeRepo({
      'app.ts': BOGUS_APP,
      'arx.rules.yaml': `${PR_RULES}trustedExternalSanitizers: [acmeSafeFetch]\n`,
    });
    try {
      const res = scanWorkflowRepo(root, { requireDefinedSanitizers: true });
      expect(res.verdict).toBe('PASS');
      expect(res.warnings).toEqual([]);
    } finally {
      cleanup();
    }
  });
});