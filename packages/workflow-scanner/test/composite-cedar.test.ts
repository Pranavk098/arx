import { describe, expect, it } from 'vitest';
import { generateCompositeCedarPolicy, type CompositeCedarInput } from '../src/composite-cedar.js';

const finding = (ruleId: string) => ({ ruleId, path: 'src/agent.ts', evidence: 'exec(cmd)' });

const ALL_POLICY_IDS = [
  'allow-local-dev',
  'deny-credential-paths',
  'deny-shell-rce-sinks',
  'deny-cloud-metadata-ssrf',
  'ask-external-egress',
  'ask-destructive-tools',
  'deny-path-traversal',
  'deny-privileged-iam-mutation',
];

const FULL_INPUT: CompositeCedarInput = {
  repoName: 'acme/agent-app',
  findings: [
    finding('WF-RCE-SHELL'),
    finding('WF-CROSS-FILE-TAINT-RCE'),
    finding('WF-SSRF-UNVALIDATED'),
    finding('WF-CROSS-FILE-TAINT-SSRF'),
    finding('WF-MISSING-HITL'),
    finding('WF-UNRESTRICTED-FILESYSTEM-TOOL'),
    finding('WF-CONFUSED-DEPUTY-IAM'),
    finding('WF-OVERPRIVILEGED-AGENT'),
    finding('WF-HARDCODED-SECRET'),
  ],
  discoveredTools: [{ name: 'delete_database', destructive: true }, { name: 'read_file' }],
  allowHosts: ['api.github.com', 'API.github.com', 'registry.npmjs.org'],
};

// Same tolerant matching as scripts/ci-guards.mjs, applied to the emitted policy text.
const FORBIDDEN_WORDING = ['HIPAA certified', 'SOC 2 certified', 'SOC2 certified', 'guaranteed compliant', 'legally certified'].map(
  (phrase) => new RegExp(phrase.replace(/[\s-]+/g, '[\\s-]*'), 'i'),
);

/** Structural Cedar sanity: one @id and one terminated statement per policy, balanced braces and quotes. */
function expectValidCedarStructure(text: string, policyCount: number): void {
  const ids = [...text.matchAll(/@id\("((?:[^"\\]|\\.)*)"\)/g)].map((m) => m[1]);
  expect(ids).toHaveLength(policyCount);
  expect(new Set(ids).size, 'duplicate @id').toBe(policyCount);
  expect([...text.matchAll(/^(?:permit|forbid)\(principal, action, resource\)/gm)]).toHaveLength(policyCount);
  // count statement terminators outside string literals (default policy patterns contain `; sh`)
  expect(text.replace(/"(?:[^"\\]|\\.)*"/g, '""').match(/;/g)).toHaveLength(policyCount);
  let depth = 0;
  for (const ch of text) {
    if (ch === '{') depth++;
    if (ch === '}') depth--;
    expect(depth, 'unbalanced braces').toBeGreaterThanOrEqual(0);
  }
  expect(depth, 'unbalanced braces').toBe(0);
  const quotes = text.replace(/\\[\s\S]/g, '').match(/"/g) ?? [];
  expect(quotes.length % 2, 'unbalanced string quotes').toBe(0);
}

describe('generateCompositeCedarPolicy', () => {
  it('emits only the default hook policies for empty findings', () => {
    const result = generateCompositeCedarPolicy({ repoName: 'empty/repo', findings: [] });
    expect(result.cedarText.startsWith('// Auto-synthesized ARX Ring-3 Cedar policy for empty/repo\n')).toBe(true);
    expect(result.policyCount).toBe(7); // the 7 DEFAULT_HOOK_CEDAR_POLICY policies, never fewer
    expect(result.ruleIdsCovered).toEqual([]);
    expect(result.cedarText).toContain('@id("allow-local-dev")\npermit(principal, action, resource);');
    expect(result.cedarText).toContain('@id("deny-credential-paths")');
    for (const id of ['deny-shell-rce-sinks', 'deny-cloud-metadata-ssrf', 'ask-external-egress', 'ask-destructive-tools', 'deny-path-traversal', 'deny-privileged-iam-mutation']) {
      expect(result.cedarText, id).not.toContain(`@id("${id}")`);
    }
    expect(result.cedarText.match(/@decision\("ask"\)/g)).toHaveLength(2); // default ask-network-egress + ask-destructive-command
    expectValidCedarStructure(result.cedarText, result.policyCount);
  });

  it('emits all conditional policies for full RCE+SSRF+HITL+FS+IAM findings', () => {
    const result = generateCompositeCedarPolicy(FULL_INPUT);
    expect(result.policyCount).toBe(13);
    for (const id of ALL_POLICY_IDS) expect(result.cedarText, id).toContain(`@id("${id}")`);
    expect(result.ruleIdsCovered).toEqual([
      'WF-CONFUSED-DEPUTY-IAM',
      'WF-CROSS-FILE-TAINT-RCE',
      'WF-CROSS-FILE-TAINT-SSRF',
      'WF-MISSING-HITL',
      'WF-OVERPRIVILEGED-AGENT',
      'WF-RCE-SHELL',
      'WF-SSRF-UNVALIDATED',
      'WF-UNRESTRICTED-FILESYSTEM-TOOL',
    ]);
    expect(result.cedarText).toContain('context.hosts.contains("169.254.169.254")');
    expect(result.cedarText).toContain('context.hosts.contains("metadata.google.internal")');
    expect(result.cedarText).toContain('context.hosts.contains("100.100.100.200")');
    expect(result.cedarText).toContain('context.segments like "*/../*"');
    expect(result.cedarText).toContain('context.text like "*administratoraccess*"');
    expect(result.cedarText).toContain('context.text like "*roles/owner*"');
    // ask policies are forbids annotated @decision("ask")
    expect(result.cedarText.match(/@decision\("ask"\)/g)).toHaveLength(4);
    expectValidCedarStructure(result.cedarText, result.policyCount);
  });

  it('triggers the same policies from the cross-file taint variants alone', () => {
    const rce = generateCompositeCedarPolicy({ repoName: 'r', findings: [finding('WF-CROSS-FILE-TAINT-RCE')] });
    expect(rce.cedarText).toContain('@id("deny-shell-rce-sinks")');
    expect(rce.ruleIdsCovered).toEqual(['WF-CROSS-FILE-TAINT-RCE']);
    const ssrf = generateCompositeCedarPolicy({ repoName: 'r', findings: [finding('WF-CROSS-FILE-TAINT-SSRF')] });
    expect(ssrf.cedarText).toContain('@id("deny-cloud-metadata-ssrf")');
    expect(ssrf.cedarText).toContain('@id("ask-external-egress")');
    expect(ssrf.ruleIdsCovered).toEqual(['WF-CROSS-FILE-TAINT-SSRF']);
  });

  it('gates destructive tools with special characters via Cedar string escaping', () => {
    const result = generateCompositeCedarPolicy({
      repoName: 'tools/repo',
      findings: [],
      discoveredTools: [
        { name: 'delete"prod\\db*', destructive: true },
        { name: 'wipe\tdb', destructive: true },
        { name: 'safe_read' },
      ],
    });
    expect(result.cedarText).toContain('@id("ask-destructive-tools")');
    expect(result.cedarText).toContain('@decision("ask")');
    expect(result.cedarText).toContain('resource.tool == "delete\\"prod\\\\db*"');
    expect(result.cedarText).toContain('context.text like "*delete\\"prod\\\\db\\**"');
    expect(result.cedarText).toContain('resource.tool == "wipe\\u{9}db"');
    expect(result.cedarText).not.toContain('safe_read');
    expect(result.ruleIdsCovered).toEqual([]);
    expectValidCedarStructure(result.cedarText, result.policyCount);
  });

  it('bakes the deduped lowercased allowHosts into ask-external-egress', () => {
    const result = generateCompositeCedarPolicy(FULL_INPUT);
    expect(result.cedarText).toContain('!["api.github.com", "registry.npmjs.org"].containsAll(context.hosts)');
    expect(result.cedarText).toContain('!context.allowHosts.containsAll(context.hosts)');
  });

  it('is deterministic: identical inputs produce byte-identical cedarText', () => {
    const a = generateCompositeCedarPolicy(FULL_INPUT);
    const b = generateCompositeCedarPolicy(FULL_INPUT);
    expect(a.cedarText).toBe(b.cedarText);
    expect(a.policyCount).toBe(b.policyCount);
    expect(a.ruleIdsCovered).toEqual(b.ruleIdsCovered);
  });

  it('contains no forbidden warranty wording and balanced Cedar syntax in every scenario', () => {
    const scenarios: CompositeCedarInput[] = [
      { repoName: 'empty', findings: [] },
      FULL_INPUT,
      { repoName: 'iam-only', findings: [finding('WF-OVERPRIVILEGED-AGENT')] },
      { repoName: 'fs-only', findings: [finding('WF-UNRESTRICTED-FILESYSTEM-TOOL')] },
      { repoName: 'tools-only', findings: [], discoveredTools: [{ name: 'rm_everything', destructive: true }] },
    ];
    for (const input of scenarios) {
      const result = generateCompositeCedarPolicy(input);
      for (const re of FORBIDDEN_WORDING) expect(re.test(result.cedarText), `${input.repoName}: ${re}`).toBe(false);
      expectValidCedarStructure(result.cedarText, result.policyCount);
    }
  });
});
