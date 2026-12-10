import { appendFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FindingProofSchema, verifyFindingGrounding, type ControlCitation, type ControlLookup } from '@arx-sec/verifier-kernel';
import { WF_RULE_IDS, WF_RULES } from '../src/rules.js';
import { draftCatalogLookup, listWorkflowFiles, scanWorkflowRepo, type WorkflowScanResult } from '../src/scanner.js';
import {
  FAKE,
  makeRepo,
  SAFE_PY_AGENT,
  SAFE_TS_SERVER,
  SAFE_WORKFLOW_YML,
  VULN_PY_AGENT,
  VULN_TS_SERVER,
  VULN_WORKFLOW_YML,
} from './helpers.js';

const VULN_FILES: Record<string, string> = {
  'src/server.ts': VULN_TS_SERVER,
  // CRLF on disk: proofs must still ground against the LF-normalized digest/excerpt.
  'agent/tools.py': VULN_PY_AGENT.replace(/\n/g, '\r\n'),
  '.github/workflows/agent.yml': VULN_WORKFLOW_YML,
  '.mcp.json': `{ "mcpServers": { "gh": { "command": "npx", "args": ["-y", "@acme/mcp-server@latest"], "env": { "GITHUB_TOKEN": "${FAKE.github}" } } } }\n`,
  'README.md': 'execSync(args.cmd) in docs is not scanned\n',
  // Unsanitized tool output interpolated into a `system` prompt (WF-PROMPT-INJECTION-SINK).
  'src/prompt.ts': "export function buildSystemPrompt(toolOutput: string) {\n  return { role: 'system', content: `Context: ${toolOutput}` };\n}\n",
  // Excluded by default walk rules:
  'node_modules/evil/index.js': "require('child_process'); execSync(x);\n",
  'dist/server.js': "require('child_process'); execSync(x);\n",
  'tests/fixture_tool.py': 'os.system(cmd)\n',
  'src/server.spec.ts': `const k = '${FAKE.openai}';\n`,
};

describe('grounding e2e: scanWorkflowRepo on a multi-language vulnerable repo', () => {
  let repo: ReturnType<typeof makeRepo>;
  let result: WorkflowScanResult;
  const lookup = draftCatalogLookup();

  beforeAll(() => {
    repo = makeRepo(VULN_FILES);
    result = scanWorkflowRepo(repo.root);
  });
  afterAll(() => repo.cleanup());

  it('walks only scannable, non-test, non-vendored files', () => {
    expect(listWorkflowFiles(repo.root)).toEqual(['.github/workflows/agent.yml', '.mcp.json', 'agent/tools.py', 'src/prompt.ts', 'src/server.ts']);
    expect(result.filesScanned).toBe(5);
    expect(result.findings.every((f) => !/node_modules|dist\/|tests\/|\.spec\./.test(f.path))).toBe(true);
  });

  it('detects all 10 WF-* rules and fails the gate', () => {
    expect(new Set(result.findings.map((f) => f.ruleId))).toEqual(new Set(Object.values(WF_RULE_IDS)));
    expect(result.verdict).toBe('FAIL_L1');
    expect(result.exitCode).toBe(2);
    expect(result.findingProofs).toHaveLength(result.findings.length);
    expect(result.droppedProofs).toEqual([]);
    expect(result.repoRoot).toBe(path.resolve(repo.root));
    expect(result.elapsedMs).toBeGreaterThanOrEqual(0);
  });

  it('100% of emitted FindingProofs pass FindingProofSchema and verifyFindingGrounding', () => {
    expect(result.findingProofs.length).toBeGreaterThanOrEqual(15);
    for (const proof of result.findingProofs) {
      expect(() => FindingProofSchema.parse(proof)).not.toThrow();
      const g = verifyFindingGrounding(proof, { repoRoot: repo.root, controlLookup: lookup });
      expect(g, proof.findingId).toEqual({ grounded: true, errors: [], verifiedSha256: proof.artifact.sha256 });
      expect(proof.controlCitations.length).toBeGreaterThan(0);
      for (const c of proof.controlCitations) expect(lookup.getControl(c.controlId)?.clauseRef).toBe(c.clauseRef);
    }
  });

  it('pins exact lines and verbatim excerpts across TS, Python (CRLF) and YAML', () => {
    const byId = new Map(result.findingProofs.map((p) => [p.findingId, p]));
    expect(byId.get('WF-RCE-SHELL:src/server.ts:8')?.artifact.verbatimExcerpt).toBe('  return execSync(args.cmd).toString();');
    expect(byId.get('WF-RCE-SHELL:agent/tools.py:9')?.artifact.verbatimExcerpt).toBe('    return subprocess.run(cmd, shell=True, capture_output=True)');
    expect(byId.get('WF-OVERPRIVILEGED-AGENT:.github/workflows/agent.yml:3')?.artifact.verbatimExcerpt).toBe('permissions: write-all');
    expect(byId.get('WF-MUTABLE-SUPPLY-CHAIN:.github/workflows/agent.yml:8')?.artifact.verbatimExcerpt).toBe('      - uses: actions/checkout@main');
    expect(byId.has('WF-MUTABLE-SUPPLY-CHAIN:.mcp.json:1')).toBe(true);
  });

  it('keeps secret excerpts disk-exact while redacting observedOutput and findings evidence', () => {
    const secrets = result.findingProofs.filter((p) => p.ruleId === WF_RULE_IDS.HARDCODED_SECRET);
    expect(secrets.map((p) => p.artifact.path).sort()).toEqual(['.mcp.json', 'src/server.ts']);
    for (const p of secrets) {
      expect(p.reproducer.observedOutput).toContain('[REDACTED');
      expect(p.reproducer.observedOutput).not.toMatch(new RegExp(`${FAKE.openai}|${FAKE.github}`));
    }
    const evidence = result.findings.map((f) => f.evidence).join('\n');
    expect(evidence).not.toContain(FAKE.openai);
    expect(evidence).not.toContain(FAKE.github);
  });

  it('proofs are disk-grounded: tampering with a file after the scan breaks grounding', () => {
    const tampered = makeRepo(VULN_FILES);
    try {
      const r = scanWorkflowRepo(tampered.root);
      appendFileSync(path.join(tampered.root, 'src/server.ts'), '// edited\n');
      const proof = r.findingProofs.find((p) => p.artifact.path === 'src/server.ts');
      const g = verifyFindingGrounding(proof, { repoRoot: tampered.root, controlLookup: lookup });
      expect(g.grounded).toBe(false);
      expect(g.errors.join(' ')).toMatch(/sha256/);
    } finally {
      tampered.cleanup();
    }
  });

  it('includeTests: true also scans test files', () => {
    const r = scanWorkflowRepo(repo.root, { includeTests: true });
    expect(r.filesScanned).toBe(7);
    expect(r.findings.some((f) => f.path === 'src/server.spec.ts' && f.ruleId === WF_RULE_IDS.HARDCODED_SECRET)).toBe(true);
  });

  it('cites only through a supplied ControlLookup and drops uncitable matches', () => {
    const only: Record<string, ControlCitation> = {};
    for (const id of ['OWASP-ASI05', 'SOC2-CC6.1']) {
      const c = lookup.getControl(id);
      if (c) only[id] = c;
    }
    const narrow: ControlLookup = { getControl: (id) => only[id] ?? null };
    const r = scanWorkflowRepo(repo.root, { controlLookup: narrow });
    for (const p of r.findingProofs) {
      expect(p.controlCitations.every((c) => c.controlId in only)).toBe(true);
      expect(verifyFindingGrounding(p, { repoRoot: repo.root, controlLookup: narrow }).grounded).toBe(true);
    }
    // Supply-chain and audit rules map to neither control -> dropped, never emitted uncited.
    const uncited = WF_RULES.filter((rule) => !rule.controlIds.some((id) => id in only)).map((rule) => rule.id);
    expect(uncited.sort()).toEqual([WF_RULE_IDS.MISSING_AUDIT_LOG, WF_RULE_IDS.MUTABLE_SUPPLY_CHAIN].sort());
    expect(r.findings.some((f) => uncited.includes(f.ruleId as never))).toBe(false);
    expect(r.droppedProofs.length).toBeGreaterThan(0);
  });
});

describe('grounding e2e: hardened repo', () => {
  it('emits zero findings / zero proofs and passes the gate', () => {
    const repo = makeRepo({
      'src/server.ts': SAFE_TS_SERVER,
      'agent/tools.py': SAFE_PY_AGENT,
      '.github/workflows/agent.yml': SAFE_WORKFLOW_YML,
      '.mcp.json': '{ "mcpServers": { "gh": { "command": "npx", "args": ["-y", "@acme/mcp-server@1.4.2"], "env": { "GITHUB_TOKEN": "${GITHUB_TOKEN}" } } } }\n',
    });
    try {
      const r = scanWorkflowRepo(repo.root);
      expect(r.filesScanned).toBe(4);
      expect(r.findings).toEqual([]);
      expect(r.findingProofs).toEqual([]);
      expect(r.verdict).toBe('PASS');
      expect(r.exitCode).toBe(0);
    } finally {
      repo.cleanup();
    }
  });
});
