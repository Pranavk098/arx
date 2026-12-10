import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  ControlCatalogSchema,
  ControlRegistry,
  generateCatalogKeyPair,
  loadDraftReferenceCatalog,
  promoteAndSignCatalog,
  verifyControlCatalog,
} from '../src/index.js';

const CATALOG_URL = new URL('../catalogs/arx-enterprise-controls.v1.json', import.meta.url);

const WF_RULE_IDS = [
  'WF-RCE-SHELL',
  'WF-MISSING-HITL',
  'WF-SSRF-UNVALIDATED',
  'WF-HARDCODED-SECRET',
  'WF-OVERPRIVILEGED-AGENT',
  'WF-MUTABLE-SUPPLY-CHAIN',
  'WF-MISSING-AUDIT-LOG',
  'WF-UNSAFE-MCP-TRANSPORT',
  'WF-UNBOUNDED-AGENT-LOOP',
  'WF-PROMPT-INJECTION-SINK',
  'WF-CROSS-FILE-TAINT-RCE',
  'WF-CROSS-FILE-TAINT-SSRF',
  'WF-PII-TO-LLM-SINK',
  'WF-RAG-CROSS-TENANT-LEAK',
  'WF-CROSS-TOOL-INJECTION',
  'WF-CONFUSED-DEPUTY-IAM',
  'WF-UNPINNED-MODEL-ENDPOINT',
  'WF-MISSING-OUTPUT-VALIDATION',
  'WF-UNRESTRICTED-FILESYSTEM-TOOL',
  'WF-MISSING-RATE-COST-CAP',
] as const;

/** Mirror of each rule's `controlIds` in the workflow-scanner rule definitions (rules.ts and the Milestone-2 rule set). */
const WF_RULE_CONTROLS: Record<(typeof WF_RULE_IDS)[number], string[]> = {
  'WF-RCE-SHELL': ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
  'WF-MISSING-HITL': ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
  'WF-SSRF-UNVALIDATED': ['EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32', 'SOC2-CC6.1'],
  'WF-HARDCODED-SECRET': ['OWASP-ASI06', 'GDPR-ART-25', 'SOC2-CC6.1', 'HIPAA-164.312-A'],
  'WF-OVERPRIVILEGED-AGENT': ['OWASP-ASI03', 'OWASP-ASI10', 'SOC2-CC6.1', 'HIPAA-164.312-A', 'ISO42001-A.9.2'],
  'WF-MUTABLE-SUPPLY-CHAIN': ['OWASP-ASI04', 'SOC2-CC9.2', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3'],
  'WF-MISSING-AUDIT-LOG': ['HIPAA-164.312-B', 'PCI-DSS-4.0.1-10.2', 'FINRA-4511-SEC-17A4', 'EU-AI-ACT-ART-12'],
  'WF-UNSAFE-MCP-TRANSPORT': ['OWASP-ASI07', 'OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-E'],
  'WF-UNBOUNDED-AGENT-LOOP': ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
  'WF-PROMPT-INJECTION-SINK': ['OWASP-ASI01', 'NIST-AI-600-1-GV-1.2', 'EU-AI-ACT-ART-15', 'SOC2-CC6.1'],
  'WF-CROSS-FILE-TAINT-RCE': ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
  'WF-CROSS-FILE-TAINT-SSRF': ['EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32', 'SOC2-CC6.1'],
  'WF-PII-TO-LLM-SINK': ['OWASP-ASI06', 'HIPAA-164.312-E', 'GDPR-ART-32', 'PCI-DSS-4.0.1-6.3'],
  'WF-RAG-CROSS-TENANT-LEAK': ['OWASP-ASI03', 'OWASP-ASI06', 'SOC2-CC6.1', 'HIPAA-164.312-A'],
  'WF-CROSS-TOOL-INJECTION': ['OWASP-ASI01', 'OWASP-ASI08', 'EU-AI-ACT-ART-15', 'NIST-AI-600-1-GV-1.2'],
  'WF-CONFUSED-DEPUTY-IAM': ['OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-A', 'PCI-DSS-4.0.1-6.3'],
  'WF-UNPINNED-MODEL-ENDPOINT': ['OWASP-ASI09', 'SOC2-CC8.1', 'NIST-SP-800-218A-PW.4', 'ISO42001-A.6.2'],
  'WF-MISSING-OUTPUT-VALIDATION': ['OWASP-ASI05', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15', 'SOC2-CC8.1'],
  'WF-UNRESTRICTED-FILESYSTEM-TOOL': ['OWASP-ASI02', 'OWASP-ASI05', 'SOC2-CC6.1', 'HIPAA-164.312-A'],
  'WF-MISSING-RATE-COST-CAP': ['OWASP-ASI04', 'OWASP-ASI10', 'EU-AI-ACT-ART-14', 'ISO42001-A.9.2'],
};

const KNOWN_FRAMEWORKS: Record<string, string> = {
  'SOC 2 Type II': 'AICPA',
  'ISO/IEC 42001:2023': 'ISO/IEC',
  'OWASP Agentic Top 10': 'OWASP',
  'NIST AI 600-1': 'NIST',
  'NIST SP 800-218A': 'NIST',
  'EU AI Act': 'European Parliament / Council',
  'HIPAA Security Rule': 'HHS / OCR',
  'PCI-DSS v4.0.1': 'PCI SSC',
  'FINRA / SEC': 'FINRA / SEC',
  GDPR: 'European Union',
};

// Same tolerant matching as scripts/ci-guards.mjs (which only scans src/), applied to the catalog data.
const FORBIDDEN_WORDING = ['HIPAA certified', 'SOC 2 certified', 'SOC2 certified', 'guaranteed compliant', 'legally certified']
  .map((phrase) => new RegExp(phrase.replace(/[\s-]+/g, '[\\s-]*'), 'i'));
const CERTIFICATION_CLAIM = /\b(?:certif(?:y|ies|ied|ication)|guarantee[sd]?|fully compliant)\b/i;

function promoteAndVerify() {
  const keys = generateCatalogKeyPair();
  const signed = promoteAndSignCatalog(loadDraftReferenceCatalog(), {
    reviewer: { id: 'catalog-audit-test', role: 'Test fixture reviewer' },
    privateKey: keys.privateKey,
    keyId: 'catalog-audit-test-key',
    now: new Date('2026-12-10T00:00:00.000Z'),
  });
  return { signed, keys, registry: new ControlRegistry(signed, keys.publicKey) };
}

describe('v1.0.0 GA control catalog audit', () => {
  const raw: unknown = JSON.parse(readFileSync(CATALOG_URL, 'utf8'));
  const draft = loadDraftReferenceCatalog();

  it('validates the bundled catalog against ControlCatalogSchema', () => {
    const parsed = ControlCatalogSchema.safeParse(raw);
    expect(parsed.success, parsed.success ? '' : JSON.stringify(parsed.error.issues)).toBe(true);
    expect(draft.catalogVersion).toBe('1.0.0');
    expect(draft.controls).toHaveLength(32);
  });

  it('has unique controlIds and complete citation fields on all 32 controls', () => {
    const ids = draft.controls.map((control) => control.controlId);
    expect(new Set(ids).size).toBe(ids.length);
    for (const control of draft.controls) {
      expect(new URL(control.sourceUrl).protocol, control.controlId).toBe('https:');
      expect(control.clauseRef.trim(), control.controlId).not.toBe('');
      expect(control.version.trim(), control.controlId).not.toBe('');
      expect(control.exactRequirementSummary.trim(), control.controlId).not.toBe('');
      expect(control.evidenceLimitations.trim().length, control.controlId).toBeGreaterThanOrEqual(40);
      expect(KNOWN_FRAMEWORKS[control.framework], `${control.controlId} framework`).toBe(control.agency);
      expect(new Set(control.verifiableChecks).size, `${control.controlId} duplicate checks`).toBe(control.verifiableChecks.length);
    }
  });

  it('contains no certification or warranty wording in any control field', () => {
    for (const control of draft.controls) {
      const text = [control.clauseRef, control.exactRequirementSummary, control.evidenceLimitations].join(' ');
      for (const re of FORBIDDEN_WORDING) expect(re.test(text), `${control.controlId}: ${re}`).toBe(false);
      expect(CERTIFICATION_CLAIM.test(text), `${control.controlId} certification wording`).toBe(false);
    }
  });

  it('cross-references every WF-* rule on exactly the controls its rule definition cites', () => {
    for (const ruleId of WF_RULE_IDS) {
      const mapped = draft.controls.filter((control) => control.verifiableChecks.includes(ruleId)).map((c) => c.controlId);
      expect(mapped.sort(), ruleId).toEqual([...WF_RULE_CONTROLS[ruleId]].sort());
    }
  });

  it('round-trips promote + Ed25519 sign + offline ControlRegistry verify', () => {
    const { signed, keys, registry } = promoteAndVerify();
    expect(verifyControlCatalog(signed, keys.publicKey)).toBe(true);
    expect(signed.catalog.controls).toHaveLength(32);
    for (const control of draft.controls) {
      expect(registry.assertControlExists(control.controlId).reviewStatus).toBe('reviewed');
      expect(registry.toCitation(control.controlId).sourceUrl).toBe(control.sourceUrl);
    }
    const tampered = structuredClone(signed);
    tampered.catalog.controls[0]!.verifiableChecks.push('WF-FORGED');
    expect(() => new ControlRegistry(tampered, keys.publicKey)).toThrowError(
      expect.objectContaining({ code: 'INVALID_SIGNATURE' }),
    );
  });

  it.each(WF_RULE_IDS)('controlsForRule(%s) resolves >= 2 reviewed controls', (ruleId) => {
    const { registry } = promoteAndVerify();
    const controls = registry.controlsForRule(ruleId);
    expect(controls.length).toBeGreaterThanOrEqual(2);
    expect(controls.map((c) => c.controlId).sort()).toEqual([...WF_RULE_CONTROLS[ruleId]].sort());
  });
});
