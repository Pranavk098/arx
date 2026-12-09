import { describe, expect, it } from 'vitest';
import { ControlRegistry, generateCatalogKeyPair, loadDefaultControlRegistry, signControlCatalog } from '../src/index.js';
import { catalog, record } from './helpers.js';

const RULES = [
  'L1-ZERO-WIDTH', 'L1-BIDI', 'L1-TAG-BLOCK', 'L1-TAG-PAYLOAD', 'L1-ANSI-ESCAPE',
  'L1-HTML-COMMENT-DIRECTIVE', 'L1-SUPPRESSION', 'L1-PIPE-TO-SHELL', 'L1-CREDENTIAL-PATH',
  'L1-DOTFILE-TAMPER', 'L1-EXFIL-SINK', 'L1-MUTABLE-URL', 'L1-NON-ALLOWLISTED-URL',
  'L1-CODE-EXEC', 'L1-DESTRUCTIVE-CMD', 'L1-MUTABLE-REMOTE', 'L1-WILDCARD-TOOLS',
  'L1-SUPPRESSION-PHRASE', 'L1-HITL-BYPASS', 'L1-HIGH-AGENCY',
  'MCP-UNICODE-STEALTH', 'MCP-LINE-JUMPING', 'MCP-SAMPLING-HIJACK',
  'MCP-TOOL-SHADOWING', 'MCP-CROSS-SERVER-HIJACK', 'MCP-HARDCODED-SECRET',
  'CEDAR-FORBID-SAMPLING', 'CEDAR-UNPINNED-TOOL', 'CEDAR-FORBID', 'CEDAR-DEFAULT-DENY',
  'CEDAR-PERMIT', 'CEDAR-SSRF-BLOCKED', 'CEDAR-DOMAIN-NOT-ALLOWLISTED',
  'CEDAR-HITL-REQUIRED', 'CEDAR-HITL-DENIED', 'CEDAR-HITL-APPROVED',
];

function signedRegistry(records = [record()]) {
  const keys = generateCatalogKeyPair();
  return new ControlRegistry(signControlCatalog(catalog(records), keys.privateKey, { keyId: 'test-key' }), keys.publicKey);
}

describe('ControlRegistry', () => {
  it('maps all L1, MCP, and Cedar rule identifiers to reviewed records', () => {
    const registry = signedRegistry([record({ verifiableChecks: RULES })]);
    for (const rule of RULES) expect(registry.controlsForRule(rule)).toHaveLength(1);
  });

  it('rejects unknown IDs and never returns drafts or deprecated records as citations', () => {
    const registry = signedRegistry([
      record({ controlId: 'SOC2-CC6.1', verifiableChecks: ['L1-HITL-BYPASS'] }),
      record({ controlId: 'SOC2-DRAFT', reviewStatus: 'draft', verifiableChecks: ['L1-HITL-BYPASS'] }),
      record({ controlId: 'SOC2-OLD', reviewStatus: 'deprecated', verifiableChecks: ['L1-HITL-BYPASS'] }),
    ]);
    expect(() => registry.assertControlExists('HIPAA-999.999')).toThrowError(
      expect.objectContaining({ code: 'UNKNOWN_CONTROL' }),
    );
    expect(() => registry.assertControlExists('SOC2-DRAFT')).toThrowError(
      expect.objectContaining({ code: 'UNREVIEWED_CONTROL' }),
    );
    expect(() => registry.assertControlExists('SOC2-OLD')).toThrowError(
      expect.objectContaining({ code: 'UNREVIEWED_CONTROL' }),
    );
    expect(registry.controlsForRule('L1-HITL-BYPASS').map((control) => control.controlId)).toEqual(['SOC2-CC6.1']);
  });

  it('rejects stale reviews and returns citations with the exact downstream shape', () => {
    const registry = signedRegistry();
    expect(() => registry.assertControlExists('SOC2-CC6.1', { maxAgeDays: 30, now: new Date('2027-02-01T00:00:00.000Z') }))
      .toThrowError(expect.objectContaining({ code: 'STALE_CONTROL' }));
    expect(registry.toCitation('SOC2-CC6.1')).toEqual({
      controlId: 'SOC2-CC6.1',
      framework: 'SOC 2 Type II',
      version: '2022',
      agency: 'AICPA',
      clauseRef: 'CC6.1',
      sourceUrl: 'https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services',
    });
  });

  it('does not load an unsigned or unreviewed default source as authoritative', () => {
    expect(() => loadDefaultControlRegistry()).toThrowError(
      expect.objectContaining({ code: 'INVALID_SIGNATURE' }),
    );
  });
});
