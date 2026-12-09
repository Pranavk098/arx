import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { ControlRegistry, generateCatalogKeyPair, signControlCatalog, verifyControlCatalog } from '../src/index.js';
import { catalog, record } from './helpers.js';

describe('control catalog signing', () => {
  it('signs and verifies catalogs with Ed25519', () => {
    const keys = generateCatalogKeyPair();
    const signed = signControlCatalog(catalog(), keys.privateKey, { keyId: 'test-key' });
    expect(verifyControlCatalog(signed, keys.publicKey)).toBe(true);
  });

  it('rejects a one-byte-field mutation, a wrong key, and non-canonical base64', () => {
    const keys = generateCatalogKeyPair();
    const signed = signControlCatalog(catalog(), keys.privateKey, { keyId: 'test-key' });
    const mutations = [
      (control: typeof signed.catalog.controls[number]) => { control.controlId += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.framework += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.version += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.agency += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.clauseRef += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.exactRequirementSummary += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.verifiableChecks.push('x'); },
      (control: typeof signed.catalog.controls[number]) => { control.evidenceLimitations += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.lastReviewedDate = '2026-12-09'; },
      (control: typeof signed.catalog.controls[number]) => { control.reviewer.id += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.reviewer.role += 'x'; },
      (control: typeof signed.catalog.controls[number]) => { control.reviewStatus = 'draft'; },
      (control: typeof signed.catalog.controls[number]) => { control.sourceUrl = 'https://example.com/'; },
    ];
    for (const mutate of mutations) {
      const tampered = structuredClone(signed);
      mutate(tampered.catalog.controls[0]!);
      expect(verifyControlCatalog(tampered, keys.publicKey)).toBe(false);
    }
    const wrongKeys = generateCatalogKeyPair();
    expect(verifyControlCatalog(signed, wrongKeys.publicKey)).toBe(false);
    expect(verifyControlCatalog({ ...signed, signature: { ...signed.signature, signatureBase64: `${signed.signature.signatureBase64}=` } }, keys.publicKey)).toBe(false);
  });

  it('does not treat a signed draft as an authoritative catalog', () => {
    const keys = generateCatalogKeyPair();
    const signed = signControlCatalog(catalog([record({ reviewStatus: 'draft' })]), keys.privateKey, { keyId: 'test-key' });
    expect(verifyControlCatalog(signed, keys.publicKey)).toBe(false);
    const registry = new ControlRegistry(signed, keys.publicKey);
    expect(() => registry.assertControlExists('SOC2-CC6.1')).toThrowError(
      expect.objectContaining({ code: 'UNREVIEWED_CONTROL' }),
    );
  });

  it('refuses to create a signed default release while the checked-in source is a draft', () => {
    const sourcePath = path.resolve(import.meta.dirname, '../catalogs/arx-enterprise-controls.v1.json');
    const source = JSON.parse(readFileSync(sourcePath, 'utf8')) as {
      controls: { controlId: string; framework: string; verifiableChecks: string[]; reviewStatus: string }[];
    };
    expect(source.controls.length).toBeGreaterThanOrEqual(24);
    expect(source.controls.every((control) => control.reviewStatus === 'draft')).toBe(true);
    expect(new Set(source.controls.map((control) => control.framework)).size).toBeGreaterThanOrEqual(8);
    const checks = new Set(source.controls.flatMap((control) => control.verifiableChecks));
    for (const rule of [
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
    ]) expect(checks.has(rule), rule).toBe(true);
  });
});
