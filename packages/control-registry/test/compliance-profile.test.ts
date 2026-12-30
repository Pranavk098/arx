import { describe, expect, it } from 'vitest';
import { generateScopeKeyPair, signWaiver, parseComplianceProfile, renderComplianceProfileYaml, ComplianceProfileError, type ComplianceProfileErrorCode } from '../src/applicability/index.js';

const author = generateScopeKeyPair();
const approver = generateScopeKeyPair();

function pemBlockLines(pem: string, indent: string): string[] {
  return pem.trimEnd().split(/\r?\n/).map((line) => `${indent}${line}`);
}

const waiver = signWaiver(
  {
    schemaVersion: 'arx.scope.waiver/1',
    waiverId: 'waiver-001',
    profileId: 'acme-prod',
    assetIds: [`aid1_${'a'.repeat(64)}`],
    requirementIds: ['SOC2-CC6.1'],
    ruleTableDigest: 'b'.repeat(64),
    owner: 'sec-eng',
    justification: 'Retired asset excluded under change-board record 4711 for this cycle.',
    issuedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2026-12-31T00:00:00.000Z',
  },
  approver.privateKeyPem,
  { signedAt: '2026-01-01T00:00:00.000Z' },
);

function validYaml(): string {
  return [
    'version: 1',
    'profileId: acme-prod',
    'tenant: acme',
    'frameworks:',
    '  - SOC 2',
    'declarations:',
    '  environments: [prod]',
    '  jurisdictions: [us]',
    '  dataClasses: [confidential]',
    'assetSelectors:',
    '  - id: main-repos',
    '    sourceType: git-repo',
    '    sourceAccount: acme-org',
    '    includePrefixes:',
    '      - github.com/acme/',
    'ruleTables:',
    '  - tableId: soc2-cc61',
    '    path: compliance/rules/soc2-cc61.yaml',
    `    sha256: ${'c'.repeat(64)}`,
    'trust:',
    '  signingKeys:',
    '    - keyId: ' + author.keyId,
    '      publicKeyPem: |',
    ...pemBlockLines(author.publicKeyPem, '        '),
    '      roles: [rule-author, approver]',
    'waivers:',
    '  - ' + JSON.stringify(waiver),
    'limitations:',
    '  - Scope decisions are empirical evidence, not attestation.',
  ].join('\n') + '\n';
}

function expectError(code: ComplianceProfileErrorCode, fn: () => unknown): void {
  let caught: unknown = null;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught, `expected a ${code} error`).toBeInstanceOf(ComplianceProfileError);
  expect((caught as ComplianceProfileError).code).toBe(code);
}

describe('parseComplianceProfile', () => {
  it('parses a valid arx.compliance.yaml', () => {
    const profile = parseComplianceProfile(validYaml());
    expect(profile.profileId).toBe('acme-prod');
    expect(profile.ruleTables[0]?.path).toBe('compliance/rules/soc2-cc61.yaml');
    expect(profile.trust.signingKeys[0]?.keyId).toBe(author.keyId);
    expect(profile.waivers).toHaveLength(1);
    expect(profile.waivers[0]?.waiverId).toBe('waiver-001');
  });

  it('accepts CRLF and LF identically (L-001)', () => {
    const lf = validYaml();
    const crlf = lf.replace(/\n/g, '\r\n');
    expect(parseComplianceProfile(crlf)).toEqual(parseComplianceProfile(lf));
  });

  it('rejects duplicate YAML keys and anchors/aliases', () => {
    expectError('YAML_SYNTAX', () => parseComplianceProfile(validYaml() + 'tenant: other\n'));
    expectError('YAML_SYNTAX', () =>
      parseComplianceProfile(
        'defaults: &d\n  id: main-repos\n' + validYaml().replace('  - id: main-repos', '  - <<: *d'),
      ),
    );
  });

  it('rejects profiles above the 1 MiB cap', () => {
    const padded = `# ${'y'.repeat(1_048_560)}\n` + validYaml();
    expectError('SIZE_LIMIT', () => parseComplianceProfile(padded));
  });

  it('rejects inline exclude keys anywhere (include-only selectors, signed-only waivers)', () => {
    expectError('SCHEMA_INVALID', () => parseComplianceProfile(validYaml().replace('limitations:', 'exclude: [svc-old]\nlimitations:')));
    expectError('SCHEMA_INVALID', () => parseComplianceProfile(validYaml().replace('    includePrefixes:', '    excludePrefixes: [x]\n    includePrefixes:')));
    const unsigned = { ...waiver } as Record<string, unknown>;
    delete unsigned.signature;
    expectError('SCHEMA_INVALID', () => parseComplianceProfile(validYaml().replace('  - ' + JSON.stringify(waiver), '  - ' + JSON.stringify(unsigned))));
  });

  it('requires non-empty limitations', () => {
    expectError('SCHEMA_INVALID', () => parseComplianceProfile(validYaml().replace('  - Scope decisions are empirical evidence, not attestation.', '')));
    expectError('SCHEMA_INVALID', () => parseComplianceProfile(validYaml().replace('limitations:\n  - Scope decisions are empirical evidence, not attestation.', 'limitations: []')));
  });

  it('rejects absolute, drive-letter, backslash, and .. paths in ruleTables[].path', () => {
    for (const bad of ['../rules/x.yaml', '/etc/rules/x.yaml', 'C:\\rules\\x.yaml', 'rules\\x.yaml', 'compliance/../evil.yaml']) {
      expectError('PATH_TRAVERSAL', () =>
        parseComplianceProfile(validYaml().replace('path: compliance/rules/soc2-cc61.yaml', `path: ${JSON.stringify(bad)}`)),
      );
    }
    expect(() => parseComplianceProfile(validYaml(), { repoRoot: process.cwd() })).not.toThrow();
  });

  it('rejects a trust key whose keyId does not match its public key', () => {
    const flipped = author.keyId.slice(0, 63) + (author.keyId[63] === 'a' ? 'b' : 'a');
    const mutated = validYaml().replace('keyId: ' + author.keyId, 'keyId: ' + flipped);
    expectError('KEY_ID_MISMATCH', () => parseComplianceProfile(mutated));
  });

  it('runs the I-3 wording scan across every nested field', () => {
    const forbidden: Array<[string, string]> = [
      ['limitations', 'This profile guarantees compliant outcomes.'],
      ['framework', 'HIPAA-certified scope'],
      ['dataClass', 'SOC 2 certified workloads'],
      ['jurisdiction', 'legally certified jurisdictions'],
      ['environment', 'audit-ready production'],
    ];
    for (const [where, value] of forbidden) {
      let yamlText = validYaml();
      switch (where) {
        case 'limitations':
          yamlText = yamlText.replace('  - Scope decisions are empirical evidence, not attestation.', `  - ${JSON.stringify(value)}`);
          break;
        case 'framework':
          yamlText = yamlText.replace('  - SOC 2', `  - ${JSON.stringify(value)}`);
          break;
        case 'dataClass':
          yamlText = yamlText.replace('dataClasses: [confidential]', `dataClasses: [confidential, ${JSON.stringify(value)}]`);
          break;
        case 'jurisdiction':
          yamlText = yamlText.replace('jurisdictions: [us]', `jurisdictions: [us, ${JSON.stringify(value)}]`);
          break;
        case 'environment':
          yamlText = yamlText.replace('environments: [prod]', `environments: [prod, ${JSON.stringify(value)}]`);
          break;
      }
      expectError('FORBIDDEN_WORDING', () => parseComplianceProfile(yamlText));
    }
    // and inside nested waiver justification too
    const tainted = { ...waiver, justification: 'Scope is guaranteed compliant by policy.' };
    expectError('FORBIDDEN_WORDING', () => parseComplianceProfile(validYaml().replace(JSON.stringify(waiver), JSON.stringify(tainted))));
  });
});

describe('renderComplianceProfileYaml', () => {
  it('round-trips and is byte-deterministic', () => {
    const profile = parseComplianceProfile(validYaml());
    const rendered = renderComplianceProfileYaml(profile);
    expect(parseComplianceProfile(rendered)).toEqual(profile);
    expect(renderComplianceProfileYaml(parseComplianceProfile(rendered))).toBe(rendered);
    expect(rendered).not.toMatch(/\r/);
  });
});
