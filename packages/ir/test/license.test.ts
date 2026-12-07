import { describe, expect, it } from 'vitest';
import { classifyLicense, normalizeSpdx, tierForSpdx } from '../src/index.js';

describe('SPDX license classifier (ADR-004)', () => {
  it.each(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'CC0-1.0'])('%s → redistribute-hardened', (id) => {
    expect(classifyLicense(id)).toEqual({ spdxRaw: id, spdxNormalized: id, tier: 'redistribute-hardened' });
  });

  it.each(['GPL-3.0-only', 'GPL-2.0-or-later', 'AGPL-3.0-only', 'LGPL-2.1-only', 'MPL-2.0', 'GPL-2.0-only WITH Classpath-exception-2.0'])(
    '%s → attest+patch',
    (id) => expect(classifyLicense(id).tier).toBe('attest+patch'),
  );

  it.each([
    [null, null],
    [undefined, null],
    ['NOASSERTION', null],
    ['', null],
    ['other', null],
    ['CC-BY-4.0', 'CC-BY-4.0'],
    ['Unlicense', 'Unlicense'],
    ['LicenseRef-Custom', 'LicenseRef-Custom'],
  ])('%s → attest-only, raw preserved', (raw, normalized) => {
    expect(classifyLicense(raw)).toEqual({ spdxRaw: raw ?? null, spdxNormalized: normalized, tier: 'attest-only' });
  });

  it('normalizes case for allowlisted ids', () => {
    expect(normalizeSpdx(' mit ')).toBe('MIT');
    expect(normalizeSpdx('apache-2.0')).toBe('Apache-2.0');
  });

  it('frontmatter license never upgrades the tier; a recorded grant does', () => {
    expect(classifyLicense(null, { frontmatterLicense: 'MIT' })).toEqual({
      spdxRaw: null, spdxNormalized: null, tier: 'attest-only', frontmatterLicense: 'MIT',
    });
    expect(classifyLicense(null, { grantRef: 'grant-123' }).tier).toBe('redistribute-hardened');
  });

  it('simple expressions: OR takes most permissive, AND most restrictive, parens fail closed', () => {
    expect(tierForSpdx('MIT OR GPL-3.0-only')).toBe('redistribute-hardened');
    expect(tierForSpdx('MIT AND GPL-3.0-only')).toBe('attest+patch');
    expect(tierForSpdx('MIT AND CC-BY-4.0')).toBe('attest-only');
    expect(tierForSpdx('(MIT OR Apache-2.0)')).toBe('attest-only');
  });
});
