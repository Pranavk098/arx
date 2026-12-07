import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { AttestationBundleSchema, EVIDENCE_DISCLAIMER, type CapabilityIR, type HardeningPatch } from '@skillforge/ir';
import { hardenSkill } from '@skillforge/hardener';
import {
  BUNDLE_FILES,
  createAttestationBundle,
  generateSigningKeyPair,
  readAttestationBundle,
  verifyAttestationBundle,
  type BundleFileName,
  type CreateAttestationBundleResult,
  type SigningKeyPair,
} from '../src/index.js';
import { fixtureDir, ingestFixture, makeScorecard, NOW } from './helpers.js';

const FORBIDDEN_WORDING = /certified|guaranteed|compliant\b/i;

/** Copies the pristine bundle into a fresh dir and applies a 1-byte edit to `file` at the first `needle`. */
function tamperedCopy(src: string, file: BundleFileName, mutate: (text: string) => string): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'sf-attest-tamper-'));
  for (const name of Object.values(BUNDLE_FILES)) {
    const text = readFileSync(path.join(src, name), 'utf8');
    writeFileSync(path.join(dir, name), name === file ? mutate(text) : text, 'utf8');
  }
  const before = readFileSync(path.join(src, file));
  const after = readFileSync(path.join(dir, file));
  expect(after.length, `${file} tamper keeps length`).toBe(before.length);
  expect([...before].filter((b, i) => b !== after[i]).length, `${file} differs by exactly 1 byte`).toBe(1);
  return dir;
}

function replaceCharAt(text: string, at: number, ch: string): string {
  expect(at).toBeGreaterThanOrEqual(0);
  expect(text[at]).not.toBe(ch);
  return text.slice(0, at) + ch + text.slice(at + 1);
}

describe('offline attestation bundle round-trip on real deploy-to-vercel', () => {
  let ir: CapabilityIR;
  let patch: HardeningPatch;
  let keys: SigningKeyPair;
  let created: CreateAttestationBundleResult;
  let dir: string;

  beforeAll(async () => {
    ir = await ingestFixture(fixtureDir('deploy-to-vercel'));
    patch = (await hardenSkill({ ir, skillDir: fixtureDir('deploy-to-vercel'), now: NOW })).patch;
    keys = generateSigningKeyPair('ed25519');
    dir = path.join(mkdtempSync(path.join(tmpdir(), 'sf-attest-')), 'bundle');
    created = createAttestationBundle({
      irs: [ir],
      scorecard: makeScorecard(ir.id),
      patch,
      signer: { privateKeyPem: keys.privateKeyPem },
      now: NOW,
      outputDir: dir,
    });
  });

  it('writes 5 canonical LF-terminated JSON files and a schema-valid bundle.json', () => {
    const files = readAttestationBundle(dir);
    expect(Object.keys(files).sort()).toEqual(Object.values(BUNDLE_FILES).sort());
    for (const [name, text] of Object.entries(files)) {
      expect(text, name).toBe(created.files[name as BundleFileName]);
      expect(text!.endsWith('}\n'), name).toBe(true);
      expect(text!.includes('\r'), name).toBe(false);
      expect(FORBIDDEN_WORDING.test(text!), `${name} legal wording`).toBe(false);
    }
    const bundle = AttestationBundleSchema.parse(JSON.parse(files['bundle.json']!));
    expect(bundle.evidenceDisclaimer).toBe(EVIDENCE_DISCLAIMER);
    expect(bundle.subject.irId).toBe(ir.id);
    expect(bundle.subject.patchDigestSha256).toBe(patch.patchDigestSha256);
    expect(bundle.dsse.signingMode).toBe('offline-key');
    expect(bundle.dsse.rekorLogIndex).toBeNull();
  });

  it('emits CycloneDX 1.6, SLSA v1 and in-toto v1 documents', () => {
    const { aibom, provenance, statement, envelope } = created;
    expect(aibom.bomFormat).toBe('CycloneDX');
    expect(aibom.specVersion).toBe('1.6');
    expect(aibom.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(aibom.metadata.tools.components[0]!.name).toBe('skillforge');
    const comp = aibom.components[0]!;
    expect(comp.name).toBe('deploy-to-vercel');
    expect(comp.licenses).toBeUndefined();
    expect(comp.properties).toEqual(expect.arrayContaining([{ name: 'skillforge:license.spdxNormalized', value: 'null' }, { name: 'skillforge:ir.id', value: ir.id }]));
    expect(comp.components![0]!.hashes![0]).toEqual({ alg: 'SHA-256', content: ir.source.entrypoint.sha256 });
    expect(comp.externalReferences!.length).toBe(ir.externalUrls.length);

    expect(provenance._type).toBe('https://in-toto.io/Statement/v1');
    expect(provenance.predicateType).toBe('https://slsa.dev/provenance/v1');
    expect(provenance.predicate.buildDefinition.externalParameters.harness).toMatchObject({ id: 'opencode', modelSnapshot: 'deepseek-v4-pro' });
    expect(provenance.predicate.buildDefinition.externalParameters.isolation).toMatchObject({ backend: 'docker' });
    expect(provenance.predicate.runDetails.byproducts[0]!.annotations).toMatchObject({ totalTrials: 6, validTrials: 5, nonZeroExitExcluded: 1 });

    expect(statement._type).toBe('https://in-toto.io/Statement/v1');
    expect(statement.predicateType).toBe('https://skillforge.dev/attestation/delta-scorecard/v0.1');
    expect(statement.subject.map((s) => s.digest.sha256)).toEqual([ir.id, patch.patchDigestSha256]);
    expect(statement.predicate.evidenceDisclaimer).toBe(EVIDENCE_DISCLAIMER);
    expect(envelope.payloadType).toBe('application/vnd.in-toto+json');
  });

  it('verifies the pristine bundle from disk (Ed25519, exit 0)', () => {
    const r = verifyAttestationBundle(dir, { publicKeyPem: keys.publicKeyPem });
    expect(r.errors).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.exitCode).toBe(0);
    expect(r.bundle?.subject.irId).toBe(ir.id);
    expect(r.checks.find((c) => c.name === 'dsse-signature')?.ok).toBe(true);
  });

  const attacks: [string, (src: string) => string][] = [
    ['tamper aibom.cdx.json', (src) => tamperedCopy(src, 'aibom.cdx.json', (t) => replaceCharAt(t, t.indexOf('deploy-to-vercel'), 'D'))],
    ['tamper provenance.slsa.json', (src) => tamperedCopy(src, 'provenance.slsa.json', (t) => replaceCharAt(t, t.indexOf('deepseek'), 'D'))],
    ['tamper scorecard.intoto.json', (src) => tamperedCopy(src, 'scorecard.intoto.json', (t) => replaceCharAt(t, t.indexOf('"recall":0.83') + 11, '9'))],
    [
      'tamper envelope.dsse.json signature',
      (src) =>
        tamperedCopy(src, 'envelope.dsse.json', (t) => {
          const at = t.indexOf('"sig":"') + 7 + 20;
          return replaceCharAt(t, at, t[at] === 'A' ? 'B' : 'A');
        }),
    ],
    ['tamper bundle.json disclaimer', (src) => tamperedCopy(src, 'bundle.json', (t) => replaceCharAt(t, t.indexOf('empirical'), 'E'))],
  ];

  it.each(attacks)('rejects 1-byte attack: %s (exit 5)', (_name, attack) => {
    const r = verifyAttestationBundle(attack(dir), { publicKeyPem: keys.publicKeyPem });
    expect(r.ok).toBe(false);
    expect(r.exitCode).toBe(5);
    expect(r.errors.length).toBeGreaterThan(0);
  });

  it('rejects attack: swap wrong public key (exit 5)', () => {
    const r = verifyAttestationBundle(dir, { publicKeyPem: generateSigningKeyPair('ed25519').publicKeyPem });
    expect(r.ok).toBe(false);
    expect(r.exitCode).toBe(5);
    expect(r.errors.some((e) => e.startsWith('dsse-signature'))).toBe(true);
  });

  it('rejects unsigned bundle.json metadata edits and a missing file', () => {
    const t = tamperedCopy(dir, 'bundle.json', (s) => replaceCharAt(s, s.indexOf('"createdAt":"2026') + 16, '7'));
    expect(verifyAttestationBundle(t, { publicKeyPem: keys.publicKeyPem }).exitCode).toBe(5);
    const { 'aibom.cdx.json': _omit, ...partial } = created.files;
    expect(verifyAttestationBundle(partial, { publicKeyPem: keys.publicKeyPem }).exitCode).toBe(5);
  });

  it('refuses to sign a patch rejected by the post-hardening audit (M6 gate)', () => {
    const rejected: HardeningPatch = {
      ...patch,
      postHardenAudit: { status: 'REJECT', findings: [{ check: 'diff-injection', severity: 'high', message: 'x' }], auditedAt: NOW.toISOString() },
    };
    expect(() =>
      createAttestationBundle({ irs: [ir], scorecard: makeScorecard(ir.id), patch: rejected, signer: { privateKeyPem: keys.privateKeyPem }, now: NOW }),
    ).toThrow(/post-hardening audit/);
  });

  it('round-trips in memory with an ECDSA P-256 customer-ca key', () => {
    const ec = generateSigningKeyPair('ecdsa-p256');
    const res = createAttestationBundle({ irs: [ir], scorecard: makeScorecard(ir.id), patch, signer: { privateKeyPem: ec.privateKeyPem }, now: NOW });
    expect(res.bundle.dsse.signingMode).toBe('customer-ca');
    const ok = verifyAttestationBundle(res.files, { publicKeyPem: ec.publicKeyPem });
    expect(ok.errors).toEqual([]);
    expect(ok.exitCode).toBe(0);
    expect(verifyAttestationBundle(res.files, { publicKeyPem: keys.publicKeyPem }).exitCode).toBe(5);
  });
});
