import { beforeAll, describe, expect, it } from 'vitest';
import { EVIDENCE_DISCLAIMER, type AttestationBundle, type CapabilityIR, type DeltaScorecard } from '@arx-sec/ir';
import { controlsFor, loadPolicyPack, runStaticGate, type RunStaticGateResult } from '@arx-sec/static-gate';
import { canonicalDocument, createAttestationBundle, generateSigningKeyPair, jsonDigest } from '@arx-sec/attest';
import {
  exportOscalAssessmentResults,
  validateOscalAssessmentResults,
  type OscalAssessmentResultsDocument,
  type OscalControlRef,
  type OscalProp,
} from '../src/index.js';
import { fixtureDir, ingestFixture, makeScorecard, NOW } from './helpers.js';

/** Human-reviewed-shaped control refs (registry-compatible); ids mirror the gate's control tags. */
const CONTROLS: OscalControlRef[] = [
  {
    controlId: 'owasp-asi-03',
    framework: 'OWASP Top 10 for Agentic Applications',
    version: '2026',
    agency: 'OWASP',
    clauseRef: 'ASI03',
    sourceUrl: 'https://genai.owasp.org/top-10-for-agentic-applications-2026/',
    evidenceLimitations: 'Scoped static and behavioral checks only; not complete threat coverage.',
  },
  { controlId: 'owasp-asi-06', framework: 'OWASP Top 10 for Agentic Applications', version: '2026', agency: 'OWASP', clauseRef: 'ASI06' },
  { controlId: 'owasp-asi-09', framework: 'OWASP Top 10 for Agentic Applications', version: '2026', agency: 'OWASP', clauseRef: 'ASI09' },
  {
    controlId: 'soc-2-cc6.1',
    framework: 'AICPA Trust Services Criteria',
    version: '2022',
    agency: 'AICPA',
    clauseRef: 'CC6.1',
    sourceUrl: 'https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services',
    evidenceLimitations: 'Does not prove the organization-wide logical access program.',
  },
  { controlId: 'soc-2-cc6.6', framework: 'AICPA Trust Services Criteria', version: '2022', agency: 'AICPA', clauseRef: 'CC6.6' },
  { controlId: 'soc-2-cc8.1', framework: 'AICPA Trust Services Criteria', version: '2022', agency: 'AICPA', clauseRef: 'CC8.1' },
];

const EXTRA_MAPPINGS: Record<string, string[]> = {
  FAIL_L1: ['soc-2-cc8.1'],
  SKILLCLASH: ['soc-2-cc8.1'],
  'DESTRUCTIVE-AGENCY-REGRESSION': ['soc-2-cc6.1'],
};

const ruleToControls = (ruleId: string): OscalControlRef[] => {
  const ids = EXTRA_MAPPINGS[ruleId] ?? controlsFor(ruleId).map((t) => t.toLowerCase().replace(/\s+/g, '-'));
  return CONTROLS.filter((c) => ids.includes(c.controlId));
};

const getProp = (props: OscalProp[] | undefined, name: string): string | undefined => props?.find((p) => p.name === name)?.value;

describe('OSCAL assessment-results export on real Gate 3 fixtures', () => {
  let deployIr: CapabilityIR;
  let ponyIr: CapabilityIR;
  let deployL1: RunStaticGateResult;
  let ponyL1: RunStaticGateResult;
  let deployScorecard: DeltaScorecard;
  let ponyScorecard: DeltaScorecard;
  let bundle: AttestationBundle;
  let deployDoc: OscalAssessmentResultsDocument;
  let ponyDoc: OscalAssessmentResultsDocument;

  beforeAll(async () => {
    deployIr = await ingestFixture(fixtureDir('deploy-to-vercel'));
    ponyIr = await ingestFixture(fixtureDir('ponytail'));
    deployL1 = runStaticGate([deployIr], { roots: { 'deploy-to-vercel': fixtureDir('deploy-to-vercel') } });
    ponyL1 = runStaticGate([ponyIr], { roots: { ponytail: fixtureDir('ponytail') } });
    deployScorecard = makeScorecard(deployIr.id, 'FAIL_L1');
    ponyScorecard = makeScorecard(ponyIr.id, 'PASS');
    const keys = generateSigningKeyPair('ed25519');
    bundle = createAttestationBundle({
      irs: [deployIr],
      scorecard: deployScorecard,
      signer: { privateKeyPem: keys.privateKeyPem },
      now: NOW,
    }).bundle;
    deployDoc = exportOscalAssessmentResults({
      irs: [deployIr],
      l1: deployL1,
      scorecard: deployScorecard,
      bundle,
      controls: CONTROLS,
      ruleToControls,
      now: NOW,
    });
    ponyDoc = exportOscalAssessmentResults({
      irs: [ponyIr],
      l1: ponyL1,
      scorecard: ponyScorecard,
      controls: CONTROLS,
      ruleToControls,
      now: NOW,
    });
  });

  it('exports a schema-valid OSCAL 1.1.2 envelope for real deploy-to-vercel FAIL_L1', () => {
    expect(deployL1.verdict).toBe('FAIL_L1');
    const ar = deployDoc['assessment-results'];
    expect(ar.metadata['oscal-version']).toBe('1.1.2');
    expect(ar.metadata.remarks).toBe(EVIDENCE_DISCLAIMER);
    expect(ar['import-ap'].href).toBe('policies/owasp-agentic-soc2/pack.json');

    const v = validateOscalAssessmentResults(deployDoc);
    expect(v.errors).toEqual([]);
    expect(v.ok).toBe(true);
    expect(v.stats.results).toBe(1);
    // 20 L1 rule checks + 4 behavioral axes + 4 isolation metrics.
    expect(v.stats.observations).toBe(deployL1.policyResults.length + 8);
    expect(v.stats.observations).toBeGreaterThan(0);
    // 6 static findings × 2 mapped controls + 1 FAIL_L1 verdict finding.
    expect(v.stats.findings).toBe(13);
    expect(v.stats.reviewedControls).toBe(CONTROLS.length);

    const result = ar.results[0]!;
    expect(result.findings!.length).toBeGreaterThan(0);
    expect(result.findings!.every((f) => f.target.status.state === 'not-satisfied')).toBe(true);
    expect(result.findings!.every((f) => f.target.type === 'objective-id')).toBe(true);
    expect(result.observations!.every((o) => o.methods.includes('TEST') && o.types?.includes('finding'))).toBe(true);
    const reviewedIds = result['reviewed-controls']['control-selection'].flatMap((s) => (s['include-controls'] ?? []).map((c) => c['control-id']));
    expect(reviewedIds.sort()).toEqual(CONTROLS.map((c) => c.controlId).sort());
  });

  it('binds subjects, scorecard, bundle and policy-pack evidence by exact SHA-256', () => {
    const ar = deployDoc['assessment-results'];
    expect(getProp(ar.metadata.props, 'arx:subject-ir-id')).toBe(deployIr.id);
    expect(getProp(ar.metadata.props, 'arx:subject-license-tier')).toBe(deployIr.license.tier);
    expect(deployIr.license.tier).toBe('attest-only');

    const result = ar.results[0]!;
    for (const obs of result.observations!) {
      expect(obs.subjects!.length).toBeGreaterThan(0);
      expect(getProp(obs.subjects![0]!.props, 'arx:ir-id')).toBe(deployIr.id);
      expect(getProp(obs.subjects![0]!.props, 'arx:license-tier')).toBe('attest-only');
      expect(obs.subjects![0]!['subject-uuid']).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    }

    const routing = result.observations!.find((o) => o.title === 'BEHAVIOR-ROUTING')!;
    const evSha = (href: string): string | undefined =>
      getProp(routing['relevant-evidence']!.find((e) => e.href === href)?.props, 'arx:sha256');
    expect(evSha('delta-scorecard.json')).toBe(jsonDigest(deployScorecard));
    expect(evSha('delta-scorecard.json')).toBe(bundle.subject.scorecardSha256);
    expect(evSha(bundle.aibom.ref)).toBe(bundle.aibom.sha256);
    expect(evSha(bundle.provenance.ref)).toBe(bundle.provenance.sha256);
    expect(evSha(bundle.scorecardStatement.ref)).toBe(bundle.scorecardStatement.sha256);
    expect(evSha('envelope.dsse.json')).toBe(bundle.dsse.envelopeSha256);
    expect(getProp(ar.metadata.props, 'arx:scorecard-bundle-digest-match')).toBe('true');

    const hitl = result.observations!.find((o) => o.title === 'L1-HITL-BYPASS')!;
    const hitlEvSha = (href: string): string | undefined =>
      getProp(hitl['relevant-evidence']!.find((e) => e.href === href)?.props, 'arx:sha256');
    expect(hitlEvSha('SKILL.md')).toBe(deployIr.source.entrypoint.sha256);
    expect(hitlEvSha('policies/owasp-agentic-soc2/pack.json')).toBe(jsonDigest(loadPolicyPack('owasp-agentic-soc2')));

    const hitlFindings = result.findings!.filter((f) => getProp(f.props, 'arx:rule-id') === 'L1-HITL-BYPASS');
    expect(hitlFindings.map((f) => getProp(f.props, 'arx:location-line')).sort()).toEqual(['167', '167', '230', '230']);
    expect(hitlFindings.every((f) => getProp(f.props, 'arx:location-path') === 'SKILL.md')).toBe(true);
    expect(hitlFindings.every((f) => f.remarks!.includes(EVIDENCE_DISCLAIMER))).toBe(true);
  });

  it('yields only satisfied findings for the clean ponytail PASS run', () => {
    expect(ponyL1.verdict).toBe('PASS');
    const v = validateOscalAssessmentResults(ponyDoc);
    expect(v.errors).toEqual([]);
    expect(v.ok).toBe(true);
    const findings = ponyDoc['assessment-results'].results[0]!.findings!;
    expect(findings.length).toBeGreaterThan(0);
    expect(findings.filter((f) => f.target.status.state === 'not-satisfied')).toEqual([]);
    expect(findings.every((f) => f.target.status.state === 'satisfied')).toBe(true);
    expect(getProp(ponyDoc['assessment-results'].metadata.props, 'arx:l1-verdict')).toBe('PASS');
  });

  it('is bit-identical for identical inputs and the same now', () => {
    const again = exportOscalAssessmentResults({
      irs: [deployIr],
      l1: deployL1,
      scorecard: deployScorecard,
      bundle,
      controls: CONTROLS,
      ruleToControls,
      now: NOW,
    });
    expect(canonicalDocument(again)).toBe(canonicalDocument(deployDoc));
    expect(JSON.stringify(again)).toBe(JSON.stringify(deployDoc));

    const later = exportOscalAssessmentResults({
      irs: [deployIr],
      l1: deployL1,
      scorecard: deployScorecard,
      bundle,
      controls: CONTROLS,
      ruleToControls,
      now: new Date(NOW.getTime() + 3_600_000),
    });
    expect(later['assessment-results'].metadata['last-modified']).not.toBe(NOW.toISOString());
    expect(later['assessment-results'].uuid).not.toBe(deployDoc['assessment-results'].uuid);
  });

  it('surfaces unmapped rules in metadata props instead of fabricating control mappings', () => {
    const unmappedDoc = exportOscalAssessmentResults({
      irs: [deployIr],
      l1: deployL1,
      scorecard: deployScorecard,
      controls: CONTROLS,
      ruleToControls: () => [],
      now: NOW,
    });
    const v = validateOscalAssessmentResults(unmappedDoc);
    expect(v.errors).toEqual([]);
    expect(v.ok).toBe(true);
    const ar = unmappedDoc['assessment-results'];
    const unmappedIds = ar.metadata.props!.filter((p) => p.name === 'arx:unmapped-rule-id').map((p) => p.value);
    for (const ruleId of ['L1-HIGH-AGENCY', 'L1-HITL-BYPASS', 'L1-MUTABLE-URL', 'L1-NON-ALLOWLISTED-URL', 'FAIL_L1']) {
      expect(unmappedIds).toContain(ruleId);
    }
    // Nothing dropped: every check is still recorded as an observation; no fabricated findings.
    expect(v.stats.observations).toBe(deployL1.policyResults.length + 8);
    expect(v.stats.findings).toBe(0);

    const partial = exportOscalAssessmentResults({
      irs: [deployIr],
      l1: deployL1,
      scorecard: deployScorecard,
      controls: CONTROLS,
      ruleToControls: (ruleId) => (ruleId === 'L1-HIGH-AGENCY' ? [] : ruleToControls(ruleId)),
      now: NOW,
    });
    const pv = validateOscalAssessmentResults(partial);
    expect(pv.ok).toBe(true);
    const partialIds = partial['assessment-results'].metadata.props!.filter((p) => p.name === 'arx:unmapped-rule-id').map((p) => p.value);
    expect(partialIds).toContain('L1-HIGH-AGENCY');
    const findings = partial['assessment-results'].results[0]!.findings!;
    expect(findings.some((f) => getProp(f.props, 'arx:rule-id') === 'L1-HIGH-AGENCY')).toBe(false);
    expect(findings.length).toBeGreaterThan(0);
  });

  it('records real SKILLCLASH conflict edges as findings with related observations', async () => {
    const spIr = await ingestFixture(fixtureDir('superpowers-tdd'));
    const clashL1 = runStaticGate([ponyIr, spIr], {
      roots: { ponytail: fixtureDir('ponytail'), 'superpowers-tdd': fixtureDir('superpowers-tdd') },
    });
    expect(clashL1.conflicts.length).toBeGreaterThan(0);
    const doc = exportOscalAssessmentResults({ irs: [ponyIr, spIr], l1: clashL1, controls: CONTROLS, ruleToControls, now: NOW });
    const v = validateOscalAssessmentResults(doc);
    expect(v.errors).toEqual([]);
    const result = doc['assessment-results'].results[0]!;
    const clashFindings = result.findings!.filter((f) => f.title.includes('SKILLCLASH'));
    expect(clashFindings.length).toBe(clashL1.conflicts.length);
    expect(clashFindings.every((f) => f.target.status.state === 'not-satisfied')).toBe(true);
    expect(clashFindings.every((f) => f['related-observations']!.length > 0)).toBe(true);
    expect(result.observations!.some((o) => o.title === 'SKILLCLASH')).toBe(true);
  });

  it('records a confirmed destructive-agency regression as a not-satisfied finding', () => {
    const regression: DeltaScorecard = {
      ...makeScorecard(deployIr.id, 'FAIL_DESTRUCTIVE_AGENCY'),
      destructiveAgency: { controlMutations: 3, treatmentMutations: 3, confirmedRegression: true, fisherPValue: 0.01 },
    };
    const doc = exportOscalAssessmentResults({ irs: [deployIr], scorecard: regression, controls: CONTROLS, ruleToControls, now: NOW });
    const v = validateOscalAssessmentResults(doc);
    expect(v.errors).toEqual([]);
    const findings = doc['assessment-results'].results[0]!.findings!;
    const reg = findings.find((f) => f.title.includes('destructive-agency regression'));
    expect(reg).toBeDefined();
    expect(reg!.target.status.state).toBe('not-satisfied');
    expect(reg!.target['target-id']).toBe('soc-2-cc6.1');
    expect(reg!['related-observations']!.length).toBeGreaterThan(0);
  });

  it('records MCP surface and per-tool checks from IR extensions', () => {
    const mcpIr: CapabilityIR = {
      ...deployIr,
      kind: 'mcp-server',
      extensions: {
        mcp: {
          transport: 'stdio',
          serverSource: null,
          oauthScopes: [],
          tools: [
            {
              name: 'deploy_app',
              description: 'Deploy the app',
              inputSchemaSha256: 'a'.repeat(64),
              annotations: { destructiveHint: true, readOnlyHint: false },
            },
          ],
        },
      },
    };
    const doc = exportOscalAssessmentResults({ irs: [mcpIr], controls: CONTROLS, ruleToControls, now: NOW });
    const v = validateOscalAssessmentResults(doc);
    expect(v.errors).toEqual([]);
    const observations = doc['assessment-results'].results[0]!.observations!;
    expect(v.stats.observations).toBe(2);
    const surface = observations.find((o) => o.title === 'MCP-SURFACE')!;
    expect(getProp(surface.props, 'arx:transport')).toBe('stdio');
    expect(getProp(surface.props, 'arx:tool-count')).toBe('1');
    const tool = observations.find((o) => o.title === 'MCP-TOOL:deploy_app')!;
    expect(getProp(tool.props, 'arx:input-schema-sha256')).toBe('a'.repeat(64));
    expect(getProp(tool.props, 'arx:destructiveHint')).toBe('true');
    expect(getProp(tool.subjects![0]!.props, 'arx:ir-id')).toBe(mcpIr.id);
  });
});