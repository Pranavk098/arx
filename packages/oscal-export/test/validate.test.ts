import { describe, expect, it } from 'vitest';
import { EVIDENCE_DISCLAIMER } from '@arx-sec/ir';
import { deterministicUuid } from '@arx-sec/attest';
import { OSCAL_VERSION, validateOscalAssessmentResults, type OscalAssessmentResultsDocument } from '../src/index.js';

const OBS_UUID = deterministicUuid('validate-test-observation-1');
const CONTROL_ID = 'soc2-cc6.1';
const STAMP = '2026-12-07T00:00:00.000Z';

/** Minimal structurally valid OSCAL 1.1.2 assessment-results document. */
function validDoc(): OscalAssessmentResultsDocument {
  return {
    'assessment-results': {
      uuid: deterministicUuid('validate-test-root'),
      metadata: {
        title: 'Validator fixture',
        'last-modified': STAMP,
        version: '0.4.0',
        'oscal-version': OSCAL_VERSION,
        remarks: EVIDENCE_DISCLAIMER,
        parties: [{ uuid: deterministicUuid('validate-test-party'), type: 'organization' }],
        props: [],
      },
      'import-ap': { href: 'policies/owasp-agentic-soc2/pack.json' },
      results: [
        {
          uuid: deterministicUuid('validate-test-result'),
          title: 'Result',
          description: 'Scoped technical test observations.',
          start: STAMP,
          end: '2026-12-07T01:00:00.000Z',
          'reviewed-controls': { 'control-selection': [{ 'include-controls': [{ 'control-id': CONTROL_ID }] }] },
          observations: [
            {
              uuid: OBS_UUID,
              description: 'L1 rule check.',
              methods: ['TEST'],
              types: ['finding'],
              subjects: [
                {
                  'subject-uuid': deterministicUuid('validate-test-subject'),
                  type: 'component',
                  props: [{ name: 'arx:ir-id', value: 'b'.repeat(64) }],
                },
              ],
              'relevant-evidence': [{ href: 'SKILL.md', description: 'Entrypoint', props: [{ name: 'arx:sha256', value: 'c'.repeat(64) }] }],
              collected: '2026-12-07T00:30:00.000Z',
            },
          ],
          findings: [
            {
              uuid: deterministicUuid('validate-test-finding'),
              title: 'CC6.1 — L1-HITL-BYPASS',
              description: 'Confirmation bypass observed.',
              target: { type: 'objective-id', 'target-id': CONTROL_ID, status: { state: 'not-satisfied', reason: 'Rule triggered.' } },
              'related-observations': [{ 'observation-uuid': OBS_UUID }],
              remarks: EVIDENCE_DISCLAIMER,
            },
          ],
        },
      ],
    },
  };
}

function mutate(fn: (d: OscalAssessmentResultsDocument) => void): OscalAssessmentResultsDocument {
  const d = structuredClone(validDoc());
  fn(d);
  return d;
}

describe('validateOscalAssessmentResults', () => {
  it('accepts a valid document and reports exact stats', () => {
    const v = validateOscalAssessmentResults(validDoc());
    expect(v.errors).toEqual([]);
    expect(v.ok).toBe(true);
    expect(v.stats).toEqual({ results: 1, observations: 1, findings: 1, reviewedControls: 1 });
  });

  const brokenUuids: [string, (d: OscalAssessmentResultsDocument) => void][] = [
    ['root', (d) => void (d['assessment-results'].uuid = 'not-a-uuid')],
    ['result', (d) => void (d['assessment-results'].results[0]!.uuid = '12345')],
    ['observation', (d) => void (d['assessment-results'].results[0]!.observations![0]!.uuid = 'gggggggg-gggg-4ggg-8ggg-gggggggggggg')],
    ['finding', (d) => void (d['assessment-results'].results[0]!.findings![0]!.uuid = '')],
    ['subject', (d) => void (d['assessment-results'].results[0]!.observations![0]!.subjects![0]!['subject-uuid'] = 'xyz')],
    ['party', (d) => void (d['assessment-results'].metadata.parties![0]!.uuid = 'null')],
    ['version-0 nibble', (d) => void (d['assessment-results'].uuid = '00000000-0000-0000-0000-000000000000')],
    ['wrong variant', (d) => void (d['assessment-results'].uuid = '123e4567-e89b-42d3-c456-426614174000')],
  ];

  it.each(brokenUuids)('rejects a broken UUID on the %s', (_name, edit) => {
    const v = validateOscalAssessmentResults(mutate(edit));
    expect(v.ok).toBe(false);
    expect(v.errors.some((e) => /uuid/i.test(e))).toBe(true);
  });

  it('rejects a dangling related-observations observation-uuid', () => {
    const v = validateOscalAssessmentResults(
      mutate((d) => {
        d['assessment-results'].results[0]!.findings![0]!['related-observations'] = [{ 'observation-uuid': deterministicUuid('does-not-exist') }];
      }),
    );
    expect(v.ok).toBe(false);
    expect(v.errors.some((e) => e.includes('does not reference an observation in the same result'))).toBe(true);
  });

  it('rejects a finding target-id absent from reviewed-controls', () => {
    const v = validateOscalAssessmentResults(
      mutate((d) => {
        d['assessment-results'].results[0]!.findings![0]!.target['target-id'] = 'soc2-cc9.9';
      }),
    );
    expect(v.ok).toBe(false);
    expect(v.errors.some((e) => e.includes('is not listed in reviewed-controls'))).toBe(true);
  });

  it('rejects a missing or altered EVIDENCE_DISCLAIMER in metadata.remarks', () => {
    const missing = validateOscalAssessmentResults(mutate((d) => void (d['assessment-results'].metadata.remarks = 'Everything looks fine.')));
    expect(missing.ok).toBe(false);
    expect(missing.errors.some((e) => e.includes('EVIDENCE_DISCLAIMER'))).toBe(true);

    const altered = validateOscalAssessmentResults(
      mutate((d) => void (d['assessment-results'].metadata.remarks = EVIDENCE_DISCLAIMER.replace('empirical', 'Empirical'))),
    );
    expect(altered.ok).toBe(false);
  });

  it('rejects a wrong oscal-version', () => {
    const d = validDoc();
    (d['assessment-results'].metadata as unknown as Record<string, unknown>)['oscal-version'] = '1.0.0';
    const v = validateOscalAssessmentResults(d);
    expect(v.ok).toBe(false);
    expect(v.errors.some((e) => e.includes('oscal-version'))).toBe(true);
  });

  const forbidden: [string, (d: OscalAssessmentResultsDocument) => void][] = [
    ['certified claim', (d) => void (d['assessment-results'].results[0]!.findings![0]!.description = 'This export proves the skill is SOC 2 certified.')],
    ['guarantees compliance claim', (d) => void (d['assessment-results'].metadata.title = 'ARX guarantees compliance with every framework')],
    ['guaranteed compliant claim', (d) => void (d['assessment-results'].results[0]!.description = 'The subject is guaranteed compliant under HIPAA.')],
  ];

  it.each(forbidden)('rejects seeded forbidden warranty wording: %s', (_name, edit) => {
    const v = validateOscalAssessmentResults(mutate(edit));
    expect(v.ok).toBe(false);
    expect(v.errors.some((e) => e.includes('forbidden warranty wording'))).toBe(true);
  });

  const badTimestamps: [string, (d: OscalAssessmentResultsDocument) => void][] = [
    ['last-modified', (d) => void (d['assessment-results'].metadata['last-modified'] = 'yesterday')],
    ['result.start', (d) => void (d['assessment-results'].results[0]!.start = '2026-13-45T99:99:99Z')],
    ['observation.collected', (d) => void (d['assessment-results'].results[0]!.observations![0]!.collected = '07/12/2026')],
  ];

  it.each(badTimestamps)('rejects an invalid ISO-8601 timestamp on %s', (_name, edit) => {
    const v = validateOscalAssessmentResults(mutate(edit));
    expect(v.ok).toBe(false);
    expect(v.errors.length).toBeGreaterThan(0);
  });

  it('rejects end before start and duplicate observation uuids', () => {
    const reversed = validateOscalAssessmentResults(
      mutate((d) => {
        d['assessment-results'].results[0]!.end = '2026-12-06T00:00:00.000Z';
      }),
    );
    expect(reversed.ok).toBe(false);
    expect(reversed.errors.some((e) => e.includes('precedes start'))).toBe(true);

    const dup = validateOscalAssessmentResults(
      mutate((d) => {
        const obs = d['assessment-results'].results[0]!.observations!;
        obs.push(structuredClone(obs[0]!));
      }),
    );
    expect(dup.ok).toBe(false);
    expect(dup.errors.some((e) => e.includes('duplicate observation uuid'))).toBe(true);
  });

  it('rejects a missing envelope, empty results and non-object input', () => {
    for (const bad of [{}, null, undefined, { 'assessment-results': {} }, 42]) {
      const v = validateOscalAssessmentResults(bad);
      expect(v.ok).toBe(false);
      expect(v.errors.length).toBeGreaterThan(0);
    }
    const empty = validateOscalAssessmentResults(mutate((d) => void (d['assessment-results'].results = [])));
    expect(empty.ok).toBe(false);
    expect(empty.stats).toEqual({ results: 0, observations: 0, findings: 0, reviewedControls: 0 });
  });

  it('counts distinct reviewed controls across selections', () => {
    const v = validateOscalAssessmentResults(
      mutate((d) => {
        d['assessment-results'].results[0]!['reviewed-controls']['control-selection'].push({ 'include-controls': [{ 'control-id': 'soc2-cc8.1' }] });
      }),
    );
    expect(v.ok).toBe(true);
    expect(v.stats.reviewedControls).toBe(2);
  });
});