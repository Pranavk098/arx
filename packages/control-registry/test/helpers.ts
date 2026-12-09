import { EVIDENCE_DISCLAIMER } from '@arx-sec/ir';
import type { ControlCatalog, ControlRecord } from '../src/schema.js';

export function record(overrides: Partial<ControlRecord> = {}): ControlRecord {
  return {
    controlId: 'SOC2-CC6.1',
    framework: 'SOC 2 Type II',
    version: '2022',
    agency: 'AICPA',
    clauseRef: 'CC6.1',
    exactRequirementSummary: 'A test requirement summary.',
    verifiableChecks: ['L1-HITL-BYPASS'],
    evidenceLimitations: 'Technical tests do not establish organization-wide compliance.',
    lastReviewedDate: '2026-12-08',
    reviewer: { id: 'human-reviewer-test', role: 'Test fixture reviewer' },
    reviewStatus: 'reviewed',
    sourceUrl: 'https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services',
    ...overrides,
  };
}

export function catalog(controls: ControlRecord[] = [record()]): ControlCatalog {
  return {
    catalogVersion: '1.0.0',
    catalogId: 'test-catalog',
    publishedAt: '2026-12-08T00:00:00.000Z',
    evidenceDisclaimer: EVIDENCE_DISCLAIMER,
    controls,
  };
}
