/**
 * Strict Zod + structural validator for NIST OSCAL v1.1.2 `assessment-results` documents.
 *
 * Checks the exact envelope, RFC 4122 UUIDs, ISO-8601 timestamps, referential integrity
 * (finding → observation, finding target → reviewed-controls), the verbatim
 * `EVIDENCE_DISCLAIMER`, and zero forbidden warranty wording. Validation is structural:
 * it does not fetch the NIST schema or make any compliance determination.
 */
import { EVIDENCE_DISCLAIMER } from '@arx-sec/ir';
import { z } from 'zod';
import { OSCAL_VERSION } from './types.js';

/** RFC 4122 / RFC 9562 UUID (versions 1–8, variant 10xx); `deterministicUuid` emits v8. */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const UuidSchema = z.string().regex(UUID_RE, 'expected a valid RFC 4122 UUID');
const DateTimeSchema = z.iso.datetime({ offset: true });

/** Certification / compliance-guarantee claims are forbidden anywhere in the document. */
export const FORBIDDEN_WARRANTY_RE = /certified|guarantee[sd]?\s+complian(?:t|ce)/i;

const PropSchema = z.object({
  name: z.string().min(1),
  value: z.string(),
  ns: z.string().optional(),
  class: z.string().optional(),
  group: z.string().optional(),
  remarks: z.string().optional(),
});

const SubjectSchema = z.object({
  'subject-uuid': UuidSchema,
  type: z.enum(['component', 'inventory-item', 'location', 'party', 'user', 'resource']),
  title: z.string().optional(),
  props: z.array(PropSchema).optional(),
  remarks: z.string().optional(),
});

const RelevantEvidenceSchema = z.object({
  href: z.string().optional(),
  description: z.string().min(1),
  props: z.array(PropSchema).optional(),
  remarks: z.string().optional(),
});

const ObservationSchema = z.object({
  uuid: UuidSchema,
  title: z.string().optional(),
  description: z.string().min(1),
  props: z.array(PropSchema).optional(),
  methods: z.array(z.enum(['EXAMINE', 'INTERVIEW', 'TEST'])).min(1),
  types: z.array(z.enum(['ssp-statement', 'control-objective', 'mitigation', 'finding', 'historical'])).optional(),
  subjects: z.array(SubjectSchema).optional(),
  'relevant-evidence': z.array(RelevantEvidenceSchema).optional(),
  collected: DateTimeSchema,
  expires: DateTimeSchema.optional(),
  remarks: z.string().optional(),
});

const FindingSchema = z.object({
  uuid: UuidSchema,
  title: z.string().min(1),
  description: z.string().min(1),
  props: z.array(PropSchema).optional(),
  target: z.object({
    type: z.enum(['objective-id', 'statement-id']),
    'target-id': z.string().min(1),
    title: z.string().optional(),
    description: z.string().optional(),
    props: z.array(PropSchema).optional(),
    status: z.object({
      state: z.enum(['satisfied', 'not-satisfied']),
      reason: z.string().optional(),
      remarks: z.string().optional(),
    }),
    remarks: z.string().optional(),
  }),
  'related-observations': z.array(z.object({ 'observation-uuid': UuidSchema, remarks: z.string().optional() })).optional(),
  remarks: z.string().optional(),
});

const ControlSelectionSchema = z.object({
  description: z.string().optional(),
  props: z.array(PropSchema).optional(),
  'include-all': z.record(z.string(), z.unknown()).optional(),
  'include-controls': z.array(z.object({ 'control-id': z.string().min(1), props: z.array(PropSchema).optional(), remarks: z.string().optional() })).optional(),
  'exclude-controls': z.array(z.object({ 'control-id': z.string().min(1) })).optional(),
  remarks: z.string().optional(),
});

const ResultSchema = z.object({
  uuid: UuidSchema,
  title: z.string().min(1),
  description: z.string().min(1),
  start: DateTimeSchema,
  end: DateTimeSchema.optional(),
  props: z.array(PropSchema).optional(),
  'reviewed-controls': z.object({
    description: z.string().optional(),
    props: z.array(PropSchema).optional(),
    'control-selection': z.array(ControlSelectionSchema).min(1),
    remarks: z.string().optional(),
  }),
  observations: z.array(ObservationSchema).optional(),
  findings: z.array(FindingSchema).optional(),
  remarks: z.string().optional(),
});

const DocumentSchema = z.object({
  'assessment-results': z.object({
    uuid: UuidSchema,
    metadata: z.object({
      title: z.string().min(1),
      'last-modified': DateTimeSchema,
      version: z.string().min(1),
      'oscal-version': z.literal(OSCAL_VERSION),
      remarks: z.string().optional(),
      parties: z.array(z.object({ uuid: UuidSchema, type: z.enum(['organization', 'person']) })).optional(),
      props: z.array(PropSchema).optional(),
    }),
    'import-ap': z.object({ href: z.string().min(1), remarks: z.string().optional() }),
    results: z.array(ResultSchema).min(1),
  }),
});

export interface OscalValidationStats {
  results: number;
  observations: number;
  findings: number;
  /** Distinct control ids listed across every result's reviewed-controls. */
  reviewedControls: number;
}

export interface OscalValidationResult {
  ok: boolean;
  errors: string[];
  stats: OscalValidationStats;
}

type Loose = Record<string, unknown>;

/** Best-effort stats even when the document fails schema validation. */
function collectStats(doc: unknown): OscalValidationStats {
  const ar = ((doc as Loose | null)?.['assessment-results'] ?? {}) as Loose;
  const results = Array.isArray(ar.results) ? (ar.results as Loose[]) : [];
  let observations = 0;
  let findings = 0;
  const controls = new Set<string>();
  for (const r of results) {
    if (Array.isArray(r.observations)) observations += r.observations.length;
    if (Array.isArray(r.findings)) findings += r.findings.length;
    const rc = (r['reviewed-controls'] ?? {}) as Loose;
    const selections = Array.isArray(rc['control-selection']) ? (rc['control-selection'] as Loose[]) : [];
    for (const sel of selections) {
      const included = Array.isArray(sel['include-controls']) ? (sel['include-controls'] as Loose[]) : [];
      for (const ic of included) if (typeof ic['control-id'] === 'string') controls.add(ic['control-id']);
    }
  }
  return { results: results.length, observations, findings, reviewedControls: controls.size };
}

/** Validates an OSCAL v1.1.2 assessment-results document (envelope, integrity, wording). */
export function validateOscalAssessmentResults(doc: unknown): OscalValidationResult {
  const stats = collectStats(doc);
  const errors: string[] = [];
  const parsed = DocumentSchema.safeParse(doc);
  if (!parsed.success) {
    for (const issue of parsed.error.issues) errors.push(`${issue.path.join('.') || '(root)'}: ${issue.message}`);
    return { ok: false, errors, stats };
  }

  const ar = parsed.data['assessment-results'];
  if (!ar.metadata.remarks?.includes(EVIDENCE_DISCLAIMER)) {
    errors.push('metadata.remarks: must contain the verbatim EVIDENCE_DISCLAIMER');
  }
  if (FORBIDDEN_WARRANTY_RE.test(JSON.stringify(doc))) {
    errors.push('forbidden warranty wording: certification or compliance-guarantee claims are not permitted');
  }

  for (const [ri, result] of ar.results.entries()) {
    const obsUuids = new Set<string>();
    for (const [oi, obs] of (result.observations ?? []).entries()) {
      if (obsUuids.has(obs.uuid)) errors.push(`results[${ri}].observations[${oi}]: duplicate observation uuid ${obs.uuid}`);
      obsUuids.add(obs.uuid);
    }

    const controlIds = new Set<string>();
    for (const sel of result['reviewed-controls']['control-selection']) {
      for (const ic of sel['include-controls'] ?? []) controlIds.add(ic['control-id']);
    }

    const findingUuids = new Set<string>();
    for (const [fi, finding] of (result.findings ?? []).entries()) {
      if (findingUuids.has(finding.uuid)) errors.push(`results[${ri}].findings[${fi}]: duplicate finding uuid ${finding.uuid}`);
      findingUuids.add(finding.uuid);
      const targetId = finding.target['target-id'];
      if (!controlIds.has(targetId)) {
        errors.push(`results[${ri}].findings[${fi}]: target-id "${targetId}" is not listed in reviewed-controls`);
      }
      for (const [oi, rel] of (finding['related-observations'] ?? []).entries()) {
        if (!obsUuids.has(rel['observation-uuid'])) {
          errors.push(
            `results[${ri}].findings[${fi}].related-observations[${oi}]: observation-uuid ${rel['observation-uuid']} does not reference an observation in the same result`,
          );
        }
      }
    }

    if (result.end !== undefined && Date.parse(result.end) < Date.parse(result.start)) {
      errors.push(`results[${ri}]: end (${result.end}) precedes start (${result.start})`);
    }
  }

  return { ok: errors.length === 0, errors, stats };
}