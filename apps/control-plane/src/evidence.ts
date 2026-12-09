/**
 * Live NIST OSCAL 1.1.2 `assessment-results` export of one tenant's fleet.
 *
 * Built on `@arx-sec/oscal-export` against the bundled draft control catalog from
 * `@arx-sec/control-registry`. Decided CC8.1 approvals (with their signature digests) and
 * open drift events are appended as additional observations of the same result, so the
 * export carries the tenant's change-control and drift evidence. Observations record what
 * was measured; they are not compliance conclusions.
 */
import { canonicalJson, EVIDENCE_DISCLAIMER, sha256Hex, type CapabilityIR } from '@arx-sec/ir';
import { loadDraftReferenceCatalog } from '@arx-sec/control-registry';
import {
  exportOscalAssessmentResults,
  type OscalAssessmentResultsDocument,
  type OscalControlRef,
  type OscalObservation,
  type OscalProp,
} from '@arx-sec/oscal-export';
import type { ControlPlaneStore } from './store.js';

const NS = 'https://arx-sec.dev/control-plane';

/** RFC 4122-shaped UUID derived from a content hash (stable across identical inputs). */
export function contentUuid(seed: string): string {
  const b = Buffer.from(sha256Hex(seed).slice(0, 32), 'hex');
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

const prop = (name: string, value: string | number | boolean): OscalProp => ({ name, value: String(value), ns: NS });

export function catalogControlRefs(): OscalControlRef[] {
  return loadDraftReferenceCatalog().controls.map((c) => ({
    controlId: c.controlId,
    framework: c.framework,
    version: c.version,
    agency: c.agency,
    clauseRef: c.clauseRef,
    sourceUrl: c.sourceUrl,
    evidenceLimitations: c.evidenceLimitations,
  }));
}

export class EvidenceError extends Error {
  readonly status = 409;
}

export function exportTenantOscal(store: ControlPlaneStore, tenantId: string, now: Date = new Date()): OscalAssessmentResultsDocument {
  const tenant = store.getTenant(tenantId);
  const caps = store.listCapabilities(tenantId);
  if (!tenant || caps.length === 0) throw new EvidenceError('no registered capabilities to export');

  const irs = new Map<string, CapabilityIR>();
  for (const c of caps) irs.set(c.ir.id, c.ir);

  const doc = exportOscalAssessmentResults({
    irs: [...irs.values()],
    controls: catalogControlRefs(),
    assessmentTitle: `ARX control plane fleet assessment — tenant ${tenant.name}`,
    now,
  });

  const collected = now.toISOString();
  const extra: OscalObservation[] = [];
  for (const a of store.listApprovals(tenantId)) {
    if (a.status === 'PENDING') continue;
    extra.push({
      uuid: contentUuid(canonicalJson({ kind: 'cc8.1-approval', tenantId, id: a.id, sha: a.canonicalSha256 })),
      title: `CC8.1-CHANGE-APPROVAL:${a.capabilitySlug}`,
      description: `Signed change-approval decision ${a.status} for ${a.capabilitySlug} (${a.environment}).`,
      props: [
        prop('arx:approval-id', a.id),
        prop('arx:decision', a.status),
        prop('arx:subject-ir-id', a.subjectIrId),
        prop('arx:patch-digest-sha256', a.patchDigestSha256),
        prop('arx:requested-by', a.requestedBy),
        prop('arx:reviewer-id', a.reviewerId ?? ''),
        prop('arx:reviewer-role', a.reviewerRole ?? ''),
        prop('arx:policy-pack-id', a.policyPackId),
        prop('arx:decided-at', a.decidedAt ?? ''),
        prop('arx:canonical-sha256', a.canonicalSha256 ?? ''),
        prop('arx:signature-algorithm', 'ed25519'),
      ],
      methods: ['EXAMINE'],
      types: ['finding'],
      'relevant-evidence': [
        { href: `api/v1/approvals?id=${a.id}`, description: 'Ed25519-signed approval record (verify offline with the tenant public key)', props: [prop('arx:sha256', a.canonicalSha256 ?? '')] },
      ],
      collected,
      remarks: EVIDENCE_DISCLAIMER,
    });
  }
  for (const d of store.listDriftEvents(tenantId, { unresolvedOnly: true })) {
    extra.push({
      uuid: contentUuid(canonicalJson({ kind: 'drift', tenantId, id: d.id })),
      title: `FLEET-DRIFT:${d.kind}`,
      description: d.detail,
      props: [prop('arx:capability-slug', d.capabilitySlug), prop('arx:drift-kind', d.kind), prop('arx:severity', d.severity), prop('arx:detected-at', d.detectedAt)],
      methods: ['TEST'],
      types: ['finding'],
      collected,
      remarks: EVIDENCE_DISCLAIMER,
    });
  }

  const result = doc['assessment-results'].results[0];
  if (result && extra.length > 0) result.observations = [...(result.observations ?? []), ...extra];
  const meta = doc['assessment-results'].metadata;
  meta.props = [...(meta.props ?? []), prop('arx:tenant-id', tenantId), prop('arx:audit-head-hash', store.verifyAuditChain(tenantId).headHash)];
  return doc;
}
