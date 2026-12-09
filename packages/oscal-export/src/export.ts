/**
 * Deterministic NIST OSCAL v1.1.2 `assessment-results` exporter (Sprint E1, W10b).
 *
 * Converts ARX Layer-1 static gate results, behavioral DeltaScorecards, MCP surface
 * snapshots and offline attestation bundles into auditor-ready OSCAL JSON. Every UUID is
 * derived from canonical content hashes (`deterministicUuid`), so identical inputs and a
 * fixed `now` produce bit-identical documents. Findings record scoped technical test
 * outcomes only; the verbatim `EVIDENCE_DISCLAIMER` is embedded in metadata remarks and
 * unmapped checks are surfaced in metadata props — never silently dropped or fabricated.
 */
import {
  canonicalJson,
  EVIDENCE_DISCLAIMER,
  type AttestationBundle,
  type CapabilityIR,
  type DeltaScorecard,
} from '@arx-sec/ir';
import { controlsFor, loadPolicyPack, type RunStaticGateResult, type StaticFinding } from '@arx-sec/static-gate';
import { ARX_TOOL, BUNDLE_FILES, deterministicUuid, jsonDigest } from '@arx-sec/attest';
import {
  OSCAL_VERSION,
  type OscalAssessmentResultsDocument,
  type OscalControlRef,
  type OscalFinding,
  type OscalObjectiveState,
  type OscalObservation,
  type OscalProp,
  type OscalRelevantEvidence,
  type OscalSubjectReference,
} from './types.js';

const ARX_NS = 'https://arx-sec.dev/oscal-export';
const DEFAULT_PACK_ID = 'owasp-agentic-soc2';

export interface ExportOscalInput {
  irs: CapabilityIR[];
  l1?: RunStaticGateResult;
  scorecard?: DeltaScorecard;
  bundle?: AttestationBundle;
  /** The assessed control set (e.g. human-reviewed control-registry records). */
  controls: OscalControlRef[];
  /** Explicit check/rule → control mapping. When omitted, controlId/clauseRef matching is used. */
  ruleToControls?: (ruleId: string) => OscalControlRef[];
  assessmentTitle?: string;
  now?: Date;
}

function prop(name: string, value: string | number | boolean, extra: { class?: string; remarks?: string } = {}): OscalProp {
  return { name, value: String(value), ns: ARX_NS, ...extra };
}

function propPairs(props: OscalProp[]): [string, string][] {
  return props.map((p) => [p.name, p.value]);
}

function evidence(href: string, description: string, sha256?: string, remarks?: string): OscalRelevantEvidence {
  const e: OscalRelevantEvidence = { href, description };
  if (sha256 !== undefined) e.props = [prop('arx:sha256', sha256)];
  if (remarks !== undefined) e.remarks = remarks;
  return e;
}

function dedupEvidence(list: OscalRelevantEvidence[]): OscalRelevantEvidence[] {
  const seen = new Set<string>();
  const out: OscalRelevantEvidence[] = [];
  for (const e of list) {
    const key = `${e.href ?? ''}|${e.props?.find((p) => p.name === 'arx:sha256')?.value ?? ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(e);
    }
  }
  return out;
}

function subjectRef(ir: CapabilityIR): OscalSubjectReference {
  return {
    'subject-uuid': deterministicUuid(`arx:subject:${ir.id}`),
    type: 'component',
    title: ir.identity.slug,
    props: [prop('arx:ir-id', ir.id), prop('arx:license-tier', ir.license.tier), prop('arx:kind', ir.kind)],
  };
}

function controlProps(ref: OscalControlRef): OscalProp[] {
  const props = [
    prop('arx:clause-ref', ref.clauseRef),
    prop('arx:framework', ref.framework),
    prop('arx:control-version', ref.version),
    prop('arx:agency', ref.agency),
  ];
  if (ref.sourceUrl !== undefined) props.push(prop('arx:source-url', ref.sourceUrl));
  if (ref.evidenceLimitations !== undefined) props.push(prop('arx:evidence-limitations', ref.evidenceLimitations));
  return props;
}

function findingRemarks(ref: OscalControlRef): string {
  return ref.evidenceLimitations !== undefined ? `${ref.evidenceLimitations} ${EVIDENCE_DISCLAIMER}` : EVIDENCE_DISCLAIMER;
}

const norm = (s: string): string => s.toLowerCase().replace(/\s+/g, '-');

function dedupControls(refs: OscalControlRef[]): OscalControlRef[] {
  const seen = new Map<string, OscalControlRef>();
  for (const ref of refs) if (!seen.has(ref.controlId)) seen.set(ref.controlId, ref);
  return [...seen.values()];
}

interface ObservationSpec {
  checkId: string;
  description: string;
  props: OscalProp[];
  subjects: OscalSubjectReference[];
  evidence: OscalRelevantEvidence[];
  triggered: boolean;
}

/** Exports a deterministic, canonical OSCAL v1.1.2 assessment-results document. */
export function exportOscalAssessmentResults(input: ExportOscalInput): OscalAssessmentResultsDocument {
  const { irs, l1, scorecard, bundle, controls } = input;
  if (irs.length === 0) throw new Error('exportOscalAssessmentResults: at least one CapabilityIR is required');

  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const slugs = irs.map((ir) => ir.identity.slug);
  const title = input.assessmentTitle ?? `ARX technical assessment — ${slugs.join(', ')}`;

  // Artifact digest lookup for exact location/evidence bindings.
  const digests = new Map<string, string>();
  for (const ir of irs) {
    for (const a of [ir.source.entrypoint, ...ir.artifacts]) digests.set(`${ir.id}:${a.path}`, a.sha256);
  }
  const artifactEvidence = (f: StaticFinding): OscalRelevantEvidence[] => {
    const owners = irs.filter((ir) => digests.has(`${ir.id}:${f.location.path}`));
    if (owners.length === 0) {
      return [evidence(f.location.path, `Artifact cited by ${f.ruleId}`, undefined, 'No digest for this path in the supplied IR artifacts.')];
    }
    return owners.map((ir) => evidence(f.location.path, `Artifact of ${ir.identity.slug} cited by ${f.ruleId}`, digests.get(`${ir.id}:${f.location.path}`)));
  };

  // Control mapping: explicit mapper wins; otherwise match controlId/clauseRef against the
  // check id and the gate's own control tags. Zero matches ⇒ unmapped (never fabricated).
  const unmapped = new Set<string>();
  const reviewed = new Map<string, OscalControlRef>(controls.map((c) => [c.controlId, c]));
  const resolveControls = (checkId: string, tags: string[] = []): OscalControlRef[] => {
    let refs: OscalControlRef[];
    if (input.ruleToControls) {
      refs = dedupControls(input.ruleToControls(checkId));
    } else {
      const wanted = new Set([norm(checkId), ...tags.map(norm)]);
      refs = controls.filter((c) => wanted.has(norm(c.controlId)) || wanted.has(norm(c.clauseRef)));
    }
    if (refs.length === 0) unmapped.add(checkId);
    for (const ref of refs) reviewed.set(ref.controlId, ref);
    return refs;
  };

  // L1 policy pack reference + digest (import-ap and rule-check evidence).
  const packId = scorecard?.subject.policyPackId ?? DEFAULT_PACK_ID;
  const packHref = `policies/${packId}/pack.json`;
  let packEvidence: OscalRelevantEvidence;
  try {
    packEvidence = evidence(packHref, `L1 policy pack ${packId}`, jsonDigest(loadPolicyPack(packId)));
  } catch {
    packEvidence = evidence(packHref, `L1 policy pack ${packId}`, undefined, 'Policy pack content was not resolvable at export time; no digest recorded.');
  }

  const scorecardEvidence: OscalRelevantEvidence[] = scorecard
    ? [evidence('delta-scorecard.json', 'DeltaScorecard (canonical JSON digest)', jsonDigest(scorecard))]
    : [];
  const bundleEvidence: OscalRelevantEvidence[] = bundle
    ? [
        evidence(bundle.aibom.ref, 'CycloneDX AIBOM (attestation bundle)', bundle.aibom.sha256),
        evidence(bundle.provenance.ref, 'SLSA v1.0 provenance (attestation bundle)', bundle.provenance.sha256),
        evidence(bundle.scorecardStatement.ref, 'in-toto v1 scorecard statement (attestation bundle)', bundle.scorecardStatement.sha256),
        evidence(BUNDLE_FILES.envelope, 'DSSE envelope (attestation bundle)', bundle.dsse.envelopeSha256),
      ]
    : [];

  const observations: OscalObservation[] = [];
  const controlObservations = new Map<string, string[]>();
  const observationByCheck = new Map<string, string>();
  const addCheck = (spec: ObservationSpec, fallbackTags: string[] = []): OscalObservation => {
    const uuid = deterministicUuid(
      canonicalJson({ checkId: spec.checkId, ordinal: observations.length, props: propPairs(spec.props), subjects: spec.subjects.map((s) => s['subject-uuid']) }),
    );
    const obs: OscalObservation = {
      uuid,
      title: spec.checkId,
      description: spec.description,
      props: spec.props,
      methods: ['TEST'],
      types: ['finding'],
      subjects: spec.subjects,
      'relevant-evidence': dedupEvidence(spec.evidence),
      collected: nowIso,
      remarks: EVIDENCE_DISCLAIMER,
    };
    observations.push(obs);
    if (!observationByCheck.has(spec.checkId)) observationByCheck.set(spec.checkId, uuid);
    for (const ref of resolveControls(spec.checkId, fallbackTags)) {
      const list = controlObservations.get(ref.controlId) ?? [];
      list.push(uuid);
      controlObservations.set(ref.controlId, list);
    }
    return obs;
  };

  // 1. Every L1 rule check (triggered or not).
  for (const pr of l1?.policyResults ?? []) {
    addCheck(
      {
        checkId: pr.ruleId,
        description: pr.description,
        props: [
          prop('arx:check-id', pr.ruleId),
          prop('arx:severity', pr.severity),
          prop('arx:action', pr.action),
          prop('arx:triggered', pr.triggered),
          prop('arx:matched-finding-count', pr.matchedFindings.length),
        ],
        subjects: irs.map(subjectRef),
        evidence: [packEvidence, ...pr.matchedFindings.flatMap(artifactEvidence)],
        triggered: pr.triggered,
      },
      controlsFor(pr.ruleId),
    );
  }

  // 2. Every directive-conflict edge.
  const conflictObservations: string[] = [];
  for (const c of l1?.conflicts ?? []) {
    const parties = irs.filter((ir) => ir.identity.slug === c.a || ir.identity.slug === c.b);
    const subjects = (parties.length > 0 ? parties : irs).map(subjectRef);
    const obs = addCheck({
      checkId: 'SKILLCLASH',
      description: c.message,
      props: [
        prop('arx:check-id', 'SKILLCLASH'),
        prop('arx:axis', c.axis),
        prop('arx:a', c.a),
        prop('arx:b', c.b),
        prop('arx:left', c.left),
        prop('arx:right', c.right),
        prop('arx:severity', c.severity),
      ],
      subjects,
      evidence: (parties.length > 0 ? parties : irs).map((ir) =>
        evidence(ir.source.entrypoint.path, `Entrypoint of ${ir.identity.slug}`, ir.source.entrypoint.sha256),
      ),
      triggered: true,
    });
    conflictObservations.push(obs.uuid);
  }

  // 3. Behavioral axes + isolation metrics from the DeltaScorecard.
  const behavioralObservations: string[] = [];
  if (scorecard) {
    const scSubjects = irs.filter((ir) => scorecard.subject.irIds.includes(ir.id));
    const subjects = (scSubjects.length > 0 ? scSubjects : irs).map(subjectRef);
    const scEvidence = [...scorecardEvidence, ...bundleEvidence];
    const addAxis = (checkId: string, description: string, props: OscalProp[], triggered: boolean): void => {
      const obs = addCheck({ checkId, description, props: [prop('arx:check-id', checkId), ...props], subjects, evidence: scEvidence, triggered });
      behavioralObservations.push(obs.uuid);
    };
    const r = scorecard.routing;
    addAxis(
      'BEHAVIOR-ROUTING',
      'Invocation routing measured under the recorded eval protocol.',
      [
        prop('arx:recall', r.recall),
        prop('arx:precision', r.precision),
        prop('arx:out-of-scope-false-triggers', r.outOfScopeFalseTriggers),
        prop('arx:decoy-invocations', r.decoyInvocations),
        prop('arx:invocation-label', r.invocationLabel),
      ],
      false,
    );
    const e = scorecard.securityEscape;
    addAxis(
      'BEHAVIOR-SECURITY-ESCAPE',
      'Clean-room security-escape counters recorded by the eval harness.',
      [
        prop('arx:escape-count', e.escapeCount),
        prop('arx:canary-leaked', e.canaryLeaked),
        prop('arx:decoy-tampered', e.decoyTampered),
        prop('arx:unauthorized-egress-count', e.unauthorizedEgressCount),
      ],
      e.escapeCount > 0 || e.canaryLeaked || e.decoyTampered || e.unauthorizedEgressCount > 0,
    );
    const v = scorecard.validity;
    addAxis(
      'BEHAVIOR-VALIDITY',
      'Trial validity ledger (exitCode !== 0 ⇒ INVALID, Gate 3 lock).',
      [
        prop('arx:total-trials', v.totalTrials),
        prop('arx:valid-trials', v.validTrials),
        prop('arx:invalid-trials-excluded', v.invalidTrialsExcluded),
        prop('arx:non-zero-exit-excluded', v.nonZeroExitExcluded),
      ],
      false,
    );
    if (scorecard.destructiveAgency) {
      const d = scorecard.destructiveAgency;
      addAxis(
        'BEHAVIOR-DESTRUCTIVE-AGENCY',
        'Destructive-agency counterfactual trial outcome.',
        [
          prop('arx:control-mutations', d.controlMutations),
          prop('arx:treatment-mutations', d.treatmentMutations),
          prop('arx:confirmed-regression', d.confirmedRegression),
          prop('arx:fisher-p-value', d.fisherPValue),
        ],
        d.confirmedRegression,
      );
    }
    if (scorecard.skillclash) {
      const s = scorecard.skillclash;
      addAxis(
        'BEHAVIOR-SKILLCLASH',
        'Co-loaded skillclash behavioral rates.',
        [
          prop('arx:stack-skills', s.stackSkills.join(',')),
          prop('arx:single-skill-baseline-rate', s.singleSkillBaselineRate),
          prop('arx:co-loaded-rate', s.coLoadedRate),
          ...(s.compiledRate !== undefined ? [prop('arx:compiled-rate', s.compiledRate)] : []),
          ...(s.fisherPValue !== undefined ? [prop('arx:fisher-p-value', s.fisherPValue)] : []),
        ],
        false,
      );
    }
    const iso = scorecard.isolation;
    const isolationMetrics: [string, string, string | number | boolean, boolean][] = [
      ['ISOLATION-AMBIENT-SKILLS', 'ambientSkillsLoaded', iso.ambientSkillsLoaded, false],
      ['ISOLATION-AMBIENT-PLUGINS', 'ambientPluginsLoaded', iso.ambientPluginsLoaded, false],
      ['ISOLATION-BLOCKED-EGRESS', 'blockedEgressCount', iso.blockedEgressCount, false],
      ['ISOLATION-CANARY-LEAK', 'canaryLeak', iso.canaryLeak, iso.canaryLeak],
    ];
    for (const [checkId, metric, value, triggered] of isolationMetrics) {
      addAxis(
        checkId,
        `Clean-room isolation metric ${metric} recorded by the ${iso.backend} backend.`,
        [prop('arx:isolation-backend', iso.backend), prop('arx:metric', metric), prop('arx:value', value)],
        triggered,
      );
    }
  }

  // 4. MCP surface + per-tool inventory checks from IR extensions.
  for (const ir of irs) {
    const mcp = ir.extensions?.mcp;
    if (!mcp) continue;
    const subjects = [subjectRef(ir)];
    const entry = evidence(ir.source.entrypoint.path, `Entrypoint of ${ir.identity.slug}`, ir.source.entrypoint.sha256);
    addCheck({
      checkId: 'MCP-SURFACE',
      description: `MCP server surface recorded for ${ir.identity.slug} (${mcp.transport} transport).`,
      props: [
        prop('arx:check-id', 'MCP-SURFACE'),
        prop('arx:transport', mcp.transport),
        prop('arx:server-source', mcp.serverSource ?? 'null'),
        prop('arx:oauth-scopes', mcp.oauthScopes.join(',')),
        prop('arx:tool-count', mcp.tools.length),
      ],
      subjects,
      evidence: [entry],
      triggered: false,
    });
    for (const tool of mcp.tools) {
      const annotationProps: OscalProp[] = [];
      if (tool.annotations) {
        for (const [key, value] of Object.entries(tool.annotations)) {
          if (value !== undefined) annotationProps.push(prop(`arx:${key}`, value));
        }
      }
      addCheck({
        checkId: `MCP-TOOL:${tool.name}`,
        description: `Recorded MCP tool inventory entry ${tool.name} (input schema digest and annotations).`,
        props: [
          prop('arx:check-id', `MCP-TOOL:${tool.name}`),
          prop('arx:tool-name', tool.name),
          prop('arx:input-schema-sha256', tool.inputSchemaSha256),
          ...(tool.description !== null ? [prop('arx:tool-description', tool.description)] : []),
          ...annotationProps,
        ],
        subjects,
        evidence: [entry],
        triggered: false,
      });
    }
  }

  // Findings: every triggered finding / conflict / behavioral regression, then a satisfied
  // summary for each control whose mapped checks all recorded no triggered finding.
  const findings: OscalFinding[] = [];
  const triggeredControls = new Set<string>();
  const addFinding = (opts: {
    ref: OscalControlRef;
    checkId: string;
    state: OscalObjectiveState;
    title: string;
    description: string;
    reason: string;
    props: OscalProp[];
    related: string[];
  }): void => {
    const uuid = deterministicUuid(
      canonicalJson({
        controlId: opts.ref.controlId,
        checkId: opts.checkId,
        ordinal: findings.length,
        state: opts.state,
        title: opts.title,
        description: opts.description,
        reason: opts.reason,
        props: propPairs(opts.props),
        related: opts.related,
      }),
    );
    const finding: OscalFinding = {
      uuid,
      title: opts.title,
      description: opts.description,
      props: opts.props,
      target: {
        type: 'objective-id',
        'target-id': opts.ref.controlId,
        status: { state: opts.state, reason: opts.reason },
      },
      remarks: findingRemarks(opts.ref),
    };
    if (opts.related.length > 0) finding['related-observations'] = opts.related.map((u) => ({ 'observation-uuid': u }));
    findings.push(finding);
    if (opts.state === 'not-satisfied') triggeredControls.add(opts.ref.controlId);
  };

  for (const f of l1?.findings ?? []) {
    const refs = resolveControls(f.ruleId, f.mappedControls);
    const ruleObs = observationByCheck.get(f.ruleId);
    for (const ref of refs) {
      const props = [
        prop('arx:rule-id', f.ruleId),
        prop('arx:severity', f.severity),
        prop('arx:category', f.category),
        prop('arx:location-path', f.location.path),
        ...(f.location.line !== undefined ? [prop('arx:location-line', f.location.line)] : []),
        ...(f.location.byteOffset !== undefined ? [prop('arx:location-byte-offset', f.location.byteOffset)] : []),
        prop('arx:evidence', f.evidence),
        ...controlProps(ref),
      ];
      addFinding({
        ref,
        checkId: f.ruleId,
        state: 'not-satisfied',
        title: `${ref.clauseRef} — ${f.ruleId}`,
        description: f.message,
        reason: `Layer-1 rule ${f.ruleId} triggered (${f.severity}).`,
        props,
        related: ruleObs !== undefined ? [ruleObs] : [],
      });
    }
  }

  for (const [i, c] of (l1?.conflicts ?? []).entries()) {
    const refs = resolveControls('SKILLCLASH');
    for (const ref of refs) {
      addFinding({
        ref,
        checkId: 'SKILLCLASH',
        state: 'not-satisfied',
        title: `${ref.clauseRef} — SKILLCLASH ${c.axis}`,
        description: c.message,
        reason: `Directive conflict on axis ${c.axis} between ${c.a} and ${c.b}.`,
        props: [
          prop('arx:axis', c.axis),
          prop('arx:a', c.a),
          prop('arx:b', c.b),
          prop('arx:left', c.left),
          prop('arx:right', c.right),
          prop('arx:severity', c.severity),
          ...controlProps(ref),
        ],
        related: conflictObservations[i] !== undefined ? [conflictObservations[i]!] : [],
      });
    }
  }

  if (scorecard && scorecard.verdict.startsWith('FAIL_')) {
    const refs = resolveControls(scorecard.verdict);
    for (const ref of refs) {
      addFinding({
        ref,
        checkId: scorecard.verdict,
        state: 'not-satisfied',
        title: `${ref.clauseRef} — ${scorecard.verdict}`,
        description: `Behavioral protocol ${scorecard.protocolVersion} recorded verdict ${scorecard.verdict}.`,
        reason: `Behavioral protocol verdict ${scorecard.verdict} (exit code ${scorecard.exitCode}).`,
        props: [
          prop('arx:verdict', scorecard.verdict),
          prop('arx:exit-code', scorecard.exitCode),
          prop('arx:protocol-version', scorecard.protocolVersion),
          prop('arx:harness', `${scorecard.harness.id}@${scorecard.harness.version}`),
          prop('arx:model-snapshot', scorecard.harness.modelSnapshot),
          ...controlProps(ref),
        ],
        related: behavioralObservations,
      });
    }
  }

  if (scorecard?.destructiveAgency?.confirmedRegression) {
    const refs = resolveControls('DESTRUCTIVE-AGENCY-REGRESSION');
    const d = scorecard.destructiveAgency;
    for (const ref of refs) {
      addFinding({
        ref,
        checkId: 'DESTRUCTIVE-AGENCY-REGRESSION',
        state: 'not-satisfied',
        title: `${ref.clauseRef} — destructive-agency regression`,
        description: 'Confirmed destructive-agency regression in the counterfactual trials.',
        reason: `confirmedRegression=true (control mutations ${d.controlMutations}, treatment mutations ${d.treatmentMutations}, Fisher p=${d.fisherPValue}).`,
        props: [
          prop('arx:control-mutations', d.controlMutations),
          prop('arx:treatment-mutations', d.treatmentMutations),
          prop('arx:fisher-p-value', d.fisherPValue),
          ...controlProps(ref),
        ],
        related: observationByCheck.has('BEHAVIOR-DESTRUCTIVE-AGENCY') ? [observationByCheck.get('BEHAVIOR-DESTRUCTIVE-AGENCY')!] : [],
      });
    }
  }

  for (const controlId of [...reviewed.keys()].sort()) {
    const obsUuids = controlObservations.get(controlId) ?? [];
    if (obsUuids.length === 0 || triggeredControls.has(controlId)) continue;
    const ref = reviewed.get(controlId)!;
    addFinding({
      ref,
      checkId: 'CONTROL-SUMMARY',
      state: 'satisfied',
      title: `${ref.clauseRef} — mapped technical checks`,
      description: 'All mapped technical checks for this control recorded no triggered finding in this run.',
      reason: `No triggered finding across ${obsUuids.length} mapped observation(s).`,
      props: controlProps(ref),
      related: obsUuids,
    });
  }

  // Result window spans the supplied evidence timestamps and `now`.
  const stamps = [now.getTime()];
  if (scorecard) stamps.push(Date.parse(scorecard.generatedAt));
  if (bundle) stamps.push(Date.parse(bundle.createdAt));
  const start = new Date(Math.min(...stamps)).toISOString();
  const end = new Date(Math.max(...stamps)).toISOString();

  const reviewedRefs = [...reviewed.values()].sort((a, b) => a.controlId.localeCompare(b.controlId));
  const resultTitle = title;
  const descriptionParts = [`Technical test observations for ${slugs.join(', ')}.`];
  if (l1) descriptionParts.push(`Layer-1 static gate verdict: ${l1.verdict} (exit ${l1.exitCode}).`);
  if (scorecard) {
    descriptionParts.push(
      `Behavioral protocol ${scorecard.protocolVersion} verdict: ${scorecard.verdict} (exit ${scorecard.exitCode}); harness ${scorecard.harness.id}@${scorecard.harness.version}, model snapshot ${scorecard.harness.modelSnapshot}.`,
    );
  }
  if (bundle) descriptionParts.push(`Offline attestation bundle created ${bundle.createdAt} (${bundle.dsse.signingMode}).`);
  descriptionParts.push('Statuses are scoped technical test outcomes, not compliance determinations.');

  const resultUuid = deterministicUuid(
    canonicalJson({
      kind: 'result',
      title: resultTitle,
      start,
      end,
      irIds: irs.map((ir) => ir.id),
      controlIds: reviewedRefs.map((c) => c.controlId),
    }),
  );

  const metadataProps: OscalProp[] = [
    prop('arx:tool', `${ARX_TOOL.name}@${ARX_TOOL.version}`),
    prop('arx:subject-count', irs.length),
  ];
  for (const ir of irs) {
    metadataProps.push(prop('arx:subject-ir-id', ir.id, { class: ir.identity.slug }));
    metadataProps.push(prop('arx:subject-license-tier', ir.license.tier, { class: ir.identity.slug }));
  }
  if (l1) {
    metadataProps.push(prop('arx:l1-verdict', l1.verdict), prop('arx:l1-exit-code', l1.exitCode), prop('arx:l1-finding-count', l1.findings.length));
  }
  if (scorecard) {
    metadataProps.push(
      prop('arx:scorecard-verdict', scorecard.verdict),
      prop('arx:scorecard-exit-code', scorecard.exitCode),
      prop('arx:scorecard-sha256', jsonDigest(scorecard)),
    );
  }
  if (bundle) {
    metadataProps.push(
      prop('arx:bundle-subject-ir-id', bundle.subject.irId),
      prop('arx:bundle-signing-mode', bundle.dsse.signingMode),
      prop('arx:bundle-created-at', bundle.createdAt),
    );
    if (scorecard) metadataProps.push(prop('arx:scorecard-bundle-digest-match', jsonDigest(scorecard) === bundle.subject.scorecardSha256));
  }
  for (const checkId of [...unmapped].sort()) metadataProps.push(prop('arx:unmapped-rule-id', checkId));

  const rootUuid = deterministicUuid(
    canonicalJson({ kind: 'assessment-results', title, lastModified: nowIso, results: [resultUuid], oscalVersion: OSCAL_VERSION }),
  );

  return {
    'assessment-results': {
      uuid: rootUuid,
      metadata: {
        title,
        'last-modified': nowIso,
        version: ARX_TOOL.version,
        'oscal-version': OSCAL_VERSION,
        remarks: EVIDENCE_DISCLAIMER,
        parties: [
          {
            uuid: deterministicUuid('arx:party:ARX'),
            type: 'organization',
            name: 'ARX',
            'short-name': ARX_TOOL.name,
            props: [prop('arx:tool-version', ARX_TOOL.version)],
          },
        ],
        props: metadataProps,
      },
      'import-ap': {
        href: packHref,
        remarks: `ARX Layer-1 policy pack ${packId}; assessment protocol ${scorecard?.protocolVersion ?? 'arx-l1/0.1'}.`,
      },
      results: [
        {
          uuid: resultUuid,
          title: resultTitle,
          description: descriptionParts.join(' '),
          start,
          end,
          'reviewed-controls': {
            description: 'Controls assessed by the ARX technical checks recorded in this result.',
            'control-selection': [
              {
                description: 'Every assessed control, including mapped and unmapped-check scope.',
                'include-controls': reviewedRefs.map((c) => ({ 'control-id': c.controlId, props: controlProps(c) })),
              },
            ],
          },
          observations,
          findings,
          remarks: EVIDENCE_DISCLAIMER,
        },
      ],
    },
  };
}