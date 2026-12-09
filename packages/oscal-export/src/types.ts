/**
 * NIST OSCAL v1.1.2 `assessment-results` model (Sprint E1, W10b) and the decoupled
 * control-reference input contract.
 *
 * `OscalControlRef` is intentionally self-contained: `@arx-sec/control-registry` records
 * (or any human-reviewed catalog) pass directly without a build-time dependency on this
 * package. Statuses here are scoped technical test outcomes (`satisfied` / `not-satisfied`
 * on a named check), never legal or organization-level compliance conclusions (I-5).
 */

export const OSCAL_VERSION = '1.1.2' as const;

/** A human-reviewed control/clause reference. Structurally compatible with control-registry records. */
export interface OscalControlRef {
  controlId: string;
  framework: string;
  version: string;
  agency: string;
  clauseRef: string;
  sourceUrl?: string;
  evidenceLimitations?: string;
}

export interface OscalProp {
  name: string;
  value: string;
  ns?: string;
  class?: string;
  group?: string;
  remarks?: string;
}

export interface OscalLink {
  href: string;
  rel?: string;
  'media-type'?: string;
  text?: string;
}

export interface OscalParty {
  uuid: string;
  type: 'organization' | 'person';
  name?: string;
  'short-name'?: string;
  props?: OscalProp[];
  links?: OscalLink[];
  remarks?: string;
}

export interface OscalMetadata {
  title: string;
  'last-modified': string;
  version: string;
  'oscal-version': typeof OSCAL_VERSION;
  /** Must contain the verbatim `EVIDENCE_DISCLAIMER` from `@arx-sec/ir`. */
  remarks?: string;
  parties?: OscalParty[];
  props?: OscalProp[];
  links?: OscalLink[];
}

export interface OscalImportAp {
  /** Reference to the ARX policy pack / assessment protocol driving this assessment. */
  href: string;
  remarks?: string;
}

export interface OscalIncludeControl {
  'control-id': string;
  props?: OscalProp[];
  remarks?: string;
}

export interface OscalControlSelection {
  description?: string;
  props?: OscalProp[];
  'include-all'?: Record<string, unknown>;
  'include-controls'?: OscalIncludeControl[];
  'exclude-controls'?: OscalIncludeControl[];
  remarks?: string;
}

export interface OscalReviewedControls {
  description?: string;
  props?: OscalProp[];
  /** OSCAL 1.1.2 field name is `control-selection` (an array of selections). */
  'control-selection': OscalControlSelection[];
  remarks?: string;
}

export interface OscalSubjectReference {
  'subject-uuid': string;
  type: 'component' | 'inventory-item' | 'location' | 'party' | 'user' | 'resource';
  title?: string;
  props?: OscalProp[];
  remarks?: string;
}

export interface OscalRelevantEvidence {
  href?: string;
  description: string;
  props?: OscalProp[];
  links?: OscalLink[];
  remarks?: string;
}

export type OscalMethod = 'EXAMINE' | 'INTERVIEW' | 'TEST';

export type OscalObservationType = 'ssp-statement' | 'control-objective' | 'mitigation' | 'finding' | 'historical';

export interface OscalObservation {
  uuid: string;
  title?: string;
  description: string;
  props?: OscalProp[];
  links?: OscalLink[];
  methods: OscalMethod[];
  types?: OscalObservationType[];
  subjects?: OscalSubjectReference[];
  'relevant-evidence'?: OscalRelevantEvidence[];
  collected: string;
  expires?: string;
  remarks?: string;
}

export type OscalObjectiveState = 'satisfied' | 'not-satisfied';

export interface OscalFindingTarget {
  type: 'objective-id' | 'statement-id';
  'target-id': string;
  title?: string;
  description?: string;
  props?: OscalProp[];
  status: {
    state: OscalObjectiveState;
    reason?: string;
    remarks?: string;
  };
  remarks?: string;
}

export interface OscalRelatedObservation {
  'observation-uuid': string;
  remarks?: string;
}

export interface OscalFinding {
  uuid: string;
  title: string;
  description: string;
  props?: OscalProp[];
  links?: OscalLink[];
  target: OscalFindingTarget;
  'related-observations'?: OscalRelatedObservation[];
  remarks?: string;
}

export interface OscalResult {
  uuid: string;
  title: string;
  description: string;
  start: string;
  end?: string;
  props?: OscalProp[];
  'reviewed-controls': OscalReviewedControls;
  observations?: OscalObservation[];
  findings?: OscalFinding[];
  remarks?: string;
}

export interface OscalAssessmentResults {
  uuid: string;
  metadata: OscalMetadata;
  'import-ap': OscalImportAp;
  results: OscalResult[];
}

/** The OSCAL JSON envelope: a single `assessment-results` root member. */
export interface OscalAssessmentResultsDocument {
  'assessment-results': OscalAssessmentResults;
}