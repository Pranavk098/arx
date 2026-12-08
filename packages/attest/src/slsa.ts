/**
 * SLSA v1.0 provenance (in-toto Statement v1 wrapper) for one ARX evaluation/hardening run.
 * https://slsa.dev/spec/v1.0/provenance
 */
import type { CapabilityIR, DeltaScorecard, HardeningPatch, PolicyPack } from '@arx-sec/ir';
import { jsonDigest, ARX_TOOL } from './canonical.js';

export const SLSA_PROVENANCE_PREDICATE_TYPE = 'https://slsa.dev/provenance/v1' as const;
export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1' as const;
export const ARX_BUILD_TYPE = 'https://arx-sec.dev/build/v0.4' as const;
export const DEFAULT_BUILDER_ID = 'https://arx-sec.dev/builder/v0.4' as const;

export interface ResourceDescriptor {
  name?: string;
  uri?: string;
  digest?: Record<string, string>;
  mediaType?: string;
  content?: string;
  annotations?: Record<string, unknown>;
}

export interface InTotoSubject {
  name: string;
  digest: { sha256: string };
}

export interface SlsaProvenanceStatement {
  _type: typeof IN_TOTO_STATEMENT_TYPE;
  subject: InTotoSubject[];
  predicateType: typeof SLSA_PROVENANCE_PREDICATE_TYPE;
  predicate: {
    buildDefinition: {
      buildType: string;
      externalParameters: Record<string, unknown>;
      internalParameters: Record<string, unknown>;
      resolvedDependencies: ResourceDescriptor[];
    };
    runDetails: {
      builder: { id: string; version: Record<string, string> };
      metadata: { invocationId: string; startedOn: string; finishedOn: string };
      byproducts: ResourceDescriptor[];
    };
  };
}

export interface PolicyPackRef {
  id: string;
  version: string | null;
  sha256: string | null;
}

export interface GenerateSlsaProvenanceInput {
  irs: CapabilityIR[];
  scorecard: DeltaScorecard;
  patch?: HardeningPatch | null;
  /** Full pack (digest is computed) or a pre-computed reference. */
  policyPack?: PolicyPack | PolicyPackRef | null;
  builderId?: string;
  startedOn?: string;
  finishedOn?: string;
}

export function irSubjects(irs: CapabilityIR[]): InTotoSubject[] {
  return irs.map((ir) => ({ name: `capability-ir:${ir.identity.slug}`, digest: { sha256: ir.id } }));
}

export function policyPackRef(pack: PolicyPack | PolicyPackRef | null | undefined, fallbackId: string | null): PolicyPackRef | null {
  if (!pack) return fallbackId ? { id: fallbackId, version: null, sha256: null } : null;
  if ('staticRules' in pack) return { id: pack.id, version: pack.version, sha256: jsonDigest(pack) };
  return pack;
}

function resolvedDependency(ir: CapabilityIR): ResourceDescriptor {
  const digest: Record<string, string> = { sha256: ir.source.entrypoint.sha256 };
  if (ir.source.commitSha) digest.gitCommit = ir.source.commitSha;
  const uri = ir.source.repo
    ? `git+${/^[a-z]+:\/\//i.test(ir.source.repo) ? ir.source.repo : `https://github.com/${ir.source.repo}`}${ir.source.commitSha ? `@${ir.source.commitSha}` : ''}${ir.source.subpath ? `#${ir.source.subpath}` : ''}`
    : `arx:local/${ir.identity.slug}/${ir.source.entrypoint.path}`;
  return { name: ir.identity.slug, uri, digest, annotations: { irId: ir.id, licenseTier: ir.license.tier } };
}

export function generateSlsaProvenance(input: GenerateSlsaProvenanceInput): SlsaProvenanceStatement {
  const { irs, scorecard } = input;
  if (irs.length === 0) throw new Error('generateSlsaProvenance: at least one CapabilityIR is required');
  const patch = input.patch ?? null;
  const startedOn = input.startedOn ?? scorecard.generatedAt;
  const finishedOn = input.finishedOn ?? scorecard.generatedAt;
  const pack = policyPackRef(input.policyPack, scorecard.subject.policyPackId);

  const subject = irSubjects(irs);
  if (patch) subject.push({ name: 'hardening-patch', digest: { sha256: patch.patchDigestSha256 } });

  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject,
    predicateType: SLSA_PROVENANCE_PREDICATE_TYPE,
    predicate: {
      buildDefinition: {
        buildType: ARX_BUILD_TYPE,
        externalParameters: {
          policyPack: pack,
          harness: {
            id: scorecard.harness.id,
            version: scorecard.harness.version,
            modelSnapshot: scorecard.harness.modelSnapshot,
            authMode: scorecard.harness.authMode,
          },
          isolation: { ...scorecard.isolation },
          hardening: patch
            ? { operatorsApplied: patch.operatorsApplied, distributionMode: patch.distributionMode, licenseTier: patch.licenseTier }
            : null,
        },
        internalParameters: {
          protocolVersion: scorecard.protocolVersion,
          irVersion: irs[0]!.irVersion,
        },
        resolvedDependencies: irs.map(resolvedDependency),
      },
      runDetails: {
        builder: { id: input.builderId ?? DEFAULT_BUILDER_ID, version: { [ARX_TOOL.name]: ARX_TOOL.version } },
        metadata: {
          invocationId: `urn:arx:run:${jsonDigest({ irs: irs.map((i) => i.id), generatedAt: scorecard.generatedAt, harness: scorecard.harness })}`,
          startedOn,
          finishedOn,
        },
        byproducts: [
          {
            name: 'trial-validity',
            mediaType: 'application/json',
            digest: { sha256: jsonDigest(scorecard.validity) },
            annotations: { ...scorecard.validity },
          },
          {
            name: 'verdict',
            annotations: { verdict: scorecard.verdict, exitCode: scorecard.exitCode },
          },
        ],
      },
    },
  };
}
