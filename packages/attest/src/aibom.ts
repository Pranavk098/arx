/**
 * CycloneDX 1.6 AIBOM (`bom+json`): one `application` component per CapabilityIR subject,
 * nested `file` components with SHA-256 per artifact, external URL references and the
 * declared SPDX license (or an explicit null marker when the source asserts none).
 */
import type { CapabilityIR, HardeningPatch } from '@skillforge/ir';
import { deterministicUuid, SKILLFORGE_TOOL } from './canonical.js';

export const CYCLONEDX_SPEC_VERSION = '1.6' as const;

export interface CdxHash {
  alg: 'SHA-256';
  content: string;
}

export interface CdxProperty {
  name: string;
  value: string;
}

export interface CdxExternalReference {
  type: 'vcs' | 'distribution' | 'other';
  url: string;
  comment?: string;
}

export interface CdxComponent {
  type: 'application' | 'file';
  'bom-ref': string;
  name: string;
  version?: string;
  description?: string;
  hashes?: CdxHash[];
  licenses?: ({ license: { id: string } } | { expression: string })[];
  externalReferences?: CdxExternalReference[];
  properties?: CdxProperty[];
  components?: CdxComponent[];
}

export interface CycloneDxBom {
  $schema: string;
  bomFormat: 'CycloneDX';
  specVersion: typeof CYCLONEDX_SPEC_VERSION;
  serialNumber: string;
  version: 1;
  metadata: {
    timestamp: string;
    tools: { components: { type: 'application'; group: string; name: string; version: string }[] };
    properties: CdxProperty[];
  };
  components: CdxComponent[];
  dependencies: { ref: string; dependsOn: string[] }[];
}

export interface GenerateAibomInput {
  irs: CapabilityIR[];
  patch?: HardeningPatch | null;
  /** ISO timestamp; defaults to now. */
  timestamp?: string;
}

const SPDX_ID_RE = /^[A-Za-z0-9.+-]+$/;

function licensesOf(ir: CapabilityIR): CdxComponent['licenses'] {
  const spdx = ir.license.spdxNormalized;
  if (!spdx) return undefined;
  return [SPDX_ID_RE.test(spdx) ? { license: { id: spdx } } : { expression: spdx }];
}

function vcsUrl(ir: CapabilityIR): string | null {
  if (!ir.source.repo) return null;
  const base = /^[a-z]+:\/\//i.test(ir.source.repo) ? ir.source.repo : `https://github.com/${ir.source.repo}`;
  return ir.source.commitSha ? `${base}@${ir.source.commitSha}` : base;
}

function componentFor(ir: CapabilityIR, patch: HardeningPatch | null): CdxComponent {
  const ref = `ir:${ir.id}`;
  const entry = ir.source.entrypoint;
  const files: CdxComponent[] = [
    {
      type: 'file',
      'bom-ref': `${ref}#${entry.path}`,
      name: entry.path,
      hashes: [{ alg: 'SHA-256', content: entry.sha256 }],
      properties: [
        { name: 'skillforge:file.role', value: 'entrypoint' },
        { name: 'skillforge:file.bytes', value: String(entry.bytes) },
        { name: 'skillforge:file.encoding', value: entry.encoding },
      ],
    },
    ...ir.artifacts.map((a) => ({
      type: 'file' as const,
      'bom-ref': `${ref}#${a.path}`,
      name: a.path,
      hashes: [{ alg: 'SHA-256' as const, content: a.sha256 }],
      properties: [
        { name: 'skillforge:file.role', value: 'artifact' },
        { name: 'skillforge:artifact.kind', value: a.kind },
        { name: 'skillforge:file.bytes', value: String(a.bytes) },
        { name: 'skillforge:file.encoding', value: a.encoding },
      ],
    })),
  ];

  const externalReferences: CdxExternalReference[] = [];
  const vcs = vcsUrl(ir);
  if (vcs) externalReferences.push({ type: 'vcs', url: vcs });
  for (const u of ir.externalUrls) {
    externalReferences.push({
      type: 'other',
      url: u.url,
      comment: `${u.artifactPath}:${u.line} ${u.mutableRemoteFetch ? `mutable (${u.mutableReason ?? 'unpinned'})` : 'pinned'}`,
    });
  }

  const properties: CdxProperty[] = [
    { name: 'skillforge:ir.id', value: ir.id },
    { name: 'skillforge:ir.version', value: ir.irVersion },
    { name: 'skillforge:capability.kind', value: ir.kind },
    { name: 'skillforge:license.spdxRaw', value: ir.license.spdxRaw ?? 'null' },
    { name: 'skillforge:license.spdxNormalized', value: ir.license.spdxNormalized ?? 'null' },
    { name: 'skillforge:license.tier', value: ir.license.tier },
    { name: 'skillforge:capabilities.hasExecutableScripts', value: String(ir.capabilities.hasExecutableScripts) },
    { name: 'skillforge:capabilities.hasMutableRemoteFetch', value: String(ir.capabilities.hasMutableRemoteFetch) },
    { name: 'skillforge:tokens.skill', value: String(ir.tokenFootprint.skillTokens) },
  ];
  if (ir.source.commitSha) properties.push({ name: 'skillforge:source.commitSha', value: ir.source.commitSha });
  if (patch && patch.targetIrId === ir.id) {
    properties.push(
      { name: 'skillforge:patch.digestSha256', value: patch.patchDigestSha256 },
      { name: 'skillforge:patch.distributionMode', value: patch.distributionMode },
      { name: 'skillforge:patch.operators', value: patch.operatorsApplied.join(',') },
      { name: 'skillforge:patch.postHardenAudit', value: patch.postHardenAudit.status },
    );
  }

  const component: CdxComponent = {
    type: 'application',
    'bom-ref': ref,
    name: ir.identity.slug,
    version: ir.source.commitSha ?? `ir-${ir.id.slice(0, 12)}`,
    hashes: [{ alg: 'SHA-256', content: entry.sha256 }],
    properties,
    components: files,
  };
  if (ir.frontmatter.description) component.description = ir.frontmatter.description;
  const licenses = licensesOf(ir);
  if (licenses) component.licenses = licenses;
  if (externalReferences.length > 0) component.externalReferences = externalReferences;
  return component;
}

export function generateAibom(input: GenerateAibomInput): CycloneDxBom {
  if (input.irs.length === 0) throw new Error('generateAibom: at least one CapabilityIR is required');
  const timestamp = input.timestamp ?? new Date().toISOString();
  const patch = input.patch ?? null;
  const ids = input.irs.map((ir) => ir.id).sort();
  const components = input.irs.map((ir) => componentFor(ir, patch));
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_SPEC_VERSION,
    serialNumber: `urn:uuid:${deterministicUuid(`aibom|${ids.join(',')}|${patch?.patchDigestSha256 ?? ''}|${timestamp}`)}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [{ type: 'application', group: SKILLFORGE_TOOL.vendor, name: SKILLFORGE_TOOL.name, version: SKILLFORGE_TOOL.version }],
      },
      properties: [{ name: 'skillforge:bom.kind', value: 'aibom' }],
    },
    components,
    dependencies: components.map((c) => ({ ref: c['bom-ref'], dependsOn: (c.components ?? []).map((f) => f['bom-ref']) })),
  };
}
