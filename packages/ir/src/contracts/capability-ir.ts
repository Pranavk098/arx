/**
 * Contract 1/6 — CapabilityIR v0.1.0 (ADR-001, I-1).
 *
 * The single source of truth every downstream stage consumes; no stage re-parses raw
 * markdown. `id = sha256(canonicalJson(ir))` excluding `id` and `provenance`.
 */
import { z } from 'zod';
import {
  CountSchema,
  GitShaSchema,
  IsoDateTimeSchema,
  JsonValueSchema,
  Sha256HexSchema,
} from './common.js';

export const IR_VERSION = '0.1.0' as const;

export const CapabilityKindSchema = z.enum(['skill', 'tool', 'plugin', 'mcp-server']);

export const LicenseTierSchema = z.enum(['redistribute-hardened', 'attest+patch', 'attest-only']);

export const LicenseInfoSchema = z.object({
  /** Exactly what the source reported (e.g. `"NOASSERTION"`, `"CC-BY-4.0"`, or null). */
  spdxRaw: z.string().nullable(),
  /** Canonical SPDX id/expression, or null when there is no usable assertion. */
  spdxNormalized: z.string().nullable(),
  tier: LicenseTierSchema,
  /** SKILL.md frontmatter `license:` value — recorded, never authoritative for the tier. */
  frontmatterLicense: z.string().nullable().optional(),
  /** Explicit recorded maintainer grant enabling `redistribute-hardened`. */
  grantRef: z.string().min(1).optional(),
});

export const TextEncodingSchema = z.enum(['utf8', 'utf8-bom', 'utf16le-bom', 'utf16be-bom']);

export const FileDigestSchema = z.object({
  /** POSIX path relative to the capability root. */
  path: z.string().min(1),
  /** Byte length of normalized UTF-8 text (text files) or raw bytes (binary files). */
  bytes: CountSchema,
  /** sha256 of normalized UTF-8 LF text (text files) or raw bytes (binary files). */
  sha256: Sha256HexSchema,
});

export const ArtifactKindSchema = z.enum([
  'executable-script',
  'vendored-schema',
  'reference-text',
  'binary-asset',
  'other',
]);

export const ArtifactSchema = FileDigestSchema.extend({
  kind: ArtifactKindSchema,
  encoding: z.union([TextEncodingSchema, z.literal('binary')]),
  /** Always 0 for binary assets — they are never tokenized. */
  estimatedTokens: CountSchema,
  /** Why an artifact was classified `executable-script`; null otherwise. */
  executableReason: z.enum(['extension', 'shebang']).nullable(),
}).superRefine((a, ctx) => {
  if ((a.kind === 'binary-asset') !== (a.encoding === 'binary')) {
    ctx.addIssue({ code: 'custom', message: 'binary-asset kind iff binary encoding', path: ['kind'] });
  }
  if (a.kind === 'binary-asset' && a.estimatedTokens !== 0) {
    ctx.addIssue({ code: 'custom', message: 'binary assets must never be tokenized', path: ['estimatedTokens'] });
  }
  if ((a.kind === 'executable-script') !== (a.executableReason !== null)) {
    ctx.addIssue({ code: 'custom', message: 'executableReason set iff executable-script', path: ['executableReason'] });
  }
});

export const SourceSchema = z.object({
  repo: z.string().min(1).nullable(),
  commitSha: GitShaSchema.nullable(),
  /** Path of the capability inside `repo`, if known. */
  subpath: z.string().min(1).nullable(),
  entrypoint: FileDigestSchema.extend({ encoding: TextEncodingSchema }),
});

export const FrontmatterSchema = z.object({
  present: z.boolean(),
  name: z.string().nullable(),
  description: z.string().nullable(),
  /** Normalized `allowed-tools`; null when absent (the norm: 0/30 wild skills declare it). */
  allowedTools: z.array(z.string()).nullable(),
  /** Every frontmatter key, verbatim (passthrough for metadata/version/argument-hint/…). */
  data: z.record(z.string(), JsonValueSchema),
});

export const TriggersSchema = z.object({
  description: z.string().nullable(),
  /** Quoted user phrases in the description, e.g. "deploy my app". */
  quotedPhrases: z.array(z.string()),
  /** Slash commands named in the description, e.g. /caveman. */
  slashCommands: z.array(z.string()),
});

export const HeadingSchema = z.object({
  level: z.number().int().min(1).max(6),
  text: z.string(),
  line: z.number().int().positive(),
});

export const DirectiveSchema = z.object({
  line: z.number().int().positive(),
  sectionPath: z.array(z.string()),
  modality: z.enum(['prohibition', 'obligation', 'recommendation']),
  text: z.string().min(1),
});

export const WorkedExampleSchema = z.object({
  line: z.number().int().positive(),
  sectionPath: z.array(z.string()),
  language: z.string().nullable(),
  inExampleSection: z.boolean(),
  code: z.string(),
});

export const CapabilitiesSchema = z.object({
  declaredAllowedTools: z.array(z.string()).nullable(),
  hasExecutableScripts: z.boolean(),
  hasExternalUrls: z.boolean(),
  hasMutableRemoteFetch: z.boolean(),
});

export const ExternalUrlSchema = z.object({
  url: z.string().min(1),
  artifactPath: z.string().min(1),
  line: z.number().int().positive(),
  mutableRemoteFetch: z.boolean(),
  /** Why the URL is mutable (`raw.githubusercontent.com`, `/main/`, `unpinned-fetch`, …); null if pinned. */
  mutableReason: z.string().nullable(),
});

export const TokenFootprintSchema = z.object({
  skillTokens: CountSchema,
  textReferenceTokens: CountSchema,
  binaryAssetCount: CountSchema,
  binaryAssetBytes: CountSchema,
  moduleCount: z.number().int().positive(),
});

/** Phase 4 stub — deliberately non-normative until MCP ingestion lands (ADR-001, ADR-005). */
export const McpExtensionSchema = z.object({
  transport: z.enum(['stdio', 'streamable-http', 'sse']),
  serverSource: z.string().nullable(),
  oauthScopes: z.array(z.string()),
  tools: z.array(
    z.object({
      name: z.string().min(1),
      description: z.string().nullable(),
      inputSchemaSha256: Sha256HexSchema,
      annotations: z
        .object({
          readOnlyHint: z.boolean().optional(),
          destructiveHint: z.boolean().optional(),
          idempotentHint: z.boolean().optional(),
          openWorldHint: z.boolean().optional(),
        })
        .optional(),
    }),
  ),
});

export const ProvenanceSchema = z.object({
  ingestedAt: IsoDateTimeSchema,
  ingestor: z.string().min(1),
});

export const CapabilityIRSchema = z.object({
  irVersion: z.literal(IR_VERSION),
  id: Sha256HexSchema,
  kind: CapabilityKindSchema,
  identity: z.object({
    /** Canonical identity: the capability's directory basename. */
    slug: z.string().min(1),
    /** Frontmatter `name`, falling back to the slug. */
    displayName: z.string().min(1),
    /** True when frontmatter `name` is present and differs from `slug`. */
    nameMismatch: z.boolean(),
  }),
  source: SourceSchema,
  license: LicenseInfoSchema,
  frontmatter: FrontmatterSchema,
  triggers: TriggersSchema,
  outline: z.array(HeadingSchema),
  directives: z.array(DirectiveSchema),
  workedExamples: z.array(WorkedExampleSchema),
  capabilities: CapabilitiesSchema,
  artifacts: z.array(ArtifactSchema),
  externalUrls: z.array(ExternalUrlSchema),
  tokenFootprint: TokenFootprintSchema,
  extensions: z.object({ mcp: McpExtensionSchema.optional() }).optional(),
  /** Volatile; excluded from `id`. */
  provenance: ProvenanceSchema.optional(),
});

export type CapabilityKind = z.infer<typeof CapabilityKindSchema>;
export type LicenseTier = z.infer<typeof LicenseTierSchema>;
export type LicenseInfo = z.infer<typeof LicenseInfoSchema>;
export type ArtifactKind = z.infer<typeof ArtifactKindSchema>;
export type Artifact = z.infer<typeof ArtifactSchema>;
export type ExternalUrl = z.infer<typeof ExternalUrlSchema>;
export type Directive = z.infer<typeof DirectiveSchema>;
export type WorkedExample = z.infer<typeof WorkedExampleSchema>;
export type Heading = z.infer<typeof HeadingSchema>;
export type TokenFootprint = z.infer<typeof TokenFootprintSchema>;
export type McpExtension = z.infer<typeof McpExtensionSchema>;
export type CapabilityIR = z.infer<typeof CapabilityIRSchema>;
