/**
 * Frozen JSON Schema export for all six contracts (consumed by OPA/Rego and external auditors).
 * Run: `npm run schemas:export` → packages/ir/schemas/<name>.schema.json
 */
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { AssetSnapshotSchema } from './contracts/asset-snapshot.js';
import { AttestationBundleSchema } from './contracts/attestation-bundle.js';
import { CapabilityIRSchema } from './contracts/capability-ir.js';
import { DeltaScorecardSchema } from './contracts/delta-scorecard.js';
import { EvalTaskSchema } from './contracts/eval-task.js';
import { HardeningPatchSchema } from './contracts/hardening-patch.js';
import { ObservationRecordSchema } from './contracts/observation-record.js';
import { PolicyPackSchema } from './contracts/policy-pack.js';
import { PopulationManifestSchema } from './contracts/population-manifest.js';
import { ScopeDecisionSchema } from './contracts/scope-decision.js';

export const CONTRACT_SCHEMAS = {
  'capability-ir': CapabilityIRSchema,
  'policy-pack': PolicyPackSchema,
  'eval-task': EvalTaskSchema,
  'delta-scorecard': DeltaScorecardSchema,
  'hardening-patch': HardeningPatchSchema,
  'attestation-bundle': AttestationBundleSchema,
  'asset-snapshot': AssetSnapshotSchema,
  'scope-decision': ScopeDecisionSchema,
  'population-manifest': PopulationManifestSchema,
  'observation-record': ObservationRecordSchema,
} as const;

export type ContractName = keyof typeof CONTRACT_SCHEMAS;

/** File name → pretty-printed JSON Schema (draft 2020-12), deterministic across runs. */
export function buildJsonSchemas(): Record<`${ContractName}.schema.json`, string> {
  const out = {} as Record<`${ContractName}.schema.json`, string>;
  for (const [name, schema] of Object.entries(CONTRACT_SCHEMAS) as [ContractName, z.ZodType][]) {
    const json = z.toJSONSchema(schema, { target: 'draft-2020-12', io: 'input', unrepresentable: 'throw' });
    const { $schema, ...rest } = json;
    const doc = { $schema, $id: `https://schemas.arx-sec.dev/v0.1/${name}.schema.json`, title: name, ...rest };
    out[`${name}.schema.json`] = `${JSON.stringify(doc, null, 2)}\n`;
  }
  return out;
}

export const SCHEMAS_DIR = fileURLToPath(new URL('../schemas/', import.meta.url));

export async function exportJsonSchemas(dir = SCHEMAS_DIR): Promise<string[]> {
  await mkdir(dir, { recursive: true });
  const written: string[] = [];
  for (const [file, content] of Object.entries(buildJsonSchemas())) {
    const target = path.join(dir, file);
    await writeFile(target, content, 'utf8');
    written.push(target);
  }
  return written;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const f of await exportJsonSchemas()) console.log(`wrote ${path.relative(process.cwd(), f)}`);
}
