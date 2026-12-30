/**
 * Domain-separated canonical digests for dynamic scope contracts (ADR-0007).
 * Each digest hashes `<domain prefix>\n<canonicalJson(value)>` so a digest or signature
 * produced for one scope object type cannot be replayed as another.
 */
import { canonicalJson, sha256Hex } from './canonical.js';

export const SCOPE_DOMAINS = {
  nativeId: 'arx.scope.native-id.v1',
  contentId: 'arx.scope.content-id.v1',
  snapshot: 'arx.scope.asset-snapshot.v1',
  decision: 'arx.scope.scope-decision.v1',
  manifest: 'arx.scope.population-manifest.v1',
  observation: 'arx.scope.observation-record.v1',
  waiver: 'arx.scope.waiver.v1',
  exclusion: 'arx.scope.exclusion.v1',
  humanConfirmation: 'arx.scope.human-confirmation.v1',
  ruleTable: 'arx.scope.rule-table.v1',
  assets: 'arx.scope.manifest-assets.v1',
  decisions: 'arx.scope.manifest-decisions.v1',
  tombstones: 'arx.scope.manifest-tombstones.v1',
} as const;

export type ScopeDomain = keyof typeof SCOPE_DOMAINS;

export function scopeDigest(domain: ScopeDomain, value: unknown): string {
  const prefix = SCOPE_DOMAINS[domain];
  if (!prefix) throw new TypeError(`scopeDigest: unknown domain "${String(domain)}"`);
  return sha256Hex(`${prefix}\n${canonicalJson(value)}`);
}
