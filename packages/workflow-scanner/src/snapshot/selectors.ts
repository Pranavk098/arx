/**
 * Include-only asset selectors (Sprint 4, ADR-0007). Selectors never exclude: an asset is
 * included when it matches at least one selector; an empty selector list includes nothing.
 */
import type { NativeAssetId, SourceType } from '@arx-sec/ir';

export interface AssetSelector {
  sourceType: SourceType;
  sourceAccount?: string;
  /** Include assets whose `locator` or `nativeKey.nativeId` starts with one of these prefixes. */
  includePrefixes?: readonly string[];
  /** Exact label key/value pairs that must all be present on the asset. */
  labels?: Readonly<Record<string, string>>;
}

export interface SelectorMatchableAsset {
  nativeKey: NativeAssetId;
  locator: string;
  labels?: Record<string, string>;
}

/** True iff the asset satisfies every constraint the selector sets (conjunction within one selector). */
export function matchesAssetSelector(asset: SelectorMatchableAsset, selector: AssetSelector): boolean {
  if (asset.nativeKey.sourceType !== selector.sourceType) return false;
  if (selector.sourceAccount !== undefined && asset.nativeKey.sourceAccount !== selector.sourceAccount) return false;
  if (selector.includePrefixes !== undefined) {
    const haystacks = [asset.locator, asset.nativeKey.nativeId];
    const matched = selector.includePrefixes.some((prefix) => haystacks.some((h) => h.startsWith(prefix)));
    if (!matched) return false;
  }
  if (selector.labels !== undefined) {
    for (const [key, value] of Object.entries(selector.labels)) {
      if (asset.labels?.[key] !== value) return false;
    }
  }
  return true;
}

/**
 * Include-only filtering: the result is the union of assets matching any selector.
 * An empty selector list includes nothing (there is no exclusion semantics to fall back to).
 */
export function filterAssetsBySelectors<T extends SelectorMatchableAsset>(assets: readonly T[], selectors: readonly AssetSelector[]): T[] {
  return assets.filter((asset) => selectors.some((selector) => matchesAssetSelector(asset, selector)));
}
