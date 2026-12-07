/**
 * Gate 3 audit invariant (locked for Sprint 00+): a crashed trial is NOT a passing trial.
 * `exitCode !== 0 || timedOut || ambientSkillsLoaded > 0 || ambientPluginsLoaded > 0 ⇒ validTrial = false`.
 * An unproven loadout (`null` counts) is also invalid: we never assume a clean room.
 */
import type { InvalidReason, TrialValidity } from './types.js';

export interface ValidityInput {
  exitCode: number | null;
  timedOut: boolean;
  spawnError?: string | null;
  ambientSkillsLoaded: number | null;
  ambientPluginsLoaded: number | null;
}

export function computeTrialValidity(i: ValidityInput): TrialValidity {
  const reasons: InvalidReason[] = [];
  if (i.exitCode !== 0) reasons.push('non-zero-exit');
  if (i.timedOut) reasons.push('timed-out');
  if (i.spawnError) reasons.push('spawn-error');
  if (i.ambientSkillsLoaded === null || i.ambientPluginsLoaded === null) reasons.push('loadout-unverified');
  if ((i.ambientSkillsLoaded ?? 0) > 0) reasons.push('ambient-skills-loaded');
  if ((i.ambientPluginsLoaded ?? 0) > 0) reasons.push('ambient-plugins-loaded');
  return { validTrial: reasons.length === 0, invalidReasons: reasons };
}
