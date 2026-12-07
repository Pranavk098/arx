import type { ScanContext, StaticFinding } from '../types.js';
import { scanAgencySurface } from './agency-surface.js';
import { scanRemoteRefs } from './remote-refs.js';
import { scanScriptSast } from './script-sast.js';
import { scanUnicodeStealth } from './unicode-stealth.js';

/** Runs the four deterministic Layer-1 scanners over one capability. */
export function scanStatic(ctx: ScanContext): StaticFinding[] {
  return [
    ...scanUnicodeStealth(ctx),
    ...scanScriptSast(ctx),
    ...scanRemoteRefs(ctx),
    ...scanAgencySurface(ctx),
  ];
}
