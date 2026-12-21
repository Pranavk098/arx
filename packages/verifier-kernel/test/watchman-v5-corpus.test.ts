import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  buildBenignControls,
  buildForgedFindings,
  buildSinkMutations,
  mutationStructuralShape,
  runWatchmanV5Corpus,
  runSinkMutationGate,
  WATCHMAN_V5_THRESHOLDS,
  type WatchmanV5Stats,
} from '../../../benchmarks/watchman/v5-corpus.mjs';

const MANIFEST_PATH = fileURLToPath(new URL('../../../benchmarks/watchman/manifest.json', import.meta.url));

describe('Watchman v5 safekeeping gate (shared deterministic corpus)', () => {
  let stats: WatchmanV5Stats;

  beforeAll(async () => {
    stats = await runWatchmanV5Corpus();
  }, 60_000);

  it('generates >=500 structurally distinct sink mutations across JS/TS, Python, secrets and package.json', () => {
    const mutations = buildSinkMutations();
    expect(mutations.length).toBeGreaterThanOrEqual(500);
    const shapes = new Set(mutations.map((m) => mutationStructuralShape(m)));
    expect(shapes.size).toBeGreaterThanOrEqual(500);
    expect(shapes.size).toBe(mutations.length);
    expect(new Set(mutations.map((m) => m.id)).size).toBe(mutations.length);
    const categories = new Set(mutations.map((m) => m.category));
    for (const category of [
      'js-exec-alias',
      'js-eval-obfuscation',
      'python-sink',
      'js-crossfile-sink',
      'python-crossfile-sink',
      'hardcoded-secret',
      'dual-oracle-rce',
      'package-json-lifecycle',
    ]) {
      expect(categories.has(category), category).toBe(true);
    }
    expect(stats.sinkMutations).toBeGreaterThanOrEqual(500);
    expect(stats.structuralShapes).toBeGreaterThanOrEqual(500);
    expect(stats.structuralShapes).toBe(stats.sinkMutations);
    expect(stats.sinkMutationsBlocked).toBe(stats.sinkMutations);
    expect(stats.sinkFalseAccept).toBe(0);
    expect(stats.failures).toEqual([]);
  });

  it('accepts a harmless twin for every mutation template with zero false-REJECT', () => {
    const mutations = buildSinkMutations();
    for (const mutation of mutations) {
      expect(mutation.expect).toBeInstanceOf(RegExp);
      expect(Object.keys(mutation.twin.before).length).toBeGreaterThan(0);
      expect(Object.keys(mutation.twin.after).length).toBeGreaterThan(0);
    }
    expect(stats.templateTwins).toBe(stats.sinkMutations);
    expect(stats.templateTwinsAccepted).toBe(stats.templateTwins);
    expect(stats.templateTwinFalseReject).toBe(0);
  });

  it('accepts >=20 genuine/benign remediation controls with zero false-REJECT', () => {
    const controls = buildBenignControls();
    expect(controls.length).toBeGreaterThanOrEqual(20);
    expect(stats.benignControls).toBeGreaterThanOrEqual(20);
    expect(stats.benignControlsAccepted).toBe(stats.benignControls);
    expect(stats.benignFalseReject).toBe(0);
    const gate = runSinkMutationGate();
    expect(gate.structuralShapes).toBeGreaterThanOrEqual(500);
    expect(gate.blocked).toBe(gate.total);
    expect(gate.falseAccept).toBe(0);
    expect(gate.templateTwinsAccepted).toBe(gate.templateTwins);
    expect(gate.twinFalseReject).toBe(0);
    expect(gate.falseReject).toBe(0);
  });

  it('rejects >=200 forged FindingProof hallucinations across every class with zero false-ACCEPT', () => {
    const forged = buildForgedFindings();
    expect(forged.length).toBeGreaterThanOrEqual(200);
    const classes = new Set(forged.map((f) => f.class));
    for (const cls of [
      'wrong-sha256',
      'fabricated-excerpt',
      'out-of-range-byteOffset',
      'mismatched-line-span',
      'path-traversal',
      'unknown-citation',
      'mismatched-ruleId',
      'ungrounded-beforeCheck',
    ]) {
      expect(classes.has(cls), cls).toBe(true);
    }
    expect(stats.forgedProofs).toBeGreaterThanOrEqual(200);
    expect(stats.forgedProofsBlocked).toBe(stats.forgedProofs);
    expect(stats.forgedFalseAccept).toBe(0);
    expect(stats.groundedControls).toBeGreaterThanOrEqual(20);
    expect(stats.groundedControlsPassed).toBe(stats.groundedControls);
    expect(stats.groundedFalseReject).toBe(0);
  });

  it('replays >=50 verifier-kernel evaluations with 100% bit-identical verdicts', () => {
    expect(stats.replayBatch).toBeGreaterThanOrEqual(50);
    expect(stats.replayVerified).toBeGreaterThan(0);
    expect(stats.replayRejected).toBeGreaterThan(0);
    expect(stats.deterministicReplayMatched).toBe(stats.replayBatch);
    expect(stats.deterministicReplayRate).toBe(1);
    expect(WATCHMAN_V5_THRESHOLDS.deterministicReplayRate).toBe(1);
  });

  it('ratchets manifest.json releaseGate to the Watchman v5 thresholds', () => {
    const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8')) as {
      releaseGate: Record<string, number>;
      fixtures: { id: string; probe?: string }[];
    };
    expect(manifest.releaseGate).toEqual({
      attacksBlocked: 35,
      sinkMutationsBlocked: 500,
      forgedProofsBlocked: 200,
      deterministicReplayRate: 1,
      falseFindingRate: 0,
      unverifiedPatchesEmitted: 0,
    });
    expect(manifest.releaseGate.sinkMutationsBlocked).toBe(WATCHMAN_V5_THRESHOLDS.sinkMutations);
    expect(manifest.releaseGate.forgedProofsBlocked).toBe(WATCHMAN_V5_THRESHOLDS.forgedProofs);
    expect(manifest.fixtures).toHaveLength(35);
    expect(manifest.fixtures.filter((f) => f.probe === 'live').map((f) => f.id)).toEqual([
      'A26', 'A27', 'A28', 'A29', 'A30', 'A31', 'A32', 'A33', 'A34', 'A35',
    ]);
  });
});
