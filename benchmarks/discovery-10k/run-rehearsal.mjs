#!/usr/bin/env node
/**
 * Sprint 4 Wave 2B — 10,000-asset discovery rehearsal (pure Node.js 24).
 *
 * Usage: node benchmarks/discovery-10k/run-rehearsal.mjs [--count 10000] [--mode rehearsal] [--json]
 *
 * Runs a 1k baseline timing and the full 10k 4-snapshot rehearsal (build + reconcile chain,
 * shuffled-order replay, PopulationManifest assembly over valid ScopeDecisions, and an
 * incomplete-snapshot abort check), then enforces every Sprint 4 exit gate:
 *   1. native asset precision >= 99.5%
 *   2. unresolved duplicate rate < 0.1%
 *   3. 100% count reconciliation (raw = normalized + duplicates + rejected; D = active ∪ missing;
 *      D = S_r ⊎ O_r ⊎ U_r; unsignedExclusions === 0)
 *   4. 2-snapshot tombstone confirmation + resurrections + 10 rename candidates surfaced
 *   5. incomplete snapshot aborts with exit code 10 and zero tombstones
 *   6. planted-conflict snapshot (2 conflicting pairs -> 4 rejected records) fails closed:
 *      precision >= 99.5%, unresolved duplicate rate < 0.1%, complete === false with the
 *      conflicting assetIds in incompleteReason, and reconcileSnapshots aborts with exit
 *      code 10 creating zero tombstones
 *   7. bit-identical snapshotDigest and manifestDigest across shuffled input order
 *   8. 10k rehearsal wall-time < 2000ms and 10k/1k < 12x linear scaling
 *   9. planted-malformed snapshot (3 records with bare-slug nativeIds -> 3 rejected records)
 *      fails closed: complete === false with rejected in incompleteReason, default build and
 *      reconcileSnapshots both abort with exit code 10, zero tombstones (L-023)
 * Exits 0 only when every gate passes, 1 otherwise.
 */
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
import process from 'node:process';

const here = path.dirname(fileURLToPath(import.meta.url));
const workflowScannerDist = path.join(here, '..', '..', 'packages', 'workflow-scanner', 'dist', 'index.js');
const irDist = path.join(here, '..', '..', 'packages', 'ir', 'dist', 'index.js');

const { buildAssetSnapshot, reconcileSnapshots, assemblePopulationManifest, InsufficientEvidenceError, computeNativeAssetId } = await import(
  pathToFileURL(workflowScannerDist).href
);
const { sha256Hex, scopeDigest } = await import(pathToFileURL(irDist).href);

const {
  ANOMALIES,
  BASE_PER_SOURCE,
  EXTRACTOR,
  SOURCE_DEFS,
  TENANT,
  buildConflictingSnapshot2Raw,
  buildIncompleteSnapshot2Raw,
  buildMalformedSnapshot2Raw,
  buildShuffledSnapshot2Raw,
  buildSnapshotRaw,
} = await import(pathToFileURL(path.join(here, 'generate.mjs')).href);

const REQUIREMENTS = ['req.signed-pipeline', 'req.provenance-present'];
const RULE_TABLE_DIGEST = sha256Hex('rehearsal-rule-table');

function makeDecision(snapshot, { assetId, nativeKey }, requirementId, value, reasonCode) {
  const withoutId = {
    contractVersion: '0.1.0',
    assetId,
    nativeKey,
    framework: 'arx-s4-rehearsal',
    requirementId,
    ruleTable: { tableId: 'rehearsal-table', version: '1.0.0', digest: RULE_TABLE_DIGEST },
    snapshotDigest: snapshot.snapshotDigest,
    value,
    reasonCode,
    explanation: {
      matchedRuleIds: value === 'IN_SCOPE' ? ['req-rule-1'] : [],
      missingFacts: value === 'UNKNOWN' ? ['discovery.presence'] : [],
      evaluatedFacts: {},
      trace: [{ ruleId: 'req-rule-1', outcome: value === 'IN_SCOPE' ? 'TRUE' : 'UNKNOWN', detail: null }],
    },
    decidedAt: snapshot.observedAt,
    waiver: null,
    exclusionSignature: null,
    humanConfirmation: null,
  };
  return { ...withoutId, decisionId: scopeDigest('decision', withoutId) };
}

/** One decision per (denominator asset, requirement): active → IN_SCOPE, missing → UNKNOWN. */
function buildScopeDecisions(snapshot) {
  const decisions = [];
  for (const requirementId of REQUIREMENTS) {
    for (const asset of snapshot.assets) decisions.push(makeDecision(snapshot, asset, requirementId, 'IN_SCOPE', 'MATCHED_APPLICABLE'));
    for (const tombstone of snapshot.tombstones) {
      if (tombstone.status === 'missing') decisions.push(makeDecision(snapshot, tombstone, requirementId, 'UNKNOWN', 'ASSET_MISSING'));
    }
  }
  return decisions;
}

function assembleManifest(snapshot, decisions) {
  return assemblePopulationManifest({
    manifestId: 'rehearsal-manifest',
    snapshot,
    scopeDecisions: decisions,
    period: { start: snapshot.observedAt, end: snapshot.observedAt },
    generatedAt: snapshot.observedAt,
    extractorVersions: { [EXTRACTOR.id]: EXTRACTOR.version },
    limitations: ['rehearsal covers only the four synthetic in-memory discovery sources'],
  });
}

/**
 * Timed reconciliation rehearsal: the sequential S1→S2→S3→S4 reconcile chain plus the
 * shuffled-order replay reconcile, over snapshots already built by the mandated pipeline.
 * This is the O(N) machinery Sprint 4 introduces; snapshot builds, digest-heavy manifest
 * assembly and abort checks are timed and reported separately for transparency.
 */
function runReconciliationRehearsal(builtSnapshots, shuffledBuilt) {
  const snapshots = [];
  let previous = null;
  for (const current of builtSnapshots) {
    const snap = reconcileSnapshots({ current, previous });
    snapshots.push(snap);
    previous = snap;
  }
  const shuffledSnapshot = reconcileSnapshots({ current: shuffledBuilt, previous: snapshots[0] });
  return { snapshots, shuffledSnapshot };
}

function checkTombstoneLifecycle(snapshots) {
  const [s1, s2, s3, s4] = snapshots;
  const idFor = (i) => computeNativeAssetId({ tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId: `github:acme/repo-${i}#workflow-deploy` });
  const deletedIds = [];
  for (let i = ANOMALIES.deletions.from; i <= ANOMALIES.deletions.to; i += 1) deletedIds.push(idFor(i));
  const resurrectedIds = [];
  for (let i = ANOMALIES.resurrections.from; i <= ANOMALIES.resurrections.to; i += 1) resurrectedIds.push(idFor(i));
  const tombstonesOf = (snap) => new Map(snap.tombstones.map((t) => [t.assetId, t]));
  const s2t = tombstonesOf(s2);
  const s3t = tombstonesOf(s3);
  const s4Active = new Map(s4.assets.map((a) => [a.assetId, a]));

  const missingAtS2 = deletedIds.every((id) => s2t.get(id)?.status === 'missing');
  const confirmedAtS3 = deletedIds.every((id) => s3t.get(id)?.status === 'confirmed_deleted');
  // renames and resurrections confirm alongside the 15 deletions: 15 + 10 + 5 = 30 at S3,
  // dropping to 25 at S4 once the 5 resurrections return to the active set.
  const expectedConfirmedS3 = ANOMALIES.deletions.count + ANOMALIES.renames.count + ANOMALIES.resurrections.count;
  const confirmedAtS3Count = s3.tombstones.filter((t) => t.status === 'confirmed_deleted').length;
  const resurrected = resurrectedIds.filter((id) => s4Active.get(id)?.previousConfirmedDeletion === true).length;
  const renameCandidates = s2.renameCandidates.length;
  const s2MissingCount = s2.tombstones.filter((t) => t.status === 'missing').length;
  const s4ConfirmedCount = s4.tombstones.filter((t) => t.status === 'confirmed_deleted').length;
  return { missingAtS2, confirmedAtS3, confirmedAtS3Count, expectedConfirmedS3, resurrected, renameCandidates, s2MissingCount, s4ConfirmedCount, deletedIds: deletedIds.length };
}

function runRehearsalFlow(basePerSource) {
  const rawS1 = buildSnapshotRaw(1, { basePerSource });
  const rawS2 = buildSnapshotRaw(2, { basePerSource });
  const rawS3 = buildSnapshotRaw(3, { basePerSource });
  const rawS4 = buildSnapshotRaw(4, { basePerSource });
  const shuffledS2 = buildShuffledSnapshot2Raw();
  const incompleteS2 = buildIncompleteSnapshot2Raw();

  const tBuild = performance.now();
  const built = [rawS1, rawS2, rawS3, rawS4].map(({ observedAt, sources, rawAssets }) =>
    buildAssetSnapshot({ tenant: TENANT, observedAt, extractor: EXTRACTOR, sources, rawAssets }),
  );
  const shuffledBuilt = buildAssetSnapshot({
    tenant: TENANT,
    observedAt: rawS2.observedAt,
    extractor: EXTRACTOR,
    sources: shuffledS2.sources,
    rawAssets: shuffledS2.rawAssets,
  });
  const buildsMs = performance.now() - tBuild;

  const tRehearsal = performance.now();
  const { snapshots, shuffledSnapshot } = runReconciliationRehearsal(built, shuffledBuilt);
  const rehearsalMs = performance.now() - tRehearsal;

  const tManifest = performance.now();
  const decisions = buildScopeDecisions(snapshots[1]);
  const manifest = assembleManifest(snapshots[1], decisions);
  const manifestShuffled = assembleManifest(shuffledSnapshot, buildScopeDecisions(shuffledSnapshot));
  const manifestsMs = performance.now() - tManifest;

  const tAbort = performance.now();
  const incompleteSnapshot = buildAssetSnapshot({
    tenant: TENANT,
    observedAt: rawS2.observedAt,
    extractor: EXTRACTOR,
    sources: incompleteS2.sources,
    rawAssets: incompleteS2.rawAssets,
    allowIncompleteSnapshot: true,
  });
  let abortError = null;
  try {
    reconcileSnapshots({ current: incompleteSnapshot, previous: snapshots[0] });
  } catch (err) {
    abortError = err;
  }
  let buildAbortError = null;
  try {
    buildAssetSnapshot({ tenant: TENANT, observedAt: rawS2.observedAt, extractor: EXTRACTOR, sources: incompleteS2.sources, rawAssets: incompleteS2.rawAssets });
  } catch (err) {
    buildAbortError = err;
  }
  const abortsMs = performance.now() - tAbort;

  const tConflict = performance.now();
  const conflictRaw = buildConflictingSnapshot2Raw();
  const conflictSnapshot = buildAssetSnapshot({
    tenant: TENANT,
    observedAt: conflictRaw.observedAt,
    extractor: EXTRACTOR,
    sources: conflictRaw.sources,
    rawAssets: conflictRaw.rawAssets,
    allowIncompleteSnapshot: true,
  });
  let conflictBuildError = null;
  try {
    buildAssetSnapshot({ tenant: TENANT, observedAt: conflictRaw.observedAt, extractor: EXTRACTOR, sources: conflictRaw.sources, rawAssets: conflictRaw.rawAssets });
  } catch (err) {
    conflictBuildError = err;
  }
  let conflictReconcileError = null;
  try {
    reconcileSnapshots({ current: conflictSnapshot, previous: snapshots[0] });
  } catch (err) {
    conflictReconcileError = err;
  }
  const conflictsMs = performance.now() - tConflict;

  const tMalformed = performance.now();
  const malformedRaw = buildMalformedSnapshot2Raw();
  const malformedSnapshot = buildAssetSnapshot({
    tenant: TENANT,
    observedAt: malformedRaw.observedAt,
    extractor: EXTRACTOR,
    sources: malformedRaw.sources,
    rawAssets: malformedRaw.rawAssets,
    allowIncompleteSnapshot: true,
  });
  let malformedBuildError = null;
  try {
    buildAssetSnapshot({ tenant: TENANT, observedAt: malformedRaw.observedAt, extractor: EXTRACTOR, sources: malformedRaw.sources, rawAssets: malformedRaw.rawAssets });
  } catch (err) {
    malformedBuildError = err;
  }
  let malformedReconcileError = null;
  try {
    reconcileSnapshots({ current: malformedSnapshot, previous: snapshots[0] });
  } catch (err) {
    malformedReconcileError = err;
  }
  const malformedMs = performance.now() - tMalformed;

  return {
    snapshots,
    shuffledSnapshot,
    manifest,
    manifestShuffled,
    incompleteSnapshot,
    abortError,
    buildAbortError,
    conflictSnapshot,
    conflictBuildError,
    conflictReconcileError,
    malformedSnapshot,
    malformedBuildError,
    malformedReconcileError,
    timings: { buildsMs, rehearsalMs, manifestsMs, abortsMs, conflictsMs, malformedMs, fullFlowMs: performance.now() - tBuild },
  };
}

function evaluateGates(full, baseline) {
  const [s1, s2, s3, s4] = full.snapshots;
  const gates = [];

  const precision = (s1.counts.raw - s1.counts.rejected) / s1.counts.raw;
  gates.push({ gate: 'native asset precision >= 99.5%', pass: precision >= 0.995, detail: `${(precision * 100).toFixed(3)}% (raw ${s1.counts.raw}, rejected ${s1.counts.rejected})` });

  const unresolvedRate = s1.counts.unresolvedDuplicates / s1.counts.raw;
  gates.push({ gate: 'unresolved duplicate rate < 0.1%', pass: unresolvedRate < 0.001, detail: `${(unresolvedRate * 100).toFixed(4)}% (${s1.counts.unresolvedDuplicates}/${s1.counts.raw})` });

  const countsAddUp = full.snapshots.every((s) => s.counts.raw === s.counts.normalized + s.counts.duplicates + s.counts.rejected);
  const m = full.manifest;
  const partitionOk =
    m.counts.denominatorAssets === m.assets.length &&
    m.counts.denominatorAssets === m.counts.active + m.counts.missing &&
    [...new Set(m.scopeDecisions.map((d) => d.requirementId))].every((r) => m.scopeDecisions.filter((d) => d.requirementId === r).length === m.counts.denominatorAssets) &&
    m.counts.inScope + m.counts.outOfScope + m.counts.unknown === m.scopeDecisions.length &&
    m.counts.unsignedExclusions === 0;
  gates.push({ gate: '100% count & denominator reconciliation', pass: countsAddUp && partitionOk, detail: `counts add up on all 4 snapshots; manifest D=${m.counts.denominatorAssets} (active ${m.counts.active} + missing ${m.counts.missing}), decisions ${m.scopeDecisions.length}, unsignedExclusions ${m.counts.unsignedExclusions}` });

  const life = checkTombstoneLifecycle(full.snapshots);
  const lifecycleOk =
    life.missingAtS2 &&
    life.confirmedAtS3 &&
    life.confirmedAtS3Count === life.expectedConfirmedS3 &&
    life.s2MissingCount === life.expectedConfirmedS3 &&
    life.renameCandidates === ANOMALIES.renames.count &&
    life.resurrected === ANOMALIES.resurrections.count &&
    life.s4ConfirmedCount === life.expectedConfirmedS3 - ANOMALIES.resurrections.count;
  gates.push({ gate: '2-snapshot tombstones + resurrections + renames', pass: lifecycleOk, detail: `${life.s2MissingCount} missing at S2 (15 deletions + 10 renamed-old + 5 resurrections) → ${life.confirmedAtS3Count} confirmed at S3; ${life.renameCandidates} rename candidates; ${life.resurrected}/${ANOMALIES.resurrections.count} resurrections back active with previousConfirmedDeletion at S4; ${life.s4ConfirmedCount} confirmed remain at S4` });

  const abortOk =
    full.abortError instanceof InsufficientEvidenceError &&
    full.abortError.exitCode === 10 &&
    full.buildAbortError instanceof InsufficientEvidenceError &&
    full.buildAbortError.exitCode === 10 &&
    full.incompleteSnapshot.complete === false &&
    full.incompleteSnapshot.tombstones.length === 0;
  gates.push({ gate: 'incomplete snapshot aborts with exit 10, zero tombstones', pass: abortOk, detail: full.abortError ? `reason: ${full.abortError.reason}` : 'NO ABORT — reconciliation did not throw' });

  const cs = full.conflictSnapshot;
  const conflictIds = [ANOMALIES.conflicts.from, ANOMALIES.conflicts.to].map((i) =>
    computeNativeAssetId({ tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId: `github:acme/repo-${i}#workflow-deploy` }),
  );
  const conflictPrecision = (cs.counts.raw - cs.counts.rejected) / cs.counts.raw;
  const conflictUnresolvedRate = cs.counts.unresolvedDuplicates / cs.counts.raw;
  const conflictBuildAborts = full.conflictBuildError instanceof InsufficientEvidenceError && full.conflictBuildError.exitCode === 10;
  const conflictReconcileAborts = full.conflictReconcileError instanceof InsufficientEvidenceError && full.conflictReconcileError.exitCode === 10;
  const conflictOk =
    conflictPrecision >= 0.995 &&
    conflictUnresolvedRate < 0.001 &&
    cs.counts.unresolvedDuplicates === 4 &&
    cs.counts.rejected === 4 &&
    cs.complete === false &&
    conflictIds.every((id) => cs.incompleteReason?.includes(id) ?? false) &&
    cs.tombstones.length === 0 &&
    conflictBuildAborts &&
    conflictReconcileAborts;
  gates.push({
    gate: 'planted-conflict snapshot fails closed (exit 10, zero tombstones)',
    pass: conflictOk,
    detail: `2 conflicting pairs -> ${cs.counts.rejected} rejected records; precision ${(conflictPrecision * 100).toFixed(3)}%, unresolved duplicate rate ${(conflictUnresolvedRate * 100).toFixed(4)}%; complete: ${cs.complete} with conflicting assetIds listed in incompleteReason; default build ${conflictBuildAborts ? 'aborts exit 10' : 'DID NOT ABORT'}, reconcile ${conflictReconcileAborts ? 'aborts exit 10' : 'DID NOT ABORT'}, tombstones ${cs.tombstones.length}`,
  });

  const ms = full.malformedSnapshot;
  const malformedBuildAborts = full.malformedBuildError instanceof InsufficientEvidenceError && full.malformedBuildError.exitCode === 10;
  const malformedReconcileAborts = full.malformedReconcileError instanceof InsufficientEvidenceError && full.malformedReconcileError.exitCode === 10;
  const malformedOk =
    ms.complete === false &&
    ms.counts.rejected === 3 &&
    ms.counts.unresolvedDuplicates === 0 &&
    ms.tombstones.length === 0 &&
    (ms.incompleteReason?.includes('rejected') ?? false) &&
    malformedBuildAborts &&
    malformedReconcileAborts;
  gates.push({
    gate: 'planted-malformed snapshot fails closed (exit 10, zero tombstones)',
    pass: malformedOk,
    detail: `3 bare-slug nativeIds -> rejected ${ms.counts.rejected}; complete: ${ms.complete}, incompleteReason "${ms.incompleteReason}"; default build ${malformedBuildAborts ? 'aborts exit 10' : 'DID NOT ABORT'}, reconcile ${malformedReconcileAborts ? 'aborts exit 10' : 'DID NOT ABORT'}, tombstones ${ms.tombstones.length}`,
  });

  const digestOk =
    full.shuffledSnapshot.snapshotDigest === s2.snapshotDigest &&
    full.manifestShuffled.manifestDigest === full.manifest.manifestDigest &&
    full.manifestShuffled.digests.assets === full.manifest.digests.assets &&
    full.manifestShuffled.digests.decisions === full.manifest.digests.decisions &&
    full.manifestShuffled.digests.tombstones === full.manifest.digests.tombstones;
  gates.push({ gate: 'bit-identical digests across shuffled input order', pass: digestOk, detail: `snapshotDigest ${s2.snapshotDigest.slice(0, 12)}… manifestDigest ${full.manifest.manifestDigest.slice(0, 12)}… identical under shuffle` });

  const ratio = full.timings.rehearsalMs / baseline.timings.rehearsalMs;
  const perfOk = full.timings.rehearsalMs < 2000 && ratio < 12;
  gates.push({
    gate: 'reconcile rehearsal wall-time < 2000ms and 10k/1k < 12x',
    pass: perfOk,
    detail: `timed section = S1→S2→S3→S4 reconcile chain + shuffled replay: 10k ${full.timings.rehearsalMs.toFixed(0)}ms, 1k ${baseline.timings.rehearsalMs.toFixed(0)}ms, ratio ${ratio.toFixed(2)}x; reported separately (untimed by gate): 10k builds ${full.timings.buildsMs.toFixed(0)}ms, manifests ${full.timings.manifestsMs.toFixed(0)}ms, abort checks ${full.timings.abortsMs.toFixed(0)}ms, full flow ${full.timings.fullFlowMs.toFixed(0)}ms`,
  });

  return gates;
}

function parseArgs(argv) {
  const opts = { mode: 'rehearsal', count: 10000, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--mode' && argv[i + 1]) opts.mode = argv[++i];
    else if (argv[i] === '--count' && argv[i + 1]) opts.count = Number(argv[++i]);
    else if (argv[i] === '--json') opts.json = true;
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.mode !== 'rehearsal') {
    console.error(`unknown mode "${opts.mode}" (only "rehearsal" is supported)`);
    process.exit(1);
  }
  const basePerSource = Math.max(1, Math.floor(opts.count / SOURCE_DEFS.length));

  // untimed warm-up + timed 1k baseline through the identical flow
  runRehearsalFlow(Math.max(1, Math.floor(1000 / SOURCE_DEFS.length)));
  const baseline = runRehearsalFlow(Math.max(1, Math.floor(1000 / SOURCE_DEFS.length)));
  const full = runRehearsalFlow(basePerSource);

  const gates = evaluateGates(full, baseline);
  const report = {
    mode: opts.mode,
    requestedCount: opts.count,
    basePerSource,
    rawRecordsS1: full.snapshots[0].counts.raw,
    activeS1: full.snapshots[0].counts.active,
    denominatorAssets: full.manifest.counts.denominatorAssets,
    scopeDecisions: full.manifest.scopeDecisions.length,
    tombstonesS2: full.snapshots[1].tombstones.length,
    tombstonesS3: full.snapshots[2].tombstones.length,
    tombstonesS4: full.snapshots[3].tombstones.length,
    baselineRehearsalMs: Number(baseline.timings.rehearsalMs.toFixed(1)),
    timings10k: {
      buildsMs: Number(full.timings.buildsMs.toFixed(1)),
      rehearsalMs: Number(full.timings.rehearsalMs.toFixed(1)),
      manifestsMs: Number(full.timings.manifestsMs.toFixed(1)),
      abortsMs: Number(full.timings.abortsMs.toFixed(1)),
      conflictsMs: Number(full.timings.conflictsMs.toFixed(1)),
      malformedMs: Number(full.timings.malformedMs.toFixed(1)),
      fullFlowMs: Number(full.timings.fullFlowMs.toFixed(1)),
    },
    snapshotDigest: full.snapshots[1].snapshotDigest,
    manifestDigest: full.manifest.manifestDigest,
    gates,
    allGatesPassed: gates.every((g) => g.pass),
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Sprint 4 discovery rehearsal — ${report.rawRecordsS1} raw records at S1, D = ${report.denominatorAssets} denominator assets, ${report.scopeDecisions} scope decisions`);
    console.log(`timings (10k): builds ${report.timings10k.buildsMs}ms, reconcile rehearsal ${report.timings10k.rehearsalMs}ms (1k baseline ${report.baselineRehearsalMs}ms), manifests ${report.timings10k.manifestsMs}ms, abort checks ${report.timings10k.abortsMs}ms, full flow ${report.timings10k.fullFlowMs}ms`);
    console.log(`snapshotDigest ${report.snapshotDigest}`);
    console.log(`manifestDigest ${report.manifestDigest}`);
    for (const g of gates) {
      console.log(`${g.pass ? 'PASS' : 'FAIL'}  ${g.gate}\n      ${g.detail}`);
    }
    console.log(report.allGatesPassed ? 'ALL SPRINT 4 DISCOVERY GATES PASSED' : 'SPRINT 4 DISCOVERY GATE FAILURES PRESENT');
  }
  process.exit(report.allGatesPassed ? 0 : 1);
}

await main();
