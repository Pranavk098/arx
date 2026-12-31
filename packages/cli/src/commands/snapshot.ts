/** `arx snapshot` — build full asset snapshots and reconcile consecutive snapshots into tombstones. */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import type { AssetSnapshot } from '@arx-sec/ir';
import {
  InsufficientEvidenceError,
  buildAssetSnapshot,
  reconcileSnapshots,
} from '@arx-sec/workflow-scanner';
import type { CliIo, ExitCode } from '../io.js';
import { resolvePath } from './shared.js';

function errorOut(io: CliIo, message: string, code: ExitCode, json: boolean): ExitCode {
  if (json) io.stderr.write(`${JSON.stringify({ ok: false, error: message })}\n`);
  else io.stderr.write(`error: ${message}\n`);
  return code;
}

function readJsonFile(file: string): { ok: true; value: unknown } | { ok: false; error: string } {
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  try {
    return { ok: true, value: JSON.parse(text.replace(/\r\n/g, '\n')) };
  } catch (err) {
    return { ok: false, error: `invalid JSON: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function writeSnapshot(file: string, snapshot: AssetSnapshot): void {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(snapshot, null, 2)}\n`);
}

async function snapshotCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const [sub, ...rest] = args;
  if (sub === 'build') return snapshotBuild(rest, io);
  if (sub === 'reconcile') return snapshotReconcile(rest, io);
  return errorOut(io, `arx snapshot requires a subcommand: build | reconcile (received ${sub ?? 'none'})`, 1, false);
}

async function snapshotBuild(args: string[], io: CliIo): Promise<ExitCode> {
  const { values } = parseArgs({
    args,
    options: {
      input: { type: 'string' },
      out: { type: 'string' },
      'allow-incomplete': { type: 'boolean' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  const json = values.json === true;
  if (values.input === undefined) return errorOut(io, 'arx snapshot build requires --input <raw-snapshot-input.json>', 1, json);
  const inputFile = resolvePath(io.cwd, values.input);
  const raw = readJsonFile(inputFile);
  if (!raw.ok) return errorOut(io, `cannot read snapshot input ${values.input}: ${raw.error}`, 1, json);
  const input = raw.value as Record<string, unknown>;
  for (const field of ['tenant', 'observedAt', 'extractor', 'sources', 'rawAssets'] as const) {
    if (input[field] === undefined) return errorOut(io, `snapshot input is missing required field "${field}"`, 1, json);
  }
  let snapshot: AssetSnapshot;
  try {
    snapshot = buildAssetSnapshot({
      ...(input as unknown as Parameters<typeof buildAssetSnapshot>[0]),
      allowIncompleteSnapshot: values['allow-incomplete'] === true,
    });
  } catch (err) {
    if (err instanceof InsufficientEvidenceError) return errorOut(io, err.message, 10, json);
    return errorOut(io, `snapshot failed contract validation: ${(err as Error).message.split('\n')[0]}`, 2, json);
  }
  if (values.out !== undefined) writeSnapshot(resolvePath(io.cwd, values.out), snapshot);
  const outRel = values.out !== undefined ? path.relative(io.cwd, resolvePath(io.cwd, values.out)).split(path.sep).join('/') : null;
  if (json) {
    io.stdout.write(`${JSON.stringify({ ok: snapshot.complete, snapshotDigest: snapshot.snapshotDigest, complete: snapshot.complete, counts: snapshot.counts, outPath: outRel })}\n`);
  } else {
    io.stdout.write(`snapshot ${snapshot.snapshotDigest}: ${snapshot.complete ? 'complete' : 'INCOMPLETE'} (raw=${snapshot.counts.raw} active=${snapshot.counts.active} missing=${snapshot.counts.missing} unresolvedDuplicates=${snapshot.counts.unresolvedDuplicates})\n`);
    if (outRel) io.stdout.write(`wrote ${outRel}\n`);
  }
  // Incomplete evidence always exits 10, even when the incomplete snapshot was written with --allow-incomplete.
  return snapshot.complete ? 0 : 10;
}

async function snapshotReconcile(args: string[], io: CliIo): Promise<ExitCode> {
  const { values } = parseArgs({
    args,
    options: {
      current: { type: 'string' },
      previous: { type: 'string' },
      'confirm-after': { type: 'string' },
      out: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  const json = values.json === true;
  if (values.current === undefined || values.previous === undefined) {
    return errorOut(io, 'arx snapshot reconcile requires --current <snapshot.json> --previous <snapshot.json>', 1, json);
  }
  let confirmAfter = 2;
  if (values['confirm-after'] !== undefined) {
    const parsed = Number(values['confirm-after']);
    if (!Number.isInteger(parsed)) return errorOut(io, `--confirm-after must be an integer >= 2 (received "${values['confirm-after']}")`, 1, json);
    confirmAfter = parsed;
  }

  const current = readJsonFile(resolvePath(io.cwd, values.current));
  if (!current.ok) return errorOut(io, `cannot read current snapshot ${values.current}: ${current.error}`, 1, json);
  const previous = readJsonFile(resolvePath(io.cwd, values.previous));
  // A missing or unreadable prior snapshot is missing evidence, not a usage error.
  if (!previous.ok) return errorOut(io, `insufficient evidence: cannot read previous snapshot ${values.previous}: ${previous.error}`, 10, json);

  let reconciled: AssetSnapshot;
  try {
    reconciled = reconcileSnapshots({
      current: current.value as AssetSnapshot,
      previous: previous.value as AssetSnapshot,
      confirmAfterFullSnapshots: confirmAfter,
    });
  } catch (err) {
    if (err instanceof InsufficientEvidenceError) return errorOut(io, err.message, 10, json);
    return errorOut(io, `reconciliation failed contract validation: ${(err as Error).message.split('\n')[0]}`, 2, json);
  }
  if (values.out !== undefined) writeSnapshot(resolvePath(io.cwd, values.out), reconciled);
  const outRel = values.out !== undefined ? path.relative(io.cwd, resolvePath(io.cwd, values.out)).split(path.sep).join('/') : null;
  const summary = {
    ok: true as const,
    snapshotDigest: reconciled.snapshotDigest,
    previousSnapshotDigest: reconciled.previousSnapshotDigest,
    counts: reconciled.counts,
    tombstones: reconciled.tombstones.length,
    renameCandidates: reconciled.renameCandidates.length,
    outPath: outRel,
  };
  if (json) io.stdout.write(`${JSON.stringify(summary)}\n`);
  else {
    io.stdout.write(`reconciled snapshot ${reconciled.snapshotDigest}: tombstones=${summary.tombstones} renameCandidates=${summary.renameCandidates} (active=${reconciled.counts.active} missing=${reconciled.counts.missing} confirmedDeleted=${reconciled.counts.confirmedDeleted})\n`);
    if (outRel) io.stdout.write(`wrote ${outRel}\n`);
  }
  return 0;
}

export { snapshotCommand };
