/** W3-CLI-GATE — `arx snapshot build` & `arx snapshot reconcile`: exit 10 fail-closed contract. */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { AssetSnapshotSchema, sha256Hex, type AssetSnapshot } from '@arx-sec/ir';
import type { RawDiscoveredAsset } from '@arx-sec/workflow-scanner';
import { runCli } from '../src/index.js';
import { cleanupTempDirs, makeIo, tmpDir } from './helpers.js';

afterEach(cleanupTempDirs);

const TENANT = 'acme';
const EXTRACTOR = { id: 'test-extractor', version: '1.0.0', normalizationVersion: 'n1' };
const DAY = (n: number) => new Date(Date.UTC(2026, 0, 1 + n, 12, 0, 0)).toISOString();

function raw(nativeId: string, seed: string, overrides: Partial<RawDiscoveredAsset> = {}): RawDiscoveredAsset {
  return {
    nativeKey: { tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId },
    contentSubject: { id: nativeId },
    locator: `github.com/acme/${nativeId}`,
    facts: {},
    provenance: { sourceQuery: 'q', pageCursor: null, watermark: null, rawRecordDigest: sha256Hex(seed), observedAt: DAY(0) },
    ...overrides,
  };
}

function mkRaws(ids: string[]): RawDiscoveredAsset[] {
  return ids.map((id) => raw(`github:acme/${id}#deploy`, `raw-${id}`));
}

function source(count: number, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    sourceType: 'git-repo',
    sourceAccount: 'acme',
    sourceQuery: 'q',
    filters: {},
    pageCount: 1,
    pagesComplete: true,
    startCursor: null,
    endCursor: null,
    watermark: null,
    sourceReportedCount: count,
    extractionStartedAt: DAY(0),
    extractionEndedAt: DAY(0),
    ...overrides,
  };
}

/** Writes a raw-snapshot-input.json and runs `arx snapshot build`. Returns the built snapshot when written. */
async function buildSnapshot(dir: string, args: string[]): Promise<{ code: number; file: AssetSnapshot | null; err: string }> {
  const { io, err } = makeIo({ cwd: dir });
  const code = await runCli(['snapshot', 'build', ...args], io);
  const outFileArg = args[args.indexOf('--out') + 1];
  const file = outFileArg && existsSync(path.join(dir, outFileArg)) ? (JSON.parse(readFileSync(path.join(dir, outFileArg), 'utf8')) as AssetSnapshot) : null;
  return { code, file, err: err() };
}

function writeInput(dir: string, input: Record<string, unknown>): void {
  writeFileSync(path.join(dir, 'raw-input.json'), JSON.stringify(input, null, 2));
}

function baseInput(raws: RawDiscoveredAsset[], sources: Record<string, unknown>[]): Record<string, unknown> {
  return { tenant: TENANT, observedAt: DAY(0), extractor: EXTRACTOR, sources, rawAssets: raws };
}

describe('arx snapshot build', () => {
  it('complete raw input exits 0 and writes a valid AssetSnapshot', async () => {
    const dir = tmpDir('w3-snap-');
    writeInput(dir, baseInput(mkRaws(['a1', 'a2']), [source(2)]));
    const { code, file } = await buildSnapshot(dir, ['--input', 'raw-input.json', '--out', 'snapshots/s1.json']);
    expect(code).toBe(0);
    expect(file).not.toBeNull();
    expect(() => AssetSnapshotSchema.parse(file)).not.toThrow();
  });

  it('pagesComplete: false, count mismatch and conflicting duplicates exit 10 with no file', async () => {
    const dir = tmpDir('w3-snap-b1-');
    writeInput(dir, baseInput(mkRaws(['a1']), [source(1, { pagesComplete: false })]));
    expect((await buildSnapshot(dir, ['--input', 'raw-input.json', '--out', 's.json'])).code).toBe(10);
    expect(existsSync(path.join(dir, 's.json'))).toBe(false);

    const dir2 = tmpDir('w3-snap-b2-');
    writeInput(dir2, baseInput(mkRaws(['a1']), [source(5)]));
    expect((await buildSnapshot(dir2, ['--input', 'raw-input.json', '--out', 's.json'])).code).toBe(10);
    expect(existsSync(path.join(dir2, 's.json'))).toBe(false);

    const conflicting = [...mkRaws(['a1', 'a2']), { ...raw('github:acme/a2#deploy', 'raw-other'), contentSubject: { different: true } }];
    const dir3 = tmpDir('w3-snap-b3-');
    writeInput(dir3, baseInput(conflicting, [source(3)]));
    expect((await buildSnapshot(dir3, ['--input', 'raw-input.json', '--out', 's.json'])).code).toBe(10);
    expect(existsSync(path.join(dir3, 's.json'))).toBe(false);
  });

  it('--allow-incomplete writes the explicit incomplete snapshot and still exits 10', async () => {
    const dir = tmpDir('w3-snap-allow-');
    writeInput(dir, baseInput(mkRaws(['a1']), [source(1, { pagesComplete: false })]));
    const { code, file } = await buildSnapshot(dir, ['--input', 'raw-input.json', '--out', 's.json', '--allow-incomplete']);
    expect(code).toBe(10);
    expect(file?.complete).toBe(false);
    expect(file?.tombstones).toHaveLength(0);
  });

  it('missing file, malformed JSON and missing required fields exit 1', async () => {
    const dir = tmpDir('w3-snap-usage-');
    expect((await buildSnapshot(dir, ['--input', 'nope.json'])).code).toBe(1);
    writeFileSync(path.join(dir, 'bad.json'), '{ not json');
    expect((await buildSnapshot(dir, ['--input', 'bad.json'])).code).toBe(1);
    writeInput(dir, { tenant: TENANT, observedAt: DAY(0), extractor: EXTRACTOR, sources: [source(1)] });
    expect((await buildSnapshot(dir, ['--input', 'raw-input.json'])).code).toBe(1);
    const noFlag = makeIo({ cwd: dir });
    expect(await runCli(['snapshot', 'build'], noFlag.io)).toBe(1);
  });
});

describe('arx snapshot reconcile', () => {
  /** Builds S1 via the CLI (no tombstones), then returns S2 (missing tombstone) and S3 (confirmed). */
  async function lifecycle(): Promise<{ dir: string; s1: string; s2: string; s3: string }> {
    const dir = tmpDir('w3-snap-rc-');
    mkdirSync(path.join(dir, 'snaps'), { recursive: true });
    writeInput(dir, baseInput(mkRaws(['a1', 'a2', 'a3']), [source(3)]));
    const first = await buildSnapshot(dir, ['--input', 'raw-input.json', '--out', 'snaps/s1.json']);
    expect(first.code).toBe(0);
    writeInput(dir, { ...baseInput(mkRaws(['a1', 'a2']), [source(2)]), observedAt: DAY(1), previousSnapshotDigest: first.file!.snapshotDigest });
    const second = await buildSnapshot(dir, ['--input', 'raw-input.json', '--out', 'snaps/s2-current.json']);
    expect(second.code).toBe(0);
    const r2 = await runCli(['snapshot', 'reconcile', '--current', 'snaps/s2-current.json', '--previous', 'snaps/s1.json', '--out', 'snaps/s2.json'], makeIo({ cwd: dir }).io);
    expect(r2).toBe(0);
    writeInput(dir, { ...baseInput(mkRaws(['a1', 'a2']), [source(2)]), observedAt: DAY(2), previousSnapshotDigest: JSON.parse(readFileSync(path.join(dir, 'snaps', 's2.json'), 'utf8')).snapshotDigest });
    const third = await buildSnapshot(dir, ['--input', 'raw-input.json', '--out', 'snaps/s3-current.json']);
    expect(third.code).toBe(0);
    const r3 = await runCli(['snapshot', 'reconcile', '--current', 'snaps/s3-current.json', '--previous', 'snaps/s2.json', '--out', 'snaps/s3.json'], makeIo({ cwd: dir }).io);
    expect(r3).toBe(0);
    return { dir, s1: 'snaps/s1.json', s2: 'snaps/s2.json', s3: 'snaps/s3.json' };
  }

  it('S1 → S2 tombstones as missing, S3 confirms deletion, exit 0', async () => {
    const { dir, s2, s3 } = await lifecycle();
    const s2Snap = AssetSnapshotSchema.parse(JSON.parse(readFileSync(path.join(dir, s2), 'utf8')));
    expect(s2Snap.tombstones).toHaveLength(1);
    expect(s2Snap.tombstones[0]).toMatchObject({ status: 'missing', consecutiveAbsences: 1, confirmedDeletedAt: null });
    expect(s2Snap.previousSnapshotDigest).toBeTypeOf('string');
    const s3Snap = AssetSnapshotSchema.parse(JSON.parse(readFileSync(path.join(dir, s3), 'utf8')));
    expect(s3Snap.tombstones[0]).toMatchObject({ status: 'confirmed_deleted', consecutiveAbsences: 2 });
    expect(s3Snap.counts).toMatchObject({ active: 2, missing: 0, confirmedDeleted: 1 });
  });

  it('missing --previous file, forged digest, self-reconcile and out-of-order observedAt exit 10 with no output', async () => {
    const { dir, s1, s2 } = await lifecycle();
    const runReconcile = async (args: string[], out: string) => {
      const { io, err } = makeIo({ cwd: dir });
      const code = await runCli(['snapshot', 'reconcile', ...args, '--out', out], io);
      return { code, written: existsSync(path.join(dir, out)) };
    };

    expect((await runReconcile(['--current', 'snaps/s2-current.json', '--previous', 'nope.json'], 'x.json')).code).toBe(10);
    expect(existsSync(path.join(dir, 'x.json'))).toBe(false);

    const forged = JSON.parse(readFileSync(path.join(dir, 'snaps/s2-current.json'), 'utf8')) as { snapshotDigest: string };
    forged.snapshotDigest = 'a'.repeat(64);
    writeFileSync(path.join(dir, 'snaps/forged.json'), JSON.stringify(forged, null, 2));
    expect((await runReconcile(['--current', 'snaps/forged.json', '--previous', s1], 'x.json')).code).toBe(10);
    expect(existsSync(path.join(dir, 'x.json'))).toBe(false);

    expect((await runReconcile(['--current', s2, '--previous', s2], 'x.json')).code).toBe(10);
    expect(existsSync(path.join(dir, 'x.json'))).toBe(false);

    // previous observedAt AFTER current observedAt → out of order
    writeInput(dir, { ...baseInput(mkRaws(['a1', 'a2']), [source(2)]), observedAt: DAY(0) });
    const back = await buildSnapshot(dir, ['--input', 'raw-input.json', '--out', 'snaps/back-current.json']);
    expect(back.code).toBe(0);
    expect((await runReconcile(['--current', 'snaps/back-current.json', '--previous', s2], 'x.json')).code).toBe(10);
    expect(existsSync(path.join(dir, 'x.json'))).toBe(false);
  });

  it('--confirm-after 1 and non-integer values fail closed (10 / 1)', async () => {
    const { dir, s2, s3 } = await lifecycle();
    const { io, err } = makeIo({ cwd: dir });
    expect(await runCli(['snapshot', 'reconcile', '--current', s3, '--previous', s2, '--confirm-after', '1'], io)).toBe(10);
    expect(err()).toContain('insufficient evidence');
    const bad = makeIo({ cwd: dir });
    expect(await runCli(['snapshot', 'reconcile', '--current', s3, '--previous', s2, '--confirm-after', 'two'], bad.io)).toBe(1);
  });

  it('missing flags or missing current file exit 1; missing previous file exits 10', async () => {
    const { dir, s2 } = await lifecycle();
    expect(await runCli(['snapshot', 'reconcile', '--current', s2], makeIo({ cwd: dir }).io)).toBe(1);
    expect(await runCli(['snapshot', 'reconcile', '--current', 'nope.json', '--previous', s2], makeIo({ cwd: dir }).io)).toBe(1);
  });
});
