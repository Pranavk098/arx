import { describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildAwsSigV4Headers,
  GcsRetentionWormSink,
  LocalWormSink,
  S3ObjectLockWormSink,
  WormRetentionError,
  type FetchLike,
  type FetchLikeInit,
  type FetchLikeResponse,
} from '../src/index.js';

function okResponse(status: number, headers: Record<string, string> = {}, json: unknown = {}): FetchLikeResponse {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (n: string) => headers[n.toLowerCase()] ?? null },
    json: async () => json,
    text: async () => JSON.stringify(json),
  };
}

function expectWormError(fn: () => void, code: string): void {
  let thrown: unknown;
  try {
    fn();
  } catch (e) {
    thrown = e;
  }
  expect(thrown).toBeInstanceOf(WormRetentionError);
  expect((thrown as WormRetentionError).code).toBe(code);
}

describe('buildAwsSigV4Headers', () => {
  it('matches the AWS SigV4 documentation test vector', () => {
    const headers = buildAwsSigV4Headers({
      method: 'GET',
      host: 'iam.amazonaws.com',
      path: '/',
      query: 'Action=ListUsers&Version=2010-05-08',
      region: 'us-east-1',
      service: 'iam',
      accessKeyId: 'AKIDEXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
      headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' },
      includeXAmzContentSha256: false,
      amzDate: new Date('2015-08-30T12:36:00Z'),
    });
    expect(headers.Authorization).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7',
    );
  });

  it('is deterministic for a fixed date', () => {
    const input = {
      method: 'PUT',
      host: 'bucket.s3.us-east-1.amazonaws.com',
      path: '/key',
      region: 'us-east-1',
      service: 's3',
      accessKeyId: 'AKIAEXAMPLE',
      secretAccessKey: 'secret',
      payload: new Uint8Array([1, 2, 3]),
      amzDate: new Date('2026-01-01T00:00:00Z'),
    };
    const a = buildAwsSigV4Headers(input);
    const b = buildAwsSigV4Headers(input);
    expect(a.Authorization).toBe(b.Authorization);
    expect(a['x-amz-content-sha256']).toMatch(/^[a-f0-9]{64}$/);
  });
});

describe('S3ObjectLockWormSink', () => {
  it('signs Object Lock headers and returns a version-id receipt', async () => {
    let captured: { url: string; init?: FetchLikeInit } = { url: '' };
    const fetchImpl: FetchLike = async (url, init) => {
      captured = { url, init };
      return okResponse(200, { 'x-amz-version-id': 'v12345' });
    };
    const sink = new S3ObjectLockWormSink({
      bucket: 'evidence',
      region: 'us-east-1',
      accessKeyId: 'AKIDEXAMPLE',
      secretAccessKey: 'SECRET',
      fetchImpl,
      now: () => new Date('2026-01-01T00:00:00Z'),
    });

    const receipt = await sink.store('audit/entry-1.json', Buffer.from('{"ok":true}'), {
      mode: 'COMPLIANCE',
      retainUntilDate: new Date('2026-06-01T00:00:00Z'),
    });

    expect(captured.init!.method).toBe('PUT');
    const headers = captured.init!.headers!;
    expect(headers['x-amz-object-lock-mode']).toBe('COMPLIANCE');
    expect(headers['x-amz-object-lock-retain-until-date']).toBe('2026-06-01T00:00:00Z');
    expect(headers['content-md5']).toBeTruthy();
    expect(headers.Authorization).toContain('AWS4-HMAC-SHA256');
    expect(headers.Authorization).toContain('x-amz-object-lock-mode');
    expect(headers.Authorization).toContain('x-amz-object-lock-retain-until-date');

    expect(receipt.versionId).toBe('v12345');
    expect(receipt.backend).toBe('s3-object-lock');
    expect(receipt.retentionMode).toBe('COMPLIANCE');
    expect(receipt.sha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it('refuses a non-future retainUntilDate', async () => {
    const fetchImpl: FetchLike = async () => {
      throw new Error('must not be called');
    };
    const sink = new S3ObjectLockWormSink({
      bucket: 'b',
      region: 'r',
      accessKeyId: 'a',
      secretAccessKey: 's',
      fetchImpl,
      now: () => new Date('2026-01-01T00:00:00Z'),
    });
    await expect(
      sink.store('k', Buffer.from('x'), { mode: 'COMPLIANCE', retainUntilDate: new Date('2025-12-31T00:00:00Z') }),
    ).rejects.toThrow(/INVALID_RETENTION_DATE/);
  });

  it('throws when the response lacks x-amz-version-id', async () => {
    const fetchImpl: FetchLike = async () => okResponse(200);
    const sink = new S3ObjectLockWormSink({
      bucket: 'b',
      region: 'r',
      accessKeyId: 'a',
      secretAccessKey: 's',
      fetchImpl,
      now: () => new Date('2026-01-01T00:00:00Z'),
    });
    await expect(
      sink.store('k', Buffer.from('x'), { mode: 'GOVERNANCE', retainUntilDate: new Date('2027-01-01T00:00:00Z') }),
    ).rejects.toThrow(/RETENTION_RECEIPT_MISSING/);
  });
});

describe('GcsRetentionWormSink', () => {
  it('uploads via GCS multipart with retention and temporaryHold', async () => {
    let captured: { url: string; init?: FetchLikeInit } = { url: '' };
    const fetchImpl: FetchLike = async (url, init) => {
      captured = { url, init };
      return okResponse(200, {}, { name: 'audit/k.json', generation: 'gen-1' });
    };
    const sink = new GcsRetentionWormSink({
      bucket: 'b',
      accessToken: 'tok',
      fetchImpl,
      now: () => new Date('2026-01-01T00:00:00Z'),
    });

    const receipt = await sink.store('audit/k.json', Buffer.from('data'), {
      mode: 'GOVERNANCE',
      retainUntilDate: new Date('2027-01-01T00:00:00Z'),
    });

    expect(captured.url).toContain('uploadType=multipart');
    expect(captured.url).toContain('name=audit%2Fk.json');
    expect(captured.init!.headers!.Authorization).toBe('Bearer tok');
    const bodyText = Buffer.from(captured.init!.body as Uint8Array).toString('utf8');
    expect(bodyText).toContain('"temporaryHold":true');
    expect(bodyText).toContain('"retention"');
    expect(bodyText).toContain('"mode":"Unlocked"');

    expect(receipt.versionId).toBe('gen-1');
    expect(receipt.backend).toBe('gcs-retention');
    expect(receipt.retentionMode).toBe('GOVERNANCE');
  });
});

describe('LocalWormSink', () => {
  it('stores a read-only object with a retention sidecar', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'arx-worm-'));
    const sink = new LocalWormSink({ rootDir: dir, now: () => new Date('2026-01-01T00:00:00Z') });
    const receipt = sink.store('obj', Buffer.from('data'), {
      mode: 'GOVERNANCE',
      retainUntilDate: new Date('2026-01-01T01:00:00Z'),
    });

    expect(receipt.backend).toBe('local-worm');
    expect(receipt.sha256).toMatch(/^[a-f0-9]{64}$/);

    const objPath = path.join(dir, 'obj');
    expect(existsSync(objPath)).toBe(true);
    expect(existsSync(`${objPath}.retention.json`)).toBe(true);
    expect(statSync(objPath).mode & 0o222).toBe(0); // read-only
  });

  it('refuses overwrite and refuses delete during retention, allows delete after expiry', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'arx-worm-'));
    let current = new Date('2026-01-01T00:00:00Z');
    const sink = new LocalWormSink({ rootDir: dir, now: () => current });
    const retainUntil = new Date('2026-01-01T01:00:00Z');

    sink.store('obj-1', Buffer.from('evidence'), { mode: 'COMPLIANCE', retainUntilDate: retainUntil });

    // Overwrite refusal (immutable).
    expectWormError(() => sink.store('obj-1', Buffer.from('tampered'), { mode: 'COMPLIANCE', retainUntilDate: retainUntil }), 'IMMUTABLE');

    // Attempted-delete refusal while retention active.
    expectWormError(() => sink.delete('obj-1'), 'RETENTION_ACTIVE');
    expect(existsSync(path.join(dir, 'obj-1'))).toBe(true);

    // Delete allowed after expiry.
    current = new Date('2026-01-01T02:00:00Z');
    expect(() => sink.delete('obj-1')).not.toThrow();
    expect(existsSync(path.join(dir, 'obj-1'))).toBe(false);
  });

  it('rejects a non-future retainUntilDate', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'arx-worm-'));
    const sink = new LocalWormSink({ rootDir: dir, now: () => new Date('2026-01-01T00:00:00Z') });
    expectWormError(
      () => sink.store('obj', Buffer.from('x'), { mode: 'COMPLIANCE', retainUntilDate: new Date('2025-12-31T00:00:00Z') }),
      'INVALID_RETENTION_DATE',
    );
  });

  it('refuses object keys that escape the WORM root', () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'arx-worm-'));
    const sink = new LocalWormSink({ rootDir: dir, now: () => new Date('2026-01-01T00:00:00Z') });
    expect(() => sink.store('../escape', Buffer.from('x'), { mode: 'GOVERNANCE', retainUntilDate: new Date('2027-01-01T00:00:00Z') })).toThrow();
  });
});
