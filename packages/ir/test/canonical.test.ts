import { describe, expect, it } from 'vitest';
import { canonicalJson, computeIrId, sha256Hex } from '../src/index.js';

describe('canonical JSON', () => {
  it('sorts keys recursively and drops undefined members', () => {
    expect(canonicalJson({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: undefined } })).toBe('{"a":{"d":[3,{"y":2,"z":1}]},"b":1}');
  });

  it('is independent of insertion order', () => {
    expect(canonicalJson({ x: 1, y: [1, 2] })).toBe(canonicalJson({ y: [1, 2], x: 1 }));
  });

  it('rejects values that cannot round-trip losslessly', () => {
    expect(() => canonicalJson({ a: Number.NaN })).toThrow(TypeError);
    expect(() => canonicalJson({ a: Infinity })).toThrow(TypeError);
    expect(() => canonicalJson([undefined])).toThrow(TypeError);
    expect(() => canonicalJson({ a: 1n })).toThrow(TypeError);
    expect(() => canonicalJson({ a: new Date(0) })).toThrow(TypeError);
  });

  it('pins golden digests (ADR-001 canonicalization guard)', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex(canonicalJson({ b: [1, 'é'], a: null }))).toBe(sha256Hex('{"a":null,"b":[1,"é"]}'));
  });

  it('computeIrId ignores id and provenance', () => {
    const base = { irVersion: '0.1.0', kind: 'skill' } as unknown as Parameters<typeof computeIrId>[0];
    const withVolatile = { ...base, id: 'x', provenance: { ingestedAt: '2026-01-01T00:00:00Z', ingestor: 'y' } } as typeof base;
    expect(computeIrId(withVolatile)).toBe(computeIrId(base));
  });
});
