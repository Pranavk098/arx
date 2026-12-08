import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256Hex } from '@skillforge/ir';
import { HitlTokenAuthority } from '../src/hitl.js';

const args = { command: 'deploy --env prod', targets: ['a', 'b'] };
const hash = (a: Record<string, unknown>) => sha256Hex(canonicalJson(a));
const argsSha = hash(args);

describe('HitlTokenAuthority (HMAC-SHA256)', () => {
  const auth = new HitlTokenAuthority({ algorithm: 'hmac-sha256', secret: 'top-secret' });

  it('issues and verifies a valid token', () => {
    const token = auth.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1' });
    const r = auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha });
    expect(r.ok).toBe(true);
    expect(r.payload?.serverId).toBe('srv');
  });

  it('rejects an expired token', () => {
    const token = auth.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1', ttlMs: 1000, nowMs: 0 });
    const r = auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha, nowMs: 2000 });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('expired');
  });

  it('rejects replay (2nd use fails)', () => {
    const token = auth.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1' });
    const first = auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha });
    const second = auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha });
    expect(first.ok).toBe(true);
    expect(second.ok).toBe(false);
    expect(second.reason).toBe('replay');
  });

  it('rejects argument bait-and-switch (argsSha256 mismatch)', () => {
    const token = auth.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1' });
    const r = auth.verify(token, {
      serverId: 'srv',
      toolName: 'deploy',
      principalId: 'u1',
      argsSha256: hash({ command: 'deploy --env dev' }),
    });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('binding-mismatch');
  });

  it('rejects wrong principal, tool, and server', () => {
    const token = auth.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1' });
    expect(auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u2', argsSha256: argsSha }).reason).toBe(
      'binding-mismatch',
    );
    expect(auth.verify(token, { serverId: 'srv', toolName: 'other', principalId: 'u1', argsSha256: argsSha }).reason).toBe(
      'binding-mismatch',
    );
    expect(auth.verify(token, { serverId: 'other', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha }).reason).toBe(
      'binding-mismatch',
    );
  });

  it('rejects a tampered token', () => {
    const token = auth.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1' });
    const tampered = token.slice(0, -1) + (token.endsWith('A') ? 'B' : 'A');
    expect(auth.verify(tampered, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha }).ok).toBe(false);
  });
});

describe('HitlTokenAuthority (Ed25519)', () => {
  it('issues and verifies a valid token', () => {
    const { publicKey, privateKey } = HitlTokenAuthority.generateEd25519();
    const auth = new HitlTokenAuthority({ algorithm: 'ed25519', publicKey, privateKey });
    const token = auth.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1' });
    const r = auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha });
    expect(r.ok).toBe(true);
  });

  it('rejects a token signed by a different key', () => {
    const a = HitlTokenAuthority.generateEd25519();
    const b = HitlTokenAuthority.generateEd25519();
    const other = new HitlTokenAuthority({ algorithm: 'ed25519', publicKey: b.publicKey, privateKey: b.privateKey });
    const auth = new HitlTokenAuthority({ algorithm: 'ed25519', publicKey: a.publicKey, privateKey: a.privateKey });
    const token = other.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1' });
    const r = auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('invalid-signature');
  });

  it('enforces single-use replay across Ed25519 too', () => {
    const { publicKey, privateKey } = HitlTokenAuthority.generateEd25519();
    const auth = new HitlTokenAuthority({ algorithm: 'ed25519', publicKey, privateKey });
    const token = auth.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'u1' });
    expect(auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha }).ok).toBe(true);
    expect(auth.verify(token, { serverId: 'srv', toolName: 'deploy', principalId: 'u1', argsSha256: argsSha }).reason).toBe(
      'replay',
    );
  });
});
