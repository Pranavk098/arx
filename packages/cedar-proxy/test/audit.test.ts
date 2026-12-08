import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256Hex } from '@skillforge/ir';
import { AUDIT_GENESIS_HASH, HashChainedAuditLog, verifyAuditChain, type AuditRecord } from '../src/audit.js';

const args = { username: 'alice', password: 'hunter2-secret' };
const argsSha256 = sha256Hex(canonicalJson(args));

function record(effect: string): AuditRecord {
  return {
    serverId: 'srv',
    toolName: 'read_file',
    principalId: 'u1',
    argsSha256,
    effect,
    reasons: ['CEDAR-TEST'],
    matchedRuleIds: ['p1'],
    latencyMs: 0.123,
  };
}

describe('HashChainedAuditLog', () => {
  it('verifyAuditChain returns ok:true for an intact log (NDJSON string and entries array)', () => {
    const log = new HashChainedAuditLog();
    log.append(record('PERMIT'));
    log.append(record('DENY'));
    log.append(record('REQUIRE_HITL'));

    expect(verifyAuditChain(log.toNdjson()).ok).toBe(true);
    expect(verifyAuditChain(log.entriesSnapshot()).ok).toBe(true);
  });

  it('chains prevHash to the previous entryHash, starting from genesis', () => {
    const log = new HashChainedAuditLog();
    const e1 = log.append(record('PERMIT'));
    const e2 = log.append(record('DENY'));
    expect(e1.prevHash).toBe(AUDIT_GENESIS_HASH);
    expect(e2.prevHash).toBe(e1.entryHash);
  });

  it('never writes secret argument values in plaintext', () => {
    const log = new HashChainedAuditLog();
    log.append(record('PERMIT'));
    const ndjson = log.toNdjson();
    expect(ndjson).not.toContain('hunter2-secret');
    expect(ndjson).not.toContain('alice');
    expect(ndjson).toContain(argsSha256);
  });

  it('detects a 1-byte tamper of any log entry', () => {
    const log = new HashChainedAuditLog();
    log.append(record('PERMIT'));
    log.append(record('DENY'));
    log.append(record('REQUIRE_HITL'));
    const lines = log.toNdjson().split('\n').filter((l) => l.length > 0);

    for (let i = 0; i < lines.length; i++) {
      const tampered = lines[i]!.replace('"effect"', '"effecy"'); // one byte: t -> y
      expect(tampered).not.toBe(lines[i]);
      const copy = [...lines];
      copy[i] = tampered;
      expect(verifyAuditChain(copy.join('\n')).ok).toBe(false);
    }
  });

  it('detects a deleted entry', () => {
    const log = new HashChainedAuditLog();
    log.append(record('PERMIT'));
    log.append(record('DENY'));
    log.append(record('PERMIT'));
    const lines = log.toNdjson().split('\n').filter((l) => l.length > 0);
    lines.splice(1, 1);
    expect(verifyAuditChain(lines.join('\n')).ok).toBe(false);
  });

  it('verifies a log read from a file path', () => {
    const log = new HashChainedAuditLog();
    log.append(record('PERMIT'));
    const dir = mkdtempSync(join(tmpdir(), 'cedar-audit-'));
    const file = join(dir, 'audit.ndjson');
    writeFileSync(file, log.toNdjson());
    expect(verifyAuditChain(file).ok).toBe(true);
    rmSync(dir, { recursive: true, force: true });
  });
});
