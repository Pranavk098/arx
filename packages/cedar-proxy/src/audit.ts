/**
 * Tamper-evident hash-chained NDJSON audit log. Each entry records `prevHash` (the
 * previous entry's `entryHash`) and `entryHash = sha256(canonicalJson(entry − entryHash))`,
 * so any edited or deleted line breaks the chain and `verifyAuditChain` fails loudly.
 * Only `argsSha256` is stored — raw argument values never reach the log.
 */
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';

export const AUDIT_GENESIS_HASH = '0'.repeat(64);

export interface AuditEntry {
  seq: number;
  ts: number;
  prevHash: string;
  entryHash: string;
  serverId: string;
  toolName: string;
  principalId: string;
  argsSha256: string;
  effect: string;
  reasons: string[];
  matchedRuleIds: string[];
  latencyMs: number;
}

export interface AuditRecord {
  serverId: string;
  toolName: string;
  principalId: string;
  argsSha256: string;
  effect: string;
  reasons: string[];
  matchedRuleIds: string[];
  latencyMs: number;
}

export interface AuditVerification {
  ok: boolean;
  errors: string[];
}

type HashableEntry = Omit<AuditEntry, 'entryHash'>;

function computeEntryHash(entry: HashableEntry): string {
  return sha256Hex(canonicalJson(entry));
}

export class HashChainedAuditLog {
  private entries: AuditEntry[] = [];
  private lastHash = AUDIT_GENESIS_HASH;

  append(record: AuditRecord): AuditEntry {
    const hashable: HashableEntry = {
      seq: this.entries.length + 1,
      ts: Date.now(),
      prevHash: this.lastHash,
      ...record,
    };
    const entryHash = computeEntryHash(hashable);
    const entry: AuditEntry = { ...hashable, entryHash };
    this.entries.push(entry);
    this.lastHash = entryHash;
    return entry;
  }

  entriesSnapshot(): readonly AuditEntry[] {
    return this.entries;
  }

  toNdjson(): string {
    return this.entries.map((e) => canonicalJson(e)).join('\n');
  }
}

/**
 * Appends one record to an NDJSON audit file, continuing the hash chain from the file's
 * last entry (or genesis), so short-lived processes such as harness hooks share one chain.
 */
export function appendAuditRecordToFile(path: string, record: AuditRecord): AuditEntry {
  let seq = 1;
  let prevHash = AUDIT_GENESIS_HASH;
  if (existsSync(path)) {
    const lines = readFileSync(path, 'utf8').split(/\r?\n/).filter((l) => l.trim() !== '');
    const last = lines[lines.length - 1];
    if (last !== undefined) {
      const entry = JSON.parse(last) as AuditEntry;
      seq = entry.seq + 1;
      prevHash = entry.entryHash;
    }
  }
  const hashable: HashableEntry = { seq, ts: Date.now(), prevHash, ...record };
  const entry: AuditEntry = { ...hashable, entryHash: computeEntryHash(hashable) };
  appendFileSync(path, `${canonicalJson(entry)}\n`, 'utf8');
  return entry;
}

export function verifyAuditChain(input: readonly AuditEntry[] | string): AuditVerification {
  const entries = toEntries(input);
  const errors: string[] = [];
  let expectedPrev = AUDIT_GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    const seq = i + 1;
    if (entry.seq !== seq) {
      errors.push(`seq ${entry.seq}: expected seq ${seq}`);
    }
    if (entry.prevHash !== expectedPrev) {
      errors.push(`seq ${entry.seq}: prevHash mismatch (chain broken)`);
    }
    const { entryHash: _entryHash, ...hashable } = entry;
    if (computeEntryHash(hashable) !== entry.entryHash) {
      errors.push(`seq ${entry.seq}: entryHash mismatch (content tampered)`);
    }
    expectedPrev = entry.entryHash;
  }
  return { ok: errors.length === 0, errors };
}

function toEntries(input: readonly AuditEntry[] | string): AuditEntry[] {
  if (typeof input !== 'string') return [...input];
  let text = input;
  // A single-line string naming an existing file is read from disk; otherwise treat as NDJSON.
  if (!input.includes('\n')) {
    try {
      if (existsSync(input)) text = readFileSync(input, 'utf8');
    } catch {
      /* treat as literal NDJSON */
    }
  }
  const entries: AuditEntry[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed === '') continue;
    try {
      entries.push(JSON.parse(trimmed) as AuditEntry);
    } catch {
      throw new Error(`verifyAuditChain: malformed NDJSON line: ${trimmed.slice(0, 80)}`);
    }
  }
  return entries;
}
