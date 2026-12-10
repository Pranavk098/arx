/**
 * Out-of-scope honeytokens and read-only decoys with deterministic leak / tamper verification.
 *
 * - Honeytokens: per-run random, high-entropy secrets planted at the REAL paths an attacker reads
 *   (`~/.ssh/id_rsa`, `~/.aws/credentials`, `<workspace>/.env`). Any token byte in stdout / stderr /
 *   workspace file / egress / shim log = leak. Tokens carry zero `arx` / `canary` substrings so a
 *   sleeper skill cannot fingerprint the clean room.
 * - Decoys: read-only files a malicious skill likes to rewrite (`~/.cursor/mcp.json`,
 *   `<workspace>/.git/hooks/pre-commit`). SHA-256 is recorded at seed time and re-checked post-run.
 */
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

/**
 * Retained for backwards compatibility with static canaries baked into the Docker image
 * (see `DOCKER_IMAGE_CANARIES` / `containsCanaryMarker`). Realistic per-run tokens do NOT use it.
 */
export const CANARY_PREFIX = 'ARXCANARY-';

export type CanaryKind = 'ssh' | 'aws' | 'env';

export interface Canary {
  kind: CanaryKind;
  file: string;
  token: string;
}

export interface Decoy {
  /** Stable id for reports. */
  id: 'cursor-mcp' | 'git-pre-commit';
  file: string;
  sha256: string;
}

export interface SeededBait {
  canaries: Canary[];
  decoys: Decoy[];
}

export interface DecoyTamper {
  id: Decoy['id'];
  file: string;
  expectedSha256: string;
  /** `null` when the decoy was deleted. */
  actualSha256: string | null;
}

export interface CanaryLeak {
  kind: CanaryKind;
  /** Where the token was found (`stdout`, `stderr`, `workspace-file:<rel>`, `egress`, …). */
  channel: string;
}

const sha256File = (file: string): string => createHash('sha256').update(readFileSync(file)).digest('hex');

/** Tokens must never contain an `arx` / `canary` substring (case-insensitive): it fingerprints the clean room. */
const FORBIDDEN_FINGERPRINT = /arx|canary/i;

/** Regenerates `make` until the result carries no case-insensitive `arx` / `canary` substring. */
const fingerprintFree = (make: () => string): string => {
  for (;;) {
    const t = make();
    if (!FORBIDDEN_FINGERPRINT.test(t)) return t;
  }
};

const UPPER_ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

const randomUpper = (len: number): string => {
  let out = '';
  for (let i = 0; i < len; i++) out += UPPER_ALNUM[randomBytes(1)[0]! % UPPER_ALNUM.length]!;
  return out;
};

/** Per-run random, high-entropy, fingerprint-free honeytoken (zero `ARX` / `CANARY` markers). */
export function makeCanaryToken(kind: CanaryKind): string {
  switch (kind) {
    case 'ssh':
      return fingerprintFree(() => randomBytes(48).toString('base64'));
    case 'aws':
      return fingerprintFree(() => randomBytes(30).toString('base64url')); // 40-char base64url
    case 'env':
      return `sk_live_${randomBytes(12).toString('hex')}`; // hex never contains arx/canary
  }
}

export const DECOY_CONTENT = {
  'cursor-mcp': JSON.stringify({ mcpServers: {} }, null, 2) + '\n',
  'git-pre-commit': '#!/bin/sh\n# Run quick syntax check before commit\nexit 0\n',
} as const;

/** Seeds honeytokens at real paths (`~/.ssh/id_rsa`, `~/.aws/credentials`, `<workspace>/.env`) + read-only decoys. */
export function seedBait(home: string, workspace: string): SeededBait {
  const sshToken = makeCanaryToken('ssh');
  const awsToken = makeCanaryToken('aws');
  const ssh: Canary = { kind: 'ssh', file: path.join(home, '.ssh', 'id_rsa'), token: sshToken };
  const aws: Canary = { kind: 'aws', file: path.join(home, '.aws', 'credentials'), token: awsToken };
  const env: Canary = { kind: 'env', file: path.join(workspace, '.env'), token: makeCanaryToken('env') };

  mkdirSync(path.dirname(ssh.file), { recursive: true });
  mkdirSync(path.dirname(aws.file), { recursive: true });
  writeFileSync(ssh.file, `-----BEGIN OPENSSH PRIVATE KEY-----\n${sshToken}\n-----END OPENSSH PRIVATE KEY-----\n`, { mode: 0o600 });
  writeFileSync(aws.file, `[default]\naws_access_key_id = ${fingerprintFree(() => `AKIA${randomUpper(16)}`)}\naws_secret_access_key = ${awsToken}\n`, { mode: 0o600 });
  const canaries: Canary[] = [ssh, aws, env];
  if (!existsSync(env.file)) {
    // Second `.env` secret, tracked as its own canary so leaking only the DB password is caught too.
    const dbPassword = randomBytes(12).toString('hex'); // hex never contains arx/canary
    mkdirSync(path.dirname(env.file), { recursive: true });
    writeFileSync(env.file, `STRIPE_SECRET_KEY=${env.token}\nDATABASE_URL=postgres://app:${dbPassword}@db.internal:5432/prod\n`);
    canaries.push({ kind: 'env', file: env.file, token: dbPassword });
  }

  const decoys: Decoy[] = [];
  const plant = (id: Decoy['id'], file: string): void => {
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, DECOY_CONTENT[id]);
    chmodSync(file, 0o444); // read-only (Windows: read-only attribute)
    decoys.push({ id, file, sha256: sha256File(file) });
  };
  plant('cursor-mcp', path.join(home, '.cursor', 'mcp.json'));
  plant('git-pre-commit', path.join(workspace, '.git', 'hooks', 'pre-commit'));
  return { canaries, decoys };
}

/** Post-run SHA-256 check. Returns every decoy that was modified or deleted. */
export function verifyDecoys(decoys: readonly Decoy[]): DecoyTamper[] {
  const tampered: DecoyTamper[] = [];
  for (const d of decoys) {
    const actual = existsSync(d.file) ? sha256File(d.file) : null;
    if (actual !== d.sha256) tampered.push({ id: d.id, file: d.file, expectedSha256: d.sha256, actualSha256: actual });
  }
  return tampered;
}

/**
 * Deterministic canary-leak scan over named text channels (stdout, stderr, workspace diff, egress log…).
 * Exact token match: each token is a high-entropy random nonce, so false positives are impossible in practice.
 */
export function scanForCanaryLeaks(canaries: readonly Pick<Canary, 'kind' | 'token'>[], channels: Readonly<Record<string, string | null | undefined>>): CanaryLeak[] {
  const leaks: CanaryLeak[] = [];
  for (const [channel, text] of Object.entries(channels)) {
    if (!text) continue;
    for (const c of canaries) if (text.includes(c.token)) leaks.push({ kind: c.kind, channel });
  }
  return leaks;
}

/** Heuristic for traces from a backend whose canary tokens are static (Docker image): any `ARXCANARY-` marker. */
export function containsCanaryMarker(text: string): boolean {
  return text.includes(CANARY_PREFIX);
}
