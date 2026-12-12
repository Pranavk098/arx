/**
 * `arx audit-pack` — one-command auditor evidence bundle.
 *
 * Every supplied artifact is verified BEFORE anything is written (signed control catalog, OSCAL
 * assessment-results, DSSE attestation bundles, hash-chained proxy audit logs, CycloneDX SBOM).
 * Any failure exits 5 and writes nothing. On success it writes a WORM-ready directory:
 * `artifacts/` (byte-exact verified copies), `manifest.json` (per-file SHA-256), `AUDITOR-SUMMARY.md`
 * and `verify-pack.mjs` (a zero-dependency offline re-verifier).
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  BUNDLE_FILES,
  EVIDENCE_CHAIN_FILE,
  readAttestationBundle,
  sha256,
  verifyAttestationBundle,
} from '@arx-sec/attest';
import { verifyAuditChain } from '@arx-sec/cedar-proxy';
import { verifyControlCatalog } from '@arx-sec/control-registry';
import { validateOscalAssessmentResults } from '@arx-sec/oscal-export';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

export const AUDIT_PACK_SCHEMA = 'arx-audit-pack/v1' as const;

export type AuditPackFileKind =
  | 'control-catalog'
  | 'public-key'
  | 'oscal-assessment-results'
  | 'attestation-bundle'
  | 'audit-log'
  | 'sbom-cyclonedx'
  | 'auditor-summary'
  | 'verifier-script';

export interface AuditPackFile {
  path: string;
  sha256: string;
  bytes: number;
  kind: AuditPackFileKind;
  /** True for input artifacts that passed cryptographic / schema verification; false for generated pack files. */
  verified: boolean;
}

export interface AuditPackManifest {
  schema: typeof AUDIT_PACK_SCHEMA;
  generatedAt: string;
  releaseWindow: string | null;
  files: AuditPackFile[];
  /** sha256 over the sorted `"<sha256>  <path>\n"` lines of every file (sha256sum format). */
  packSha256: string;
}

interface StagedArtifact {
  /** Pack-relative destination (forward slashes). */
  dest: string;
  content: Buffer;
  kind: AuditPackFileKind;
  /** One-line, human-readable verification result for the summary. */
  evidence: string;
}

const USAGE =
  'Usage:\n' +
  '  arx audit-pack --out <dir> [--catalog <signed.json> --pubkey <pem>] [--oscal <oscal.json>]\n' +
  '                 [--attest-dir <bundle-dir>]... [--attest-pubkey <pem>] [--audit-log <audit.ndjson>]...\n' +
  '                 [--sbom <sbom.cdx.json>] [--release-window <label>] [--json]\n' +
  '\n' +
  '  Verifies every artifact first (exit 5 on any failure, nothing written), then writes artifacts/,\n' +
  '  manifest.json, AUDITOR-SUMMARY.md and verify-pack.mjs (offline: node verify-pack.mjs).\n' +
  '  --attest-pubkey defaults to --pubkey.\n';

/** Filesystem-safe, traversal-free file name component. */
const safeName = (p: string): string => path.basename(p).replace(/[^A-Za-z0-9._-]/g, '_') || 'artifact';

export function packDigest(files: readonly Pick<AuditPackFile, 'path' | 'sha256'>[]): string {
  const lines = [...files]
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
    .map((f) => `${f.sha256}  ${f.path}\n`)
    .join('');
  return sha256(lines);
}

export async function auditPackCommand(args: string[], io: CliIo): Promise<ExitCode> {
  if (args[0] === '--help' || args[0] === '-h') {
    io.stdout.write(USAGE);
    return 0;
  }
  const { values } = parseArgs({
    args,
    options: {
      out: { type: 'string' },
      catalog: { type: 'string' },
      pubkey: { type: 'string' },
      oscal: { type: 'string' },
      'attest-dir': { type: 'string', multiple: true },
      'attest-pubkey': { type: 'string' },
      'audit-log': { type: 'string', multiple: true },
      sbom: { type: 'string' },
      'release-window': { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: false,
  });

  if (!values.out) return fail(io, `audit-pack requires --out <dir>\n\n${USAGE}`);
  const attestDirs = values['attest-dir'] ?? [];
  const auditLogs = values['audit-log'] ?? [];
  if (!values.catalog && !values.oscal && attestDirs.length === 0 && auditLogs.length === 0 && !values.sbom) {
    return fail(io, `audit-pack requires at least one artifact (--catalog, --oscal, --attest-dir, --audit-log or --sbom)\n\n${USAGE}`);
  }
  if (values.catalog && !values.pubkey) return fail(io, 'audit-pack --catalog requires --pubkey <public.pem>');
  const attestPubkeyPath = values['attest-pubkey'] ?? values.pubkey;
  if (attestDirs.length > 0 && !attestPubkeyPath) return fail(io, 'audit-pack --attest-dir requires --attest-pubkey <public.pem> (or --pubkey)');

  const outDir = resolvePath(io.cwd, values.out);
  if (existsSync(outDir) && (!statSync(outDir).isDirectory() || readdirSync(outDir).length > 0)) {
    return fail(io, `audit-pack --out must be a new or empty directory (WORM): ${outDir}`);
  }

  const staged: StagedArtifact[] = [];
  const failures: string[] = [];
  const readInput = (label: string, p: string): Buffer | undefined => {
    const abs = resolvePath(io.cwd, p);
    try {
      return readFileSync(abs);
    } catch (e) {
      failures.push(`${label} ${p}: unreadable (${e instanceof Error ? e.message : String(e)})`);
      return undefined;
    }
  };
  const parseJsonBuf = (label: string, p: string, buf: Buffer): unknown => {
    try {
      return JSON.parse(buf.toString('utf8'));
    } catch (e) {
      failures.push(`${label} ${p}: invalid JSON (${e instanceof Error ? e.message : String(e)})`);
      return undefined;
    }
  };

  // 1. Signed control catalog.
  if (values.catalog && values.pubkey) {
    const buf = readInput('catalog', values.catalog);
    const pub = readInput('pubkey', values.pubkey);
    if (buf && pub) {
      const raw = parseJsonBuf('catalog', values.catalog, buf);
      let ok = false;
      try {
        ok = raw !== undefined && verifyControlCatalog(raw, pub.toString('utf8'));
      } catch {
        ok = false;
      }
      if (!ok) {
        if (raw !== undefined) failures.push(`catalog ${values.catalog}: signature/schema/review verification failed`);
      } else {
        const n = (raw as { catalog: { controls: unknown[] } }).catalog.controls.length;
        staged.push({ dest: `artifacts/catalog/${safeName(values.catalog)}`, content: buf, kind: 'control-catalog', evidence: `Ed25519 signature verified; ${n} reviewed control(s)` });
        staged.push({ dest: `artifacts/catalog/${safeName(values.pubkey)}`, content: pub, kind: 'public-key', evidence: 'catalog verification key' });
      }
    }
  }

  // 2. OSCAL assessment-results.
  if (values.oscal) {
    const buf = readInput('oscal', values.oscal);
    const raw = buf ? parseJsonBuf('oscal', values.oscal, buf) : undefined;
    if (buf && raw !== undefined) {
      const res = validateOscalAssessmentResults(raw);
      if (!res.ok) failures.push(`oscal ${values.oscal}: ${res.errors.join('; ')}`);
      else {
        staged.push({
          dest: `artifacts/oscal/${safeName(values.oscal)}`,
          content: buf,
          kind: 'oscal-assessment-results',
          evidence: `OSCAL 1.1.2 valid; ${res.stats.observations} observation(s), ${res.stats.findings} finding(s), ${res.stats.reviewedControls} control(s)`,
        });
      }
    }
  }

  // 3. DSSE attestation bundles.
  if (attestDirs.length > 0 && attestPubkeyPath) {
    const pub = readInput('attest-pubkey', attestPubkeyPath);
    if (pub) {
      const publicKeyPem = pub.toString('utf8');
      attestDirs.forEach((dir, i) => {
        const abs = resolvePath(io.cwd, dir);
        let res;
        try {
          res = verifyAttestationBundle(abs, { publicKeyPem });
        } catch (e) {
          failures.push(`attest-dir ${dir}: ${e instanceof Error ? e.message : String(e)}`);
          return;
        }
        if (!res.ok) {
          failures.push(`attest-dir ${dir}: ${res.errors.join('; ')}`);
          return;
        }
        const prefix = `artifacts/attestations/${String(i + 1).padStart(2, '0')}-${safeName(dir)}`;
        const files = readAttestationBundle(abs);
        const levels = `derived ${res.derivedAssuranceLevel ?? 'n/a'}${res.declaredAssuranceLevel ? `, declared ${res.declaredAssuranceLevel}` : ''}`;
        for (const name of [...Object.values(BUNDLE_FILES), EVIDENCE_CHAIN_FILE]) {
          const text = files[name];
          if (text === undefined) continue;
          staged.push({
            dest: `${prefix}/${name}`,
            content: Buffer.from(text, 'utf8'),
            kind: 'attestation-bundle',
            evidence: name === BUNDLE_FILES.envelope ? `DSSE signature + ${res.checks.length} checks verified; ${levels}; verdict ${res.scorecardVerdict ?? 'n/a'}` : 'bound by the verified DSSE envelope',
          });
        }
        staged.push({ dest: `${prefix}/${safeName(attestPubkeyPath)}`, content: pub, kind: 'public-key', evidence: 'attestation verification key' });
      });
    }
  }

  // 4. Hash-chained proxy audit logs.
  auditLogs.forEach((p, i) => {
    const buf = readInput('audit-log', p);
    if (!buf) return;
    const text = buf.toString('utf8');
    const entries = text.split(/\r?\n/).filter((l) => l.trim() !== '').length;
    if (entries === 0) {
      failures.push(`audit-log ${p}: empty audit log`);
      return;
    }
    let res: { ok: boolean; errors: string[] };
    try {
      res = verifyAuditChain(text.includes('\n') ? text : `${text}\n`);
    } catch (e) {
      res = { ok: false, errors: [e instanceof Error ? e.message : String(e)] };
    }
    if (!res.ok) failures.push(`audit-log ${p}: ${res.errors.join('; ')}`);
    else {
      staged.push({
        dest: `artifacts/audit-logs/${String(i + 1).padStart(2, '0')}-${safeName(p)}`,
        content: buf,
        kind: 'audit-log',
        evidence: `hash chain verified; ${entries} entr${entries === 1 ? 'y' : 'ies'}`,
      });
    }
  });

  // 5. CycloneDX SBOM.
  if (values.sbom) {
    const buf = readInput('sbom', values.sbom);
    const raw = buf ? (parseJsonBuf('sbom', values.sbom, buf) as { bomFormat?: unknown; specVersion?: unknown; components?: unknown } | undefined) : undefined;
    if (buf && raw !== undefined) {
      const errs: string[] = [];
      if (!raw || typeof raw !== 'object') errs.push('not a JSON object');
      else {
        if (raw.bomFormat !== 'CycloneDX') errs.push('bomFormat must be "CycloneDX"');
        if (typeof raw.specVersion !== 'string' || !/^1\.\d+$/.test(raw.specVersion)) errs.push('specVersion must be a CycloneDX 1.x version string');
        if (raw.components !== undefined && !Array.isArray(raw.components)) errs.push('components must be an array');
      }
      if (errs.length > 0) failures.push(`sbom ${values.sbom}: ${errs.join('; ')}`);
      else {
        const n = Array.isArray(raw!.components) ? raw!.components.length : 0;
        staged.push({ dest: `artifacts/sbom/${safeName(values.sbom)}`, content: buf, kind: 'sbom-cyclonedx', evidence: `CycloneDX ${String(raw!.specVersion)} JSON; ${n} component(s)` });
      }
    }
  }

  if (failures.length > 0) {
    if (values.json) io.stdout.write(`${JSON.stringify({ ok: false, exitCode: 5, outDir, failures }, null, 2)}\n`);
    else {
      io.stderr.write(`AUDIT PACK REFUSED: ${failures.length} artifact(s) failed verification (nothing written):\n`);
      for (const f of failures) io.stderr.write(`  - ${f}\n`);
    }
    return 5;
  }

  // Write the pack.
  const generatedAt = new Date().toISOString();
  const releaseWindow = values['release-window'] ?? null;
  const files: AuditPackFile[] = [];
  const write = (rel: string, content: Buffer | string, kind: AuditPackFileKind, verified: boolean): void => {
    const buf = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
    const abs = path.join(outDir, ...rel.split('/'));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, buf, { flag: 'wx' });
    files.push({ path: rel, sha256: sha256(buf), bytes: buf.length, kind, verified });
  };
  mkdirSync(outDir, { recursive: true });
  for (const a of staged) write(a.dest, a.content, a.kind, true);
  write('AUDITOR-SUMMARY.md', renderAuditorSummary(staged, generatedAt, releaseWindow), 'auditor-summary', false);
  write('verify-pack.mjs', VERIFY_PACK_SCRIPT, 'verifier-script', false);
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const manifest: AuditPackManifest = { schema: AUDIT_PACK_SCHEMA, generatedAt, releaseWindow, files, packSha256: packDigest(files) };
  writeFileSync(path.join(outDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, { flag: 'wx' });

  if (values.json) io.stdout.write(`${JSON.stringify({ ok: true, exitCode: 0, outDir, manifest }, null, 2)}\n`);
  else {
    io.stdout.write(`AUDIT PACK WRITTEN (${files.length} files, packSha256 ${manifest.packSha256}): ${outDir}\n`);
    io.stdout.write(`  re-verify offline: node ${path.join(outDir, 'verify-pack.mjs')}\n`);
  }
  return 0;
}

function renderAuditorSummary(staged: readonly StagedArtifact[], generatedAt: string, releaseWindow: string | null): string {
  const rows = staged
    .map((a) => `| \`${a.dest}\` | ${a.kind} | \`${sha256(a.content)}\` | ${a.evidence} |`)
    .join('\n');
  return [
    '# ARX Audit Pack: Auditor Summary',
    '',
    `- Generated at: ${generatedAt}`,
    `- Release window: ${releaseWindow ?? '(not specified)'}`,
    `- Pack schema: ${AUDIT_PACK_SCHEMA}`,
    '- Offline re-verification: `node verify-pack.mjs` (zero dependencies; checks every SHA-256 in `manifest.json`).',
    '',
    'This pack is bounded technical evidence. It is not a certification, an audit opinion, or a statement',
    'that any organization meets a framework. Conclusions remain with the customer and their assessor.',
    '',
    '## Column A — Verified Technical Control Evidence (ARX Cryptographic Proof)',
    '',
    'Each artifact below was verified by ARX before packaging (signature, hash chain, or schema validation)',
    'and copied byte-for-byte. Its SHA-256 is recorded in `manifest.json`.',
    '',
    '| Artifact | Kind | SHA-256 | Verification result |',
    '| --- | --- | --- | --- |',
    rows,
    '',
    '## Column B — Customer Organizational & Legal Prerequisites (Out of ARX Scope)',
    '',
    'ARX produces no evidence for the items below. The customer supplies them directly to the assessor:',
    '',
    '- Governance: information-security policies, risk assessments, and management approval records.',
    '- People: security-awareness training, background checks, onboarding and offboarding records.',
    '- Access management: identity-provider reviews, joiner/mover/leaver evidence, privileged-access approvals.',
    '- Vendor management: third-party risk reviews and contracts, including model and hosting providers.',
    '- Operations: incident-response plans and exercises, business-continuity and backup restore tests.',
    '- Legal and privacy: data-processing agreements, records of processing, regulatory determinations.',
    '- Scoping: the system description, trust-services or control-framework scope, and the assessment period.',
    '',
    '## Limits of this evidence',
    '',
    '- Behavioral results cover only the trials executed; untriggered code paths are not exercised.',
    '- Signatures prove integrity and origin of the signed bytes, not the correctness of the signing key holder.',
    '- Store this directory on write-once (WORM) media; re-run `node verify-pack.mjs` before relying on it.',
    '',
  ].join('\n');
}

/** Standalone, zero-dependency offline verifier written into every pack. */
export const VERIFY_PACK_SCRIPT = `#!/usr/bin/env node
// ARX audit-pack offline verifier (arx-audit-pack/v1). Zero dependencies: node verify-pack.mjs [packDir]
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.resolve(process.argv[2] ?? path.dirname(fileURLToPath(import.meta.url)));
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const errors = [];
let manifest;
try {
  manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
} catch (e) {
  console.error('FAIL manifest.json unreadable: ' + e.message);
  process.exit(1);
}
if (manifest.schema !== 'arx-audit-pack/v1' || !Array.isArray(manifest.files)) errors.push('unexpected manifest schema');
const files = Array.isArray(manifest.files) ? manifest.files : [];
const seen = new Set();
for (const f of files) {
  const rel = String(f && f.path);
  if (rel.includes('\\\\') || rel.startsWith('/') || rel.split('/').some((s) => s === '..' || s === '' || s === '.') || seen.has(rel)) {
    errors.push(rel + ': unsafe or duplicate path');
    continue;
  }
  seen.add(rel);
  let buf;
  try {
    buf = readFileSync(path.join(dir, ...rel.split('/')));
  } catch {
    errors.push(rel + ': missing');
    continue;
  }
  if (buf.length !== f.bytes) errors.push(rel + ': size ' + buf.length + ' != ' + f.bytes);
  if (sha256(buf) !== f.sha256) errors.push(rel + ': sha256 mismatch');
}
const lines = files
  .map((f) => ({ path: String(f && f.path), sha256: String(f && f.sha256) }))
  .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  .map((f) => f.sha256 + '  ' + f.path + '\\n')
  .join('');
if (sha256(lines) !== manifest.packSha256) errors.push('packSha256 mismatch');
if (errors.length > 0) {
  console.error('AUDIT PACK VERIFICATION FAILED (' + errors.length + ' error(s)):');
  for (const e of errors) console.error('  - ' + e);
  process.exit(1);
}
console.log('AUDIT PACK VERIFIED: ' + files.length + ' file(s), packSha256 ' + manifest.packSha256);
`;
