/** `arx scope` — validate `arx.compliance.yaml` and evaluate asset scope into a PopulationManifest. */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { AssetSnapshotSchema, sha256Hex, type AssetSnapshot } from '@arx-sec/ir';
import {
  ComplianceProfileError,
  RuleTableSchema,
  SignedRuleTableSchema,
  evaluateSnapshotApplicability,
  parseComplianceProfile,
  verifyRuleTable,
  verifyWaiver,
  type ComplianceProfile,
  type HumanConfirmationRecord,
  type RuleTable,
} from '@arx-sec/control-registry';
import {
  InsufficientEvidenceError,
  assemblePopulationManifest,
} from '@arx-sec/workflow-scanner';
import type { CliIo, ExitCode } from '../io.js';
import { resolvePath } from './shared.js';

/** sha256 over the LF-normalized UTF-8 bytes of a rule-table file (the pinned `ruleTables[].sha256` rule). */
function pinnedFileDigest(text: string): string {
  return sha256Hex(text.replace(/\r\n/g, '\n'));
}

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

function writeOutput(file: string, value: unknown): void {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

interface LoadedProfile {
  profile: ComplianceProfile;
  tables: RuleTable[];
}

/**
 * Shared gate for `scope validate` / `scope evaluate`: strict profile parse (exit 2 on any
 * ComplianceProfileError), rule-table presence, pinned LF-byte digest, schema parse, and —
 * for signed tables — Ed25519 verification against the profile trust store.
 */
function loadProfileGate(
  io: CliIo,
  profilePath: string,
  opts: { now: string; json: boolean },
): LoadedProfile | { exit: ExitCode } {
  let text: string;
  try {
    text = readFileSync(profilePath, 'utf8');
  } catch (err) {
    return { exit: errorOut(io, `cannot read profile ${path.relative(io.cwd, profilePath).split(path.sep).join('/')}: ${err instanceof Error ? err.message : String(err)}`, 1, opts.json) };
  }
  let profile: ComplianceProfile;
  try {
    profile = parseComplianceProfile(text, { repoRoot: io.cwd });
  } catch (err) {
    const message = err instanceof ComplianceProfileError ? err.message : (err as Error).message.split('\n')[0];
    return { exit: errorOut(io, `invalid compliance profile: ${message}`, 2, opts.json) };
  }
  const tables: RuleTable[] = [];
  for (const entry of profile.ruleTables) {
    const tablePath = resolvePath(io.cwd, entry.path);
    let tableText: string;
    try {
      tableText = readFileSync(tablePath, 'utf8');
    } catch (err) {
      return { exit: errorOut(io, `rule table ${entry.path} is missing or unreadable: ${err instanceof Error ? err.message : String(err)}`, 2, opts.json) };
    }
    if (pinnedFileDigest(tableText) !== entry.sha256) {
      return { exit: errorOut(io, `rule table ${entry.path} sha256 does not match the profile-pinned digest ${entry.sha256}`, 2, opts.json) };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(tableText.replace(/\r\n/g, '\n'));
    } catch (err) {
      return { exit: errorOut(io, `rule table ${entry.path} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`, 2, opts.json) };
    }
    if (SignedRuleTableSchema.safeParse(parsed).success) {
      if (!verifyRuleTable(parsed, { keys: profile.trust.signingKeys }, { now: opts.now })) {
        return { exit: errorOut(io, `signed rule table ${entry.path} failed digest or signature verification against the profile trust store`, 2, opts.json) };
      }
      tables.push((parsed as { table: RuleTable }).table);
    } else {
      const result = RuleTableSchema.safeParse(parsed);
      if (!result.success) {
        return { exit: errorOut(io, `rule table ${entry.path} failed RuleTableSchema validation: ${result.error.issues[0]?.message ?? 'invalid'}`, 2, opts.json) };
      }
      tables.push(result.data);
    }
  }
  return { profile, tables };
}

function verifyProfileWaivers(io: CliIo, profile: ComplianceProfile, now: string, json: boolean): ExitCode | null {
  for (const waiver of profile.waivers) {
    const result = verifyWaiver(waiver, { keys: profile.trust.signingKeys }, { now });
    if (result.status !== 'valid') {
      return errorOut(io, `waiver ${waiver.waiverId} is ${result.status}${result.reason ? ` (${result.reason})` : ''}`, 2, json);
    }
  }
  return null;
}

async function scopeCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const [sub, ...rest] = args;
  if (sub === 'validate') return scopeValidate(rest, io);
  if (sub === 'evaluate') return scopeEvaluate(rest, io);
  return errorOut(io, `arx scope requires a subcommand: validate | evaluate (received ${sub ?? 'none'})`, 1, false);
}

async function scopeValidate(args: string[], io: CliIo): Promise<ExitCode> {
  const { values } = parseArgs({
    args,
    options: {
      profile: { type: 'string' },
      now: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  const json = values.json === true;
  const profilePath = resolvePath(io.cwd, values.profile ?? 'arx.compliance.yaml');
  const now = values.now ?? new Date().toISOString();
  if (Number.isNaN(Date.parse(now))) return errorOut(io, `--now must be an ISO-8601 timestamp (received "${now}")`, 1, json);
  const loaded = loadProfileGate(io, profilePath, { now, json });
  if ('exit' in loaded) return loaded.exit;
  const waiverGate = verifyProfileWaivers(io, loaded.profile, now, json);
  if (waiverGate !== null) return waiverGate;
  const summary = {
    ok: true as const,
    profileId: loaded.profile.profileId,
    tenant: loaded.profile.tenant,
    frameworks: loaded.profile.frameworks,
    ruleTables: loaded.profile.ruleTables.length,
    waivers: loaded.profile.waivers.length,
  };
  io.stdout.write(`${json ? JSON.stringify(summary) : `profile ${summary.profileId} is valid: ${summary.ruleTables} rule table(s), ${summary.waivers} waiver(s) verified at ${now}`}\n`);
  return 0;
}

async function scopeEvaluate(args: string[], io: CliIo): Promise<ExitCode> {
  const { values } = parseArgs({
    args,
    options: {
      profile: { type: 'string' },
      snapshot: { type: 'string' },
      out: { type: 'string' },
      'decisions-out': { type: 'string' },
      'manifest-id': { type: 'string' },
      confirmations: { type: 'string' },
      'exclusion-key': { type: 'string' },
      now: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  const json = values.json === true;
  if (values.snapshot === undefined) return errorOut(io, 'arx scope evaluate requires --snapshot <snapshot.json>', 1, json);
  const profilePath = resolvePath(io.cwd, values.profile ?? 'arx.compliance.yaml');
  const now = values.now ?? new Date().toISOString();
  if (Number.isNaN(Date.parse(now))) return errorOut(io, `--now must be an ISO-8601 timestamp (received "${now}")`, 1, json);

  const loaded = loadProfileGate(io, profilePath, { now, json });
  if ('exit' in loaded) return loaded.exit;
  const { profile, tables } = loaded;
  const waiverGate = verifyProfileWaivers(io, profile, now, json);
  if (waiverGate !== null) return waiverGate;

  const snapshotFile = resolvePath(io.cwd, values.snapshot);
  const rawSnapshot = readJsonFile(snapshotFile);
  if (!rawSnapshot.ok) return errorOut(io, `cannot read snapshot ${values.snapshot}: ${rawSnapshot.error}`, 1, json);
  const parsedSnapshot = AssetSnapshotSchema.safeParse(rawSnapshot.value);
  if (!parsedSnapshot.success) {
    return errorOut(io, `snapshot failed AssetSnapshotSchema validation: ${parsedSnapshot.error.issues[0]?.message ?? 'invalid'}`, 10, json);
  }
  const snapshot: AssetSnapshot = parsedSnapshot.data;
  if (snapshot.tenant !== profile.tenant) {
    return errorOut(io, `snapshot tenant "${snapshot.tenant}" does not match profile tenant "${profile.tenant}"`, 2, json);
  }
  if (!snapshot.complete || snapshot.sources.some((s) => !s.pagesComplete) || snapshot.counts.unresolvedDuplicates > 0) {
    return errorOut(io, `insufficient evidence: snapshot ${snapshot.snapshotDigest} is not a complete snapshot (${snapshot.incompleteReason ?? 'incomplete sources or unresolved duplicates'})`, 10, json);
  }
  const reported = snapshot.sources.reduce((sum, s) => sum + s.sourceReportedCount, 0);
  if (reported !== snapshot.counts.raw) {
    return errorOut(io, `insufficient evidence: sourceReportedCount sum (${reported}) does not match counts.raw (${snapshot.counts.raw})`, 10, json);
  }

  let confirmations: readonly unknown[] = [];
  if (values.confirmations !== undefined) {
    const raw = readJsonFile(resolvePath(io.cwd, values.confirmations));
    if (!raw.ok) return errorOut(io, `cannot read confirmations ${values.confirmations}: ${raw.error}`, 1, json);
    if (!Array.isArray(raw.value)) return errorOut(io, `--confirmations must be a JSON array of signed HumanConfirmationRecord entries`, 1, json);
    confirmations = raw.value;
  }
  let exclusionKeyPem: string | undefined;
  if (values['exclusion-key'] !== undefined) {
    try {
      exclusionKeyPem = readFileSync(resolvePath(io.cwd, values['exclusion-key']), 'utf8').replace(/\r\n/g, '\n');
    } catch (err) {
      return errorOut(io, `cannot read --exclusion-key: ${err instanceof Error ? err.message : String(err)}`, 1, json);
    }
  }

  const decisions = evaluateSnapshotApplicability({
    snapshot,
    ruleTables: tables,
    waivers: profile.waivers,
    trustStore: { keys: profile.trust.signingKeys },
    humanConfirmations: confirmations as readonly HumanConfirmationRecord[],
    exclusionSignerPrivateKeyPem: exclusionKeyPem,
  });

  const rejectedWaivers = decisions.filter((d) => d.waiver !== null && d.waiver.status !== 'valid');
  const unsignedExclusions = decisions.filter((d) => d.value === 'OUT_OF_SCOPE' && d.exclusionSignature === null);

  let manifest: ReturnType<typeof assemblePopulationManifest> | null = null;
  try {
    manifest = assemblePopulationManifest({
      manifestId: values['manifest-id'] ?? `${profile.profileId}-manifest`,
      snapshot,
      scopeDecisions: decisions,
      signedExclusions: profile.waivers,
      period: { start: snapshot.observedAt, end: snapshot.observedAt },
      generatedAt: now,
      extractorVersions: { [snapshot.extractor.id]: snapshot.extractor.version },
      limitations: profile.limitations,
    });
  } catch (err) {
    if (err instanceof InsufficientEvidenceError) {
      return errorOut(io, err.message, 10, json);
    }
    return errorOut(io, `population manifest failed its denominator invariants: ${(err as Error).message.split('\n')[0]}`, 2, json);
  }

  // Policy gate: a rejected waiver or an unsigned exclusion blocks the manifest.
  if (rejectedWaivers.length > 0 || unsignedExclusions.length > 0) {
    return errorOut(
      io,
      `policy gate: ${rejectedWaivers.length} rejected waiver(s) and ${unsignedExclusions.length} unsigned exclusion(s); manifest not written`,
      2,
      json,
    );
  }

  if (values.out !== undefined) writeOutput(resolvePath(io.cwd, values.out), manifest);
  if (values['decisions-out'] !== undefined) writeOutput(resolvePath(io.cwd, values['decisions-out']), decisions);
  const outRel = values.out !== undefined ? path.relative(io.cwd, resolvePath(io.cwd, values.out)).split(path.sep).join('/') : null;
  const summary = {
    ok: true as const,
    manifestDigest: manifest.manifestDigest,
    snapshotDigest: snapshot.snapshotDigest,
    counts: manifest.counts,
    scopeCompleteness: manifest.scopeCompleteness,
    rejectedWaivers: rejectedWaivers.length,
    outPath: outRel,
  };
  if (json) io.stdout.write(`${JSON.stringify(summary)}\n`);
  else {
    io.stdout.write(`manifest ${manifest.manifestDigest}: D=${manifest.counts.denominatorAssets} IN_SCOPE=${manifest.counts.inScope} OUT_OF_SCOPE=${manifest.counts.outOfScope} UNKNOWN=${manifest.counts.unknown} (unsignedExclusions=${manifest.counts.unsignedExclusions})\n`);
    if (outRel) io.stdout.write(`wrote ${outRel}\n`);
  }
  return 0;
}

export { scopeCommand };
