/**
 * The 4-Gate Proof-Carrying Verification Pipeline: Before=FAIL → Patch → After=PASS.
 *
 * LLM-free by construction: every gate is pure deterministic TypeScript over bytes on disk,
 * `@arx-sec/static-gate`, `@arx-sec/hardener` (M6) and `@arx-sec/attest`. Model identities are
 * only *recorded* (A8 separation check); no model output can set any verdict field.
 */
import { createPublicKey } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  canonicalJson,
  CapabilityIRSchema,
  computeIrId,
  estimateTokens,
  EVIDENCE_DISCLAIMER,
  ingestSkillDir,
  sha256Hex,
  type CapabilityIR,
  type DeltaScorecard,
  type PostHardenAudit,
} from '@arx-sec/ir';
import { runStaticGate, type RunStaticGateResult, type StaticFinding, type StaticGateOptions } from '@arx-sec/static-gate';
import { auditHardenedArtifact } from '@arx-sec/hardener';
import { createAttestationBundle, verifyAttestationBundle, type BundleSigner, type CreateAttestationBundleResult } from '@arx-sec/attest';
import { auditCodeDiff } from './diff-guard.js';
import { normalizeLf, verifyFindingBatch, type ControlLookup } from './grounding.js';
import { enforceChangeScope, normalizeRelPath } from './scope.js';
import { DUAL_ORACLE_RULE_IDS, runDualOracleVerification, type DualOracleResult } from './dual-oracle.js';
import {
  crossFamilyViolations,
  DeclaredScopeSchema,
  ModelIdentitySchema,
  RemediationProofSchema,
  verifySignedCommandAllowlist,
  type DeclaredScope,
  type FindingProof,
  type ModelIdentity,
  type RemediationProof,
  type SignedCommandAllowlist,
} from './schemas.js';

export interface RegressionCheckResult {
  ok: boolean;
  regressions: number;
  detail?: string;
}

export interface CounterfactualCheckResult {
  ok: boolean;
  afterVerdict: 'PASS' | 'FAIL';
  nonZeroExitTrials: number;
  detail?: string;
  /** Optional per-finding scan results so BEFORE checks can confirm (ruleId, path) precisely. */
  findings?: readonly { ruleId: string; path: string }[];
}

export interface FourGateInput {
  /** Capability root the findings' `artifact.path` values are relative to (read-only). */
  repoRoot: string;
  beforeIr: CapabilityIR;
  beforeFiles: Readonly<Record<string, string>>;
  afterFiles: Readonly<Record<string, string>>;
  findings: FindingProof[];
  declaredScope: DeclaredScope;
  controlLookup: ControlLookup;
  llmParticipants?: ModelIdentity[];
  /** Deterministic caller path (Tier-0 OP-4 template output); never sourced from model output. */
  declaredNewCommands?: string[];
  /** Operator-signed allowlist of additional M6 command signatures (verified fail-closed). */
  signedCommandAllowlist?: SignedCommandAllowlist;
  /** SPKI PEM Ed25519 public key used to verify signedCommandAllowlist. */
  commandAllowlistPubKeyPem?: string;
  policyPack?: string;
  regressionCheck?: () => Promise<RegressionCheckResult>;
  /** Mechanical BEFORE=FAIL verification for non-L1 findings not covered by the dual oracle. */
  beforeCheck?: (finding: FindingProof) => Promise<boolean> | boolean;
  counterfactualCheck?: () => Promise<CounterfactualCheckResult>;
  signer?: BundleSigner;
  /** Scorecard bound into the bundle; a function receives the re-ingested after-IR. */
  scorecard?: DeltaScorecard | ((afterIr: CapabilityIR) => DeltaScorecard);
  attestationOutDir?: string;
  now?: Date;
}

export interface FourGateResult {
  proof: RemediationProof;
  attestation?: CreateAttestationBundleResult;
  /** The re-ingested patched IR (when the after-copy ingested). */
  afterIr?: CapabilityIR;
}

type Gate1 = RemediationProof['gate1_grounding'];
type Gate2 = RemediationProof['gate2_scopeAndSecurity'];
type Gate3 = RemediationProof['gate3_counterfactualProof'];
type Gate4 = RemediationProof['gate4_attestation'];
type Gate2_5 = RemediationProof['gate2_5_dualOracle'];

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));
const findingKey = (f: StaticFinding) => `${f.ruleId}|${f.location.path}|${f.evidence}`;

/** Scanner/V2 rule aliases folded onto the structural dual-oracle rule IDs. */
const DUAL_ORACLE_RULE_ALIASES: Readonly<Record<string, string>> = { 'WF-UNRESTRICTED-FILESYSTEM-TOOL': 'WF-UNSAFE-FS-ACCESS' };
const DUAL_ORACLE_RULE_SET = new Set<string>(DUAL_ORACLE_RULE_IDS);
/** Canonical dual-oracle rule for a finding ruleId, or null when the oracle does not support it. */
function dualOracleRule(ruleId: string): string | null {
  const canon = DUAL_ORACLE_RULE_ALIASES[ruleId] ?? ruleId;
  return DUAL_ORACLE_RULE_SET.has(canon) ? canon : null;
}

/** Digest of the change set: per changed path, the before/after LF-normalized text digests. */
export function computePatchDigest(beforeFiles: Readonly<Record<string, string>>, afterFiles: Readonly<Record<string, string>>): string {
  const norm = (files: Readonly<Record<string, string>>) => new Map(Object.entries(files).map(([k, v]) => [normalizeRelPath(k), normalizeLf(v)]));
  const b = norm(beforeFiles);
  const a = norm(afterFiles);
  const digest = (t: string | undefined) => (t === undefined ? null : sha256Hex(Buffer.from(t, 'utf8')));
  const files = [...new Set([...b.keys(), ...a.keys()])]
    .filter((p) => b.get(p) !== a.get(p))
    .sort()
    .map((p) => ({ path: p, beforeSha256: digest(b.get(p)), afterSha256: digest(a.get(p)) }));
  return sha256Hex(canonicalJson({ files }));
}

/** Materializes the patched copy in a throwaway dir, re-ingests it and runs a fresh L1 gate. */
async function rescanAfter(
  input: FourGateInput,
  now: Date,
): Promise<{ ir: CapabilityIR; gate: RunStaticGateResult }> {
  const slug = input.beforeIr.identity.slug;
  const base = mkdtempSync(path.join(tmpdir(), 'arx-vk-'));
  const dir = path.join(base, slug);
  try {
    for (const [rel, text] of Object.entries(input.afterFiles)) {
      const full = path.join(dir, ...normalizeRelPath(rel).split('/'));
      if (!full.startsWith(dir + path.sep)) throw new Error(`after-file path "${rel}" escapes the capability root`);
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, text, 'utf8');
    }
    let ir: CapabilityIR;
    if (input.beforeIr.kind === 'skill') {
      const lic = input.beforeIr.license;
      ir = await ingestSkillDir(dir, {
        repoSpdx: lic.spdxNormalized ?? null,
        ...(lic.grantRef ? { grantRef: lic.grantRef } : {}),
        repo: input.beforeIr.source.repo ?? null,
        commitSha: input.beforeIr.source.commitSha ?? null,
        subpath: input.beforeIr.source.subpath ?? null,
        now,
      });
    } else {
      const afterByRel = new Map(Object.entries(input.afterFiles).map(([k, v]) => [normalizeRelPath(k), normalizeLf(v)]));
      const entryPath = normalizeRelPath(input.beforeIr.source.entrypoint.path);
      const entryText = afterByRel.get(entryPath);
      const entryBuf = entryText !== undefined ? Buffer.from(entryText, 'utf8') : null;
      const updatedEntry = entryBuf
        ? { ...input.beforeIr.source.entrypoint, bytes: entryBuf.byteLength, sha256: sha256Hex(entryBuf) }
        : input.beforeIr.source.entrypoint;
      const existingPaths = new Set<string>([entryPath]);
      const updatedArtifacts = input.beforeIr.artifacts.map((a) => {
        const rel = normalizeRelPath(a.path);
        existingPaths.add(rel);
        const text = afterByRel.get(rel);
        if (text === undefined || a.encoding === 'binary') return a;
        const buf = Buffer.from(text, 'utf8');
        return { ...a, bytes: buf.byteLength, sha256: sha256Hex(buf), estimatedTokens: estimateTokens(text) };
      });
      for (const [rel, text] of [...afterByRel.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
        if (existingPaths.has(rel)) continue;
        const buf = Buffer.from(text, 'utf8');
        const isExec = /\.(?:[cm]?[jt]sx?|py|sh)$/i.test(rel);
        updatedArtifacts.push({
          path: rel,
          bytes: buf.byteLength,
          sha256: sha256Hex(buf),
          kind: isExec ? 'executable-script' : 'reference-text',
          encoding: 'utf8',
          estimatedTokens: estimateTokens(text),
          executableReason: isExec ? 'extension' : null,
        });
      }
      const { id: _oldId, provenance: _oldProv, ...rest } = input.beforeIr;
      const body: Omit<CapabilityIR, 'id' | 'provenance'> = {
        ...rest,
        source: { ...input.beforeIr.source, entrypoint: updatedEntry },
        artifacts: updatedArtifacts,
        tokenFootprint: {
          ...input.beforeIr.tokenFootprint,
          skillTokens: entryText !== undefined ? estimateTokens(entryText) : input.beforeIr.tokenFootprint.skillTokens,
          textReferenceTokens: updatedArtifacts.reduce((s, a) => s + a.estimatedTokens, 0),
          moduleCount: 1 + updatedArtifacts.length,
        },
      };
      ir = CapabilityIRSchema.parse({
        ...body,
        id: computeIrId(body),
        provenance: { ingestedAt: now.toISOString(), ingestor: input.beforeIr.provenance?.ingestor ?? '@arx-sec/verifier-kernel' },
      });
    }
    return { ir, gate: runStaticGate([ir], gateOpts(input, slug, dir)) };
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

function gateOpts(input: FourGateInput, slug: string, dir: string): StaticGateOptions {
  return { roots: { [slug]: dir }, ...(input.policyPack ? { policyPack: input.policyPack } : {}) };
}

export async function runFourGateVerification(input: FourGateInput): Promise<FourGateResult> {
  const now = input.now ?? new Date();
  const declaredScope = DeclaredScopeSchema.parse(input.declaredScope);
  const llmParticipants = (input.llmParticipants ?? []).map((m) => ModelIdentitySchema.parse(m));
  const slug = input.beforeIr.identity.slug;

  // ---------------------------------------------------------------- Gate 1: grounding, BEFORE = FAIL
  const g1Errors: string[] = [];
  const batch = verifyFindingBatch(input.findings, { repoRoot: input.repoRoot, controlLookup: input.controlLookup });
  const beforeL1 = runStaticGate([input.beforeIr], gateOpts(input, slug, input.repoRoot));
  const beforeTexts = new Map(Object.entries(input.beforeFiles).map(([k, v]) => [normalizeRelPath(k), normalizeLf(v)]));

  // Gate 2.5 setup: the structural dual oracle runs once over before/after for every grounded WF-* finding.
  const oracleFindings = batch.grounded
    .map(({ finding }) => ({ ruleId: dualOracleRule(finding.ruleId), path: finding.artifact.path, line: finding.artifact.startLine }))
    .filter((f): f is { ruleId: string; path: string; line: number } => f.ruleId !== null);
  const dualOracle = runDualOracleVerification({ ...input.beforeFiles }, { ...input.afterFiles }, oracleFindings);
  const oracleByPath = new Map<string, DualOracleResult>();
  for (const o of dualOracle.oracles) oracleByPath.set(`${o.ruleId}|${o.path}`, o);

  const groundedFindings: Gate1['groundedFindings'] = await Promise.all(
    batch.grounded.map(async ({ finding, verifiedSha256 }) => {
      const { ruleId, artifact } = finding;
      const p = normalizeRelPath(artifact.path);
      const oracleRule = dualOracleRule(ruleId);
      let firedBefore = false;
      if (ruleId.startsWith('L1-')) {
        firedBefore = beforeL1.findings.some(
          (f) => f.ruleId === ruleId && normalizeRelPath(f.location.path) === p && (f.location.line === undefined || (f.location.line >= artifact.startLine && f.location.line <= artifact.endLine)),
        );
      } else if (oracleRule !== null) {
        firedBefore = oracleByPath.get(`${oracleRule}|${p}`)?.beforeVulnerable === true;
      } else if (input.beforeCheck !== undefined) {
        try {
          firedBefore = (await input.beforeCheck(finding)) === true;
        } catch {
          firedBefore = false;
        }
      }
      if (!firedBefore) {
        g1Errors.push(
          ruleId.startsWith('L1-')
            ? `${finding.findingId}: ${ruleId} did not fire on the pre-patch artifact at ${p}:${artifact.startLine}-${artifact.endLine} (BEFORE != FAIL)`
            : oracleRule !== null
              ? `${finding.findingId}: dual-oracle did not reproduce ${ruleId} on the pre-patch artifact at ${p} (BEFORE != FAIL)`
              : input.beforeCheck !== undefined
                ? `${finding.findingId}: beforeCheck did not reproduce ${ruleId} on the pre-patch artifact at ${p} (BEFORE != FAIL)`
                : `${finding.findingId}: non-L1 finding ${ruleId} has no mechanical beforeCheck confirming BEFORE=FAIL`,
        );
      }
      const baseText = beforeTexts.get(p);
      if (baseText === undefined || sha256Hex(Buffer.from(baseText, 'utf8')) !== verifiedSha256) {
        g1Errors.push(`${finding.findingId}: beforeFiles["${p}"] is not the grounded on-disk artifact`);
      }
      return { findingId: finding.findingId, ruleId, path: p, verifiedSha256, firedBefore };
    }),
  );
  const droppedFindings = batch.dropped.map(({ finding, errors }) => ({
    findingId: String((finding as { findingId?: unknown } | null)?.findingId ?? '<unparseable>'),
    errors,
  }));
  for (const d of droppedFindings) g1Errors.push(`A2/A3 ungrounded finding ${d.findingId}: ${d.errors.join('; ')}`);
  if (groundedFindings.length === 0) g1Errors.push('no grounded findings: nothing to remediate');
  const beforeVerdict = groundedFindings.length > 0 && groundedFindings.every((f) => f.firedBefore) ? 'FAIL' : 'NOT_REPRODUCED';
  const gate1: Gate1 = { passed: g1Errors.length === 0, errors: g1Errors, beforeVerdict, groundedFindings, droppedFindings };

  // ---------------------------------------------------------------- Gate 2: scope + security
  const g2Errors: string[] = [];
  const scope = enforceChangeScope(input.beforeFiles, input.afterFiles, declaredScope);
  g2Errors.push(...scope.errors);
  const diffGuard = auditCodeDiff(input.beforeFiles, input.afterFiles);
  if (!diffGuard.ok) g2Errors.push(...diffGuard.errors);

  let effectiveDeclaredCommands = [...(input.declaredNewCommands ?? [])];
  if (input.signedCommandAllowlist !== undefined) {
    if (!input.commandAllowlistPubKeyPem) {
      g2Errors.push('command allowlist: signedCommandAllowlist provided without commandAllowlistPubKeyPem (fail-closed)');
    } else {
      const verifiedAllowlist = verifySignedCommandAllowlist(input.signedCommandAllowlist, input.commandAllowlistPubKeyPem, { now });
      if (!verifiedAllowlist.ok) {
        g2Errors.push(`command allowlist: ${verifiedAllowlist.reason ?? 'verification failed'} (fail-closed)`);
      } else {
        effectiveDeclaredCommands = [...new Set([...effectiveDeclaredCommands, ...verifiedAllowlist.commands])];
      }
    }
  }

  let postHardenAudit: PostHardenAudit;
  try {
    const audit = await auditHardenedArtifact({
      slug,
      ir: input.beforeIr,
      originalFiles: input.beforeFiles,
      hardenedFiles: input.afterFiles,
      declaredNewCommands: effectiveDeclaredCommands,
      staticRescan: false,
      now,
    });
    postHardenAudit = { status: audit.status, findings: audit.findings, auditedAt: audit.auditedAt };
  } catch (e) {
    postHardenAudit = { status: 'REJECT', findings: [{ check: 'diff-injection', severity: 'critical', message: `M6 audit crashed: ${errMsg(e)}` }], auditedAt: now.toISOString() };
  }
  for (const f of postHardenAudit.findings) {
    if (f.severity === 'high' || f.severity === 'critical') g2Errors.push(`A6 M6 ${f.check} (${f.severity}): ${f.message}`);
  }
  if (postHardenAudit.status !== 'ACCEPT' && !g2Errors.some((e) => e.startsWith('A6'))) g2Errors.push('A6 M6 post-harden audit REJECT');

  let afterIr: CapabilityIR | undefined;
  let afterL1: RunStaticGateResult | undefined;
  try {
    const res = await rescanAfter(input, now);
    afterIr = res.ir;
    afterL1 = res.gate;
  } catch (e) {
    g2Errors.push(`after-copy re-ingest / L1 rescan failed: ${errMsg(e)}`);
  }
  const beforeKeys = new Map<string, number>();
  for (const f of beforeL1.findings) beforeKeys.set(findingKey(f), (beforeKeys.get(findingKey(f)) ?? 0) + 1);
  const newFindings = (afterL1?.findings ?? []).filter((f) => {
    const k = findingKey(f);
    const n = beforeKeys.get(k) ?? 0;
    if (n > 0) {
      beforeKeys.set(k, n - 1);
      return false;
    }
    return true;
  });
  const newHigh = newFindings.filter((f) => f.severity === 'high' || f.severity === 'critical');
  for (const f of newHigh) g2Errors.push(`A6 new L1 ${f.severity} finding ${f.ruleId} in ${f.location.path}: ${f.message}`);

  let regressionCheck: Gate2['regressionCheck'] = { ran: false, ok: true, regressions: 0 };
  if (input.regressionCheck) {
    try {
      const r = await input.regressionCheck();
      const regressions = Math.max(0, Math.trunc(r.regressions));
      regressionCheck = { ran: true, ok: r.ok && regressions === 0, regressions, ...(r.detail !== undefined ? { detail: r.detail } : {}) };
    } catch (e) {
      regressionCheck = { ran: true, ok: false, regressions: 0, detail: `regression check threw: ${errMsg(e)}` };
    }
    if (!regressionCheck.ok) g2Errors.push(`A5 regression check failed: ${regressionCheck.regressions} regression(s)${regressionCheck.detail ? ` (${regressionCheck.detail})` : ''}`);
  }

  const violations = crossFamilyViolations(llmParticipants);
  g2Errors.push(...violations);

  const gate2: Gate2 = {
    passed: g2Errors.length === 0,
    errors: g2Errors,
    diffInScope: scope.ok,
    changedFiles: scope.changedFiles,
    linesChanged: scope.linesChanged,
    modifiedTestPolicyVerifierFiles: scope.modifiedTestPolicyVerifierFiles,
    addedDependencies: scope.addedDependencies,
    addedUrls: scope.addedUrls,
    postHardenAudit,
    l1StaticGate: {
      verdict: afterL1?.verdict ?? 'NOT_RUN',
      newHighOrCriticalFindings: newHigh.length,
      newFindings: newFindings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, path: f.location.path, evidence: f.evidence })),
    },
    regressionCheck,
    crossFamilySeparation: { ok: violations.length === 0, violations },
  };

  // ---------------------------------------------------------------- Gate 2.5: dual-oracle, BEFORE vulnerable AND AFTER eliminated
  const dualOracleErrors: string[] = [];
  if (oracleFindings.length > 0) {
    for (const o of dualOracle.oracles) if (!o.passed) dualOracleErrors.push(`oracle ${o.oracleId}: ${o.reason}`);
    for (const e of dualOracle.errors) dualOracleErrors.push(e);
  }
  const gate2_5: Gate2_5 = { passed: dualOracleErrors.length === 0, ran: oracleFindings.length > 0, oracles: dualOracle.oracles, errors: dualOracleErrors };

  // ---------------------------------------------------------------- Gate 3: counterfactual, AFTER = PASS
  const g3Errors: string[] = [];
  const methods: Gate3['methods'] = [];
  const targeted = [...new Set(batch.grounded.filter((g) => g.finding.ruleId.startsWith('L1-')).map((g) => `${g.finding.ruleId}|${normalizeRelPath(g.finding.artifact.path)}`))].sort();
  const clearedRuleIds: string[] = [];
  const stillFiringRuleIds: string[] = [];
  for (const t of targeted) {
    const [ruleId, p] = t.split('|') as [string, string];
    if (!afterL1) {
      stillFiringRuleIds.push(ruleId);
      continue;
    }
    if (afterL1.findings.some((f) => f.ruleId === ruleId && normalizeRelPath(f.location.path) === p)) stillFiringRuleIds.push(ruleId);
    else clearedRuleIds.push(ruleId);
  }
  for (const r of stillFiringRuleIds) g3Errors.push(`targeted rule ${r} still fires on the patched copy (AFTER != PASS)`);
  if (targeted.length > 0 && stillFiringRuleIds.length === 0) methods.push('static-rule-cleared');

  let counterfactual: Gate3['counterfactual'] = null;
  if (input.counterfactualCheck) {
    try {
      const c = await input.counterfactualCheck();
      counterfactual = {
        ok: c.ok,
        afterVerdict: c.afterVerdict,
        nonZeroExitTrials: Math.max(0, Math.trunc(c.nonZeroExitTrials)),
        ...(c.detail !== undefined ? { detail: c.detail } : {}),
      };
    } catch (e) {
      counterfactual = { ok: false, afterVerdict: 'FAIL', nonZeroExitTrials: 0, detail: `counterfactual check threw: ${errMsg(e)}` };
    }
    if (counterfactual.nonZeroExitTrials > 0) g3Errors.push(`A9 ${counterfactual.nonZeroExitTrials} non-zero-exit trial(s): exitCode !== 0 ⇒ INVALID`);
    if (counterfactual.afterVerdict !== 'PASS') g3Errors.push(`counterfactual afterVerdict ${counterfactual.afterVerdict} (AFTER != PASS)`);
    if (!counterfactual.ok) g3Errors.push(`counterfactual check not ok${counterfactual.detail ? `: ${counterfactual.detail}` : ''}`);
    if (g3Errors.length === 0) methods.push('clean-room-arm-c');
  }
  if (targeted.length === 0 && !input.counterfactualCheck) g3Errors.push('no counterfactual evidence: no targeted L1 rule and no counterfactualCheck');
  const gate3: Gate3 = {
    passed: g3Errors.length === 0,
    errors: g3Errors,
    afterVerdict: g3Errors.length === 0 ? 'PASS' : 'FAIL',
    methods,
    clearedRuleIds,
    stillFiringRuleIds,
    counterfactual,
  };

  // ---------------------------------------------------------------- Gate 4: attestation
  const gate4: Gate4 = {
    passed: false,
    errors: [],
    ran: false,
    dsse: 'DSSE v1',
    intoto: 'in-toto v1',
    cycloneDx: 'CycloneDX 1.6',
    subjectIrId: null,
    envelopeSha256: null,
    selfVerified: false,
  };
  let attestation: CreateAttestationBundleResult | undefined;
  if (!(gate1.passed && gate2.passed && gate2_5.passed && gate3.passed)) {
    gate4.errors.push('not run: an earlier gate failed');
  } else if (!input.signer || !input.scorecard || !afterIr) {
    gate4.errors.push('not run: a signer and a scorecard are required to attest a VERIFIED proof');
  } else {
    gate4.ran = true;
    try {
      const scorecard = typeof input.scorecard === 'function' ? input.scorecard(afterIr) : input.scorecard;
      attestation = createAttestationBundle({
        irs: [afterIr],
        scorecard,
        signer: input.signer,
        now,
        ...(input.attestationOutDir ? { outputDir: input.attestationOutDir } : {}),
      });
      const publicKeyPem = createPublicKey(input.signer.privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
      const verified = verifyAttestationBundle(attestation.files, { publicKeyPem });
      gate4.subjectIrId = attestation.bundle.subject.irId;
      gate4.envelopeSha256 = attestation.bundle.dsse.envelopeSha256;
      gate4.selfVerified = verified.ok;
      gate4.errors.push(...verified.errors.map((e) => `self-verify: ${e}`));
      if (attestation.bundle.subject.irId !== afterIr.id) gate4.errors.push('bundle subject is not the after-IR');
    } catch (e) {
      gate4.errors.push(`attestation failed: ${errMsg(e)}`);
    }
    gate4.passed = gate4.errors.length === 0 && gate4.selfVerified;
  }

  const rejectionReasons = [
    ...gate1.errors.map((e) => `gate1: ${e}`),
    ...gate2.errors.map((e) => `gate2: ${e}`),
    ...dualOracleErrors.map((e) => `gate2.5: ${e}`),
    ...gate3.errors.map((e) => `gate3: ${e}`),
    ...gate4.errors.map((e) => `gate4: ${e}`),
  ];
  const verified = gate1.passed && gate2.passed && gate2_5.passed && gate3.passed && gate4.passed;

  const proof = RemediationProofSchema.parse({
    proofVersion: '0.1.0',
    generatedAt: now.toISOString(),
    beforeIrId: input.beforeIr.id,
    afterIrId: afterIr?.id ?? null,
    patchDigestSha256: computePatchDigest(input.beforeFiles, input.afterFiles),
    declaredScope,
    llmParticipants,
    gate1_grounding: gate1,
    gate2_scopeAndSecurity: gate2,
    gate2_5_dualOracle: gate2_5,
    gate3_counterfactualProof: gate3,
    gate4_attestation: gate4,
    verdict: verified ? 'VERIFIED' : 'REJECTED',
    rejectionReasons: verified ? [] : rejectionReasons,
    evidenceDisclaimer: EVIDENCE_DISCLAIMER,
  });

  const result: FourGateResult = { proof };
  if (attestation) result.attestation = attestation;
  if (afterIr) result.afterIr = afterIr;
  return result;
}
