/**
 * Proof-Carrying PR payload (A10). The harness never merges and never pushes: it only renders a
 * branch name, title and body whose content is the Kernel's RemediationProof. The payload schema
 * hard-locks `requiresHumanApproval: true` and `autoMergeAllowed: false`.
 */
import { z } from 'zod';
import { canonicalJson, EVIDENCE_DISCLAIMER, sha256Hex, Sha256HexSchema } from '@arx-sec/ir';
import type { RemediationHarnessResult } from './proposer.js';

export const ProofCarryingPrPayloadSchema = z
  .object({
    branchName: z.string().regex(/^arx\/fix\/[a-z0-9][a-z0-9._-]*$/),
    title: z.string().min(1).max(200),
    bodyMarkdown: z.string().min(1),
    requiresHumanApproval: z.literal(true),
    autoMergeAllowed: z.literal(false),
    filesChanged: z.array(z.string()),
    proofDigestSha256: Sha256HexSchema,
  })
  .strict();
export type ProofCarryingPrPayload = z.infer<typeof ProofCarryingPrPayloadSchema>;

export class UnverifiedPatchError extends Error {
  constructor(reasons: string[]) {
    super(`refusing to emit a PR for an unverified patch: ${reasons.join('; ') || 'verdict is not VERIFIED'}`);
    this.name = 'UnverifiedPatchError';
  }
}

/** Escapes text for a GFM table cell / inline position (no raw HTML, pipes or backticks). */
function cell(text: string): string {
  return text.replace(/[\r\n]+/g, ' ').replace(/[\\`*_<>|[\]]/g, (c) => `\\${c}`);
}

const code = (s: string) => `\`${s.replace(/`/g, '')}\``;
const mark = (ok: boolean) => (ok ? 'PASS' : 'FAIL');

function verifiedParts(result: RemediationHarnessResult) {
  const { proof, afterFiles } = result;
  if (result.verdict !== 'VERIFIED' || !proof || proof.verdict !== 'VERIFIED' || !afterFiles || !proof.afterIrId) {
    throw new UnverifiedPatchError([...result.harnessRejectionReasons, ...(proof?.rejectionReasons ?? [])]);
  }
  return { proof, afterFiles, afterIrId: proof.afterIrId };
}

function filesChanged(result: RemediationHarnessResult, afterFiles: Readonly<Record<string, string>>): string[] {
  return Object.keys(afterFiles)
    .filter((p) => result.beforeFiles[p] !== afterFiles[p])
    .sort();
}

/** Canonical digest of the RemediationProof (what a reviewer re-derives to bind the PR to the proof). */
export function proofDigest(result: RemediationHarnessResult): string {
  const { proof } = verifiedParts(result);
  return sha256Hex(canonicalJson(proof));
}

export function renderProofCarryingPr(result: RemediationHarnessResult): string {
  const { proof, afterFiles, afterIrId } = verifiedParts(result);
  const files = filesChanged(result, afterFiles);
  const g1 = proof.gate1_grounding;
  const g2 = proof.gate2_scopeAndSecurity;
  const g3 = proof.gate3_counterfactualProof;
  const g4 = proof.gate4_attestation;
  const out: string[] = [];

  out.push(`## ARX proof-carrying remediation: ${cell(result.slug)}`, '');
  out.push(
    `**Verdict:** VERIFIED by the LLM-free Verifier Kernel (4/4 gates). **Tier:** ${result.tierUsed} ` +
      `(${result.tierUsed === 0 ? 'deterministic, 0 LLM calls' : `${result.llmCalls} LLM call(s), proposals only`}). ` +
      '**Merge:** requires human approval; auto-merge is disabled.',
    '',
  );

  out.push('### Verified findings', '');
  out.push('| Finding | Rule | Location | SHA-256 (LF-normalized) | Controls (agency · clause) |');
  out.push('| --- | --- | --- | --- | --- |');
  for (const f of result.findings.grounded) {
    const loc = `${f.artifact.path}:${f.artifact.startLine}${f.artifact.endLine !== f.artifact.startLine ? `-${f.artifact.endLine}` : ''}`;
    const controls = f.controlCitations.map((c) => `${cell(c.controlId)} (${cell(c.agency)} · ${cell(c.clauseRef)})`).join('<br>');
    out.push(`| ${cell(f.findingId)} | ${code(f.ruleId)} | ${code(loc)} | ${code(f.artifact.sha256)} | ${controls} |`);
  }
  if (result.findings.dropped.length > 0) out.push('', `Dropped as ungrounded (not remediated): ${result.findings.dropped.length}.`);
  out.push('');

  out.push('### 4-gate verification', '');
  out.push('| Gate | Status | Evidence |', '| --- | --- | --- |');
  out.push(`| 1 grounding (BEFORE = ${g1.beforeVerdict}) | ${mark(g1.passed)} | ${g1.groundedFindings.length} grounded, ${g1.droppedFindings.length} dropped |`);
  out.push(
    `| 2 scope + security | ${mark(g2.passed)} | files ${g2.changedFiles.length}, lines ${g2.linesChanged}, test/policy edits ${g2.modifiedTestPolicyVerifierFiles}, ` +
      `new deps ${g2.addedDependencies.length}, new URLs ${g2.addedUrls.length}, M6 ${g2.postHardenAudit.status}, L1 after ${g2.l1StaticGate.verdict}, ` +
      `cross-family ${g2.crossFamilySeparation.ok ? 'ok' : 'VIOLATED'} |`,
  );
  out.push(`| 3 counterfactual (AFTER = ${g3.afterVerdict}) | ${mark(g3.passed)} | methods ${g3.methods.join(', ') || 'none'}; cleared ${g3.clearedRuleIds.map(code).join(', ') || 'none'} |`);
  out.push(`| 4 attestation | ${mark(g4.passed)} | ${g4.dsse}, ${g4.intoto}, ${g4.cycloneDx}; offline self-verified ${g4.selfVerified} |`);
  out.push('');

  out.push('### Change trail', '');
  out.push(`${code(proof.beforeIrId)} → ${code(proof.patchDigestSha256)} → ${code(afterIrId)}`, '');
  out.push(`- beforeIrId: ${code(proof.beforeIrId)}`);
  out.push(`- patchDigest: ${code(proof.patchDigestSha256)}`);
  out.push(`- afterIrId: ${code(afterIrId)}`);
  out.push(`- DSSE envelope SHA-256: ${code(g4.envelopeSha256 ?? 'n/a')}`);
  out.push(`- RemediationProof SHA-256: ${code(sha256Hex(canonicalJson(proof)))}`);
  out.push(`- Files changed: ${files.map(code).join(', ')}`, '');

  if (result.oscal) {
    const s = result.oscal.validation.stats;
    out.push('### OSCAL 1.1.2 assessment-results', '');
    out.push(`Valid: ${result.oscal.validation.ok}. Results ${s.results}, observations ${s.observations}, findings ${s.findings}, reviewed controls ${s.reviewedControls}.`, '');
  }

  out.push('### Model-family provenance', '');
  out.push('| Role | Model | Vendor |', '| --- | --- | --- |');
  if (result.llmParticipants.length === 0) out.push('| (none) | deterministic Tier 0 (`@arx-sec/hardener`) | n/a |');
  for (const m of result.llmParticipants) out.push(`| ${m.role} | ${cell(m.modelId)} | ${cell(m.vendor)} |`);
  out.push('| verifier | `@arx-sec/verifier-kernel` (LLM-free) | n/a |', '');

  out.push('### Evidence disclaimer', '', `> ${EVIDENCE_DISCLAIMER}`, '');
  return out.join('\n');
}

export function buildPrPayload(result: RemediationHarnessResult): ProofCarryingPrPayload {
  const { proof, afterFiles } = verifiedParts(result);
  const files = filesChanged(result, afterFiles);
  const slug = result.slug.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[^a-z0-9]+/, '') || 'capability';
  const rules = [...new Set(result.findings.grounded.map((f) => f.ruleId))].sort();
  const payload = ProofCarryingPrPayloadSchema.parse({
    branchName: `arx/fix/${slug}-${proof.patchDigestSha256.slice(0, 12)}`,
    title: `arx fix(${slug}): remediate ${result.findings.grounded.length} verified finding(s) [${rules.join(', ')}]`.slice(0, 200),
    bodyMarkdown: renderProofCarryingPr(result),
    requiresHumanApproval: true,
    autoMergeAllowed: false,
    filesChanged: files,
    proofDigestSha256: sha256Hex(canonicalJson(proof)),
  });
  return Object.freeze({ ...payload, filesChanged: Object.freeze([...payload.filesChanged]) as string[] });
}
