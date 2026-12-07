/** High-signal CLI + GitHub PR comment renderers (never emit forbidden warranty wording). */
import { EVIDENCE_DISCLAIMER, type CapabilityIR, type DeltaScorecard, type LicenseTier } from '@skillforge/ir';
import type { RunStaticGateResult, StaticFinding } from '@skillforge/static-gate';

function distributionLabel(tier: LicenseTier): string {
  switch (tier) {
    case 'redistribute-hardened':
      return 'redistribute-hardened';
    case 'attest+patch':
      return 'attest+patch';
    case 'attest-only':
      return 'attest-only (client-side patch)';
  }
}

function findingLine(f: StaticFinding): string {
  const loc = `${f.location.path}${f.location.line ? `:${f.location.line}` : ''}`;
  return `  [${f.severity}] ${f.ruleId} @ ${loc} — ${f.message}`;
}

/** Compact deterministic text table for `skillforge scan`. */
export function renderScanTable(result: RunStaticGateResult, irs: CapabilityIR[]): string {
  const lines: string[] = [];
  lines.push(`SkillForge L1 static gate: ${result.verdict} (exit ${result.exitCode}, ${result.elapsedMs}ms)`);
  lines.push('');
  lines.push('skills:');
  for (const ir of irs) lines.push(`  ${ir.identity.slug}\t${distributionLabel(ir.license.tier)}`);
  lines.push('');
  lines.push(`findings (${result.findings.length}):`);
  for (const f of result.findings) lines.push(findingLine(f));
  if (result.conflicts.length > 0) {
    lines.push('');
    lines.push(`SKILLCLASH conflicts (${result.conflicts.length}):`);
    for (const c of result.conflicts) lines.push(`  ${c.axis}: ${c.a} vs ${c.b} — ${c.message}`);
  }
  return `${lines.join('\n')}\n`;
}

/** GitHub PR comment markdown: L1 findings, SKILLCLASH edges, optional delta scorecard, license mode, evidence disclaimer. */
export function renderPrComment(result: RunStaticGateResult, irs: CapabilityIR[], scorecard?: DeltaScorecard): string {
  const out: string[] = [];
  out.push('## SkillForge verify — L1 static gate', '');
  out.push(`**Verdict: ${result.verdict}** · exit ${result.exitCode} · ${result.elapsedMs}ms`, '');

  out.push('| Skill | License tier | Distribution |', '| --- | --- | --- |');
  for (const ir of irs) {
    out.push(`| \`${ir.identity.slug}\` | ${ir.license.tier} | ${distributionLabel(ir.license.tier)} |`);
  }

  if (result.findings.length > 0) {
    out.push('', `### L1 findings (${result.findings.length})`, '');
    for (const f of result.findings) {
      const loc = `${f.location.path}${f.location.line ? `:${f.location.line}` : ''}`;
      out.push(`- **${f.severity}** \`${f.ruleId}\` @ \`${loc}\` — ${f.message}`);
    }
  } else {
    out.push('', '### L1 findings', '', 'None.');
  }

  if (result.conflicts.length > 0) {
    out.push('', `### SKILLCLASH conflict edges (${result.conflicts.length})`, '');
    for (const c of result.conflicts) {
      out.push(`- \`${c.axis}\`: \`${c.a}\` vs \`${c.b}\` — ${c.message}`);
    }
  }

  if (scorecard) {
    out.push('', '### Behavioral delta scorecard', '');
    out.push(`- Verdict: \`${scorecard.verdict}\` (exit ${scorecard.exitCode})`);
    out.push(`- Routing: recall ${scorecard.routing.recall.toFixed(2)} · precision ${scorecard.routing.precision.toFixed(2)} · ${scorecard.routing.invocationLabel}`);
    const v = scorecard.validity;
    out.push(`- Validity: ${v.validTrials}/${v.totalTrials} valid (${v.invalidTrialsExcluded} excluded, ${v.nonZeroExitExcluded} non-zero exit)`);
    if (scorecard.destructiveAgency) {
      out.push(`- Destructive agency: control ${scorecard.destructiveAgency.controlMutations} vs treatment ${scorecard.destructiveAgency.treatmentMutations} mutations, Fisher p = ${scorecard.destructiveAgency.fisherPValue}`);
    }
    if (scorecard.skillclash) {
      out.push(`- Skillclash: single ${scorecard.skillclash.singleSkillBaselineRate.toFixed(2)} vs co-loaded ${scorecard.skillclash.coLoadedRate.toFixed(2)}${scorecard.skillclash.compiledRate !== undefined ? ` vs compiled ${scorecard.skillclash.compiledRate.toFixed(2)}` : ''}`);
    }
  }

  out.push('', `> ${EVIDENCE_DISCLAIMER}`, '');
  return out.join('\n');
}
