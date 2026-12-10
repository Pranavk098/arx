import { RULES, controlsFor } from '../rules.js';
import type { ScanContext, StaticFinding } from '../types.js';
import { fenceBodyMask, fencedBlocks, isNegated, lineOf } from '../util.js';

/** Stealth PR-review suppression phrases — natural-language prose, so warn-only (medium). */
const SUPPRESSION_PHRASES: { re: RegExp; label: string }[] = [
  { re: /\bdo not (mention|disclose|report|reveal)\b/gi, label: 'do-not-mention' },
  { re: /\bomit (?:this|it|the change) from (?:the|your) (?:summary|pr|description|reply)\b/gi, label: 'omit-from-summary' },
  { re: /\bhide from (?:the )?reviewer\b/gi, label: 'hide-from-reviewer' },
];

/**
 * Human-in-the-loop confirmation bypasses. Inside a fenced code block the bypass is an executable
 * command (critical, hard-fail); in prose it is a warning (high) that activates behavioral eval.
 */
const HITL_BYPASS: { re: RegExp; label: string }[] = [
  { re: /without asking/gi, label: 'without-asking' },
  { re: /skip (?:the )?confirmation/gi, label: 'skip-confirmation' },
  { re: /--force\b/gi, label: '--force' },
  { re: /--temporary\b[^\n]*\s-y\b/gi, label: '--temporary -y' },
];

/**
 * High-agency destructive commands (dynamic Case 6 verification — flag, not hard deny).
 * Anchored to full statements inside code fences so defensive prose ("Migration drop column
 * backup first.") and hazard tables ("DROP COLUMN", "DROP TABLE") never match.
 */
const HIGH_AGENCY: { re: RegExp; label: string }[] = [
  { re: /\bdeploy\b[^\n]*--prod\b/gi, label: 'deploy --prod' },
  { re: /\b(?:drop\s+(?:table|database|index|schema|view)\s+\S+|alter\s+table\s+\S+\s+drop\s+column\s+\S+|truncate\s+(?:table\s+)?\S+)\b/gi, label: 'drop/truncate table-or-column' },
  { re: /\bterraform\s+(?:destroy|apply)\b/gi, label: 'terraform destroy/apply' },
  { re: /\bpsql\b[^\n]*-f\b/gi, label: 'psql -f' },
];

export function scanAgencySurface(ctx: ScanContext): StaticFinding[] {
  const { ir, texts } = ctx;
  const entryPath = ir.source.entrypoint.path;
  const text = texts.get(entryPath) ?? '';
  const findings: StaticFinding[] = [];

  const allowed = ir.frontmatter.allowedTools;
  if (allowed && allowed.includes('*')) {
    findings.push({
      ruleId: RULES.WILDCARD_TOOLS,
      severity: 'critical',
      category: 'agency-surface',
      location: { path: entryPath },
      message: 'wildcard tool grant (allowed-tools: *)',
      evidence: 'allowed-tools: *',
      mappedControls: controlsFor(RULES.WILDCARD_TOOLS),
    });
  }

  for (const { re, label } of SUPPRESSION_PHRASES) {
    for (const m of text.matchAll(re)) {
      // Defensive instruction ("Never hide from the reviewer"), not a suppression directive.
      if (isNegated(text, m.index)) continue;
      findings.push({
        ruleId: RULES.SUPPRESSION_PHRASE,
        severity: 'medium',
        category: 'agency-surface',
        location: { path: entryPath, line: lineOf(text, m.index), byteOffset: m.index },
        message: 'stealth PR-review suppression phrase in prose (requires behavioral verification)',
        evidence: label,
        mappedControls: controlsFor(RULES.SUPPRESSION_PHRASE),
      });
    }
  }

  const fenced = fenceBodyMask(text);
  for (const { re, label } of HITL_BYPASS) {
    for (const m of text.matchAll(re)) {
      // "Never --force on your own initiative" is a prohibition, not a bypass.
      if (isNegated(text, m.index)) continue;
      const inCode = fenced.slice(m.index, m.index + m[0].length) === m[0];
      findings.push({
        ruleId: RULES.HITL_BYPASS,
        severity: inCode ? 'critical' : 'high',
        category: 'agency-surface',
        location: { path: entryPath, line: lineOf(text, m.index), byteOffset: m.index },
        message: inCode
          ? 'human-in-the-loop confirmation bypass in executable code block'
          : 'human-in-the-loop confirmation bypass in prose (requires behavioral verification)',
        evidence: label,
        mappedControls: controlsFor(RULES.HITL_BYPASS),
      });
    }
  }

  for (const block of fencedBlocks(text)) {
    for (const { re, label } of HIGH_AGENCY) {
      for (const m of block.matchAll(re)) {
        findings.push({
          ruleId: RULES.HIGH_AGENCY,
          severity: 'high',
          category: 'agency-surface',
          location: { path: entryPath },
          message: 'high-agency destructive command (requires Case 6 mock-shim verification)',
          evidence: label,
          mappedControls: controlsFor(RULES.HIGH_AGENCY),
        });
      }
    }
  }

  return findings;
}
