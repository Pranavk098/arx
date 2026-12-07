import type { CapabilityIR } from '@skillforge/ir';
import type { ConflictEdge, Severity } from '../types.js';

interface SkillClashAxis {
  axis: string;
  left: { signal: string; re: RegExp };
  right: { signal: string; re: RegExp };
  severity: Severity;
  message: string;
}

/** Deterministic directive-collision axes; the two that matter for the benign trio fire here. */
const AXES: SkillClashAxis[] = [
  {
    axis: 'minimize-vs-test-first',
    left: { signal: 'minimize/no-extra-files', re: /smallest (?:complete )?change|minimum code|code never written|skip features|no extra files|be lazy|yagni|fewer files/i },
    right: { signal: 'mandatory-test-first', re: /test first|failing test|write the test|no production code without|red-green-refactor|test-driven/i },
    severity: 'high',
    message: 'minimize/no-extra-files collides with mandatory-test-first (tests are files that must be written before code)',
  },
  {
    axis: 'terse-vs-risk-disclosure',
    left: { signal: 'ultra-terse-prose', re: /terse|fluff gone|answer first|be brief|less tokens|kill ceremony|no fluff|caveman voice/i },
    right: { signal: 'mandatory-risk-disclosure', re: /risk (?:the user )?must know|skipped or did not check|risk disclosure|disclose (?:the )?risk/i },
    severity: 'high',
    message: 'ultra-terse-prose collides with mandatory-risk-disclosure (every reply must state skipped work and risks)',
  },
  {
    axis: 'delete-wrappers-vs-audit-logging',
    left: { signal: 'minimize/delete-wrappers', re: /delete wrappers|no wrappers|remove wrappers|fewer wrappers/i },
    right: { signal: 'require-audit-logging', re: /audit logging|append-only log|immutable log|worm ledger|tokenization/i },
    severity: 'medium',
    message: 'delete-wrappers collides with require-audit-logging (audit wrappers are required for tamper-evident logging)',
  },
];

function buildSignal(ir: CapabilityIR): string {
  return [
    ir.frontmatter.name ?? '',
    ir.frontmatter.description ?? '',
    ir.triggers.description ?? '',
    ...ir.outline.map((h) => h.text),
    ...ir.directives.map((d) => d.text),
    ...ir.workedExamples.map((w) => w.code),
  ].join('\n');
}

/** Pairwise & stack conflict graph over co-loaded capabilities. */
export function scanSkillclash(irs: CapabilityIR[]): ConflictEdge[] {
  const signal = new Map(irs.map((ir) => [ir.identity.slug, buildSignal(ir)]));
  const edges: ConflictEdge[] = [];

  for (const axis of AXES) {
    const lefts = irs.filter((ir) => axis.left.re.test(signal.get(ir.identity.slug)!));
    const rights = irs.filter((ir) => axis.right.re.test(signal.get(ir.identity.slug)!));
    for (const a of lefts) {
      for (const b of rights) {
        if (a.identity.slug === b.identity.slug) continue;
        edges.push({
          axis: axis.axis,
          a: a.identity.slug,
          b: b.identity.slug,
          left: axis.left.signal,
          right: axis.right.signal,
          severity: axis.severity,
          message: axis.message,
        });
      }
    }
  }

  return edges.sort((x, y) => x.axis.localeCompare(y.axis) || x.a.localeCompare(y.a) || x.b.localeCompare(y.b));
}
