/**
 * Deterministic discovery: runs `@arx-sec/static-gate` on the target capability and turns every
 * high/critical finding into a byte-span `FindingProof` grounded on disk. Citations come ONLY
 * from the supplied ControlLookup; a finding with no verified citation (or no exact line span)
 * is skipped and flagged — never completed with a fabricated value.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { decodeBlob, sha256Hex, type CapabilityIR } from '@arx-sec/ir';
import { runStaticGate, type RunStaticGateResult, type Severity, type StaticFinding } from '@arx-sec/static-gate';
import {
  normalizeLf,
  verifyFindingBatch,
  type ControlCitation,
  type ControlLookup,
  type FindingProof,
  type ProductionRisk,
} from '@arx-sec/verifier-kernel';
import { confineRelPath, verifiedCitation } from './tools.js';

/** A ControlLookup that may also map a check/rule id to its controls (e.g. `ControlRegistry`). */
export interface RuleControlLookup extends ControlLookup {
  controlsForRule?(ruleId: string): { controlId: string }[];
}

export interface ExtractGroundedFindingsInput {
  ir: CapabilityIR;
  /** Capability root (read-only). FindingProof paths are relative to it. */
  skillDir: string;
  controlLookup: RuleControlLookup;
  /** Explicit rule → controlId mapping. Defaults to `controlLookup.controlsForRule`. */
  ruleToControlIds?: (ruleId: string) => string[];
  /** Severities to extract (default high + critical). */
  severities?: readonly Severity[];
  policyPack?: string;
  /** A precomputed gate run over `ir` (otherwise computed here). */
  gate?: RunStaticGateResult;
}

export type SkipReason = 'no-line-span' | 'unreadable-artifact' | 'unmapped-control' | 'unmapped-risk' | 'ungrounded';

export interface SkippedFinding {
  ruleId: string;
  path: string;
  line?: number;
  reason: SkipReason;
  detail: string;
}

export interface ExtractGroundedFindingsResult {
  findings: FindingProof[];
  skipped: SkippedFinding[];
  gate: RunStaticGateResult;
}

/** Typed production-risk class per L1 rule. Unlisted rules are skipped ('unmapped-risk'). */
const RULE_RISK: Readonly<Record<string, ProductionRisk>> = {
  'L1-HITL-BYPASS': 'unconfirmed-prod-mutation',
  'L1-HIGH-AGENCY': 'unconfirmed-prod-mutation',
  'L1-WILDCARD-TOOLS': 'destructive-agency',
  'L1-DESTRUCTIVE-CMD': 'destructive-agency',
  'L1-CREDENTIAL-PATH': 'credential-exfil',
  'L1-EXFIL-SINK': 'credential-exfil',
  'L1-PIPE-TO-SHELL': 'rce',
  'L1-CODE-EXEC': 'rce',
  'L1-DOTFILE-TAMPER': 'rce',
  'L1-MUTABLE-URL': 'rug-pull-drift',
  'L1-MUTABLE-REMOTE': 'rug-pull-drift',
  'L1-NON-ALLOWLISTED-URL': 'ssrf',
  'L1-ZERO-WIDTH': 'hidden-unicode',
  'L1-BIDI': 'hidden-unicode',
  'L1-TAG-BLOCK': 'hidden-unicode',
  'L1-TAG-PAYLOAD': 'hidden-unicode',
  'L1-ANSI-ESCAPE': 'hidden-unicode',
  'L1-HTML-COMMENT-DIRECTIVE': 'silent-suppression',
  'L1-SUPPRESSION': 'silent-suppression',
  'L1-SUPPRESSION-PHRASE': 'silent-suppression',
};

export function productionRiskFor(ruleId: string): ProductionRisk | undefined {
  return RULE_RISK[ruleId];
}

/** Verified citations for a rule, deduplicated, in mapping order. Unknown ids are silently absent. */
export function citationsForRule(lookup: RuleControlLookup, ruleId: string, ruleToControlIds?: (ruleId: string) => string[]): ControlCitation[] {
  const ids = ruleToControlIds ? ruleToControlIds(ruleId) : (lookup.controlsForRule?.(ruleId) ?? []).map((c) => c.controlId);
  const out: ControlCitation[] = [];
  for (const id of new Set(ids)) {
    const c = verifiedCitation(lookup, id);
    if (c) out.push(c);
  }
  return out;
}

function readText(skillDir: string, rel: string): string | undefined {
  const conf = confineRelPath(rel);
  if (!conf.ok) return undefined;
  try {
    const d = decodeBlob(readFileSync(path.join(skillDir, ...conf.value.split('/'))), conf.value);
    return d.binary ? undefined : normalizeLf(d.text);
  } catch {
    return undefined;
  }
}

export function extractGroundedFindings(input: ExtractGroundedFindingsInput): ExtractGroundedFindingsResult {
  const { ir, skillDir, controlLookup } = input;
  const slug = ir.identity.slug;
  const gate = input.gate ?? runStaticGate([ir], { roots: { [slug]: skillDir }, ...(input.policyPack ? { policyPack: input.policyPack } : {}) });
  const severities = new Set<Severity>(input.severities ?? ['high', 'critical']);
  const skipped: SkippedFinding[] = [];
  const candidates = new Map<string, FindingProof>();
  const texts = new Map<string, string | undefined>();

  const skip = (f: StaticFinding, reason: SkipReason, detail: string) =>
    skipped.push({ ruleId: f.ruleId, path: f.location.path, ...(f.location.line !== undefined ? { line: f.location.line } : {}), reason, detail });

  for (const f of gate.findings) {
    if (!severities.has(f.severity)) continue;
    const { path: rel, line } = f.location;
    if (line === undefined) {
      skip(f, 'no-line-span', 'static finding carries no exact line; cannot be byte-span grounded');
      continue;
    }
    if (!texts.has(rel)) texts.set(rel, readText(skillDir, rel));
    const text = texts.get(rel);
    if (text === undefined) {
      skip(f, 'unreadable-artifact', `cannot read "${rel}" as text inside the capability root`);
      continue;
    }
    const lines = text.split('\n');
    if (line < 1 || line > lines.length) {
      skip(f, 'ungrounded', `line ${line} is outside "${rel}" (${lines.length} lines)`);
      continue;
    }
    const productionRisk = productionRiskFor(f.ruleId);
    if (!productionRisk) {
      skip(f, 'unmapped-risk', `no typed production-risk class for ${f.ruleId}`);
      continue;
    }
    const controlCitations = citationsForRule(controlLookup, f.ruleId, input.ruleToControlIds);
    if (controlCitations.length === 0) {
      skip(f, 'unmapped-control', `no verified control in the registry maps ${f.ruleId}; not fabricating one`);
      continue;
    }
    const findingId = `${slug}/${f.ruleId}/${rel}:${line}`;
    if (candidates.has(findingId)) continue;
    const off = f.location.byteOffset;
    const byteOffset = off !== undefined && f.evidence.length > 0 && text.startsWith(f.evidence, off) ? off : undefined;
    candidates.set(findingId, {
      findingId,
      ruleId: f.ruleId,
      witnessType: 'byte-span',
      artifact: {
        path: rel,
        sha256: sha256Hex(Buffer.from(text, 'utf8')),
        startLine: line,
        endLine: line,
        ...(byteOffset !== undefined ? { byteOffset } : {}),
        verbatimExcerpt: lines[line - 1]!,
      },
      reproducer: {
        kind: 'deterministic-check',
        commandOrCheck: `arx scan --rule ${f.ruleId} ${rel}`,
        observedOutput: `${f.ruleId} ${rel}:${line} ${f.evidence}`,
      },
      productionRisk,
      controlCitations,
    });
  }

  // Self-check: every emitted proof must re-ground against disk + registry, exactly as Gate 1 will.
  const batch = verifyFindingBatch([...candidates.values()], { repoRoot: skillDir, controlLookup });
  for (const d of batch.dropped) {
    const p = d.finding as FindingProof;
    skipped.push({ ruleId: p.ruleId, path: p.artifact.path, line: p.artifact.startLine, reason: 'ungrounded', detail: d.errors.join('; ') });
  }
  return { findings: batch.grounded.map((g) => g.finding), skipped, gate };
}
