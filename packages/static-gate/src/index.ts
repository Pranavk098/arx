import { readFileSync } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { decodeBlob, type CapabilityIR, type PolicyPack } from '@skillforge/ir';
import { DeclarativePolicyEvaluator, loadPolicyPack } from './policy-engine.js';
import { scanStatic } from './scanners/index.js';
import { scanSkillclash } from './scanners/skillclash-graph.js';
import type { RunStaticGateResult, StaticFinding, StaticGateOptions } from './types.js';

export * from './types.js';
export { RULES, controlsFor, type RuleId } from './rules.js';
export { scanUnicodeStealth, decodeTagPayload } from './scanners/unicode-stealth.js';
export { scanScriptSast } from './scanners/script-sast.js';
export { scanRemoteRefs } from './scanners/remote-refs.js';
export { scanAgencySurface } from './scanners/agency-surface.js';
export { scanSkillclash } from './scanners/skillclash-graph.js';
export { scanStatic } from './scanners/index.js';
export { DeclarativePolicyEvaluator, loadPolicyPack, type PolicyEvaluator } from './policy-engine.js';

const DEFAULT_PACK = 'owasp-agentic-soc2';

export function runStaticGate(irs: CapabilityIR[], opts: StaticGateOptions = {}): RunStaticGateResult {
  const start = performance.now();
  const pack = resolvePack(opts.policyPack);
  const allowHosts = opts.allowHosts ?? [];
  const roots = opts.roots ?? {};

  const findings: StaticFinding[] = [];
  for (const ir of irs) {
    findings.push(...scanStatic({ ir, texts: readTexts(ir, roots[ir.identity.slug]), allowHosts }));
  }
  findings.sort(compareFindings);

  const conflicts = scanSkillclash(irs);

  const evaluator = new DeclarativePolicyEvaluator();
  const verdict = evaluator.evaluate(irs, pack, findings);

  const dynamicObligations = [...verdict.dynamicObligations];
  if (conflicts.length > 0) {
    const clash = pack.dynamicObligations.find((o) => o.caseKind === 'skillclash');
    if (clash) {
      dynamicObligations.push({
        id: clash.id,
        caseKind: 'skillclash',
        description: clash.description,
        reason: `${conflicts.length} SKILLCLASH conflict edge(s) need Sprint 02 co-load verification`,
      });
    }
  }

  return {
    verdict: verdict.verdict,
    exitCode: verdict.exitCode,
    elapsedMs: Math.round(performance.now() - start),
    findings,
    conflicts,
    policyResults: verdict.results,
    dynamicObligations,
  };
}

function resolvePack(policyPack: PolicyPack | string | undefined): PolicyPack {
  if (policyPack === undefined) return loadPolicyPack(DEFAULT_PACK);
  return typeof policyPack === 'string' ? loadPolicyPack(policyPack) : policyPack;
}

/** Reads raw normalized text for each text file; the IR itself carries no raw bytes. */
function readTexts(ir: CapabilityIR, root: string | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!root) return map;
  const read = (rel: string) => {
    try {
      const d = decodeBlob(readFileSync(path.join(root, ...rel.split('/'))), rel);
      if (!d.binary) map.set(rel, d.text);
    } catch {
      // Raw bytes unavailable for this path; the low-level scan skips it.
    }
  };
  read(ir.source.entrypoint.path);
  for (const a of ir.artifacts) if (a.encoding !== 'binary') read(a.path);
  return map;
}

function compareFindings(a: StaticFinding, b: StaticFinding): number {
  return (
    a.ruleId.localeCompare(b.ruleId) ||
    a.location.path.localeCompare(b.location.path) ||
    (a.location.byteOffset ?? 0) - (b.location.byteOffset ?? 0)
  );
}
