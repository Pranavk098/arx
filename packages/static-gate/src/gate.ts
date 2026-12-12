import { readFileSync } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { decodeBlob, type CapabilityIR, type PolicyPack } from '@arx-sec/ir';
import { scanImperativeProseInstructions } from './markdown-ast.js';
import { DeclarativePolicyEvaluator, loadPolicyPack } from './policy-engine.js';
import { scanStatic } from './scanners/index.js';
import { scanSkillclash } from './scanners/skillclash-graph.js';
import type { RunStaticGateResult, StaticFinding, StaticGateOptions } from './types.js';

const DEFAULT_PACK = 'owasp-agentic-soc2';

export function runStaticGate(irs: CapabilityIR[], opts: StaticGateOptions = {}): RunStaticGateResult {
  const start = performance.now();
  const pack = resolvePack(opts.policyPack);
  const allowHosts = opts.allowHosts ?? [];
  const roots = opts.roots ?? {};

  const findings: StaticFinding[] = [];
  for (const ir of irs) {
    const texts = readTexts(ir, roots[ir.identity.slug]);
    const own = scanStatic({ ir, texts, allowHosts });
    findings.push(...own, ...scanMarkdownProse(texts, own));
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
    ring2EscalationRequired: findings.some((f) => f.escalateToRing2 === true),
    escalatedFindings: findings.filter((f) => f.escalateToRing2 === true),
  };
}

const MARKDOWN = /\.(?:md|markdown|mdx)$/i;

/**
 * Ring-1 imperative-prose pass over SKILL.md and auxiliary Markdown (#14 / B7). Warn-only: each
 * finding carries `escalateToRing2` and never changes the exit code. A prose finding is dropped when
 * the same path/line/rule is already reported, or when that line already carries a critical finding
 * (it hard-fails Ring 1 on its own).
 */
function scanMarkdownProse(texts: ReadonlyMap<string, string>, existing: readonly StaticFinding[]): StaticFinding[] {
  const taken = new Set<string>();
  const hard = new Set<string>();
  for (const f of existing) {
    taken.add(`${f.location.path}:${f.location.line ?? 0}:${f.ruleId}`);
    if (f.severity === 'critical') hard.add(`${f.location.path}:${f.location.line ?? 0}`);
  }
  const out: StaticFinding[] = [];
  for (const [rel, text] of texts) {
    if (!MARKDOWN.test(rel)) continue;
    for (const f of scanImperativeProseInstructions(rel, text)) {
      const at = `${rel}:${f.location.line ?? 0}`;
      const key = `${at}:${f.ruleId}`;
      if (taken.has(key) || hard.has(at)) continue;
      taken.add(key);
      out.push({ ...f, escalateToRing2: true });
    }
  }
  return out;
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
