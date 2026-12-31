/**
 * S4-APPLICABILITY — deterministic Kleene strong 3-valued applicability evaluator.
 * Never calls the wall clock: every decision is evaluated at the injected `observedAt`.
 * Zero unsigned exclusions: OUT_OF_SCOPE always requires a verified exclusion signature
 * plus a valid signed waiver or a verified human confirmation (I-4 / ScopeDecisionSchema).
 */
import {
  ScopeDecisionSchema,
  canonicalJson,
  scopeDigest,
  type AssetSnapshot,
  type FactMap,
  type JsonValue,
  type NativeAssetId,
  type ScopeDecision,
  type ScopeOutcome,
  type ScopeReasonCode,
  type SignedWaiver,
} from '@arx-sec/ir';
import {
  RuleTableSchema,
  computeRuleTableDigest,
  type PredicateExpr,
  type RuleTable,
  type SignedRuleTable,
} from './rule-table.js';
import {
  signExclusion,
  verifyExclusionSignature,
  verifyHumanConfirmation,
  verifyRuleTable,
  verifyWaiver,
  type ExclusionSignature,
  type HumanConfirmation,
  type HumanConfirmationRecord,
  type ScopeTrustStore,
  type WaiverStatus,
} from './waiver.js';

export type TriValued = 'TRUE' | 'FALSE' | 'UNKNOWN';

export interface PredicateResult {
  outcome: TriValued;
  missingFacts: string[];
  conflictFacts: string[];
  evaluatedFacts: FactMap;
}

interface EvalAccumulator {
  missing: Set<string>;
  conflicts: Set<string>;
  evaluated: Record<string, JsonValue>;
}

type FactResolution = { kind: 'absent' } | { kind: 'conflict' } | { kind: 'present'; value: JsonValue };

function resolveFact(fact: string, facts: FactMap, conflicting: ReadonlySet<string>, acc: EvalAccumulator): FactResolution {
  if (conflicting.has(fact)) {
    acc.conflicts.add(fact);
    return { kind: 'conflict' };
  }
  if (!Object.prototype.hasOwnProperty.call(facts, fact)) {
    acc.missing.add(fact);
    return { kind: 'absent' };
  }
  return { kind: 'present', value: facts[fact] as JsonValue };
}

function record(acc: EvalAccumulator, fact: string, value: JsonValue): void {
  acc.evaluated[fact] = value;
}

function compareOrder(op: 'lt' | 'lte' | 'gt' | 'gte', factValue: JsonValue, bound: number | string): boolean {
  if (typeof factValue === 'number' && typeof bound === 'number') {
    if (!Number.isFinite(factValue) || !Number.isFinite(bound)) return false;
    return op === 'lt' ? factValue < bound : op === 'lte' ? factValue <= bound : op === 'gt' ? factValue > bound : factValue >= bound;
  }
  if (typeof factValue === 'string' && typeof bound === 'string') {
    return op === 'lt' ? factValue < bound : op === 'lte' ? factValue <= bound : op === 'gt' ? factValue > bound : factValue >= bound;
  }
  return false; // type mismatch → FALSE
}

function evalNode(
  expr: PredicateExpr,
  facts: FactMap,
  conflicting: ReadonlySet<string>,
  acc: EvalAccumulator,
): TriValued {
  switch (expr.op) {
    // Evaluate every child (no short-circuit) so missing/conflict collection stays complete and deterministic.
    case 'and': {
      const outcomes = expr.args.map((a) => evalNode(a, facts, conflicting, acc));
      return outcomes.includes('FALSE') ? 'FALSE' : outcomes.every((o) => o === 'TRUE') ? 'TRUE' : 'UNKNOWN';
    }
    case 'or': {
      const outcomes = expr.args.map((a) => evalNode(a, facts, conflicting, acc));
      return outcomes.includes('TRUE') ? 'TRUE' : outcomes.every((o) => o === 'FALSE') ? 'FALSE' : 'UNKNOWN';
    }
    case 'not': {
      const inner = evalNode(expr.arg, facts, conflicting, acc);
      return inner === 'TRUE' ? 'FALSE' : inner === 'FALSE' ? 'TRUE' : 'UNKNOWN';
    }
    case 'exists': {
      if (conflicting.has(expr.fact)) {
        acc.conflicts.add(expr.fact);
        return 'UNKNOWN';
      }
      const present = Object.prototype.hasOwnProperty.call(facts, expr.fact);
      if (present) record(acc, expr.fact, facts[expr.fact] as JsonValue);
      return present ? 'TRUE' : 'FALSE'; // explicit null is present → TRUE; absent → FALSE
    }
    case 'eq':
    case 'neq': {
      const resolved = resolveFact(expr.fact, facts, conflicting, acc);
      if (resolved.kind !== 'present') return 'UNKNOWN';
      record(acc, expr.fact, resolved.value);
      const equal = canonicalJson(resolved.value) === canonicalJson(expr.value);
      return expr.op === 'eq' ? (equal ? 'TRUE' : 'FALSE') : equal ? 'FALSE' : 'TRUE';
    }
    case 'in':
    case 'notIn': {
      const resolved = resolveFact(expr.fact, facts, conflicting, acc);
      if (resolved.kind !== 'present') return 'UNKNOWN';
      record(acc, expr.fact, resolved.value);
      const encoded = canonicalJson(resolved.value);
      const member = expr.values.some((v) => canonicalJson(v) === encoded);
      return expr.op === 'in' ? (member ? 'TRUE' : 'FALSE') : member ? 'FALSE' : 'TRUE';
    }
    case 'prefix': {
      const resolved = resolveFact(expr.fact, facts, conflicting, acc);
      if (resolved.kind !== 'present') return 'UNKNOWN';
      record(acc, expr.fact, resolved.value);
      return typeof resolved.value === 'string' && resolved.value.startsWith(expr.value) ? 'TRUE' : 'FALSE';
    }
    case 'lt':
    case 'lte':
    case 'gt':
    case 'gte': {
      const resolved = resolveFact(expr.fact, facts, conflicting, acc);
      if (resolved.kind !== 'present') return 'UNKNOWN';
      record(acc, expr.fact, resolved.value);
      return compareOrder(expr.op, resolved.value, expr.value) ? 'TRUE' : 'FALSE';
    }
  }
}

export function evaluatePredicate(
  expr: PredicateExpr,
  facts: FactMap,
  conflictingFacts: ReadonlySet<string> = new Set(),
): PredicateResult {
  const acc: EvalAccumulator = { missing: new Set(), conflicts: new Set(), evaluated: {} };
  const outcome = evalNode(expr, facts, conflictingFacts, acc);
  return {
    outcome,
    missingFacts: [...acc.missing].sort(),
    conflictFacts: [...acc.conflicts].sort(),
    evaluatedFacts: acc.evaluated,
  };
}

export interface EvaluateApplicabilityInput {
  asset: {
    assetId: string;
    nativeKey: NativeAssetId;
    facts: FactMap;
    status?: 'active' | 'missing';
    conflictingFacts?: readonly string[];
  };
  ruleTable: RuleTable;
  signedRuleTable?: SignedRuleTable;
  snapshotDigest: string;
  observedAt: string;
  waivers?: readonly SignedWaiver[];
  trustStore?: ScopeTrustStore;
  exclusionSignature?: ExclusionSignature | null;
  exclusionSignerPrivateKeyPem?: string;
  humanConfirmation?: HumanConfirmation | null;
}

type TraceEntry = { ruleId: string; outcome: TriValued; detail: string | null };

interface DecisionBase {
  contractVersion: '0.1.0';
  assetId: string;
  nativeKey: NativeAssetId;
  framework: string;
  requirementId: string;
  ruleTable: { tableId: string; version: string; digest: string };
  snapshotDigest: string;
  decidedAt: string;
  evaluatedAt: string;
}

export function evaluateApplicability(input: EvaluateApplicabilityInput): ScopeDecision {
  const table = RuleTableSchema.parse(input.ruleTable);
  const digest = computeRuleTableDigest(table);
  const now = input.observedAt;
  const nowMs = Date.parse(now);
  const base: DecisionBase = {
    contractVersion: '0.1.0',
    assetId: input.asset.assetId,
    nativeKey: input.asset.nativeKey,
    framework: table.framework,
    requirementId: table.requirementId,
    ruleTable: { tableId: table.tableId, version: table.version, digest },
    snapshotDigest: input.snapshotDigest,
    decidedAt: now,
    evaluatedAt: now,
  };

  const emit = (
    value: ScopeOutcome,
    reasonCode: ScopeReasonCode,
    trace: TraceEntry[],
    opts: {
      matchedRuleIds?: string[];
      missingFacts?: string[];
      evaluatedFacts?: FactMap;
      waiver?: { waiverId: string; status: WaiverStatus; record?: SignedWaiver };
      exclusionSignature?: ExclusionSignature | null;
      humanConfirmation?: { confirmedBy: string; confirmedAt: string; signature: unknown } | null;
    } = {},
  ): ScopeDecision => {
    const waiver =
      opts.waiver === undefined
        ? null
        : opts.waiver.record !== undefined
          ? { waiverId: opts.waiver.waiverId, status: opts.waiver.status, record: opts.waiver.record }
          : { waiverId: opts.waiver.waiverId, status: opts.waiver.status };
    const withoutId = {
      ...base,
      value,
      reasonCode,
      explanation: {
        matchedRuleIds: opts.matchedRuleIds ?? [],
        missingFacts: opts.missingFacts ?? [],
        evaluatedFacts: opts.evaluatedFacts ?? {},
        trace,
      },
      waiver,
      exclusionSignature: opts.exclusionSignature ?? null,
      humanConfirmation: opts.humanConfirmation ?? null,
    };
    const decisionId = scopeDigest('decision', withoutId);
    return ScopeDecisionSchema.parse({ ...withoutId, decisionId });
  };

  const resolveExclusion = (waiverId: string | null): ExclusionSignature | null => {
    const payload = {
      assetId: base.assetId,
      requirementId: base.requirementId,
      ruleTableDigest: digest,
      snapshotDigest: input.snapshotDigest,
      decidedAt: now,
      waiverId,
    };
    const store = input.trustStore;
    if (!store) return null;
    if (input.exclusionSignature != null) {
      return verifyExclusionSignature(payload, input.exclusionSignature, store, { now }) ? input.exclusionSignature : null;
    }
    if (input.exclusionSignerPrivateKeyPem !== undefined) {
      const sig = signExclusion(payload, input.exclusionSignerPrivateKeyPem, { signedAt: now });
      return verifyExclusionSignature(payload, sig, store, { now }) ? sig : null;
    }
    return null;
  };

  // 1. Signed rule table integrity (digest + signature vs trust store at observedAt).
  if (input.signedRuleTable !== undefined) {
    const store = input.trustStore;
    const ok =
      store !== undefined &&
      canonicalJson(input.signedRuleTable.table) === canonicalJson(table) &&
      verifyRuleTable(input.signedRuleTable, store, { now });
    if (!ok) {
      return emit('UNKNOWN', 'TABLE_INVALID', [
        { ruleId: 'rule-table-signature', outcome: 'UNKNOWN', detail: 'signed rule table failed verification at observedAt' },
      ]);
    }
  }

  // 2. Table effective window.
  if (
    (table.effectiveFrom !== undefined && nowMs < Date.parse(table.effectiveFrom)) ||
    (table.effectiveUntil !== undefined && nowMs >= Date.parse(table.effectiveUntil))
  ) {
    return emit('UNKNOWN', 'TABLE_EXPIRED', [
      {
        ruleId: 'rule-table-window',
        outcome: 'UNKNOWN',
        detail: `observedAt ${now} outside table window ${table.effectiveFrom ?? '-inf'} .. ${table.effectiveUntil ?? '+inf'}`,
      },
    ]);
  }

  // 3. Matching waiver for (assetId, requirementId), verified at observedAt.
  const candidates = (input.waivers ?? [])
    .filter((w) => w.assetIds.includes(base.assetId) && w.requirementIds.includes(base.requirementId))
    .sort((a, b) => (a.waiverId < b.waiverId ? -1 : a.waiverId > b.waiverId ? 1 : 0));
  const store = input.trustStore ?? { keys: [] };
  const evaluations = candidates.map((w) => ({
    waiver: w,
    result: verifyWaiver(w, store, {
      now,
      expectedRuleTableDigest: digest,
      expectedAssetId: base.assetId,
      expectedRequirementId: base.requirementId,
    }),
  }));
  // shortcut: multiple matching waivers are a profile authoring error; prefer a valid one, else lowest waiverId.
  const match = evaluations.find((e) => e.result.status === 'valid') ?? evaluations[0] ?? null;
  const waiverField = match
    ? match.result.status === 'valid'
      ? { waiverId: match.waiver.waiverId, status: match.result.status, record: match.waiver }
      : { waiverId: match.waiver.waiverId, status: match.result.status }
    : undefined;

  // 4. Missing asset (tombstone) — never evaluated against rules.
  if (input.asset.status === 'missing') {
    const presenceTrace: TraceEntry[] = [{ ruleId: 'asset-presence', outcome: 'UNKNOWN', detail: 'asset missing in snapshot' }];
    if (match && match.result.status === 'valid') {
      const sig = resolveExclusion(match.waiver.waiverId);
      if (sig) {
        return emit('OUT_OF_SCOPE', 'APPROVED_EXCLUSION_WAIVER', [
          { ruleId: 'asset-presence', outcome: 'UNKNOWN', detail: 'asset missing in snapshot; covered by valid signed waiver' },
        ], { waiver: { waiverId: match.waiver.waiverId, status: 'valid', record: match.waiver }, exclusionSignature: sig });
      }
      return emit('UNKNOWN', 'ASSET_MISSING', presenceTrace, { waiver: waiverField });
    }
    return emit('UNKNOWN', 'ASSET_MISSING', presenceTrace, { waiver: waiverField });
  }

  // 5. Evaluate all rules active at observedAt.
  const conflicting = new Set(input.asset.conflictingFacts ?? []);
  const active = table.rules.filter(
    (r) => (r.effectiveFrom === undefined || nowMs >= Date.parse(r.effectiveFrom)) && (r.effectiveUntil === undefined || nowMs < Date.parse(r.effectiveUntil)),
  );
  const trace: TraceEntry[] = [];
  const matchedRuleIds: string[] = [];
  const missingFacts = new Set<string>();
  const evaluatedFacts: Record<string, JsonValue> = {};
  let hasApplicable = false;
  let hasNotApplicable = false;
  let hasUnknown = false;
  let hasConflictFact = false;
  for (const rule of active) {
    const res = evaluatePredicate(rule.when, input.asset.facts, conflicting);
    trace.push({
      ruleId: rule.ruleId,
      outcome: res.outcome,
      detail: `${rule.effect}${rule.requiresHumanConfirmation === true ? '; requires human confirmation' : ''}`,
    });
    for (const f of res.missingFacts) missingFacts.add(f);
    for (const f of res.conflictFacts) hasConflictFact = hasConflictFact || conflicting.has(f);
    for (const [k, v] of Object.entries(res.evaluatedFacts)) evaluatedFacts[k] = v;
    if (res.outcome === 'TRUE') {
      matchedRuleIds.push(rule.ruleId);
      if (rule.effect === 'APPLICABLE') hasApplicable = true;
      else hasNotApplicable = true;
    } else if (res.outcome === 'UNKNOWN') {
      hasUnknown = true;
    }
  }
  if (active.length === 0) {
    trace.push({ ruleId: 'rule-window', outcome: 'FALSE', detail: 'no active rules at observedAt' });
  }
  const ruleOpts = {
    matchedRuleIds,
    missingFacts: [...missingFacts].sort(),
    evaluatedFacts,
  };

  // 6. Valid signed waiver override — only with a verified exclusion signature.
  if (match && match.result.status === 'valid') {
    const sig = resolveExclusion(match.waiver.waiverId);
    if (sig) {
      return emit('OUT_OF_SCOPE', 'APPROVED_EXCLUSION_WAIVER', trace, {
        ...ruleOpts,
        waiver: { waiverId: match.waiver.waiverId, status: 'valid', record: match.waiver },
        exclusionSignature: sig,
      });
    }
    return emit('UNKNOWN', 'INVALID_EXCLUSION_SIGNATURE', trace, {
      ...ruleOpts,
      waiver: { waiverId: match.waiver.waiverId, status: 'valid', record: match.waiver },
      exclusionSignature: null,
    });
  }

  // 7. Non-valid waiver — fail closed into scope, never OUT_OF_SCOPE.
  if (match) {
    const reasonCode: ScopeReasonCode =
      match.result.status === 'expired'
        ? 'WAIVER_EXPIRED'
        : match.result.status === 'revoked'
          ? 'WAIVER_REVOKED'
          : 'WAIVER_INVALID';
    return emit('IN_SCOPE', reasonCode, trace, { ...ruleOpts, waiver: waiverField, exclusionSignature: null });
  }

  // 8. Pure rule evaluation outcomes.
  if (hasApplicable && hasNotApplicable) return emit('UNKNOWN', 'CONFLICTING_RULES', trace, ruleOpts);
  if (hasApplicable) return emit('IN_SCOPE', 'MATCHED_APPLICABLE', trace, ruleOpts);
  // Strong Kleene: an UNKNOWN sibling rule could resolve to a TRUE conflict, so excluding here would fail open (L-021).
  if (hasNotApplicable && hasUnknown) {
    return emit('UNKNOWN', hasConflictFact ? 'FACT_CONFLICT' : 'MISSING_FACTS', trace, ruleOpts);
  }
  if (hasNotApplicable) {
    const confirmation = input.humanConfirmation ?? null;
    const confirmationPayload = {
      assetId: base.assetId,
      requirementId: base.requirementId,
      ruleTableDigest: digest,
      snapshotDigest: input.snapshotDigest,
      confirmedBy: confirmation?.payload.confirmedBy ?? '',
      confirmedAt: confirmation?.payload.confirmedAt ?? now,
    };
    const confirmed =
      confirmation !== null &&
      input.trustStore !== undefined &&
      verifyHumanConfirmation(confirmationPayload, confirmation, input.trustStore, { now });
    if (!confirmed || confirmation === null) {
      return emit('UNKNOWN', 'UNCONFIRMED_EXCLUSION', trace, { ...ruleOpts, exclusionSignature: null });
    }
    const decisionConfirmation = {
      confirmedBy: confirmation.payload.confirmedBy,
      confirmedAt: confirmation.payload.confirmedAt,
      signature: confirmation.signature,
    };
    const sig = resolveExclusion(null);
    if (!sig) {
      return emit('UNKNOWN', 'INVALID_EXCLUSION_SIGNATURE', trace, { ...ruleOpts, exclusionSignature: null, humanConfirmation: decisionConfirmation });
    }
    return emit('OUT_OF_SCOPE', 'MATCHED_NOT_APPLICABLE', trace, {
      ...ruleOpts,
      exclusionSignature: sig,
      humanConfirmation: decisionConfirmation,
    });
  }
  if (hasUnknown) return emit('UNKNOWN', hasConflictFact ? 'FACT_CONFLICT' : 'MISSING_FACTS', trace, ruleOpts);

  // All active rules FALSE → defaultOutcome (IN_SCOPE or UNKNOWN only; OUT_OF_SCOPE rejected at parse).
  return emit(table.defaultOutcome, 'NO_MATCHING_RULE', trace, ruleOpts);
}

export interface EvaluateSnapshotApplicabilityInput {
  snapshot: AssetSnapshot;
  ruleTables: readonly RuleTable[];
  waivers?: readonly SignedWaiver[];
  trustStore?: ScopeTrustStore;
  exclusionSignerPrivateKeyPem?: string;
  humanConfirmations?: readonly HumanConfirmationRecord[];
  assetConflictingFacts?: ReadonlyMap<string, readonly string[]>;
}

export function evaluateSnapshotApplicability(input: EvaluateSnapshotApplicabilityInput): ScopeDecision[] {
  const subjects = [
    ...input.snapshot.assets.map((a) => ({ assetId: a.assetId, nativeKey: a.nativeKey, facts: a.facts, status: 'active' as const })),
    ...input.snapshot.tombstones
      .filter((t) => t.status === 'missing')
      .map((t) => ({ assetId: t.assetId, nativeKey: t.nativeKey, facts: {} as FactMap, status: 'missing' as const })),
  ];
  const decisions: ScopeDecision[] = [];
  for (const table of input.ruleTables) {
    for (const subject of subjects) {
      const confirmation =
        (input.humanConfirmations ?? []).find(
          (c) => c.payload.assetId === subject.assetId && c.payload.requirementId === table.requirementId,
        ) ?? null;
      decisions.push(
        evaluateApplicability({
          asset: {
            ...subject,
            conflictingFacts: input.assetConflictingFacts?.get(subject.assetId),
          },
          ruleTable: table,
          snapshotDigest: input.snapshot.snapshotDigest,
          observedAt: input.snapshot.observedAt,
          waivers: input.waivers,
          trustStore: input.trustStore,
          exclusionSignerPrivateKeyPem: input.exclusionSignerPrivateKeyPem,
          humanConfirmation: confirmation,
        }),
      );
    }
  }
  return decisions.sort((a, b) => {
    const ka = `${a.assetId}\u0000${a.requirementId}`;
    const kb = `${b.assetId}\u0000${b.requirementId}`;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
}
