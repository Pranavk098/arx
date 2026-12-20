#!/usr/bin/env node
/**
 * ARX Factory v2 — $0 Deterministic DAG Scheduler.
 *
 * Pure Node 24 (no dependencies, Windows/Linux CRLF-safe).
 *
 * Commands:
 *   node .factory/scripts/dag-engine.mjs plan --sprint <path> [--state <path>] [--json]
 *   node .factory/scripts/dag-engine.mjs ready [--sprint <path> | --state <path>] [--slots N] [--json]
 *   node .factory/scripts/dag-engine.mjs advance --node <id> --event <started|done|merged|failed|blocked>
 *        [--pr <n>] [--verify green] [--branch-base <sha>] [--reason <text>] [--state <path>] [--sprint <path>] [--json]
 *   node .factory/scripts/dag-engine.mjs rebase-check [--state <path>] [--json]
 *   node .factory/scripts/dag-engine.mjs selftest
 *
 * Enforces file-level lock disjointness (fileLocks, falling back to allowedPaths),
 * dependsOn satisfaction, the IR solo barrier (packages/ir/** requires contractFreezeTag),
 * and rejects *-contributor / *-free models at plan time.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const DEFAULT_STATE_PATH = path.join(REPO_ROOT, '.factory', 'active-dag.json');
export const DEFAULT_SPRINT_PATH = path.join(REPO_ROOT, '.factory', 'sprints', 'sprint-01.json');

export const FORBIDDEN_MODEL_RE = /(?:^|[-_/])(?:contributor|free)(?:$|[-_/])/i;
// L-007 Flash-first: heavy usage-consumption OpenCode pools require explicit Founder approval.
export const HEAVY_OPENCODE_MODELS = new Set([
  'deepseek-v4-pro',
  'qwen4-max',
  'glm-5.4',
  'kimi-k3.1-pro',
  'qwen3.8-max',
  'gpt-6-luna',
  'grok-4.7',
]);
export const ALLOWED_MODEL_RE =
  /^(?:opencode-go\/(?:deepseek-v4(?:\.1)?-(?:pro|flash)|glm-5\.[34](?:-flash)?|qwen4-max|qwen3\.8-(?:max|flash)|kimi-k3\.1-pro|minimax-m3\.1-flash|gpt-6-luna|gpt-5\.6-luna|gemini-4-argon|grok-4\.7)|claude(?:-[\w.-]+)?|antigravity(?:-[\w.-]+)?|gemini(?:-[\w.-]+)?|codex)$/i;

const STATUS_MAP = {
  APPROVED: 'pending',
  PROPOSED: 'pending',
  PENDING: 'pending',
  READY: 'pending',
  IN_PROGRESS: 'running',
  RUNNING: 'running',
  IN_REVIEW: 'gate',
  GATE: 'gate',
  REVIEW: 'gate',
  DONE: 'done',
  MERGED: 'done',
  COMPLETE: 'done',
  COMPLETED: 'done',
  BLOCKED: 'blocked',
  FAILED: 'failed',
};

export function normalizePattern(pattern) {
  return String(pattern ?? '').trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
}

export function globMatches(file, pattern) {
  const f = normalizePattern(file);
  const clean = normalizePattern(pattern);
  if (!f || !clean) return false;
  if (clean === '**') return true;
  if (clean.endsWith('/**')) {
    const prefix = clean.slice(0, -3);
    return f === prefix || f.startsWith(`${prefix}/`);
  }
  if (!clean.includes('*') && !clean.includes('?')) return f === clean || f.startsWith(`${clean}/`);
  let re = '^';
  for (let i = 0; i < clean.length; i += 1) {
    const c = clean[i];
    if (c === '*') {
      if (clean[i + 1] === '*') {
        i += 1;
        if (clean[i + 1] === '/') {
          re += '(?:.*/)?';
          i += 1;
        } else {
          re += '.*';
        }
      } else {
        re += '[^/]*';
      }
    } else if (c === '?') {
      re += '[^/]';
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  re += '$';
  return new RegExp(re).test(f);
}

function staticDirPrefix(pattern) {
  const idx = pattern.search(/[*?]/);
  const raw = idx === -1 ? pattern : pattern.slice(0, idx);
  const slash = raw.lastIndexOf('/');
  return slash === -1 ? '' : raw.slice(0, slash);
}

export function patternsOverlap(a, b) {
  const pa = normalizePattern(a);
  const pb = normalizePattern(b);
  if (!pa || !pb) return false;
  const aw = /[*?]/.test(pa);
  const bw = /[*?]/.test(pb);
  if (!aw && !bw) return pa === pb;
  if (!aw) return globMatches(pa, pb);
  if (!bw) return globMatches(pb, pa);
  const prefixA = staticDirPrefix(pa);
  const prefixB = staticDirPrefix(pb);
  if (prefixA === prefixB) return true;
  return prefixB.startsWith(`${prefixA}/`) || prefixA.startsWith(`${prefixB}/`);
}

export function lockPatterns(node) {
  const locks = (node.fileLocks ?? []).map(normalizePattern).filter(Boolean);
  if (locks.length > 0) return locks;
  return (node.allowedPaths ?? []).map(normalizePattern).filter(Boolean);
}

export function nodesConflict(a, b) {
  for (const left of lockPatterns(a)) {
    for (const right of lockPatterns(b)) {
      if (patternsOverlap(left, right)) return { conflict: true, file: left, other: right };
    }
  }
  return { conflict: false };
}

export function touchesIr(node) {
  const patterns = [...(node.fileLocks ?? []), ...(node.allowedPaths ?? [])];
  return patterns.some((p) => patternsOverlap(p, 'packages/ir/**'));
}

export function normalizeNode(raw) {
  const rawStatus = String(raw.status ?? 'APPROVED').toUpperCase();
  const node = {
    id: String(raw.id ?? ''),
    track: raw.track ?? null,
    github: raw.github ?? null,
    status: STATUS_MAP[rawStatus] ?? 'pending',
    sourceStatus: raw.status ?? null,
    wave: raw.wave ?? null,
    priority: Number.isFinite(Number(raw.priority)) ? Number(raw.priority) : null,
    dependsOn: Array.isArray(raw.dependsOn) ? raw.dependsOn.map(String) : [],
    model: typeof raw.model === 'string' ? raw.model : null,
    founderApprovedHeavyModel: raw.founderApprovedHeavyModel === true,
    allowedPaths: Array.isArray(raw.allowedPaths) ? raw.allowedPaths.map(String) : [],
    fileLocks: Array.isArray(raw.fileLocks) ? raw.fileLocks.map(String) : [],
    contractFreezeTag: raw.contractFreezeTag ?? null,
    parent: raw.parent ?? null,
    branch: raw.branch ?? null,
    branchBase: raw.branchBase ?? raw.baseSha ?? null,
    attempts: Number.isInteger(raw.attempts) ? raw.attempts : 0,
    pr: raw.pr ?? null,
    evidence: raw.evidence ?? null,
    summary: raw.summary ?? '',
  };
  node.irTouching = touchesIr(node);
  return node;
}

export function validateSprint(manifest) {
  const violations = [];
  const rawNodes = Array.isArray(manifest) ? manifest : manifest?.nodes;
  if (!Array.isArray(rawNodes) || rawNodes.length === 0) {
    return { ok: false, violations: ['sprint manifest must contain a non-empty nodes[] array'], nodes: [] };
  }
  const nodes = rawNodes.map(normalizeNode);
  const seen = new Set();
  for (const node of nodes) {
    if (!node.id) {
      violations.push('node with missing/empty id');
      continue;
    }
    if (seen.has(node.id)) violations.push(`${node.id}: duplicate node id`);
    seen.add(node.id);
    if (node.dependsOn.includes(node.id)) violations.push(`${node.id}: dependsOn self`);
  }
  for (const node of nodes) {
    if (!node.id) continue;
    if (!node.model) {
      violations.push(`${node.id}: missing model`);
    } else if (FORBIDDEN_MODEL_RE.test(node.model)) {
      violations.push(`${node.id}: forbidden model "${node.model}" — *-contributor and *-free tiers are rejected at plan time`);
    } else if (!ALLOWED_MODEL_RE.test(node.model)) {
      violations.push(`${node.id}: model "${node.model}" is not in the approved routing table`);
    } else {
      // L-007 gate applies to active/planned nodes only; DONE rows are historical record.
      const modelId = node.model.includes('/') ? node.model.split('/').pop() : node.model;
      if (node.status !== 'done' && HEAVY_OPENCODE_MODELS.has(modelId.toLowerCase()) && !node.founderApprovedHeavyModel) {
        violations.push(
          `${node.id}: heavy OpenCode model "${node.model}" requires founderApprovedHeavyModel: true (L-007 Flash-first discipline)`,
        );
      }
    }
    for (const dep of node.dependsOn) {
      if (!seen.has(dep)) violations.push(`${node.id}: dependsOn unknown node "${dep}"`);
    }
    if (node.irTouching && !node.contractFreezeTag) {
      violations.push(`${node.id}: touches packages/ir/** and requires an approved contractFreezeTag (IR solo barrier)`);
    }
  }
  // Cycle detection (Kahn) over known edges.
  const indegree = new Map(nodes.map((n) => [n.id, 0]));
  for (const node of nodes) {
    for (const dep of node.dependsOn) {
      if (indegree.has(dep) && indegree.has(node.id)) indegree.set(node.id, indegree.get(node.id) + 1);
    }
  }
  const queue = [...indegree.entries()].filter(([, d]) => d === 0).map(([id]) => id).sort();
  let visited = 0;
  while (queue.length > 0) {
    const id = queue.shift();
    visited += 1;
    for (const node of nodes) {
      if (!node.dependsOn.includes(id)) continue;
      const next = (indegree.get(node.id) ?? 0) - 1;
      indegree.set(node.id, next);
      if (next === 0) queue.push(node.id);
    }
    queue.sort();
  }
  if (visited !== nodes.length) {
    const cyclic = [...indegree.entries()].filter(([, d]) => d > 0).map(([id]) => id);
    violations.push(`dependsOn cycle detected involving: ${cyclic.join(', ')}`);
  }
  return { ok: violations.length === 0, violations, nodes };
}

export function buildState(manifest, sourcePath = null) {
  const validated = validateSprint(manifest);
  const source = sourcePath
    ? path.relative(REPO_ROOT, path.resolve(sourcePath)).split(path.sep).join('/')
    : null;
  return {
    schemaVersion: 'arx-active-dag/1',
    sprint: manifest?.sprint ?? (sourcePath ? path.basename(sourcePath, path.extname(sourcePath)) : null),
    title: manifest?.title ?? null,
    targetRelease: manifest?.targetRelease ?? null,
    approvedBy: manifest?.approvedBy ?? null,
    approvedAt: manifest?.approvedAt ?? null,
    source,
    nodes: validated.nodes,
  };
}

export function criticalPathLengths(nodes) {
  const memo = new Map();
  const visit = (id, stack = new Set()) => {
    if (memo.has(id)) return memo.get(id);
    if (stack.has(id)) return 1;
    stack.add(id);
    let best = 1;
    for (const other of nodes) {
      if (other.dependsOn.includes(id)) best = Math.max(best, 1 + visit(other.id, stack));
    }
    stack.delete(id);
    memo.set(id, best);
    return best;
  };
  for (const node of nodes) visit(node.id);
  return memo;
}

export function barrierAllows(candidate, runningNodes) {
  if (candidate.irTouching) {
    if (!candidate.contractFreezeTag) return false;
    if (runningNodes.length > 0) return false;
  } else if (runningNodes.some((r) => r.irTouching)) {
    return false;
  }
  return !runningNodes.some((r) => nodesConflict(candidate, r).conflict);
}

export function computeReady(nodes, { slots = 4 } = {}) {
  const limit = Number.isInteger(slots) && slots > 0 ? slots : 4;
  const running = nodes.filter((n) => n.status === 'running');
  const depth = criticalPathLengths(nodes);
  const eligible = nodes
    .filter((n) => n.status === 'pending')
    .filter((n) => n.dependsOn.every((dep) => nodes.find((x) => x.id === dep)?.status === 'done'))
    .filter((n) => barrierAllows(n, running));

  eligible.sort((a, b) => {
    const pa = a.priority ?? 0;
    const pb = b.priority ?? 0;
    if (pa !== pb) return pa - pb;
    const wa = a.wave ?? 0;
    const wb = b.wave ?? 0;
    if (wa !== wb) return wa - wb;
    const da = depth.get(a.id) ?? 1;
    const db = depth.get(b.id) ?? 1;
    if (da !== db) return db - da;
    return a.id.localeCompare(b.id);
  });

  const selected = [];
  for (const node of eligible) {
    if (selected.length >= limit) break;
    let ok = true;
    for (const chosen of selected) {
      if (nodesConflict(node, chosen).conflict) {
        ok = false;
        break;
      }
      if (node.irTouching || chosen.irTouching) {
        ok = false;
        break;
      }
    }
    if (ok && !barrierAllows(node, [...running, ...selected])) ok = false;
    if (ok) selected.push(node);
  }
  return selected;
}

export function applyAdvance(state, { nodeId, event, pr = null, verify = null, branchBase = null, reason = null }) {
  const violations = [];
  const nodes = state.nodes;
  const node = nodes.find((n) => n.id === nodeId);
  if (!node) return { ok: false, violations: [`unknown node "${nodeId}"`], state };
  const next = {
    ...node,
    dependsOn: [...node.dependsOn],
    fileLocks: [...node.fileLocks],
    allowedPaths: [...node.allowedPaths],
  };
  const running = nodes.filter((n) => n.status === 'running' && n.id !== nodeId);

  switch (event) {
    case 'started': {
      if (next.status !== 'pending') violations.push(`${nodeId}: cannot start from status "${next.status}" (must be pending)`);
      const unmet = next.dependsOn.filter((dep) => nodes.find((n) => n.id === dep)?.status !== 'done');
      if (unmet.length > 0) violations.push(`${nodeId}: dependsOn not satisfied: ${unmet.join(', ')}`);
      if (next.irTouching && !next.contractFreezeTag) {
        violations.push(`${nodeId}: touches packages/ir/** without contractFreezeTag (IR solo barrier)`);
      }
      if (!barrierAllows(next, running)) {
        if (next.irTouching && running.length > 0) {
          violations.push(`${nodeId}: IR solo barrier — cannot start while ${running.map((r) => r.id).join(', ')} is running`);
        } else if (running.some((r) => r.irTouching)) {
          violations.push(`${nodeId}: blocked by running IR solo node ${running.filter((r) => r.irTouching).map((r) => r.id).join(', ')}`);
        } else {
          const hit = running
            .map((r) => ({ r, c: nodesConflict(next, r) }))
            .find((x) => x.c.conflict);
          violations.push(
            hit
              ? `${nodeId}: file lock conflict with running ${hit.r.id} (${hit.c.file} vs ${hit.c.other})`
              : `${nodeId}: IR solo barrier violated`,
          );
        }
      }
      if (violations.length === 0) {
        next.status = 'running';
        if (branchBase) next.branchBase = branchBase;
      }
      break;
    }
    case 'done': {
      if (next.status !== 'running') violations.push(`${nodeId}: cannot complete from status "${next.status}" (must be running)`);
      const prNumber = pr === null || pr === undefined ? '' : String(pr).trim().replace(/^#/, '');
      if (!/^\d+$/.test(prNumber)) violations.push(`${nodeId}: done requires --pr <number>`);
      const evidence = String(verify ?? '').trim();
      if (!/green|pass|verified|ok/i.test(evidence)) {
        violations.push(`${nodeId}: done requires green verify-pr --quick evidence (--verify green)`);
      }
      const attackVerify = nodes.filter(
        (n) => (n.dependsOn.includes(nodeId) || n.parent === nodeId) && /-(?:ATTACK|VERIFY)$/i.test(n.id),
      );
      const pendingAV = attackVerify.filter((n) => n.status !== 'done');
      if (pendingAV.length > 0) {
        violations.push(`${nodeId}: gate blocked until attack/verify done: ${pendingAV.map((n) => n.id).join(', ')}`);
      }
      if (violations.length === 0) {
        next.status = 'gate';
        next.pr = prNumber;
        next.evidence = { verify: evidence };
      }
      break;
    }
    case 'merged': {
      if (next.status !== 'gate') violations.push(`${nodeId}: cannot merge from status "${next.status}" (must be gate)`);
      if (violations.length === 0) next.status = 'done';
      break;
    }
    case 'failed': {
      if (next.status !== 'running') violations.push(`${nodeId}: cannot fail from status "${next.status}" (must be running)`);
      if (violations.length === 0) {
        next.attempts = (next.attempts ?? 0) + 1;
        next.status = next.attempts >= 3 ? 'blocked' : 'pending';
        if (reason) next.lastFailure = reason;
      }
      break;
    }
    case 'blocked': {
      if (next.status === 'done') violations.push(`${nodeId}: cannot block a done node`);
      if (violations.length === 0) {
        next.status = 'blocked';
        if (reason) next.blockedReason = reason;
      }
      break;
    }
    default:
      violations.push(`unknown event "${event}" (expected started|done|merged|failed|blocked)`);
  }

  if (violations.length > 0) return { ok: false, violations, state };
  return { ok: true, violations: [], state: { ...state, nodes: nodes.map((n) => (n.id === nodeId ? next : n)) } };
}

function readJsonFile(file) {
  if (!existsSync(file)) return null;
  return JSON.parse(readFileSync(file, 'utf8'));
}

function writeStateFile(file, state) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
}

function resolveSprintAndValidate(file) {
  if (!existsSync(file)) return { ok: false, violations: [`sprint file not found: ${file}`], nodes: [], manifest: null };
  let manifest;
  try {
    manifest = readJsonFile(file);
  } catch (err) {
    return {
      ok: false,
      violations: [`invalid sprint JSON (${file}): ${err instanceof Error ? err.message : String(err)}`],
      nodes: [],
      manifest: null,
    };
  }
  return { ...validateSprint(manifest), manifest };
}

function parseArgs(argv) {
  const opts = {
    cmd: argv[0] ?? null,
    sprint: null,
    state: null,
    slots: 4,
    nodeId: null,
    event: null,
    pr: null,
    verify: null,
    branchBase: null,
    reason: null,
    json: false,
    noFetch: false,
    help: false,
  };
  for (let i = 1; i < argv.length; i += 1) {
    const a = argv[i];
    const val = () => argv[++i];
    if (a === '--sprint' && argv[i + 1]) opts.sprint = val();
    else if (a === '--state' && argv[i + 1]) opts.state = val();
    else if (a === '--slots' && argv[i + 1]) opts.slots = Number(val());
    else if (a === '--node' && argv[i + 1]) opts.nodeId = val();
    else if (a === '--event' && argv[i + 1]) opts.event = val();
    else if (a === '--pr' && argv[i + 1]) opts.pr = val();
    else if ((a === '--verify' || a === '--verify-pr' || a === '--evidence') && argv[i + 1]) opts.verify = val();
    else if ((a === '--branch-base' || a === '--base-sha') && argv[i + 1]) opts.branchBase = val();
    else if (a === '--reason' && argv[i + 1]) opts.reason = val();
    else if (a === '--json') opts.json = true;
    else if (a === '--no-fetch') opts.noFetch = true;
    else if (a === '--help' || a === '-h') opts.help = true;
  }
  return opts;
}

function fail(lines) {
  for (const line of lines) console.error(`dag-engine: ${line}`);
  process.exit(1);
}

function gitText(args) {
  try {
    return execFileSync('git', args, {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 15_000,
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch {
    return null;
  }
}

function printUsage() {
  console.log(
    [
      'Usage: node .factory/scripts/dag-engine.mjs <command> [options]',
      '  plan --sprint <path> [--state <path>] [--json]',
      '  ready [--sprint <path> | --state <path>] [--slots N] [--json]',
      '  advance --node <id> --event <started|done|merged|failed|blocked> [--pr N] [--verify green] [--state <path>]',
      '  rebase-check [--state <path>] [--json]',
      '  selftest',
    ].join('\n'),
  );
}

function formatNodeLine(node) {
  const locks = lockPatterns(node).join(', ') || 'none';
  const deps = node.dependsOn.length > 0 ? node.dependsOn.join(', ') : 'none';
  return `  - ${node.id} [${node.model}] wave=${node.wave ?? '-'} deps=${deps} locks=${locks}`;
}

function cmdPlan(opts) {
  const sprintFile = path.resolve(opts.sprint ?? DEFAULT_SPRINT_PATH);
  const result = resolveSprintAndValidate(sprintFile);
  if (!result.ok) fail(['plan rejected:', ...result.violations.map((v) => `  - ${v}`)]);
  const state = buildState(result.manifest, sprintFile);
  const stateFile = path.resolve(opts.state ?? DEFAULT_STATE_PATH);
  writeStateFile(stateFile, state);
  const ready = computeReady(state.nodes, { slots: 4 });
  if (opts.json) {
    console.log(JSON.stringify(state, null, 2));
  } else {
    const shown = path.relative(REPO_ROOT, stateFile).split(path.sep).join('/');
    console.log(`plan: wrote ${shown} (${state.nodes.length} nodes, ${ready.length} ready)`);
    for (const n of ready) console.log(formatNodeLine(n));
  }
}

function cmdReady(opts) {
  let nodes;
  if (opts.sprint) {
    const sprintFile = path.resolve(opts.sprint);
    const result = resolveSprintAndValidate(sprintFile);
    if (!result.ok) fail(['ready rejected:', ...result.violations.map((v) => `  - ${v}`)]);
    nodes = result.nodes;
  } else {
    const stateFile = path.resolve(opts.state ?? DEFAULT_STATE_PATH);
    const state = readJsonFile(stateFile);
    if (!state) fail([`no active DAG at ${stateFile}; run plan --sprint <path> or pass --sprint <path>`]);
    nodes = state.nodes;
  }
  const slots = Number.isInteger(opts.slots) && opts.slots > 0 ? opts.slots : 4;
  const ready = computeReady(nodes, { slots });
  if (opts.json) {
    console.log(JSON.stringify({ slots, count: ready.length, ready: ready.map((n) => n.id), nodes: ready }, null, 2));
  } else {
    console.log(`ready: ${ready.length} node(s) (slots=${slots})`);
    for (const n of ready) console.log(formatNodeLine(n));
  }
}

function cmdAdvance(opts) {
  if (!opts.nodeId || !opts.event) fail(['advance requires --node <id> --event <started|done|merged|failed|blocked>']);
  const stateFile = path.resolve(opts.state ?? DEFAULT_STATE_PATH);
  let state = readJsonFile(stateFile);
  if (!state && opts.sprint) {
    const sprintFile = path.resolve(opts.sprint);
    const result = resolveSprintAndValidate(sprintFile);
    if (!result.ok) fail(['advance rejected:', ...result.violations.map((v) => `  - ${v}`)]);
    state = buildState(result.manifest, sprintFile);
  }
  if (!state) fail([`no active DAG at ${stateFile}; run plan first or pass --sprint <path>`]);
  const result = applyAdvance(state, {
    nodeId: opts.nodeId,
    event: opts.event,
    pr: opts.pr,
    verify: opts.verify,
    branchBase: opts.branchBase,
    reason: opts.reason,
  });
  if (!result.ok) fail(['advance rejected:', ...result.violations.map((v) => `  - ${v}`)]);
  writeStateFile(stateFile, result.state);
  const updated = result.state.nodes.find((n) => n.id === opts.nodeId);
  if (opts.json) console.log(JSON.stringify({ node: updated, state: result.state }, null, 2));
  else console.log(`advance: ${opts.nodeId} ${opts.event} -> ${updated.status}`);
}

function cmdRebaseCheck(opts) {
  if (!opts.noFetch) gitText(['fetch', 'origin', 'main']);
  const mainSha = gitText(['rev-parse', 'origin/main']) ?? gitText(['rev-parse', 'main']);
  if (!mainSha) fail(['rebase-check could not resolve origin/main or main']);
  const stateFile = path.resolve(opts.state ?? DEFAULT_STATE_PATH);
  const state = readJsonFile(stateFile);
  const running = state?.nodes?.filter((n) => n.status === 'running') ?? [];
  const orders = running
    .filter((n) => (n.branchBase ?? null) !== mainSha)
    .map((n) => ({
      nodeId: n.id,
      branch: n.branch ?? null,
      baseSha: n.branchBase ?? null,
      mainSha,
      reason: n.branchBase ? 'branch base differs from current main' : 'running node has no recorded branch base',
      action: 'rebase',
    }));
  if (opts.json) {
    console.log(JSON.stringify({ mainSha, running: running.map((n) => n.id), orders }, null, 2));
  } else if (!state) {
    console.log(`rebase-check: no active DAG at ${stateFile}; nothing to check`);
  } else if (orders.length === 0) {
    console.log(`rebase-check: ok — ${running.length} running node(s) at ${mainSha.slice(0, 12)}`);
  } else {
    console.log(`rebase-check: ${orders.length} node(s) need rebase onto ${mainSha.slice(0, 12)}`);
    for (const o of orders) {
      console.log(`  REBASE ${o.nodeId} (${o.baseSha ? o.baseSha.slice(0, 12) : 'unknown'} -> ${mainSha.slice(0, 12)}): ${o.reason}`);
    }
  }
}

function selftest() {
  let checks = 0;
  const ok = (cond, msg) => {
    assert.ok(cond, msg);
    checks += 1;
  };
  const eq = (a, b, msg) => {
    assert.deepStrictEqual(a, b, msg);
    checks += 1;
  };

  // Glob + overlap matcher.
  ok(globMatches('packages/foo/src/a.ts', 'packages/foo/**'), 'glob ** should match nested file');
  ok(globMatches('packages/foo', 'packages/foo/**'), 'glob ** should match directory itself');
  ok(!globMatches('packages/foo-bar/a.ts', 'packages/foo/**'), 'glob prefix boundary');
  ok(patternsOverlap('packages/a/src/x.ts', 'packages/a/src/x.ts'), 'identical file locks overlap');
  ok(!patternsOverlap('packages/a/src/x.ts', 'packages/a/src/y.ts'), 'distinct files do not overlap');
  ok(patternsOverlap('packages/a/**', 'packages/a/src/x.ts'), 'glob overlaps contained file');
  ok(!patternsOverlap('packages/a/**', 'packages/b/**'), 'disjoint dirs do not overlap');
  ok(patternsOverlap('packages/a/src/*.ts', 'packages/a/src/x.ts'), 'single-star overlaps file in dir');

  const node = (over = {}) => ({
    id: 'T1',
    status: 'APPROVED',
    model: 'opencode-go/deepseek-v4.1-flash',
    dependsOn: [],
    allowedPaths: ['packages/a/**'],
    fileLocks: ['packages/a/src/x.ts'],
    ...over,
  });

  // Model rejection at plan time.
  let v = validateSprint({ sprint: 't', nodes: [node({ id: 'C', model: 'opencode-go/beam-contributor' })] });
  ok(!v.ok && v.violations.some((x) => /forbidden model/.test(x)), 'contributor model rejected');
  v = validateSprint({ sprint: 't', nodes: [node({ id: 'F', model: 'opencode-go/iceman-contributor-free' })] });
  ok(!v.ok && v.violations.some((x) => /forbidden model/.test(x)), 'free model rejected');
  v = validateSprint({ sprint: 't', nodes: [node({ id: 'U', model: 'unknown/model' })] });
  ok(!v.ok && v.violations.some((x) => /not in the approved routing table/.test(x)), 'unknown model rejected');

  // L-007 Flash-first: heavy OpenCode models need explicit Founder approval (active nodes only).
  v = validateSprint({ sprint: 't', nodes: [node({ id: 'H', model: 'opencode-go/qwen4-max' })] });
  ok(!v.ok && v.violations.some((x) => /founderApprovedHeavyModel/.test(x)), 'heavy model without Founder flag rejected');
  v = validateSprint({ sprint: 't', nodes: [node({ id: 'H', model: 'opencode-go/qwen4-max', founderApprovedHeavyModel: true })] });
  ok(v.ok, 'heavy model with founderApprovedHeavyModel accepted');
  v = validateSprint({ sprint: 't', nodes: [node({ id: 'H', model: 'opencode-go/qwen4-max', status: 'DONE' })] });
  ok(v.ok, 'historical DONE heavy-model row passes without the flag');

  // IR requires a contract freeze tag and is solo.
  v = validateSprint({ sprint: 't', nodes: [node({ id: 'IR', allowedPaths: ['packages/ir/**'], fileLocks: ['packages/ir/src/schema.ts'] })] });
  ok(!v.ok && v.violations.some((x) => /contractFreezeTag/.test(x)), 'IR node without freeze tag rejected');
  v = validateSprint({
    sprint: 't',
    nodes: [node({ id: 'IR', allowedPaths: ['packages/ir/**'], fileLocks: ['packages/ir/src/schema.ts'], contractFreezeTag: 'v0.1' })],
  });
  ok(v.ok, 'IR node with freeze tag accepted');
  const irNode = v.nodes[0];
  ok(irNode.irTouching, 'IR node detected');
  ok(!barrierAllows(irNode, [node({ id: 'R' })]), 'IR node cannot start while another node runs');
  ok(!barrierAllows(node({ id: 'N' }), [irNode]), 'normal node cannot start while IR node runs');

  // Cycle detection.
  v = validateSprint({
    sprint: 't',
    nodes: [node({ id: 'A', dependsOn: ['B'] }), node({ id: 'B', dependsOn: ['A'], fileLocks: ['packages/a/src/y.ts'] })],
  });
  ok(!v.ok && v.violations.some((x) => /cycle/.test(x)), 'dependency cycle rejected');

  // Ready set: dependsOn satisfaction, lock disjointness, slots.
  v = validateSprint({
    sprint: 't',
    nodes: [
      node({ id: 'A' }),
      node({ id: 'B', fileLocks: ['packages/a/src/x.ts'] }),
      node({ id: 'C', fileLocks: ['packages/a/src/y.ts'] }),
      node({ id: 'D', dependsOn: ['A'], fileLocks: ['packages/a/src/z.ts'] }),
    ],
  });
  ok(v.ok, 'fixture sprint valid');
  let ready = computeReady(v.nodes, { slots: 10 }).map((n) => n.id);
  eq(ready, ['A', 'C'], 'conflicting B and dependent D are not ready');
  ready = computeReady(v.nodes, { slots: 1 }).map((n) => n.id);
  eq(ready, ['A'], 'slots cap ready set');

  // Live sprint manifest validates and yields a deterministic ready set.
  if (existsSync(DEFAULT_SPRINT_PATH)) {
    const live = resolveSprintAndValidate(DEFAULT_SPRINT_PATH);
    ok(live.ok, `sprint-01.json must validate: ${live.violations.join('; ')}`);
    const r1 = computeReady(live.nodes, { slots: 4 }).map((n) => n.id);
    const r2 = computeReady(live.nodes, { slots: 4 }).map((n) => n.id);
    ok(
      r1.length > 0 || live.nodes.every((n) => n.status === 'done'),
      'sprint-01 has at least one ready node or is 100% done',
    );
    eq(r1, r2, 'ready set is deterministic');
    ok(
      r1.every((id) => live.nodes.find((n) => n.id === id)?.status === 'pending'),
      'ready set contains only pending nodes',
    );
  }

  // State transitions.
  let state = buildState({ sprint: 't', nodes: [node({ id: 'A' }), node({ id: 'B', dependsOn: ['A'], fileLocks: ['packages/a/src/y.ts'] })] });
  let res = applyAdvance(state, { nodeId: 'B', event: 'started' });
  ok(!res.ok && res.violations.some((x) => /dependsOn not satisfied/.test(x)), 'cannot start before dependency done');
  res = applyAdvance(state, { nodeId: 'A', event: 'started' });
  ok(res.ok && res.state.nodes[0].status === 'running', 'pending -> running');
  state = res.state;
  res = applyAdvance(state, { nodeId: 'A', event: 'done' });
  ok(!res.ok, 'done requires pr + green verify evidence');
  res = applyAdvance(state, { nodeId: 'A', event: 'done', pr: '42', verify: 'green' });
  ok(res.ok && res.state.nodes[0].status === 'gate', 'running -> gate with evidence');
  state = res.state;
  res = applyAdvance(state, { nodeId: 'A', event: 'merged' });
  ok(res.ok && res.state.nodes[0].status === 'done', 'gate -> done on merge');
  state = res.state;
  res = applyAdvance(state, { nodeId: 'B', event: 'started' });
  ok(res.ok && res.state.nodes[1].status === 'running', 'dependent starts after dependency done');
  // Failures bounce back; third failure blocks.
  state = res.state;
  res = applyAdvance(state, { nodeId: 'B', event: 'failed', reason: 'flake' });
  ok(res.ok && res.state.nodes[1].status === 'pending' && res.state.nodes[1].attempts === 1, 'first failure re-queues');
  state = applyAdvance(res.state, { nodeId: 'B', event: 'started' }).state;
  state = applyAdvance(state, { nodeId: 'B', event: 'failed' }).state;
  state = applyAdvance(state, { nodeId: 'B', event: 'started' }).state;
  res = applyAdvance(state, { nodeId: 'B', event: 'failed' });
  ok(res.ok && res.state.nodes[1].status === 'blocked' && res.state.nodes[1].attempts === 3, 'third failure blocks');

  // File lock conflict blocks concurrent start.
  state = buildState({
    sprint: 't',
    nodes: [node({ id: 'A' }), node({ id: 'B', fileLocks: ['packages/a/src/x.ts'] })],
  });
  state = applyAdvance(state, { nodeId: 'A', event: 'started' }).state;
  res = applyAdvance(state, { nodeId: 'B', event: 'started' });
  ok(!res.ok && res.violations.some((x) => /file lock conflict/.test(x)), 'overlapping locks block concurrent start');

  console.log(`ok dag-engine selftest (${checks} assertions)`);
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.cmd) {
    printUsage();
    process.exit(opts.cmd ? 0 : 1);
  }
  switch (opts.cmd) {
    case 'plan':
      cmdPlan(opts);
      break;
    case 'ready':
      cmdReady(opts);
      break;
    case 'advance':
      cmdAdvance(opts);
      break;
    case 'rebase-check':
      cmdRebaseCheck(opts);
      break;
    case 'selftest':
      selftest();
      break;
    default:
      fail([`unknown command "${opts.cmd}"`]);
  }
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) main();
