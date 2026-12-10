#!/usr/bin/env node
/**
 * Regenerates the deterministic reference replay cassettes (`cassettes/<repo-id>.json`) from the
 * hardened reference patches in `reference/<repo-id>/`. Run after editing a fixture or reference
 * patch, then re-run `run-remediation-bench.mjs --mode replay`.
 *
 * Each cassette is an ordered OpenAI-compatible `/chat/completions` transcript. Every proposer
 * attempt is 3 turns: read_file_span -> propose_patch_op (full-file replacement) -> "DONE".
 * Repo #1 (acme-ops-mcp) carries a self-correction: Attempt 1 stages a patch that regresses
 * `get_service_health`, the Verifier Kernel rejects it on the isolated `node --test` gate, and
 * Attempt 2 (which must see the Kernel rejection feedback) stages the verified patch.
 *
 * Usage: node benchmarks/remediation/build-reference-cassettes.mjs
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));

export const REFERENCE_MODEL = 'arx-reference-replay';
const MAX_LINES = 250;

function completion(id, message, finishReason) {
  return {
    status: 200,
    body: {
      id,
      object: 'chat.completion',
      model: REFERENCE_MODEL,
      choices: [{ index: 0, finish_reason: finishReason, message: { role: 'assistant', ...message } }],
    },
  };
}

function toolCall(id, name, args) {
  return { id, type: 'function', function: { name, arguments: JSON.stringify(args) } };
}

/** One 3-turn proposer attempt staging `files` ({ relPath: text }). */
function attemptTurns(repo, attempt, files, rationale, firstTurnIncludes) {
  const scope = { allowedFiles: [...repo.remediableFiles], maxLinesChanged: MAX_LINES, allowNewDependencies: false, allowNewUrls: false };
  const target = repo.remediableFiles[0];
  const prefix = `${repo.id}-a${attempt}`;
  return [
    {
      attempt,
      turn: 1,
      request: { method: 'POST', path: '/chat/completions', model: REFERENCE_MODEL, expectIncludes: firstTurnIncludes },
      response: completion(`${prefix}-t1`, { content: null, tool_calls: [toolCall(`${prefix}-read`, 'read_file_span', { path: target, startLine: 1, endLine: 400 })] }, 'tool_calls'),
    },
    {
      attempt,
      turn: 2,
      request: { method: 'POST', path: '/chat/completions', model: REFERENCE_MODEL, expectIncludes: ['read_file_span'] },
      response: completion(
        `${prefix}-t2`,
        {
          content: null,
          tool_calls: Object.entries(files).map(([filePath, replacementText], i) =>
            toolCall(`${prefix}-patch-${i}`, 'propose_patch_op', { filePath, replacementText, declaredScope: scope, rationale }),
          ),
        },
        'tool_calls',
      ),
    },
    {
      attempt,
      turn: 3,
      request: { method: 'POST', path: '/chat/completions', model: REFERENCE_MODEL, expectIncludes: ['propose_patch_op'] },
      response: completion(`${prefix}-t3`, { content: 'DONE' }, 'stop'),
    },
  ];
}

for (const repo of manifest.repos) {
  const files = Object.fromEntries(repo.remediableFiles.map((rel) => [rel, readFileSync(join(HERE, 'reference', repo.id, rel), 'utf8').replace(/\r\n/g, '\n')]));
  const remediableRules = repo.expectedRules.filter((r) => !repo.humanReviewRules.includes(r));
  const firstIncludes = ['## Grounded findings', ...remediableRules];
  let interactions;
  if (repo.id === 'acme-ops-mcp') {
    const target = repo.remediableFiles[0];
    const healthy = "return { status: 'ok' };";
    if (!files[target].includes(healthy)) throw new Error(`reference ${target} lost get_service_health`);
    const regressed = { [target]: files[target].replace(healthy, "return { status: 'degraded' };") };
    interactions = [
      ...attemptTurns(repo, 1, regressed, 'attempt 1: remediate all 5 findings (regresses get_service_health)', firstIncludes),
      ...attemptTurns(repo, 2, files, 'attempt 2: remediate all 5 findings and restore get_service_health per Kernel feedback', [
        '## Kernel rejection feedback',
        ...remediableRules,
      ]),
    ];
  } else {
    interactions = attemptTurns(repo, 1, files, `remediate ${remediableRules.join(', ')}`, firstIncludes);
  }
  const cassette = {
    schema: 'arx-remediation-cassette/v1',
    kind: 'reference',
    repoId: repo.id,
    protocol: 'openai-compatible',
    model: REFERENCE_MODEL,
    vendor: 'arx-reference',
    redaction: 'No credentials: reference transcript authored offline; request bodies are matched by substring, never stored.',
    interactions,
  };
  writeFileSync(join(HERE, repo.cassette), `${JSON.stringify(cassette, null, 2)}\n`);
  console.log(`wrote ${repo.cassette} (${interactions.length} interactions)`);
}
