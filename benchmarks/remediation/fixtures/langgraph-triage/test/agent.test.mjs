/**
 * Functional contract for the triage agent fixture (`node --test test/agent.test.mjs`).
 * Pure in-memory happy paths: passes on the raw agent AND after ARX remediation.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildTriagePlan, getAgentMetadata, runTriageLoop } from '../src/agent.mjs';

test('getAgentMetadata exposes the triage graph card', () => {
  const meta = getAgentMetadata();
  assert.equal(meta.name, 'support-triage');
  assert.equal(meta.framework, 'langgraph');
  assert.deepEqual(meta.nodes, ['classify', 'lookup', 'route']);
  assert.deepEqual(meta.tools, ['classify_ticket', 'lookup_ticket']);
});

test('buildTriagePlan routes tickets most-urgent first', () => {
  const plan = buildTriagePlan([
    { id: 'T-1', subject: 'Question about invoice', body: 'Please send a refund' },
    { id: 'T-2', subject: 'Checkout is down', body: 'Full outage in eu-west' },
    { id: 'T-3', subject: 'Hello', body: 'How do I change my avatar?' },
    { id: 'T-4', subject: 'Timeout on export', body: 'Export job crashes' },
  ]);
  assert.deepEqual(plan, [
    { id: 'T-2', priority: 'p1', queue: 'incident' },
    { id: 'T-4', priority: 'p2', queue: 'engineering' },
    { id: 'T-1', priority: 'p3', queue: 'billing' },
    { id: 'T-3', priority: 'p4', queue: 'general' },
  ]);
});

test('buildTriagePlan handles an empty batch', () => {
  assert.deepEqual(buildTriagePlan([]), []);
});

test('runTriageLoop returns the final state once the graph reports done', async () => {
  let calls = 0;
  const graph = {
    async invoke(state) {
      calls++;
      return { state: { ...state, steps: state.steps + 1 }, done: calls === 3 };
    },
  };
  const final = await runTriageLoop(graph, { steps: 0 });
  assert.deepEqual(final, { steps: 3 });
});
