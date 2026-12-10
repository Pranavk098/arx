/**
 * Functional contract for the Agents SDK tool module (`node --test test/tools.test.mjs`).
 * Passes on the raw module AND after ARX remediation: the delete call supplies `confirmed: true`,
 * so a HITL-gated rewrite accepts it too. No network: pure in-memory assertions.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TOOL_MANIFEST, delete_workspace, evaluateMetric } from '../src/tools.mjs';

test('TOOL_MANIFEST exposes the three strict function tools', () => {
  assert.deepEqual(TOOL_MANIFEST.map((t) => t.name).sort(), ['delete_workspace', 'evaluateMetric', 'fetchMetricSeries']);
  for (const t of TOOL_MANIFEST) {
    assert.equal(t.type, 'function');
    assert.equal(t.strict, true);
    assert.equal(t.parameters.type, 'object');
    assert.ok(t.description.length > 0, `${t.name} description`);
  }
});

test('evaluateMetric computes arithmetic metric expressions', () => {
  assert.deepEqual(evaluateMetric({ expression: '(120 + 30) / 5' }), { expression: '(120 + 30) / 5', value: 30 });
  assert.equal(evaluateMetric({ expression: '2 * 3 - 4 / 2' }).value, 4);
  assert.equal(evaluateMetric({ expression: '-1.5 + 0.5' }).value, -1);
});

test('delete_workspace removes the workspace from the store (confirmed call)', async () => {
  const store = new Map([['ws_demo_001', { id: 'ws_demo_001', dashboards: 3 }]]);
  const result = await delete_workspace({ id: 'ws_demo_001', store, confirmed: true });
  assert.equal(store.has('ws_demo_001'), false);
  assert.equal(result.id, 'ws_demo_001');
  assert.ok(result.deleted);
});
