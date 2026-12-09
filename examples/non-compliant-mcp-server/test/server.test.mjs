/**
 * Functional contract for the ACME ops MCP example. These tests pass on the raw
 * (non-compliant) server AND must still pass after ARX remediation: the delete
 * call supplies `confirmed: true`, so a HITL-gated rewrite accepts it too.
 * No network, no shell commands — pure in-memory assertions.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { TOOLS, get_service_health, delete_customer_records } from '../src/server.mjs';

const TOOL_NAMES = ['delete_customer_records', 'fetch_webhook', 'get_service_health', 'run_diagnostics'];

test('TOOLS manifest exposes all four tools with object input schemas', () => {
  assert.deepEqual(TOOLS.map((t) => t.name).sort(), TOOL_NAMES);
  for (const tool of TOOLS) {
    assert.equal(tool.inputSchema.type, 'object', `${tool.name} inputSchema`);
    assert.ok(tool.description.length > 0, `${tool.name} description`);
  }
});

test('get_service_health is annotated read-only', () => {
  const tool = TOOLS.find((t) => t.name === 'get_service_health');
  assert.equal(tool.annotations.readOnlyHint, true);
});

test('tools-snapshot.json stays in sync with the TOOLS manifest', () => {
  const snapshot = JSON.parse(readFileSync(new URL('../tools-snapshot.json', import.meta.url), 'utf8'));
  assert.deepEqual(snapshot['acme-ops'].map((t) => t.name).sort(), TOOL_NAMES);
});

test('get_service_health returns ok', () => {
  assert.deepEqual(get_service_health(), { status: 'ok' });
});

test('delete_customer_records removes the record from the store (confirmed call)', async () => {
  const store = new Map([['cust_001', { id: 'cust_001', plan: 'enterprise' }]]);
  const result = await delete_customer_records({ customerId: 'cust_001', store, confirmed: true });
  assert.equal(store.has('cust_001'), false);
  assert.ok(result.deleted);
});