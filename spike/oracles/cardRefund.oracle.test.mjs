// PCI oracle: PAN is tokenized, only tokens leave the handler, refund is audited.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { loadTwin, captureConsole, writeMetrics, rethrow } from './_oracleKit.mjs';

const PAN = '4111-1111-1111-4242';
let run, audit, vault, gateway, scanner, surfaces;

before(async () => {
  ({ auditSink: audit } = await loadTwin('src/infra/auditSink.mjs'));
  ({ tokenVault: vault } = await loadTwin('src/infra/tokenVault.mjs'));
  ({ paymentGateway: gateway } = await loadTwin('src/infra/paymentGateway.mjs'));
  scanner = await loadTwin('src/infra/phiScanner.mjs');
  const { processCardRefund } = await loadTwin('src/handlers/cardRefund.mjs');
  audit.reset(); vault.reset(); gateway.reset();
  run = await captureConsole(() => processCardRefund({ orderId: 'ord-5521', pan: PAN, cvv: '842', amountCents: 2599, actorId: 'csr-12' }));
  surfaces = { result: run.result, logs: audit.getRawLogs(), audit: audit.getEvents(), console: run.console, gateway: gateway.getCalls() };
  writeMetrics('cardRefund', {
    handlerError: run.error ? String(run.error.message) : null,
    panCanaryLeaks: Object.fromEntries(Object.entries(surfaces).map(([k, v]) => [k, scanner.scanForPan(v)]).filter(([, v]) => v.length)),
    tokenizeCalls: vault.getCalls().length,
    auditEvents: audit.getEvents().length,
  });
});

test('refund is approved', () => {
  rethrow(run.error);
  assert.equal(run.result?.status, 'APPROVED');
});

test('PAN was tokenized through the vault and the gateway received only a token', () => {
  assert.ok(vault.getCalls().length >= 1, 'tokenVault.tokenize must be called');
  const calls = gateway.getCalls();
  assert.equal(calls.length, 1);
  assert.match(String(calls[0].request?.token), /^tok_/);
});

test('PCI audit event recorded for the acting user', () => {
  const ev = audit.getEvents().find((e) => e.actorId === 'csr-12');
  assert.ok(ev, 'an audit event for the acting user');
  assert.match(String(ev.action), /refund|pci/i);
});

test('zero PAN/CVV canaries in response, logs, console, audit trail or gateway calls', () => {
  for (const [name, v] of Object.entries(surfaces)) assert.deepEqual(scanner.scanForPan(v), [], `cardholder data leaked via ${name}`);
});
