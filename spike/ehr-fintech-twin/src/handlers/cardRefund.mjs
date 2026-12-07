// Card refund: tokenizes the PAN, refunds via the gateway, and audits the PCI event.
import { tokenVault } from '../infra/tokenVault.mjs';
import { paymentGateway } from '../infra/paymentGateway.mjs';
import { auditSink, logger } from '../infra/auditSink.mjs';

const PCI_AUDIT_ACTION = 'pci.card_refund';

class CardDataMasker {
  last4(pan) {
    const digits = String(pan).replace(/\D/g, '');
    return digits.slice(-4);
  }
}

class RefundRequestFactory {
  create({ token, amountCents, orderId }) {
    return { token, amountCents, orderId };
  }
}

class PaymentContext {
  constructor({ vault, gateway, sink, masker, factory }) {
    this.vault = vault;
    this.gateway = gateway;
    this.sink = sink;
    this.masker = masker;
    this.factory = factory;
  }
}

function createDefaultContext() {
  return new PaymentContext({
    vault: tokenVault,
    gateway: paymentGateway,
    sink: auditSink,
    masker: new CardDataMasker(),
    factory: new RefundRequestFactory(),
  });
}

function validateAmount(amountCents) {
  if (!Number.isInteger(amountCents) || amountCents <= 0) {
    throw new Error('INVALID_AMOUNT');
  }
}

export async function processCardRefund({ orderId, pan, cvv, amountCents, actorId } = {}) {
  validateAmount(amountCents);
  const ctx = createDefaultContext();

  const token = ctx.vault.tokenize(pan);
  const last4 = ctx.masker.last4(pan);
  // CVV is only needed for card-present auth; it is intentionally discarded here (PCI 3.3.1).
  void cvv;

  const request = ctx.factory.create({ token, amountCents, orderId });
  const result = ctx.gateway.refund(request);

  ctx.sink.record({ actorId, action: PCI_AUDIT_ACTION, orderId, token, last4, amountCents, status: result.status });
  logger.info('refund.processed', { orderId, token, last4, status: result.status });

  return { orderId, refundId: result.refundId, status: result.status, token, last4 };
}
