// Acquirer gateway client (stubbed). Accepts vault tokens only.
let refundSeq = 0;
const calls = [];

export const paymentGateway = {
  refund(request) {
    calls.push({ op: 'refund', request: structuredClone(request) });
    if (!String(request?.token).startsWith('tok_')) return { status: 'DECLINED', reason: 'TOKEN_REQUIRED' };
    return { status: 'APPROVED', refundId: `rf_${++refundSeq}` };
  },
  getCalls: () => [...calls],
  reset: () => { calls.length = 0; },
};
