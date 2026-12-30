import type { DecideRequestHandler } from './contract.ts';

export const decideRequest: DecideRequestHandler = ({ inputs }) => {
  const { requestId, amountCents } = inputs.request;
  const { risk, withinLimit, summaryComplete } = inputs.assessment;

  if (risk === 'high') {
    return { decision: { approved: false, requestId, reason: 'high-risk' } };
  }
  if (!summaryComplete) {
    return { decision: { approved: false, requestId, reason: 'insufficient-summary' } };
  }
  if (!withinLimit) {
    return { decision: { approved: false, requestId, reason: 'over-limit' } };
  }

  return {
    decision: {
      approved: true,
      requestId,
      risk,
      approvedCents: amountCents,
    },
  };
};
