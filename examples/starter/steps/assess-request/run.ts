import type { AssessRequestHandler } from './contract.ts';

export const assessRequest: AssessRequestHandler = ({ inputs }) => {
  const { category, amountCents, summary } = inputs.request;
  const autoApproveLimitCents = category === 'privileged' ? 5_000 : 25_000;
  const withinLimit = amountCents <= autoApproveLimitCents;
  const summaryComplete = summary.trim().length >= 12;

  let risk: 'low' | 'elevated' | 'high' = 'low';
  if ((category === 'privileged' && amountCents > 10_000) || amountCents > 100_000) {
    risk = 'high';
  } else if (category === 'privileged' || amountCents > 10_000) {
    risk = 'elevated';
  }

  return {
    assessment: {
      risk,
      autoApproveLimitCents,
      withinLimit,
      summaryComplete,
    },
  };
};
