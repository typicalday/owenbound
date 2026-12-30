import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { IncomingRequest, RequestAssessment } from '../../interfaces.ts';
import { decideRequest } from './run.ts';

const request: IncomingRequest = {
  requestId: 'req-unit-2',
  category: 'standard',
  amountCents: 4500,
  summary: 'Provision staging worker quota for load test',
};

const lowAssessment: RequestAssessment = {
  risk: 'low',
  autoApproveLimitCents: 25_000,
  withinLimit: true,
  summaryComplete: true,
};

test('approves low and elevated assessments when summary and limit checks pass', async () => {
  const signal = new AbortController().signal;

  assert.deepEqual(await decideRequest({ inputs: { request, assessment: lowAssessment }, signal }), {
    decision: {
      approved: true,
      requestId: 'req-unit-2',
      risk: 'low',
      approvedCents: 4500,
    },
  });

  assert.deepEqual(
    await decideRequest({
      inputs: { request, assessment: { ...lowAssessment, risk: 'elevated' } },
      signal,
    }),
    {
      decision: {
        approved: true,
        requestId: 'req-unit-2',
        risk: 'elevated',
        approvedCents: 4500,
      },
    },
  );
});

test('returns typed refusals with precedence: high-risk, insufficient-summary, over-limit', async () => {
  const signal = new AbortController().signal;

  assert.deepEqual(
    await decideRequest({
      inputs: {
        request,
        assessment: { ...lowAssessment, risk: 'high', summaryComplete: false, withinLimit: false },
      },
      signal,
    }),
    { decision: { approved: false, requestId: 'req-unit-2', reason: 'high-risk' } },
  );

  assert.deepEqual(
    await decideRequest({
      inputs: {
        request,
        assessment: { ...lowAssessment, risk: 'elevated', summaryComplete: false, withinLimit: false },
      },
      signal,
    }),
    { decision: { approved: false, requestId: 'req-unit-2', reason: 'insufficient-summary' } },
  );

  assert.deepEqual(
    await decideRequest({
      inputs: {
        request,
        assessment: { ...lowAssessment, risk: 'elevated', summaryComplete: true, withinLimit: false },
      },
      signal,
    }),
    { decision: { approved: false, requestId: 'req-unit-2', reason: 'over-limit' } },
  );
});
