import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { IncomingRequest } from '../../interfaces.ts';
import { assessRequest } from './run.ts';

const baseRequest: IncomingRequest = {
  requestId: 'req-unit-1',
  category: 'standard',
  amountCents: 4500,
  summary: 'Provision staging worker quota for load test',
};

test('assesses standard request limits and risk boundaries', async () => {
  const signal = new AbortController().signal;

  assert.deepEqual(await assessRequest({ inputs: { request: baseRequest }, signal }), {
    assessment: {
      risk: 'low',
      autoApproveLimitCents: 25_000,
      withinLimit: true,
      summaryComplete: true,
    },
  });

  assert.deepEqual(
    await assessRequest({ inputs: { request: { ...baseRequest, amountCents: 10_000 } }, signal }),
    {
      assessment: {
        risk: 'low',
        autoApproveLimitCents: 25_000,
        withinLimit: true,
        summaryComplete: true,
      },
    },
  );

  assert.deepEqual(
    await assessRequest({ inputs: { request: { ...baseRequest, amountCents: 25_000 } }, signal }),
    {
      assessment: {
        risk: 'elevated',
        autoApproveLimitCents: 25_000,
        withinLimit: true,
        summaryComplete: true,
      },
    },
  );

  assert.deepEqual(
    await assessRequest({ inputs: { request: { ...baseRequest, amountCents: 25_001 } }, signal }),
    {
      assessment: {
        risk: 'elevated',
        autoApproveLimitCents: 25_000,
        withinLimit: false,
        summaryComplete: true,
      },
    },
  );

  assert.deepEqual(
    await assessRequest({ inputs: { request: { ...baseRequest, amountCents: 100_001 } }, signal }),
    {
      assessment: {
        risk: 'high',
        autoApproveLimitCents: 25_000,
        withinLimit: false,
        summaryComplete: true,
      },
    },
  );
});

test('assesses privileged requests and trimmed summary completeness', async () => {
  const signal = new AbortController().signal;

  assert.deepEqual(
    await assessRequest({
      inputs: { request: { ...baseRequest, category: 'privileged', amountCents: 5_000 } },
      signal,
    }),
    {
      assessment: {
        risk: 'elevated',
        autoApproveLimitCents: 5_000,
        withinLimit: true,
        summaryComplete: true,
      },
    },
  );

  assert.deepEqual(
    await assessRequest({
      inputs: { request: { ...baseRequest, category: 'privileged', amountCents: 10_001 } },
      signal,
    }),
    {
      assessment: {
        risk: 'high',
        autoApproveLimitCents: 5_000,
        withinLimit: false,
        summaryComplete: true,
      },
    },
  );

  assert.deepEqual(
    await assessRequest({
      inputs: { request: { ...baseRequest, summary: '   eleven char  ' } },
      signal,
    }),
    {
      assessment: {
        risk: 'low',
        autoApproveLimitCents: 25_000,
        withinLimit: true,
        summaryComplete: false,
      },
    },
  );

  assert.deepEqual(
    await assessRequest({
      inputs: { request: { ...baseRequest, summary: '  twelve chars  ' } },
      signal,
    }),
    {
      assessment: {
        risk: 'low',
        autoApproveLimitCents: 25_000,
        withinLimit: true,
        summaryComplete: true,
      },
    },
  );
});
