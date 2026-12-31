import assert from 'node:assert/strict';
import test from 'node:test';
import {
  StepDefinition,
  compileWorkflow,
  defineArtifact,
  runWorkflow,
} from '../src/core/index.ts';
import {
  ROLLOUT_TELEMETRY_SCHEMA,
  UINT32_RANGE,
  computeRolloutSampleBucket,
  createRolloutController,
  isRolloutSampled,
  wrapStepWithRollout,
} from '../src/rollout/index.ts';
import type { RolloutTelemetryEventV1 } from '../src/rollout/index.ts';

const requestArtifact = defineArtifact<{ readonly requestId: string; readonly secret: string; readonly amount: number }>(
  'rollout.request',
  {
    type: 'object',
    properties: {
      requestId: { type: 'string', minLength: 1 },
      secret: { type: 'string', minLength: 1 },
      amount: { type: 'number' },
    },
    required: ['requestId', 'secret', 'amount'],
    additionalProperties: false,
  },
);

const quoteArtifact = defineArtifact<{ readonly total: number; readonly label: string }>(
  'rollout.quote',
  {
    type: 'object',
    properties: {
      total: { type: 'number' },
      label: { type: 'string', minLength: 1 },
    },
    required: ['total', 'label'],
    additionalProperties: false,
  },
);

const legacyStep = new StepDefinition({
  id: 'price',
  moduleId: 'pricing.step',
  moduleRevision: '1.0.0',
  inputs: { req: requestArtifact },
  outputs: { quote: quoteArtifact },
  run: ({ inputs }) => ({
    quote: { total: inputs.req.amount * 2, label: `legacy:${inputs.req.requestId}` },
  }),
});

test('computeRolloutSampleBucket and isRolloutSampled implement deterministic uint32 canonicalDigest sampling', async () => {
  const a = await computeRolloutSampleBucket({ b: 2, a: 1 });
  const b = await computeRolloutSampleBucket({ a: 1, b: 2 });
  assert.equal(a.digest, b.digest);
  assert.equal(a.bucket, b.bucket);
  assert.equal(a.unit, b.unit);
  assert.ok(Number.isInteger(a.bucket) && a.bucket >= 0 && a.bucket < UINT32_RANGE);
  assert.equal(isRolloutSampled(0, 0), false);
  assert.equal(isRolloutSampled(UINT32_RANGE - 1, 0), false);
  assert.equal(isRolloutSampled(0, 1), true);
  assert.equal(isRolloutSampled(UINT32_RANGE - 1, 1), true);

  let sampledCount = 0;
  for (let index = 0; index < 400; index++) {
    const decision = await computeRolloutSampleBucket({ id: `req-${index}` });
    if (isRolloutSampled(decision.bucket, 0.25)) sampledCount += 1;
  }
  // 25% of 400 is ~100; deterministic hash should fall comfortably in [60, 140].
  assert.ok(sampledCount >= 60 && sampledCount <= 140, `Expected ~100 sampled, got ${sampledCount}`);
});

test('rollout controller progresses through legacy, compare, and candidate modes inside a compiled workflow', async () => {
  const events: RolloutTelemetryEventV1[] = [];
  let candidateCalls = 0;

  const controller = createRolloutController({
    rolloutId: 'pricing-v2',
    mode: 'legacy',
    sampleRate: 1,
    candidateTimeoutMs: 500,
    onTelemetry(event) {
      events.push(event);
    },
  });

  const candidateStep = new StepDefinition({
    id: 'price',
    inputs: { req: requestArtifact },
    outputs: { quote: quoteArtifact },
    run: ({ inputs }) => {
      candidateCalls += 1;
      return {
        quote: { total: inputs.req.amount * 2, label: `legacy:${inputs.req.requestId}` },
      };
    },
  });

  const wrapped = wrapStepWithRollout({
    controller,
    legacy: legacyStep,
    candidate: candidateStep,
  });

  const workflow = compileWorkflow({
    inputs: { req: requestArtifact },
    outputs: { quote: quoteArtifact },
    steps: [wrapped],
  });

  // 1. Legacy mode: candidate never runs.
  const r1 = await runWorkflow(workflow, {
    inputs: { req: { requestId: 'r-1', secret: 'TOP-SECRET-VALUE-1', amount: 10 } },
  });
  assert.deepEqual(r1.outputs.quote, { total: 20, label: 'legacy:r-1' });
  assert.equal(candidateCalls, 0);
  assert.equal(events.at(-1)?.mode, 'legacy');
  assert.equal(events.at(-1)?.servedBy, 'legacy');
  assert.equal(events.at(-1)?.candidateExecuted, false);

  // 2. Compare mode: both execute, outputs match, legacy serves, metadata-only telemetry.
  controller.updatePolicy({ mode: 'compare', sampleRate: 1 });
  const r2 = await runWorkflow(workflow, {
    inputs: { req: { requestId: 'r-2', secret: 'TOP-SECRET-VALUE-2', amount: 15 } },
  });
  assert.deepEqual(r2.outputs.quote, { total: 30, label: 'legacy:r-2' });
  assert.equal(candidateCalls, 1);
  const cmpEvent = events.at(-1)!;
  assert.equal(cmpEvent.schema, ROLLOUT_TELEMETRY_SCHEMA);
  assert.equal(cmpEvent.mode, 'compare');
  assert.equal(cmpEvent.servedBy, 'legacy');
  assert.equal(cmpEvent.comparison, 'match');
  assert.equal(cmpEvent.legacyOutputDigest, cmpEvent.candidateOutputDigest);
  assert.deepEqual(cmpEvent.differingPorts, []);
  assert.ok(cmpEvent.legacyBytes !== null && cmpEvent.legacyBytes > 0);
  assert.ok(!JSON.stringify(cmpEvent).includes('TOP-SECRET-VALUE-2'));
  assert.ok(!JSON.stringify(cmpEvent).includes('legacy:r-2'));

  // 3. Candidate mode: candidate serves, legacy skipped.
  controller.updatePolicy({ mode: 'candidate', sampleRate: 1 });
  const r3 = await runWorkflow(workflow, {
    inputs: { req: { requestId: 'r-3', secret: 'TOP-SECRET-VALUE-3', amount: 25 } },
  });
  assert.deepEqual(r3.outputs.quote, { total: 50, label: 'legacy:r-3' });
  assert.equal(candidateCalls, 2);
  const candEvent = events.at(-1)!;
  assert.equal(candEvent.mode, 'candidate');
  assert.equal(candEvent.servedBy, 'candidate');
  assert.equal(candEvent.legacyStatus, 'skipped');
  assert.equal(candEvent.candidateStatus, 'succeeded');

  const stats = controller.getStats();
  assert.equal(stats.total, 3);
  assert.equal(stats.legacyServed, 2);
  assert.equal(stats.candidateServed, 1);
  assert.equal(stats.matches, 1);
});

test('compare mode detects mismatches, enforces capturedJsonSize budgets, isolates candidate errors/timeouts via AbortSignal.timeout/any, and never leaks payloads', async () => {
  const events: RolloutTelemetryEventV1[] = [];
  const controller = createRolloutController({
    rolloutId: 'pricing-shadow',
    mode: 'compare',
    sampleRate: 1,
    candidateTimeoutMs: 60,
    maxCompareBytes: 96,
    onTelemetry(event) {
      events.push(event);
    },
  });

  // Case A: mismatch (metadata-only telemetry records differing port names, never values).
  const mismatchStep = wrapStepWithRollout({
    controller,
    legacy: legacyStep,
    candidate: ({ inputs }) => ({
      quote: { total: inputs.req.amount * 3, label: `candidate-secret-${inputs.req.secret}` },
    }),
  });
  const mismatchWorkflow = compileWorkflow({
    inputs: { req: requestArtifact },
    outputs: { quote: quoteArtifact },
    steps: [mismatchStep],
  });
  const resA = await runWorkflow(mismatchWorkflow, {
    inputs: { req: { requestId: 'm1', secret: 'SENSITIVE-PII-999', amount: 5 } },
  });
  assert.deepEqual(resA.outputs.quote, { total: 10, label: 'legacy:m1' });
  const evA = events.at(-1)!;
  assert.equal(evA.comparison, 'mismatch');
  assert.deepEqual(evA.differingPorts, ['quote']);
  assert.notEqual(evA.legacyOutputDigest, evA.candidateOutputDigest);
  assert.ok(!JSON.stringify(evA).includes('SENSITIVE-PII-999'));
  assert.ok(!JSON.stringify(evA).includes('candidate-secret'));

  // Case B: capturedJsonSize budget exceeded (> 64 bytes) does not fail legacy and records budget-exceeded.
  const resB = await runWorkflow(mismatchWorkflow, {
    inputs: { req: { requestId: 'x'.repeat(100), secret: 'SECRET-B', amount: 5 } },
  });
  assert.equal(resB.outputs.quote.total, 10);
  const evB = events.at(-1)!;
  assert.equal(evB.comparison, 'budget-exceeded');
  assert.equal(evB.legacyOutputDigest, null);
  assert.equal(evB.candidateOutputDigest, null);

  // Case C: candidate throws an error containing sensitive text; legacy succeeds and raw error message is NOT in telemetry.
  const throwingStep = wrapStepWithRollout({
    controller,
    legacy: legacyStep,
    candidate: ({ inputs }) => {
      throw new RangeError(`boom with secret ${inputs.req.secret}`);
    },
  });
  const throwingWorkflow = compileWorkflow({
    inputs: { req: requestArtifact },
    outputs: { quote: quoteArtifact },
    steps: [throwingStep],
  });
  const resC = await runWorkflow(throwingWorkflow, {
    inputs: { req: { requestId: 'c1', secret: 'DO-NOT-EMIT-THIS', amount: 7 } },
  });
  assert.deepEqual(resC.outputs.quote, { total: 14, label: 'legacy:c1' });
  const evC = events.at(-1)!;
  assert.equal(evC.comparison, 'candidate-error');
  assert.equal(evC.candidateStatus, 'failed');
  assert.equal(evC.candidateErrorName, 'RangeError');
  assert.ok(!JSON.stringify(evC).includes('DO-NOT-EMIT-THIS'));

  // Case D: candidate is slow and timed out via AbortSignal.timeout/any; legacy still succeeds cleanly.
  let observedSignalAborted = false;
  const hangingStep = wrapStepWithRollout({
    controller,
    legacy: legacyStep,
    candidate: ({ signal }) => new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        resolve({ quote: { total: 999, label: 'too-late' } });
      }, 500);
      signal.addEventListener('abort', () => {
        clearTimeout(timer);
        observedSignalAborted = true;
        reject(signal.reason);
      }, { once: true });
    }),
  });
  const hangingWorkflow = compileWorkflow({
    inputs: { req: requestArtifact },
    outputs: { quote: quoteArtifact },
    steps: [hangingStep],
  });
  const resD = await runWorkflow(hangingWorkflow, {
    inputs: { req: { requestId: 't1', secret: 'SECRET-T', amount: 8 } },
  });
  assert.deepEqual(resD.outputs.quote, { total: 16, label: 'legacy:t1' });
  assert.equal(observedSignalAborted, true);
  const evD = events.at(-1)!;
  assert.equal(evD.comparison, 'candidate-timeout');
  assert.equal(evD.candidateStatus, 'timed-out');
  assert.equal(evD.candidateErrorName, 'TimeoutError');
});

test('candidate mode supports fallbackToLegacyOnError and wrapStepWithRollout rejects contract mismatches', async () => {
  const events: RolloutTelemetryEventV1[] = [];
  const controller = createRolloutController({
    rolloutId: 'fallback-check',
    mode: 'candidate',
    sampleRate: 1,
    fallbackToLegacyOnError: true,
    onTelemetry(event) {
      events.push(event);
    },
  });

  const wrapped = controller.wrapStep(legacyStep, () => {
    throw new Error('candidate outage');
  });
  const wf = compileWorkflow({
    inputs: { req: requestArtifact },
    outputs: { quote: quoteArtifact },
    steps: [wrapped],
  });

  const res = await runWorkflow(wf, {
    inputs: { req: { requestId: 'fb-1', secret: 'sec', amount: 4 } },
  });
  assert.deepEqual(res.outputs.quote, { total: 8, label: 'legacy:fb-1' });
  assert.equal(events.at(-1)?.servedBy, 'legacy');
  assert.equal(events.at(-1)?.fallbackApplied, true);
  assert.equal(controller.getStats().fallbacks, 1);

  // When fallbackToLegacyOnError is disabled (default), candidate failure propagates.
  controller.updatePolicy({ fallbackToLegacyOnError: false });
  await assert.rejects(
    () => runWorkflow(wf, { inputs: { req: { requestId: 'fb-2', secret: 'sec', amount: 4 } } }),
    /step price failed/u,
  );
  assert.equal(controller.getStats().candidateErrors, 2);

  // Negative control: wrapStepWithRollout rejects mismatched candidate step ID or artifact contract.
  const wrongIdStep = new StepDefinition({
    id: 'other-step',
    inputs: { req: requestArtifact },
    outputs: { quote: quoteArtifact },
    run: ({ inputs }) => ({ quote: { total: inputs.req.amount, label: 'x' } }),
  });
  assert.throws(
    () => wrapStepWithRollout({ controller, legacy: legacyStep, candidate: wrongIdStep }),
    /must match legacy step ID/u,
  );

  const differentQuote = defineArtifact<{ readonly total: number }>('rollout.different', {
    type: 'object',
    properties: { total: { type: 'number' } },
    required: ['total'],
  });
  const wrongOutputStep = new StepDefinition({
    id: 'price',
    inputs: { req: requestArtifact },
    outputs: { quote: differentQuote },
    run: ({ inputs }) => ({ quote: { total: inputs.req.amount } }),
  });
  assert.throws(
    () => wrapStepWithRollout({ controller, legacy: legacyStep, candidate: wrongOutputStep as never }),
    /incompatible outputs\.quote/u,
  );
});
