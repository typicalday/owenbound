import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { compileWorkflow, defineStep, runWorkflow, WorkflowRunError } from '@typicalday/owenbound';
import type { TraceEvent } from '@typicalday/owenbound';
import { incomingRequest, requestAssessment, requestDecision } from './artifacts.ts';
import { evaluateRequest } from './starter.ts';
import { assessRequestStep } from './steps/assess-request/contract.ts';
import type { AssessRequestHandler } from './steps/assess-request/contract.ts';
import { decideRequestStep } from './steps/decide-request/contract.ts';
import type { DecideRequestHandler } from './steps/decide-request/contract.ts';
import { worker } from './worker.ts';
import { starterWorkflow } from './workflow.ts';

const approvedRequest = {
  requestId: 'req-1001',
  category: 'standard',
  amountCents: 4500,
  summary: 'Provision staging worker quota for load test',
};

function postRequest(body: string, path = '/requests', method = 'POST') {
  return worker.fetch(new Request(`https://starter.example${path}`, {
    method,
    headers: { 'content-type': 'application/json' },
    body: method === 'GET' ? null : body,
  }));
}

function runCli(body: string) {
  return spawnSync(process.execPath, [
    '--disable-warning=ExperimentalWarning',
    '--experimental-strip-types',
    fileURLToPath(new URL('./cli.ts', import.meta.url)),
    body,
  ], { encoding: 'utf8' });
}

test('the two-decision workflow approves valid requests and returns typed refusals', async () => {
  const cases = [
    [approvedRequest, { approved: true, requestId: 'req-1001', risk: 'low', approvedCents: 4500 }],
    [{ ...approvedRequest, requestId: 'req-1002', amountCents: 25_000 },
      { approved: true, requestId: 'req-1002', risk: 'elevated', approvedCents: 25_000 }],
    [{ ...approvedRequest, requestId: 'req-1003', amountCents: 25_001 },
      { approved: false, requestId: 'req-1003', reason: 'over-limit' }],
    [{ ...approvedRequest, requestId: 'req-1004', category: 'privileged', amountCents: 12_000 },
      { approved: false, requestId: 'req-1004', reason: 'high-risk' }],
    [{ ...approvedRequest, requestId: 'req-1005', summary: 'urgent' },
      { approved: false, requestId: 'req-1005', reason: 'insufficient-summary' }],
  ] as const;

  for (const [input, expected] of cases) {
    assert.deepEqual(await evaluateRequest(input), expected);

    const response = await postRequest(JSON.stringify(input));
    assert.equal(response.status, expected.approved ? 200 : 409);
    assert.deepEqual(await response.json(), expected);

    const cli = runCli(JSON.stringify(input));
    assert.equal(cli.status, expected.approved ? 0 : 3, cli.stderr);
    assert.deepEqual(JSON.parse(cli.stdout), expected);
  }
});

test('the workflow links assess-request to decide-request in a metadata-only trace', async () => {
  const events: TraceEvent[] = [];
  const { outputs, trace } = await runWorkflow(starterWorkflow, {
    inputs: { request: approvedRequest },
    onTrace(event) {
      events.push(event);
    },
  });

  assert.deepEqual(outputs.decision, {
    approved: true,
    requestId: 'req-1001',
    risk: 'low',
    approvedCents: 4500,
  });
  assert.deepEqual(events, trace);
  assert.deepEqual(
    trace.map(({ stepId, status }) => ({ stepId, status })),
    [
      { stepId: 'assess-request', status: 'started' },
      { stepId: 'assess-request', status: 'succeeded' },
      { stepId: 'decide-request', status: 'started' },
      { stepId: 'decide-request', status: 'succeeded' },
    ],
  );

  const assessed = trace[1]?.outputs.find((entry) => entry.port === 'assessment');
  const consumed = trace[2]?.inputs.find((entry) => entry.port === 'assessment');
  assert.ok(assessed && consumed);
  assert.equal(assessed.artifactName, 'starter.assessment');
  assert.equal(consumed.artifactId, assessed.artifactId);
  assert.deepEqual(consumed.source, { kind: 'step', stepId: 'assess-request' });

  const serialized = JSON.stringify(trace);
  assert.ok(!serialized.includes(approvedRequest.requestId));
  assert.ok(!serialized.includes(approvedRequest.summary));
});

test('adapters reject malformed JSON, invalid ingress payloads, and unknown routes', async () => {
  const missing = await postRequest('', '/health', 'GET');
  assert.equal(missing.status, 404);

  const malformedHttp = await postRequest('{not-json');
  assert.equal(malformedHttp.status, 400);
  assert.deepEqual(await malformedHttp.json(), { error: 'Expected a JSON request body.' });

  const malformedCli = runCli('{not-json');
  assert.equal(malformedCli.status, 2);
  assert.equal(malformedCli.stdout, '');

  for (const invalid of [
    null,
    { ...approvedRequest, category: 'unknown' },
    { ...approvedRequest, amountCents: 0 },
    { ...approvedRequest, summary: '   ' },
    { ...approvedRequest, extraField: true },
  ]) {
    await assert.rejects(evaluateRequest(invalid), (error) =>
      error instanceof WorkflowRunError && error.phase === 'input');

    const response = await postRequest(JSON.stringify(invalid));
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'Invalid request payload.' });
  }

  const invalidCli = runCli(JSON.stringify({ ...approvedRequest, amountCents: 0 }));
  assert.equal(invalidCli.status, 2);
  assert.equal(invalidCli.stdout, '');
});

test('trusted contracts reject schema-invalid step output at publication', async () => {
  const validAssess: AssessRequestHandler = () => ({
    assessment: { risk: 'high', autoApproveLimitCents: 5000, withinLimit: false, summaryComplete: true },
  });
  const brokenDecide: DecideRequestHandler = ({ inputs }) => ({
    decision: {
      approved: true,
      requestId: inputs.request.requestId,
      risk: 'low',
      approvedCents: 0,
    },
  });

  const brokenWorkflow = compileWorkflow({
    inputs: { request: incomingRequest },
    steps: [
      defineStep({ ...assessRequestStep, run: validAssess }),
      defineStep({ ...decideRequestStep, run: brokenDecide }),
    ],
    outputs: { decision: requestDecision, assessment: requestAssessment },
  });

  await assert.rejects(runWorkflow(brokenWorkflow, { inputs: { request: approvedRequest } }), (error) => {
    assert.ok(error instanceof WorkflowRunError);
    assert.equal(error.phase, 'step');
    assert.deepEqual(
      error.trace.map(({ stepId, status }) => ({ stepId, status })),
      [
        { stepId: 'assess-request', status: 'started' },
        { stepId: 'assess-request', status: 'succeeded' },
        { stepId: 'decide-request', status: 'started' },
        { stepId: 'decide-request', status: 'failed' },
      ],
    );
    return true;
  });
});
