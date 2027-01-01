import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compileWorkflow, defineStep, runWorkflow, WorkflowRunError } from '@typicalday/owenbound';
import { allocation as allocationArtifact, delivery as deliveryArtifact } from '../../application/artifacts.ts';
import type { StockAllocation } from '../../application/interfaces.ts';
import { quoteDeliveryContract } from '../../application/steps/quote-delivery/contract.ts';
import type { QuoteDelivery } from '../../application/steps/quote-delivery/contract.ts';
import { baseRate as baseRateArtifact, shipping as shippingArtifact } from '../../domains/delivery/artifacts.ts';
import type { ShippingDestination, ShippingService } from '../../domains/delivery/interfaces.ts';
import { calculateBaseRateContract } from '../../domains/delivery/steps/calculate-base-rate/contract.ts';
import type { CalculateBaseRate } from '../../domains/delivery/steps/calculate-base-rate/contract.ts';
import { quoteDeliveryWorkflow } from './quote-delivery.ts';
import { deliveryCheckWorkflow } from './workflow.ts';

const inputs = {
  allocation: { allocated: true, warehouse: 'west' },
  purchaseLimit: { orderId: 'future-order', maxTotalCents: 300 },
  shipping: { destination: 'regional', service: 'standard' },
};

test('a delivery check quotes the shipment and separately checks the base rate against the limit', async () => {
  const { outputs, trace } = await runWorkflow(deliveryCheckWorkflow, { inputs });
  assert.deepEqual(outputs, {
    delivery: { quoted: true, cents: 450 },
    deliveryBudget: { baseRateWithinLimit: false },
  });

  const ratePublications = trace.flatMap((event) => event.outputs)
    .filter(({ artifactName }) => artifactName === 'delivery.base-rate');
  assert.equal(ratePublications.length, 1);
  for (const stepId of ['quote-delivery', 'review-delivery-budget']) {
    const consumer = trace.find((event) => event.stepId === stepId && event.status === 'started');
    const binding = consumer?.inputs.find(({ port }) => port === 'baseRate');
    assert.equal(binding?.artifactId, ratePublications[0]?.artifactId);
    assert.deepEqual(binding?.source, { kind: 'step', stepId: 'calculate-base-rate' });
  }
});

test('a valid rate estimate can accompany an unsupported shipment', async () => {
  const { outputs } = await runWorkflow(deliveryCheckWorkflow, {
    inputs: {
      ...inputs,
      shipping: { ...inputs.shipping, service: 'express' },
      purchaseLimit: { ...inputs.purchaseLimit, maxTotalCents: 350 },
    },
  });
  assert.deepEqual(outputs, {
    delivery: { quoted: false },
    deliveryBudget: { baseRateWithinLimit: true },
  });
});

test('a delivery check rejects an invalid service before scheduling a handler', async () => {
  await assert.rejects(runWorkflow(deliveryCheckWorkflow, {
    inputs: { ...inputs, shipping: { ...inputs.shipping, service: 'overnight' } },
  }), (error) => error instanceof WorkflowRunError && error.phase === 'input' &&
    error.trace.every(({ status }) => status === 'skipped'));
});

test('single-node quote-delivery satisfies the delivery contract across all destination, service, allocation, and boundary baseRate combinations', async () => {
  const destinations: readonly ShippingDestination[] = ['metro', 'regional'];
  const services: readonly ShippingService[] = ['standard', 'express'];
  const allocations: readonly StockAllocation[] = [
    { allocated: false },
    { allocated: true, warehouse: 'central' },
    { allocated: true, warehouse: 'west' },
  ];
  const boundaryBaseRates = [0, 1, 200, 349, 350];

  let casesChecked = 0;
  let minQuoted = Number.POSITIVE_INFINITY;
  let maxQuoted = Number.NEGATIVE_INFINITY;
  let unquotedCount = 0;

  for (const destination of destinations) {
    for (const service of services) {
      for (const allocation of allocations) {
        for (const baseRate of boundaryBaseRates) {
          const { outputs, trace } = await runWorkflow(quoteDeliveryWorkflow, {
            inputs: { allocation, baseRate, shipping: { destination, service } },
          });
          casesChecked += 1;
          assert.deepEqual(trace.map(({ stepId, status }) => ({ stepId, status })), [
            { stepId: 'quote-delivery', status: 'started' },
            { stepId: 'quote-delivery', status: 'succeeded' },
          ]);

          const unsupported = !allocation.allocated ||
            (destination === 'regional' && service === 'express' && allocation.warehouse === 'west');
          if (unsupported) {
            assert.deepEqual(outputs.delivery, { quoted: false });
            unquotedCount += 1;
          } else {
            const expectedCents = baseRate +
              (service === 'express' ? 300 : 0) +
              (allocation.warehouse === 'west' ? 100 : 0);
            assert.ok(expectedCents >= 0 && expectedCents <= 750);
            assert.deepEqual(outputs.delivery, { quoted: true, cents: expectedCents });
            minQuoted = Math.min(minQuoted, expectedCents);
            maxQuoted = Math.max(maxQuoted, expectedCents);
          }
        }
      }
    }
  }

  assert.equal(casesChecked, destinations.length * services.length * allocations.length * boundaryBaseRates.length);
  assert.equal(minQuoted, 0);
  assert.equal(maxQuoted, 750);
  assert.equal(unquotedCount, 5 * boundaryBaseRates.length);
});

test('single-node quote-delivery rejects out-of-range baseRate and invalid inputs before running the handler', async () => {
  const validShipping = { destination: 'metro', service: 'express' };
  const validAllocation = { allocated: true, warehouse: 'west' };

  const outOfRangeBaseRates = [-1, 351, 750, 125.5];
  for (const baseRate of outOfRangeBaseRates) {
    for (const shipping of [validShipping, { destination: 'metro', service: 'standard' }]) {
      for (const allocation of [validAllocation, { allocated: true, warehouse: 'central' }]) {
        await assert.rejects(runWorkflow(quoteDeliveryWorkflow, {
          inputs: { allocation, baseRate, shipping },
        }), (error) => error instanceof WorkflowRunError && error.phase === 'input' &&
          error.trace.length === 1 && error.trace.every(({ status }) => status === 'skipped'));
      }
    }
  }

  const invalidCases = [
    { allocation: validAllocation, baseRate: 200, shipping: { destination: 'international', service: 'standard' } },
    { allocation: validAllocation, baseRate: 200, shipping: { destination: 'metro', service: 'overnight' } },
    { allocation: { allocated: true, warehouse: 'east' }, baseRate: 200, shipping: validShipping },
    { allocation: { allocated: false, warehouse: 'central' }, baseRate: 200, shipping: validShipping },
  ];
  for (const invalidInputs of invalidCases) {
    await assert.rejects(runWorkflow(quoteDeliveryWorkflow, {
      inputs: invalidInputs,
    }), (error) => error instanceof WorkflowRunError && error.phase === 'input' &&
      error.trace.length === 1 && error.trace.every(({ status }) => status === 'skipped'));
  }
});

test('delivery step contracts reject out-of-range outputs from type-compatible handlers', async () => {
  const outOfRangeRate: CalculateBaseRate = () => ({ baseRate: 351 });
  const rateWorkflow = compileWorkflow({
    inputs: { shipping: shippingArtifact },
    steps: [defineStep({ ...calculateBaseRateContract, run: outOfRangeRate })],
    outputs: { baseRate: baseRateArtifact },
  });
  await assert.rejects(runWorkflow(rateWorkflow, {
    inputs: { shipping: { destination: 'regional', service: 'standard' } },
  }), (error) => error instanceof WorkflowRunError && error.phase === 'step' &&
    error.trace.some(({ stepId, status }) => stepId === 'calculate-base-rate' && status === 'failed'));

  const outOfRangeQuote: QuoteDelivery = () => ({ delivery: { quoted: true, cents: 751 } });
  const quoteWorkflow = compileWorkflow({
    inputs: { allocation: allocationArtifact, baseRate: baseRateArtifact, shipping: shippingArtifact },
    steps: [defineStep({ ...quoteDeliveryContract, run: outOfRangeQuote })],
    outputs: { delivery: deliveryArtifact },
  });
  await assert.rejects(runWorkflow(quoteWorkflow, {
    inputs: {
      allocation: { allocated: true, warehouse: 'west' },
      baseRate: 350,
      shipping: { destination: 'metro', service: 'express' },
    },
  }), (error) => error instanceof WorkflowRunError && error.phase === 'step' &&
    error.trace.some(({ stepId, status }) => stepId === 'quote-delivery' && status === 'failed'));
});
