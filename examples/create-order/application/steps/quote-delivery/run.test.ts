import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { StockAllocation } from '../../interfaces.ts';
import type { OrderShipping, ShippingDestination, ShippingService } from '../../../domains/delivery/interfaces.ts';
import { quoteDelivery } from './run.ts';

const shipping: OrderShipping = { destination: 'metro', service: 'standard' };
const central: StockAllocation = { allocated: true, warehouse: 'central' };
const west: StockAllocation = { allocated: true, warehouse: 'west' };

test('adds the applicable surcharges to the supplied base rate', async () => {
  const signal = new AbortController().signal;
  assert.deepEqual(await quoteDelivery({ inputs: { shipping, allocation: central, baseRate: 125 }, signal }),
    { delivery: { quoted: true, cents: 125 } });
  assert.deepEqual(await quoteDelivery({ inputs: { shipping, allocation: west, baseRate: 125 }, signal }),
    { delivery: { quoted: true, cents: 225 } });
  assert.deepEqual(await quoteDelivery({
    inputs: { shipping: { ...shipping, service: 'express' }, allocation: central, baseRate: 125 }, signal,
  }), { delivery: { quoted: true, cents: 425 } });
});

test('leaves delivery unquoted without allocation or for an unsupported service', async () => {
  const signal = new AbortController().signal;
  assert.deepEqual(await quoteDelivery({ inputs: { shipping, allocation: { allocated: false }, baseRate: 125 }, signal }),
    { delivery: { quoted: false } });
  const regionalExpress: OrderShipping = { destination: 'regional', service: 'express' };
  assert.deepEqual(await quoteDelivery({ inputs: { shipping: regionalExpress, allocation: west, baseRate: 125 }, signal }),
    { delivery: { quoted: false } });
});

test('keeps every valid destination, service, allocation, and boundary base rate within 0..750 cents or unquoted', async () => {
  const signal = new AbortController().signal;
  const destinations: readonly ShippingDestination[] = ['metro', 'regional'];
  const services: readonly ShippingService[] = ['standard', 'express'];
  const allocations: readonly StockAllocation[] = [{ allocated: false }, central, west];
  const boundaryBaseRates = [0, 1, 200, 349, 350];

  let minQuoted = Infinity;
  let maxQuoted = -Infinity;
  for (const destination of destinations) {
    for (const service of services) {
      for (const allocation of allocations) {
        for (const baseRate of boundaryBaseRates) {
          const result = await quoteDelivery({ inputs: { shipping: { destination, service }, allocation, baseRate }, signal });
          const unsupported = !allocation.allocated ||
            (destination === 'regional' && service === 'express' && allocation.warehouse === 'west');
          if (unsupported) {
            assert.deepEqual(result, { delivery: { quoted: false } });
          } else {
            const expectedCents = baseRate +
              (service === 'express' ? 300 : 0) +
              (allocation.warehouse === 'west' ? 100 : 0);
            assert.ok(expectedCents >= 0 && expectedCents <= 750);
            assert.deepEqual(result, { delivery: { quoted: true, cents: expectedCents } });
            minQuoted = Math.min(minQuoted, expectedCents);
            maxQuoted = Math.max(maxQuoted, expectedCents);
          }
        }
      }
    }
  }
  assert.equal(minQuoted, 0);
  assert.equal(maxQuoted, 750);
});
