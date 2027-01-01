import type { Step } from '@typicalday/owenbound/step-api';
import { merchandise, offer, items } from '../../artifacts.ts';

export const priceOrderContract = { id: 'price-order', inputs: { items, offer }, outputs: { merchandise } };
export type PriceOrder = Step<typeof priceOrderContract.inputs, typeof priceOrderContract.outputs>['run'];
