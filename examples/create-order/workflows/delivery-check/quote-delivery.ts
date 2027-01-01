import { compileWorkflow, StepDefinition } from '@typicalday/owenbound';
import { allocation, delivery } from '../../application/artifacts.ts';
import { baseRate, shipping } from '../../domains/delivery/artifacts.ts';
import { quoteDeliveryContract } from '../../application/steps/quote-delivery/contract.ts';
import { quoteDelivery } from '../../application/steps/quote-delivery/run.ts';

export const quoteDeliveryWorkflow = compileWorkflow({
  inputs: { allocation, baseRate, shipping },
  steps: [
    new StepDefinition({ ...quoteDeliveryContract, run: quoteDelivery }),
  ],
  outputs: { delivery },
});
