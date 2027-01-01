import { compileWorkflow, StepDefinition } from '@typicalday/owenbound';
import { incomingRequest, requestDecision } from './artifacts.ts';
import { assessRequestStep } from './steps/assess-request/contract.ts';
import { assessRequest } from './steps/assess-request/run.ts';
import { decideRequestStep } from './steps/decide-request/contract.ts';
import { decideRequest } from './steps/decide-request/run.ts';

export const starterWorkflow = compileWorkflow({
  inputs: { request: incomingRequest },
  steps: [
    new StepDefinition({ ...assessRequestStep, run: assessRequest }),
    new StepDefinition({ ...decideRequestStep, run: decideRequest }),
  ],
  outputs: { decision: requestDecision },
});
