import type { Step } from '@typicalday/owenbound/step-api';
import { incomingRequest, requestAssessment, requestDecision } from '../../artifacts.ts';

export const decideRequestStep = {
  id: 'decide-request',
  inputs: { request: incomingRequest, assessment: requestAssessment },
  outputs: { decision: requestDecision },
};

export type DecideRequestHandler = Step<
  typeof decideRequestStep.inputs,
  typeof decideRequestStep.outputs
>['run'];
