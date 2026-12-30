import type { Step } from '@typicalday/owenflow/step-api';
import { incomingRequest, requestAssessment } from '../../artifacts.ts';

export const assessRequestStep = {
  id: 'assess-request',
  inputs: { request: incomingRequest },
  outputs: { assessment: requestAssessment },
};

export type AssessRequestHandler = Step<
  typeof assessRequestStep.inputs,
  typeof assessRequestStep.outputs
>['run'];
