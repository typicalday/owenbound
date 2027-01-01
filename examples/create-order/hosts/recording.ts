import { createInvocationRecorder } from '@typicalday/owenbound/recording';
import type { RecordingPolicy, RecordingSink } from '@typicalday/owenbound/recording';
import { orderWorkflow } from '../workflows/order/workflow.ts';

export interface RecordingOptions {
  readonly policy: RecordingPolicy;
  readonly save: RecordingSink['write'];
}

export function startInvocation(entrypoint: string, policy: RecordingPolicy) {
  return createInvocationRecorder({
    entrypoint,
    workflowName: 'createOrder',
    workflowRevision: '1',
    workflow: orderWorkflow,
    policy,
  });
}
