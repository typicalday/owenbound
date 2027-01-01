import { runWorkflow } from '@typicalday/owenbound';
import type { InvocationRecorder, TraceEvent } from '@typicalday/owenbound';
import type { RequestDecision } from './interfaces.ts';
import { starterWorkflow } from './workflow.ts';

export async function evaluateRequest(
  request: unknown,
  options?: {
    readonly signal?: AbortSignal;
    readonly onTrace?: (event: TraceEvent) => void | PromiseLike<void>;
    readonly recording?: InvocationRecorder;
  },
): Promise<RequestDecision> {
  const { outputs } = await runWorkflow(starterWorkflow, {
    ...options,
    inputs: { request },
  });
  return outputs.decision;
}
