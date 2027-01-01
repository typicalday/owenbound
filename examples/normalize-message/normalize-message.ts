import { runWorkflow } from '@typicalday/owenbound';
import { normalizeWorkflow } from './workflow.ts';

export async function normalizeMessage(request: unknown, signal?: AbortSignal) {
  const { outputs } = await runWorkflow(normalizeWorkflow, {
    inputs: { request },
    ...(signal === undefined ? {} : { signal }),
  });
  return outputs.result;
}
