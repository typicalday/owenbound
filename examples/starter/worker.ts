import { WorkflowRunError } from '@typicalday/owenbound';
import { evaluateRequest } from './starter.ts';

export const worker = {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== 'POST' || url.pathname !== '/requests') {
      return Response.json({ error: 'Not found.' }, { status: 404 });
    }

    let payload: unknown;
    try {
      payload = await request.json();
    } catch {
      return Response.json({ error: 'Expected a JSON request body.' }, { status: 400 });
    }

    try {
      const decision = await evaluateRequest(payload, { signal: request.signal });
      return Response.json(decision, { status: decision.approved ? 200 : 409 });
    } catch (error) {
      if (error instanceof WorkflowRunError && error.phase === 'input') {
        return Response.json({ error: 'Invalid request payload.' }, { status: 400 });
      }
      throw error;
    }
  },
};

export default worker;
