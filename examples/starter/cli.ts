import { WorkflowRunError } from '@typicalday/owenbound';
import { evaluateRequest } from './starter.ts';

async function main(args: string[]): Promise<number> {
  const [body] = args;
  if (args.length !== 1 || body === undefined) {
    console.error('Usage: node --experimental-strip-types examples/starter/cli.ts \'{"requestId":"req-1001","category":"standard","amountCents":4500,"summary":"Provision staging worker quota for load test"}\'');
    return 2;
  }

  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    console.error('Expected a JSON argument.');
    return 2;
  }

  try {
    const decision = await evaluateRequest(payload);
    console.log(JSON.stringify(decision));
    return decision.approved ? 0 : 3;
  } catch (error) {
    if (error instanceof WorkflowRunError && error.phase === 'input') {
      console.error('Invalid request payload.');
      return 2;
    }
    throw error;
  }
}

process.exitCode = await main(process.argv.slice(2));
