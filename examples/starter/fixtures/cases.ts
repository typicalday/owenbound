import type { IncomingRequest, RequestDecision } from '../interfaces.ts';

export interface StarterFixtureCase {
  readonly name: string;
  readonly fixtureFile: string;
  readonly input: IncomingRequest;
  readonly expected: RequestDecision;
  readonly httpStatus: 200 | 409;
  readonly cliExitCode: 0 | 3;
}

export const starterCases: readonly StarterFixtureCase[] = [
  {
    name: 'approved standard request',
    fixtureFile: 'approve.json',
    input: {
      requestId: 'req-1001',
      category: 'standard',
      amountCents: 4500,
      summary: 'Provision staging worker quota for load test',
    },
    expected: {
      approved: true,
      requestId: 'req-1001',
      risk: 'low',
      approvedCents: 4500,
    },
    httpStatus: 200,
    cliExitCode: 0,
  },
  {
    name: 'refused over-limit request',
    fixtureFile: 'refuse-over-limit.json',
    input: {
      requestId: 'req-1003',
      category: 'standard',
      amountCents: 25001,
      summary: 'Expand staging cluster beyond auto-approve cap',
    },
    expected: {
      approved: false,
      requestId: 'req-1003',
      reason: 'over-limit',
    },
    httpStatus: 409,
    cliExitCode: 3,
  },
  {
    name: 'refused high-risk request',
    fixtureFile: 'refuse-high-risk.json',
    input: {
      requestId: 'req-1004',
      category: 'privileged',
      amountCents: 12000,
      summary: 'Rotate production signing keys for release',
    },
    expected: {
      approved: false,
      requestId: 'req-1004',
      reason: 'high-risk',
    },
    httpStatus: 409,
    cliExitCode: 3,
  },
  {
    name: 'refused insufficient-summary request',
    fixtureFile: 'refuse-summary.json',
    input: {
      requestId: 'req-1005',
      category: 'standard',
      amountCents: 3000,
      summary: 'urgent',
    },
    expected: {
      approved: false,
      requestId: 'req-1005',
      reason: 'insufficient-summary',
    },
    httpStatus: 409,
    cliExitCode: 3,
  },
];
