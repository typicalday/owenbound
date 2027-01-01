import { ArtifactDefinition } from '@typicalday/owenbound/artifact';
import type { IncomingRequest, RequestAssessment, RequestDecision } from './interfaces.ts';
import { assessmentSchema, decisionSchema, requestSchema } from './schemas.ts';

export const incomingRequest = new ArtifactDefinition<IncomingRequest>('starter.request', requestSchema);
export const requestAssessment = new ArtifactDefinition<RequestAssessment>('starter.assessment', assessmentSchema);
export const requestDecision = new ArtifactDefinition<RequestDecision>('starter.decision', decisionSchema);
