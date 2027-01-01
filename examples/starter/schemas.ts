import type { JsonSchema } from '@typicalday/owenbound/artifact';

const requestIdSchema = {
  type: 'string',
  minLength: 1,
  maxLength: 64,
  pattern: '^[a-zA-Z0-9][a-zA-Z0-9._-]*$',
};

const amountCentsSchema = {
  type: 'integer',
  minimum: 1,
  maximum: 1_000_000,
};

const categorySchema = {
  enum: ['standard', 'privileged'],
};

const riskSchema = {
  enum: ['low', 'elevated', 'high'],
};

const approvedRiskSchema = {
  enum: ['low', 'elevated'],
};

const refusalReasonSchema = {
  enum: ['high-risk', 'over-limit', 'insufficient-summary'],
};

export const requestSchema: JsonSchema = {
  type: 'object',
  properties: {
    requestId: requestIdSchema,
    category: categorySchema,
    amountCents: amountCentsSchema,
    summary: { type: 'string', pattern: '\\S', maxLength: 240 },
  },
  required: ['requestId', 'category', 'amountCents', 'summary'],
  additionalProperties: false,
};

export const assessmentSchema: JsonSchema = {
  type: 'object',
  properties: {
    risk: riskSchema,
    autoApproveLimitCents: amountCentsSchema,
    withinLimit: { type: 'boolean' },
    summaryComplete: { type: 'boolean' },
  },
  required: ['risk', 'autoApproveLimitCents', 'withinLimit', 'summaryComplete'],
  additionalProperties: false,
};

export const decisionSchema: JsonSchema = {
  oneOf: [
    {
      type: 'object',
      properties: {
        approved: { const: true },
        requestId: requestIdSchema,
        risk: approvedRiskSchema,
        approvedCents: amountCentsSchema,
      },
      required: ['approved', 'requestId', 'risk', 'approvedCents'],
      additionalProperties: false,
    },
    {
      type: 'object',
      properties: {
        approved: { const: false },
        requestId: requestIdSchema,
        reason: refusalReasonSchema,
      },
      required: ['approved', 'requestId', 'reason'],
      additionalProperties: false,
    },
  ],
};
