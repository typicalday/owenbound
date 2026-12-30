export type RequestCategory = 'standard' | 'privileged';

export type RiskLevel = 'low' | 'elevated' | 'high';

export type RefusalReason = 'high-risk' | 'over-limit' | 'insufficient-summary';

export interface IncomingRequest {
  requestId: string;
  category: RequestCategory;
  amountCents: number;
  summary: string;
}

export interface RequestAssessment {
  risk: RiskLevel;
  autoApproveLimitCents: number;
  withinLimit: boolean;
  summaryComplete: boolean;
}

export type RequestDecision =
  | {
      approved: true;
      requestId: string;
      risk: Exclude<RiskLevel, 'high'>;
      approvedCents: number;
    }
  | {
      approved: false;
      requestId: string;
      reason: RefusalReason;
    };
