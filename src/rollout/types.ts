import type { ArtifactMap, ArtifactValues, DeepReadonly, RuntimeClock, Step, StepContext } from '../core/index.ts';
import type { ReceiptHasher, Sha256Digest } from '../verification/index.ts';

export const ROLLOUT_TELEMETRY_SCHEMA = 'owenbound.rollout-telemetry.v1' as const;
export const DEFAULT_ROLLOUT_COMPARE_BYTES = 64 * 1024;
export const MAX_ROLLOUT_COMPARE_BYTES = 1024 * 1024;
export const UINT32_RANGE = 0x1_0000_0000;

export type RolloutMode = 'legacy' | 'compare' | 'candidate';

export type RolloutBranchStatus = 'succeeded' | 'failed' | 'timed-out' | 'aborted' | 'skipped';

export type RolloutComparisonOutcome =
  | 'not-run'
  | 'match'
  | 'mismatch'
  | 'budget-exceeded'
  | 'candidate-error'
  | 'candidate-timeout'
  | 'candidate-aborted'
  | 'legacy-error';

export interface RolloutSampleDecision {
  readonly digest: Sha256Digest;
  readonly bucket: number;
  readonly unit: number;
  readonly sampled: boolean;
}

/**
 * Metadata-only rollout telemetry event.
 * Never includes step input values, output values, or raw error messages.
 */
export interface RolloutTelemetryEventV1 {
  readonly schema: typeof ROLLOUT_TELEMETRY_SCHEMA;
  readonly rolloutId: string;
  readonly stepId: string;
  readonly mode: RolloutMode;
  readonly servedBy: 'legacy' | 'candidate';
  readonly sampled: boolean;
  readonly sampleRate: number;
  readonly sampleBucket: number | null;
  readonly candidateExecuted: boolean;
  readonly legacyStatus: Exclude<RolloutBranchStatus, 'timed-out'>;
  readonly candidateStatus: RolloutBranchStatus;
  readonly comparison: RolloutComparisonOutcome;
  readonly legacyDurationMs: number | null;
  readonly candidateDurationMs: number | null;
  readonly legacyBytes: number | null;
  readonly candidateBytes: number | null;
  readonly maxCompareBytes: number;
  readonly legacyOutputDigest: Sha256Digest | null;
  readonly candidateOutputDigest: Sha256Digest | null;
  readonly differingPorts: readonly string[];
  readonly legacyErrorName: string | null;
  readonly candidateErrorName: string | null;
  readonly fallbackApplied: boolean;
}

export interface RolloutPolicySnapshot {
  readonly rolloutId: string;
  readonly mode: RolloutMode;
  readonly sampleRate: number;
  readonly candidateTimeoutMs: number | null;
  readonly maxCompareBytes: number;
  readonly fallbackToLegacyOnError: boolean;
}

export interface RolloutPolicyUpdate {
  readonly mode?: RolloutMode;
  readonly sampleRate?: number;
  readonly candidateTimeoutMs?: number | null;
  readonly maxCompareBytes?: number;
  readonly fallbackToLegacyOnError?: boolean;
}

export interface RolloutStatsSnapshot {
  readonly total: number;
  readonly legacyServed: number;
  readonly candidateServed: number;
  readonly candidateExecuted: number;
  readonly comparisons: number;
  readonly matches: number;
  readonly mismatches: number;
  readonly budgetExceeded: number;
  readonly candidateErrors: number;
  readonly candidateTimeouts: number;
  readonly fallbacks: number;
}

export interface RolloutControllerConfig {
  readonly rolloutId: string;
  readonly mode: RolloutMode;
  readonly sampleRate?: number;
  readonly candidateTimeoutMs?: number;
  readonly maxCompareBytes?: number;
  readonly fallbackToLegacyOnError?: boolean;
  readonly hasher?: ReceiptHasher;
  readonly clock?: RuntimeClock | (() => number);
  readonly onTelemetry?: (event: RolloutTelemetryEventV1) => void | PromiseLike<void>;
}

export interface RolloutExecuteParams<Inputs extends ArtifactMap, Outputs extends ArtifactMap> {
  readonly stepId: string;
  readonly legacy: Step<Inputs, Outputs>['run'];
  readonly candidate: Step<Inputs, Outputs>['run'];
  readonly context: StepContext<Inputs>;
  readonly samplingKey?: unknown;
}

export interface WrapStepOptions<Inputs extends ArtifactMap> {
  readonly getSamplingKey?: (inputs: DeepReadonly<ArtifactValues<Inputs>>) => unknown;
  readonly moduleId?: string;
  readonly moduleRevision?: string;
}

export interface RolloutController {
  getPolicy(): RolloutPolicySnapshot;
  updatePolicy(update: RolloutPolicyUpdate): RolloutPolicySnapshot;
  getStats(): RolloutStatsSnapshot;
  evaluateSample(stepId: string, samplingInput: unknown): Promise<RolloutSampleDecision>;
  execute<Inputs extends ArtifactMap, Outputs extends ArtifactMap>(
    params: RolloutExecuteParams<Inputs, Outputs>,
  ): Promise<DeepReadonly<ArtifactValues<Outputs>>>;
  wrapStep<Inputs extends ArtifactMap, Outputs extends ArtifactMap>(
    legacy: Step<Inputs, Outputs>,
    candidate: Step<Inputs, Outputs> | Step<Inputs, Outputs>['run'],
    options?: WrapStepOptions<Inputs>,
  ): Step<Inputs, Outputs>;
}
