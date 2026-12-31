import type { ArtifactMap, ArtifactValues, DeepReadonly, RuntimeClock, Step, StepContext } from '../core/index.ts';
import { snapshotJson } from '../core/json.ts';
import { capturedJsonSize } from '../recording/byte-budget.ts';
import type { RecordedJsonValue } from '../recording/types.ts';
import { canonicalDigest, extractSha256Hex } from '../verification/index.ts';
import type { ReceiptHasher, Sha256Digest } from '../verification/index.ts';
import {
  DEFAULT_ROLLOUT_COMPARE_BYTES,
  MAX_ROLLOUT_COMPARE_BYTES,
  ROLLOUT_TELEMETRY_SCHEMA,
  UINT32_RANGE,
} from './types.ts';
import type {
  RolloutBranchStatus,
  RolloutComparisonOutcome,
  RolloutController,
  RolloutControllerConfig,
  RolloutExecuteParams,
  RolloutMode,
  RolloutPolicySnapshot,
  RolloutPolicyUpdate,
  RolloutSampleDecision,
  RolloutStatsSnapshot,
  RolloutTelemetryEventV1,
  WrapStepOptions,
} from './types.ts';
import { wrapStepWithRollout } from './wrap-step.ts';

const ROLLOUT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/u;
const SAFE_ERROR_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,63}$/u;
const VALID_MODES = new Set<string>(['legacy', 'compare', 'candidate']);

function assertRolloutId(value: unknown): string {
  if (typeof value !== 'string' || !ROLLOUT_ID_PATTERN.test(value)) {
    throw new TypeError('rolloutId must be a non-empty static identifier');
  }
  return value;
}

function assertMode(value: unknown): RolloutMode {
  if (typeof value !== 'string' || !VALID_MODES.has(value)) {
    throw new TypeError('rollout mode must be "legacy", "compare", or "candidate"');
  }
  return value as RolloutMode;
}

function assertSampleRate(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) {
    throw new TypeError('rollout sampleRate must be a finite number between 0 and 1');
  }
  return value === 0 ? 0 : value;
}

function assertCandidateTimeoutMs(value: unknown): number | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new TypeError('rollout candidateTimeoutMs must be a positive finite number');
  }
  return value;
}

function assertMaxCompareBytes(value: unknown): number {
  if (value === undefined) return DEFAULT_ROLLOUT_COMPARE_BYTES;
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > MAX_ROLLOUT_COMPARE_BYTES
  ) {
    throw new TypeError(`rollout maxCompareBytes must be an integer between 1 and ${MAX_ROLLOUT_COMPARE_BYTES}`);
  }
  return value;
}

function resolveClock(clock: RuntimeClock | (() => number) | undefined): () => number {
  if (clock === undefined) return () => performance.now();
  const read = typeof clock === 'function'
    ? clock
    : clock !== null && typeof clock === 'object' && typeof clock.now === 'function'
      ? () => clock.now()
      : undefined;
  if (read === undefined) {
    throw new TypeError('rollout clock must be a function or an object with a now() method');
  }
  return () => {
    const value = read();
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      throw new TypeError('rollout clock must return a finite number');
    }
    return value;
  };
}

function sanitizeErrorName(error: unknown): string {
  if (error instanceof Error && typeof error.name === 'string' && SAFE_ERROR_NAME_PATTERN.test(error.name)) {
    return error.name;
  }
  return 'Error';
}

function isAbortLikeError(error: unknown): boolean {
  if (error instanceof Error) {
    return error.name === 'AbortError' || error.name === 'TimeoutError';
  }
  return false;
}

function createAbortError(signal: AbortSignal, fallbackMessage: string): Error {
  const reason: unknown = signal.reason;
  if (reason instanceof Error) return reason;
  const err = new Error(fallbackMessage);
  err.name = 'AbortError';
  return err;
}

function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    void promise.catch(ignoreRejection);
    return Promise.reject(createAbortError(signal, 'Rollout candidate execution aborted'));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      reject(createAbortError(signal, 'Rollout candidate execution aborted'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener('abort', onAbort);
        reject(error);
      },
    );
  });
}

function ignoreRejection(): void {}

/**
 * Derive a deterministic unsigned 32-bit sample bucket from the canonical RFC 8785 + SHA-256 digest.
 */
export async function computeRolloutSampleBucket(
  value: unknown,
  hasher?: ReceiptHasher,
): Promise<{ readonly digest: Sha256Digest; readonly bucket: number; readonly unit: number }> {
  const digest = await canonicalDigest(value, hasher);
  const hex = extractSha256Hex(digest);
  const bucket = Number.parseInt(hex.slice(0, 8), 16) >>> 0;
  return Object.freeze({
    digest,
    bucket,
    unit: bucket / UINT32_RANGE,
  });
}

/**
 * Deterministic uint32 threshold test: `sampleRate = 0` never samples, `sampleRate = 1` always samples.
 */
export function isRolloutSampled(bucket: number, sampleRate: number): boolean {
  const rate = assertSampleRate(sampleRate);
  if (!Number.isInteger(bucket) || bucket < 0 || bucket >= UINT32_RANGE) {
    throw new TypeError('bucket must be an unsigned 32-bit integer');
  }
  if (rate === 0) return false;
  if (rate === 1) return true;
  return bucket / UINT32_RANGE < rate;
}

function compareCodeUnits(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index++) {
    const diff = left.charCodeAt(index) - right.charCodeAt(index);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

function measureJsonValue(
  value: unknown,
  limit: number,
  context: string,
): { readonly snapshot: RecordedJsonValue; readonly bytes: number } | { readonly snapshot: null; readonly bytes: null } {
  try {
    const snapshot = snapshotJson(value, context) as RecordedJsonValue;
    const bytes = capturedJsonSize(snapshot, limit);
    if (bytes === null) {
      return { snapshot: null, bytes: null };
    }
    return { snapshot, bytes };
  } catch {
    return { snapshot: null, bytes: null };
  }
}

async function computeDifferingPorts(
  legacySnapshot: RecordedJsonValue,
  candidateSnapshot: RecordedJsonValue,
  hasher?: ReceiptHasher,
): Promise<readonly string[]> {
  if (
    legacySnapshot === null ||
    candidateSnapshot === null ||
    typeof legacySnapshot !== 'object' ||
    typeof candidateSnapshot !== 'object' ||
    Array.isArray(legacySnapshot) ||
    Array.isArray(candidateSnapshot)
  ) {
    return Object.freeze([]);
  }
  const legacyRecord = legacySnapshot as Readonly<Record<string, RecordedJsonValue>>;
  const candidateRecord = candidateSnapshot as Readonly<Record<string, RecordedJsonValue>>;
  const keys = [...new Set([...Object.keys(legacyRecord), ...Object.keys(candidateRecord)])].sort(compareCodeUnits);
  const differing: string[] = [];
  for (const key of keys) {
    const hasLegacy = Object.hasOwn(legacyRecord, key);
    const hasCandidate = Object.hasOwn(candidateRecord, key);
    if (!hasLegacy || !hasCandidate) {
      differing.push(key);
      continue;
    }
    const leftDigest = await canonicalDigest(legacyRecord[key], hasher);
    const rightDigest = await canonicalDigest(candidateRecord[key], hasher);
    if (leftDigest !== rightDigest) {
      differing.push(key);
    }
  }
  return Object.freeze(differing);
}

interface CandidateAttemptResult<T> {
  readonly status: Exclude<RolloutBranchStatus, 'skipped'>;
  readonly value?: T;
  readonly error?: unknown;
  readonly errorName: string | null;
  readonly durationMs: number;
}

async function runCandidateBounded<Inputs extends ArtifactMap, Outputs extends ArtifactMap>(params: {
  readonly candidate: Step<Inputs, Outputs>['run'];
  readonly inputs: DeepReadonly<ArtifactValues<Inputs>>;
  readonly parentSignal: AbortSignal;
  readonly cancelSignal?: AbortSignal;
  readonly timeoutMs: number | null;
  readonly readNow: () => number;
}): Promise<CandidateAttemptResult<DeepReadonly<ArtifactValues<Outputs>>>> {
  const timeoutSignal = params.timeoutMs !== null ? AbortSignal.timeout(params.timeoutMs) : undefined;
  const signals: AbortSignal[] = [params.parentSignal];
  if (params.cancelSignal !== undefined) signals.push(params.cancelSignal);
  if (timeoutSignal !== undefined) signals.push(timeoutSignal);
  const combinedSignal = signals.length === 1 ? signals[0]! : AbortSignal.any(signals);

  const startedAt = params.readNow();
  const execution = Promise.resolve().then(() =>
    params.candidate(Object.freeze({ inputs: params.inputs, signal: combinedSignal })),
  );
  // Prevent unhandled rejection if raceWithAbort settles first on timeout/cancel.
  void execution.catch(ignoreRejection);

  try {
    const value = await raceWithAbort(execution, combinedSignal);
    const durationMs = Math.max(0, params.readNow() - startedAt);
    return {
      status: 'succeeded',
      value,
      errorName: null,
      durationMs,
    };
  } catch (error) {
    const durationMs = Math.max(0, params.readNow() - startedAt);
    if (timeoutSignal?.aborted && !params.parentSignal.aborted) {
      return {
        status: 'timed-out',
        error,
        errorName: 'TimeoutError',
        durationMs,
      };
    }
    if (params.parentSignal.aborted || params.cancelSignal?.aborted || isAbortLikeError(error)) {
      return {
        status: 'aborted',
        error,
        errorName: sanitizeErrorName(error),
        durationMs,
      };
    }
    return {
      status: 'failed',
      error,
      errorName: sanitizeErrorName(error),
      durationMs,
    };
  }
}

export function createRolloutController(config: RolloutControllerConfig): RolloutController {
  if (config === null || typeof config !== 'object' || Array.isArray(config)) {
    throw new TypeError('createRolloutController requires a configuration object');
  }
  const rolloutId = assertRolloutId(config.rolloutId);
  let mode = assertMode(config.mode);
  let sampleRate = assertSampleRate(config.sampleRate ?? 1);
  let candidateTimeoutMs = assertCandidateTimeoutMs(config.candidateTimeoutMs);
  let maxCompareBytes = assertMaxCompareBytes(config.maxCompareBytes);
  let fallbackToLegacyOnError = Boolean(config.fallbackToLegacyOnError ?? false);
  const hasher = config.hasher;
  if (hasher !== undefined && (hasher === null || typeof hasher !== 'object' || typeof hasher.sha256 !== 'function')) {
    throw new TypeError('rollout hasher must provide sha256()');
  }
  const readNow = resolveClock(config.clock);
  const onTelemetry = config.onTelemetry;
  if (onTelemetry !== undefined && typeof onTelemetry !== 'function') {
    throw new TypeError('rollout onTelemetry must be a function');
  }

  const stats = {
    total: 0,
    legacyServed: 0,
    candidateServed: 0,
    candidateExecuted: 0,
    comparisons: 0,
    matches: 0,
    mismatches: 0,
    budgetExceeded: 0,
    candidateErrors: 0,
    candidateTimeouts: 0,
    fallbacks: 0,
  };

  function emitTelemetry(event: RolloutTelemetryEventV1): void {
    const frozen = Object.freeze(event);
    stats.total += 1;
    if (frozen.servedBy === 'legacy') stats.legacyServed += 1;
    else stats.candidateServed += 1;
    if (frozen.candidateExecuted) stats.candidateExecuted += 1;
    if (frozen.comparison === 'match') {
      stats.comparisons += 1;
      stats.matches += 1;
    } else if (frozen.comparison === 'mismatch') {
      stats.comparisons += 1;
      stats.mismatches += 1;
    } else if (frozen.comparison === 'budget-exceeded') {
      stats.comparisons += 1;
      stats.budgetExceeded += 1;
    }
    if (frozen.candidateStatus === 'failed') stats.candidateErrors += 1;
    if (frozen.candidateStatus === 'timed-out') stats.candidateTimeouts += 1;
    if (frozen.fallbackApplied) stats.fallbacks += 1;

    if (onTelemetry === undefined) return;
    try {
      const completion = onTelemetry(frozen);
      if (completion !== undefined) {
        void Promise.resolve(completion).catch(ignoreRejection);
      }
    } catch {
      // Telemetry observers must never break rollout execution.
    }
  }

  async function evaluateSample(stepId: string, samplingInput: unknown): Promise<RolloutSampleDecision> {
    const currentRate = sampleRate;
    const payload = {
      rolloutId,
      stepId,
      key: samplingInput,
    };
    const { digest, bucket, unit } = await computeRolloutSampleBucket(payload, hasher);
    const sampled = isRolloutSampled(bucket, currentRate);
    return Object.freeze({ digest, bucket, unit, sampled });
  }

  const controller: RolloutController = {
    getPolicy(): RolloutPolicySnapshot {
      return Object.freeze({
        rolloutId,
        mode,
        sampleRate,
        candidateTimeoutMs,
        maxCompareBytes,
        fallbackToLegacyOnError,
      });
    },

    updatePolicy(update: RolloutPolicyUpdate): RolloutPolicySnapshot {
      if (update === null || typeof update !== 'object' || Array.isArray(update)) {
        throw new TypeError('updatePolicy requires an object');
      }
      const nextMode = update.mode !== undefined ? assertMode(update.mode) : mode;
      const nextRate = update.sampleRate !== undefined ? assertSampleRate(update.sampleRate) : sampleRate;
      const nextTimeout = update.candidateTimeoutMs !== undefined
        ? assertCandidateTimeoutMs(update.candidateTimeoutMs)
        : candidateTimeoutMs;
      const nextMaxBytes = update.maxCompareBytes !== undefined
        ? assertMaxCompareBytes(update.maxCompareBytes)
        : maxCompareBytes;
      const nextFallback = update.fallbackToLegacyOnError !== undefined
        ? Boolean(update.fallbackToLegacyOnError)
        : fallbackToLegacyOnError;

      mode = nextMode;
      sampleRate = nextRate;
      candidateTimeoutMs = nextTimeout;
      maxCompareBytes = nextMaxBytes;
      fallbackToLegacyOnError = nextFallback;

      return controller.getPolicy();
    },

    getStats(): RolloutStatsSnapshot {
      return Object.freeze({ ...stats });
    },

    evaluateSample,

    async execute<Inputs extends ArtifactMap, Outputs extends ArtifactMap>(
      params: RolloutExecuteParams<Inputs, Outputs>,
    ): Promise<DeepReadonly<ArtifactValues<Outputs>>> {
      const { stepId, legacy, candidate, context } = params;
      const activeMode = mode;
      const activeSampleRate = sampleRate;
      const activeTimeoutMs = candidateTimeoutMs;
      const activeMaxCompareBytes = maxCompareBytes;
      const activeFallback = fallbackToLegacyOnError;

      // Mode 1: legacy only — never invoke candidate.
      if (activeMode === 'legacy') {
        const startedAt = readNow();
        try {
          const result = await legacy(context);
          const legacyDurationMs = Math.max(0, readNow() - startedAt);
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: false,
            sampleRate: activeSampleRate,
            sampleBucket: null,
            candidateExecuted: false,
            legacyStatus: 'succeeded',
            candidateStatus: 'skipped',
            comparison: 'not-run',
            legacyDurationMs,
            candidateDurationMs: null,
            legacyBytes: null,
            candidateBytes: null,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: null,
            candidateErrorName: null,
            fallbackApplied: false,
          });
          return result;
        } catch (error) {
          const legacyDurationMs = Math.max(0, readNow() - startedAt);
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: false,
            sampleRate: activeSampleRate,
            sampleBucket: null,
            candidateExecuted: false,
            legacyStatus: context.signal.aborted ? 'aborted' : 'failed',
            candidateStatus: 'skipped',
            comparison: 'legacy-error',
            legacyDurationMs,
            candidateDurationMs: null,
            legacyBytes: null,
            candidateBytes: null,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: sanitizeErrorName(error),
            candidateErrorName: null,
            fallbackApplied: false,
          });
          throw error;
        }
      }

      // Compute deterministic uint32 sample bucket via canonicalDigest.
      const samplingInput = params.samplingKey !== undefined ? params.samplingKey : context.inputs;
      const sampleDecision = await evaluateSample(stepId, samplingInput);

      // Mode 2: compare (shadow) — legacy is ALWAYS authoritative; candidate runs on sampled requests.
      if (activeMode === 'compare') {
        if (!sampleDecision.sampled) {
          const startedAt = readNow();
          try {
            const result = await legacy(context);
            const legacyDurationMs = Math.max(0, readNow() - startedAt);
            emitTelemetry({
              schema: ROLLOUT_TELEMETRY_SCHEMA,
              rolloutId,
              stepId,
              mode: activeMode,
              servedBy: 'legacy',
              sampled: false,
              sampleRate: activeSampleRate,
              sampleBucket: sampleDecision.bucket,
              candidateExecuted: false,
              legacyStatus: 'succeeded',
              candidateStatus: 'skipped',
              comparison: 'not-run',
              legacyDurationMs,
              candidateDurationMs: null,
              legacyBytes: null,
              candidateBytes: null,
              maxCompareBytes: activeMaxCompareBytes,
              legacyOutputDigest: null,
              candidateOutputDigest: null,
              differingPorts: Object.freeze([]),
              legacyErrorName: null,
              candidateErrorName: null,
              fallbackApplied: false,
            });
            return result;
          } catch (error) {
            const legacyDurationMs = Math.max(0, readNow() - startedAt);
            emitTelemetry({
              schema: ROLLOUT_TELEMETRY_SCHEMA,
              rolloutId,
              stepId,
              mode: activeMode,
              servedBy: 'legacy',
              sampled: false,
              sampleRate: activeSampleRate,
              sampleBucket: sampleDecision.bucket,
              candidateExecuted: false,
              legacyStatus: context.signal.aborted ? 'aborted' : 'failed',
              candidateStatus: 'skipped',
              comparison: 'legacy-error',
              legacyDurationMs,
              candidateDurationMs: null,
              legacyBytes: null,
              candidateBytes: null,
              maxCompareBytes: activeMaxCompareBytes,
              legacyOutputDigest: null,
              candidateOutputDigest: null,
              differingPorts: Object.freeze([]),
              legacyErrorName: sanitizeErrorName(error),
              candidateErrorName: null,
              fallbackApplied: false,
            });
            throw error;
          }
        }

        const cancelCandidate = new AbortController();
        const candidatePromise = runCandidateBounded({
          candidate,
          inputs: context.inputs,
          parentSignal: context.signal,
          cancelSignal: cancelCandidate.signal,
          timeoutMs: activeTimeoutMs,
          readNow,
        });

        const legacyStartedAt = readNow();
        let legacyResult: DeepReadonly<ArtifactValues<Outputs>>;
        let legacyDurationMs: number;
        try {
          legacyResult = await legacy(context);
          legacyDurationMs = Math.max(0, readNow() - legacyStartedAt);
        } catch (legacyError) {
          legacyDurationMs = Math.max(0, readNow() - legacyStartedAt);
          cancelCandidate.abort(new Error('Legacy execution failed'));
          const candidateOutcome = await candidatePromise;
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: true,
            sampleRate: activeSampleRate,
            sampleBucket: sampleDecision.bucket,
            candidateExecuted: true,
            legacyStatus: context.signal.aborted ? 'aborted' : 'failed',
            candidateStatus: candidateOutcome.status,
            comparison: 'legacy-error',
            legacyDurationMs,
            candidateDurationMs: candidateOutcome.durationMs,
            legacyBytes: null,
            candidateBytes: null,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: sanitizeErrorName(legacyError),
            candidateErrorName: candidateOutcome.errorName,
            fallbackApplied: false,
          });
          throw legacyError;
        }

        const candidateOutcome = await candidatePromise;
        if (candidateOutcome.status !== 'succeeded') {
          const comparison: RolloutComparisonOutcome = candidateOutcome.status === 'timed-out'
            ? 'candidate-timeout'
            : candidateOutcome.status === 'aborted'
              ? 'candidate-aborted'
              : 'candidate-error';
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: true,
            sampleRate: activeSampleRate,
            sampleBucket: sampleDecision.bucket,
            candidateExecuted: true,
            legacyStatus: 'succeeded',
            candidateStatus: candidateOutcome.status,
            comparison,
            legacyDurationMs,
            candidateDurationMs: candidateOutcome.durationMs,
            legacyBytes: null,
            candidateBytes: null,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: null,
            candidateErrorName: candidateOutcome.errorName,
            fallbackApplied: false,
          });
          return legacyResult;
        }

        const legacyMeasured = measureJsonValue(legacyResult, activeMaxCompareBytes, `rollout ${stepId} legacy output`);
        const candidateMeasured = measureJsonValue(
          candidateOutcome.value,
          activeMaxCompareBytes,
          `rollout ${stepId} candidate output`,
        );

        if (legacyMeasured.snapshot === null || candidateMeasured.snapshot === null) {
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: true,
            sampleRate: activeSampleRate,
            sampleBucket: sampleDecision.bucket,
            candidateExecuted: true,
            legacyStatus: 'succeeded',
            candidateStatus: 'succeeded',
            comparison: 'budget-exceeded',
            legacyDurationMs,
            candidateDurationMs: candidateOutcome.durationMs,
            legacyBytes: legacyMeasured.bytes,
            candidateBytes: candidateMeasured.bytes,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: null,
            candidateErrorName: null,
            fallbackApplied: false,
          });
          return legacyResult;
        }

        const legacyOutputDigest = await canonicalDigest(legacyMeasured.snapshot, hasher);
        const candidateOutputDigest = await canonicalDigest(candidateMeasured.snapshot, hasher);
        const matched = legacyOutputDigest === candidateOutputDigest;
        const differingPorts = matched
          ? Object.freeze([])
          : await computeDifferingPorts(legacyMeasured.snapshot, candidateMeasured.snapshot, hasher);

        emitTelemetry({
          schema: ROLLOUT_TELEMETRY_SCHEMA,
          rolloutId,
          stepId,
          mode: activeMode,
          servedBy: 'legacy',
          sampled: true,
          sampleRate: activeSampleRate,
          sampleBucket: sampleDecision.bucket,
          candidateExecuted: true,
          legacyStatus: 'succeeded',
          candidateStatus: 'succeeded',
          comparison: matched ? 'match' : 'mismatch',
          legacyDurationMs,
          candidateDurationMs: candidateOutcome.durationMs,
          legacyBytes: legacyMeasured.bytes,
          candidateBytes: candidateMeasured.bytes,
          maxCompareBytes: activeMaxCompareBytes,
          legacyOutputDigest,
          candidateOutputDigest,
          differingPorts,
          legacyErrorName: null,
          candidateErrorName: null,
          fallbackApplied: false,
        });
        return legacyResult;
      }

      // Mode 3: candidate — progressive cutover using sampleRate.
      if (!sampleDecision.sampled) {
        const startedAt = readNow();
        try {
          const result = await legacy(context);
          const legacyDurationMs = Math.max(0, readNow() - startedAt);
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: false,
            sampleRate: activeSampleRate,
            sampleBucket: sampleDecision.bucket,
            candidateExecuted: false,
            legacyStatus: 'succeeded',
            candidateStatus: 'skipped',
            comparison: 'not-run',
            legacyDurationMs,
            candidateDurationMs: null,
            legacyBytes: null,
            candidateBytes: null,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: null,
            candidateErrorName: null,
            fallbackApplied: false,
          });
          return result;
        } catch (error) {
          const legacyDurationMs = Math.max(0, readNow() - startedAt);
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: false,
            sampleRate: activeSampleRate,
            sampleBucket: sampleDecision.bucket,
            candidateExecuted: false,
            legacyStatus: context.signal.aborted ? 'aborted' : 'failed',
            candidateStatus: 'skipped',
            comparison: 'legacy-error',
            legacyDurationMs,
            candidateDurationMs: null,
            legacyBytes: null,
            candidateBytes: null,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: sanitizeErrorName(error),
            candidateErrorName: null,
            fallbackApplied: false,
          });
          throw error;
        }
      }

      const candidateOutcome = await runCandidateBounded({
        candidate,
        inputs: context.inputs,
        parentSignal: context.signal,
        timeoutMs: activeTimeoutMs,
        readNow,
      });

      if (candidateOutcome.status === 'succeeded') {
        emitTelemetry({
          schema: ROLLOUT_TELEMETRY_SCHEMA,
          rolloutId,
          stepId,
          mode: activeMode,
          servedBy: 'candidate',
          sampled: true,
          sampleRate: activeSampleRate,
          sampleBucket: sampleDecision.bucket,
          candidateExecuted: true,
          legacyStatus: 'skipped',
          candidateStatus: 'succeeded',
          comparison: 'not-run',
          legacyDurationMs: null,
          candidateDurationMs: candidateOutcome.durationMs,
          legacyBytes: null,
          candidateBytes: null,
          maxCompareBytes: activeMaxCompareBytes,
          legacyOutputDigest: null,
          candidateOutputDigest: null,
          differingPorts: Object.freeze([]),
          legacyErrorName: null,
          candidateErrorName: null,
          fallbackApplied: false,
        });
        return candidateOutcome.value!;
      }

      if (activeFallback && !context.signal.aborted) {
        const legacyStartedAt = readNow();
        try {
          const legacyResult = await legacy(context);
          const legacyDurationMs = Math.max(0, readNow() - legacyStartedAt);
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: true,
            sampleRate: activeSampleRate,
            sampleBucket: sampleDecision.bucket,
            candidateExecuted: true,
            legacyStatus: 'succeeded',
            candidateStatus: candidateOutcome.status,
            comparison: candidateOutcome.status === 'timed-out' ? 'candidate-timeout' : 'candidate-error',
            legacyDurationMs,
            candidateDurationMs: candidateOutcome.durationMs,
            legacyBytes: null,
            candidateBytes: null,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: null,
            candidateErrorName: candidateOutcome.errorName,
            fallbackApplied: true,
          });
          return legacyResult;
        } catch (legacyError) {
          const legacyDurationMs = Math.max(0, readNow() - legacyStartedAt);
          emitTelemetry({
            schema: ROLLOUT_TELEMETRY_SCHEMA,
            rolloutId,
            stepId,
            mode: activeMode,
            servedBy: 'legacy',
            sampled: true,
            sampleRate: activeSampleRate,
            sampleBucket: sampleDecision.bucket,
            candidateExecuted: true,
            legacyStatus: context.signal.aborted ? 'aborted' : 'failed',
            candidateStatus: candidateOutcome.status,
            comparison: 'legacy-error',
            legacyDurationMs,
            candidateDurationMs: candidateOutcome.durationMs,
            legacyBytes: null,
            candidateBytes: null,
            maxCompareBytes: activeMaxCompareBytes,
            legacyOutputDigest: null,
            candidateOutputDigest: null,
            differingPorts: Object.freeze([]),
            legacyErrorName: sanitizeErrorName(legacyError),
            candidateErrorName: candidateOutcome.errorName,
            fallbackApplied: true,
          });
          throw legacyError;
        }
      }

      emitTelemetry({
        schema: ROLLOUT_TELEMETRY_SCHEMA,
        rolloutId,
        stepId,
        mode: activeMode,
        servedBy: 'candidate',
        sampled: true,
        sampleRate: activeSampleRate,
        sampleBucket: sampleDecision.bucket,
        candidateExecuted: true,
        legacyStatus: 'skipped',
        candidateStatus: candidateOutcome.status,
        comparison: candidateOutcome.status === 'timed-out'
          ? 'candidate-timeout'
          : candidateOutcome.status === 'aborted'
            ? 'candidate-aborted'
            : 'candidate-error',
        legacyDurationMs: null,
        candidateDurationMs: candidateOutcome.durationMs,
        legacyBytes: null,
        candidateBytes: null,
        maxCompareBytes: activeMaxCompareBytes,
        legacyOutputDigest: null,
        candidateOutputDigest: null,
        differingPorts: Object.freeze([]),
        legacyErrorName: null,
        candidateErrorName: candidateOutcome.errorName,
        fallbackApplied: false,
      });
      throw candidateOutcome.error;
    },

    wrapStep<Inputs extends ArtifactMap, Outputs extends ArtifactMap>(
      legacy: Step<Inputs, Outputs>,
      candidate: Step<Inputs, Outputs> | Step<Inputs, Outputs>['run'],
      options?: WrapStepOptions<Inputs>,
    ): Step<Inputs, Outputs> {
      return wrapStepWithRollout({
        controller,
        legacy,
        candidate,
        ...(options?.getSamplingKey !== undefined ? { getSamplingKey: options.getSamplingKey } : {}),
        ...(options?.moduleId !== undefined ? { moduleId: options.moduleId } : {}),
        ...(options?.moduleRevision !== undefined ? { moduleRevision: options.moduleRevision } : {}),
      });
    },
  };

  return Object.freeze(controller);
}
