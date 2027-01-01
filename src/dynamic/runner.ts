import { StepDefinition } from '../core/index.ts';
import type { ArtifactMap, ArtifactValues, DeepReadonly, JsonValue } from '../core/index.ts';
import { snapshotJson } from '../core/json.ts';
import { capturedJsonSize } from '../recording/byte-budget.ts';
import type { RecordedJsonValue } from '../recording/types.ts';
import { DynamicModuleError, readVerifiedModuleBundle } from './bundle.ts';
import type { VerifiedModuleBundle } from './bundle.ts';

export const DEFAULT_DYNAMIC_MAX_INPUT_BYTES = 256 * 1024;
export const DEFAULT_DYNAMIC_MAX_OUTPUT_BYTES = 256 * 1024;

export interface DynamicExecutionRequest {
  readonly bundle: VerifiedModuleBundle;
  readonly stepId: string;
  readonly inputs: Readonly<Record<string, JsonValue>>;
  readonly signal: AbortSignal;
  readonly timeoutMs?: number;
}

export interface DynamicModuleExecutor {
  execute(request: DynamicExecutionRequest): Promise<unknown>;
}

export interface VerifiedDynamicRunnerOptions {
  readonly executor: DynamicModuleExecutor;
  readonly defaultTimeoutMs?: number;
  readonly maxInputBytes?: number;
  readonly maxOutputBytes?: number;
  readonly allowedModuleIds?: ReadonlySet<string> | readonly string[];
  readonly allowedKeyIds?: ReadonlySet<string> | readonly string[];
}

export interface VerifiedDynamicRunParams {
  readonly bundle: VerifiedModuleBundle;
  readonly stepId: string;
  readonly inputs: unknown;
  readonly signal: AbortSignal;
  readonly timeoutMs?: number;
}

export interface VerifiedDynamicRunner {
  run(params: VerifiedDynamicRunParams): Promise<Readonly<Record<string, JsonValue>>>;
}

export interface DefineVerifiedDynamicStepOptions<Inputs extends ArtifactMap, Outputs extends ArtifactMap> {
  readonly id: string;
  readonly inputs: Inputs;
  readonly outputs: Outputs;
  readonly bundle: VerifiedModuleBundle;
  readonly runner?: VerifiedDynamicRunner;
  readonly executor?: DynamicModuleExecutor;
  readonly timeoutMs?: number;
}

function normalizeAllowlist(
  input: ReadonlySet<string> | readonly string[] | undefined,
  label: string,
): ReadonlySet<string> | undefined {
  if (input === undefined) return undefined;
  const items = input instanceof Set ? [...input] : Array.isArray(input) ? input : null;
  if (items === null) {
    throw new TypeError(`${label} must be a Set or array of strings`);
  }
  const set = new Set<string>();
  for (const item of items) {
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new TypeError(`${label} entries must be non-empty strings`);
    }
    set.add(item);
  }
  return set;
}

function assertPositiveFinite(value: unknown, label: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new TypeError(`${label} must be a positive finite number`);
  }
  return value;
}

function assertPositiveInt(value: unknown, label: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw new TypeError(`${label} must be a positive integer`);
  }
  return value;
}

function ignoreRejection(): void {}

function raceWithSignal<T>(
  promise: Promise<T>,
  combinedSignal: AbortSignal,
  timeoutSignal: AbortSignal | undefined,
  parentSignal: AbortSignal,
): Promise<T> {
  if (combinedSignal.aborted) {
    void promise.catch(ignoreRejection);
    if (timeoutSignal?.aborted && !parentSignal.aborted) {
      return Promise.reject(new DynamicModuleError('EXECUTION_TIMEOUT', 'Dynamic module execution timed out'));
    }
    return Promise.reject(
      new DynamicModuleError('EXECUTION_ABORTED', 'Dynamic module execution aborted', {
        cause: combinedSignal.reason,
      }),
    );
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      if (timeoutSignal?.aborted && !parentSignal.aborted) {
        reject(new DynamicModuleError('EXECUTION_TIMEOUT', 'Dynamic module execution timed out'));
      } else {
        reject(
          new DynamicModuleError('EXECUTION_ABORTED', 'Dynamic module execution aborted', {
            cause: combinedSignal.reason,
          }),
        );
      }
    };
    combinedSignal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        combinedSignal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error) => {
        combinedSignal.removeEventListener('abort', onAbort);
        reject(error);
      },
    );
  });
}

/**
 * Create a fail-closed runner that only executes WeakMap-verified `VerifiedModuleBundle`s
 * through an injected `DynamicModuleExecutor` with allowlist, byte-budget, and AbortSignal guards.
 */
export function createVerifiedDynamicRunner(
  options: VerifiedDynamicRunnerOptions,
): VerifiedDynamicRunner {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('createVerifiedDynamicRunner requires an options object');
  }
  if (
    options.executor === null ||
    typeof options.executor !== 'object' ||
    typeof options.executor.execute !== 'function'
  ) {
    throw new TypeError('createVerifiedDynamicRunner requires options.executor.execute()');
  }

  const executor = options.executor;
  const defaultTimeoutMs = options.defaultTimeoutMs !== undefined
    ? assertPositiveFinite(options.defaultTimeoutMs, 'defaultTimeoutMs')
    : undefined;
  const maxInputBytes = options.maxInputBytes !== undefined
    ? assertPositiveInt(options.maxInputBytes, 'maxInputBytes')
    : DEFAULT_DYNAMIC_MAX_INPUT_BYTES;
  const maxOutputBytes = options.maxOutputBytes !== undefined
    ? assertPositiveInt(options.maxOutputBytes, 'maxOutputBytes')
    : DEFAULT_DYNAMIC_MAX_OUTPUT_BYTES;
  const allowedModuleIds = normalizeAllowlist(options.allowedModuleIds, 'allowedModuleIds');
  const allowedKeyIds = normalizeAllowlist(options.allowedKeyIds, 'allowedKeyIds');

  return Object.freeze({
    async run(params: VerifiedDynamicRunParams): Promise<Readonly<Record<string, JsonValue>>> {
      if (params === null || typeof params !== 'object' || Array.isArray(params)) {
        throw new TypeError('VerifiedDynamicRunner.run requires a parameters object');
      }
      if (typeof params.stepId !== 'string' || params.stepId.trim().length === 0) {
        throw new TypeError('VerifiedDynamicRunner.run requires a non-empty stepId');
      }
      if (!(params.signal instanceof AbortSignal)) {
        throw new TypeError('VerifiedDynamicRunner.run requires an AbortSignal');
      }

      // 1. Fail-closed WeakMap verification brand check BEFORE touching the executor.
      const snapshot = readVerifiedModuleBundle(params.bundle);

      // 2. Enforce optional moduleId and signing keyId allowlists.
      if (allowedModuleIds !== undefined && !allowedModuleIds.has(snapshot.moduleId)) {
        throw new DynamicModuleError(
          'MODULE_NOT_ALLOWED',
          `Dynamic module "${snapshot.moduleId}" is not in allowedModuleIds`,
        );
      }
      if (allowedKeyIds !== undefined && !allowedKeyIds.has(snapshot.keyId)) {
        throw new DynamicModuleError(
          'KEY_NOT_ALLOWED',
          `Dynamic module signing keyId "${snapshot.keyId}" is not in allowedKeyIds`,
        );
      }

      // 3. Snapshot and byte-budget inputs before crossing the isolate boundary.
      const inputSnapshot = snapshotJson(params.inputs, `dynamic step ${params.stepId} inputs`);
      if (inputSnapshot === null || typeof inputSnapshot !== 'object' || Array.isArray(inputSnapshot)) {
        throw new TypeError(`dynamic step ${params.stepId} inputs must be a plain JSON object`);
      }
      const inputBytes = capturedJsonSize(inputSnapshot as RecordedJsonValue, maxInputBytes);
      if (inputBytes === null) {
        throw new DynamicModuleError(
          'INPUT_BUDGET_EXCEEDED',
          `Dynamic step ${params.stepId} inputs exceed maxInputBytes (${maxInputBytes})`,
        );
      }

      // 4. Derive cooperative timeout + parent cancellation signal via AbortSignal.timeout/any.
      const effectiveTimeoutMs = params.timeoutMs !== undefined
        ? assertPositiveFinite(params.timeoutMs, 'timeoutMs')
        : defaultTimeoutMs;
      const timeoutSignal = effectiveTimeoutMs !== undefined ? AbortSignal.timeout(effectiveTimeoutMs) : undefined;
      const combinedSignal = timeoutSignal !== undefined
        ? AbortSignal.any([params.signal, timeoutSignal])
        : params.signal;

      const execution = Promise.resolve().then(() =>
        executor.execute(
          Object.freeze({
            bundle: params.bundle,
            stepId: params.stepId,
            inputs: inputSnapshot as Readonly<Record<string, JsonValue>>,
            signal: combinedSignal,
            ...(effectiveTimeoutMs !== undefined ? { timeoutMs: effectiveTimeoutMs } : {}),
          }),
        ),
      );
      void execution.catch(ignoreRejection);

      let rawOutput: unknown;
      try {
        rawOutput = await raceWithSignal(execution, combinedSignal, timeoutSignal, params.signal);
      } catch (error) {
        if (error instanceof DynamicModuleError) throw error;
        if (timeoutSignal?.aborted && !params.signal.aborted) {
          throw new DynamicModuleError('EXECUTION_TIMEOUT', `Dynamic step ${params.stepId} timed out`, {
            cause: error,
          });
        }
        if (params.signal.aborted) {
          throw new DynamicModuleError('EXECUTION_ABORTED', `Dynamic step ${params.stepId} aborted`, {
            cause: error,
          });
        }
        throw new DynamicModuleError(
          'EXECUTION_FAILED',
          `Dynamic step ${params.stepId} failed: ${error instanceof Error ? error.message : String(error)}`,
          { cause: error },
        );
      }

      // 5. Snapshot and byte-budget outputs returned from the isolate boundary.
      let outputSnapshot: unknown;
      try {
        outputSnapshot = snapshotJson(rawOutput, `dynamic step ${params.stepId} outputs`);
      } catch (error) {
        throw new DynamicModuleError(
          'INVALID_RESPONSE',
          `Dynamic step ${params.stepId} returned non-JSON output: ${error instanceof Error ? error.message : String(error)}`,
          { cause: error },
        );
      }
      if (outputSnapshot === null || typeof outputSnapshot !== 'object' || Array.isArray(outputSnapshot)) {
        throw new DynamicModuleError(
          'INVALID_RESPONSE',
          `Dynamic step ${params.stepId} must return a plain JSON object of output ports`,
        );
      }
      const outputBytes = capturedJsonSize(outputSnapshot as RecordedJsonValue, maxOutputBytes);
      if (outputBytes === null) {
        throw new DynamicModuleError(
          'OUTPUT_BUDGET_EXCEEDED',
          `Dynamic step ${params.stepId} outputs exceed maxOutputBytes (${maxOutputBytes})`,
        );
      }

      return outputSnapshot as Readonly<Record<string, JsonValue>>;
    },
  });
}

/**
 * Define a standard Owenbound `StepDefinition` backed by a WeakMap-verified `VerifiedModuleBundle`.
 * Validates the WeakMap verification brand immediately at definition time and again on every invocation.
 */
export function defineVerifiedDynamicStep<const Inputs extends ArtifactMap, const Outputs extends ArtifactMap>(
  options: DefineVerifiedDynamicStepOptions<Inputs, Outputs>,
): StepDefinition<Inputs, Outputs> {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('defineVerifiedDynamicStep requires an options object');
  }
  if (options.runner !== undefined && options.executor !== undefined) {
    throw new TypeError('Provide either runner or executor to defineVerifiedDynamicStep, not both');
  }
  const runner = options.runner ?? (
    options.executor !== undefined
      ? createVerifiedDynamicRunner({ executor: options.executor })
      : undefined
  );
  if (runner === undefined || typeof runner.run !== 'function') {
    throw new TypeError('defineVerifiedDynamicStep requires a VerifiedDynamicRunner or DynamicModuleExecutor');
  }

  // Fail closed immediately at step definition time if bundle is forged or unverified.
  const verified = readVerifiedModuleBundle(options.bundle);
  const timeoutMs = options.timeoutMs !== undefined
    ? assertPositiveFinite(options.timeoutMs, 'timeoutMs')
    : undefined;

  return new StepDefinition<Inputs, Outputs>({
    id: options.id,
    inputs: options.inputs,
    outputs: options.outputs,
    moduleId: verified.moduleId,
    moduleRevision: verified.revision,
    async run({ inputs, signal }) {
      const outputs = await runner.run({
        bundle: options.bundle,
        stepId: options.id,
        inputs,
        signal,
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      });
      return outputs as DeepReadonly<ArtifactValues<Outputs>>;
    },
  });
}
