import type { JsonValue } from '../../core/index.ts';
import { snapshotJson } from '../../core/json.ts';
import { DynamicModuleError, readVerifiedModuleBundle } from '../../dynamic/index.ts';
import type { DynamicExecutionRequest, DynamicModuleExecutor } from '../../dynamic/index.ts';
import { extractSha256Hex } from '../../verification/index.ts';

export const DYNAMIC_STEP_REQUEST_SCHEMA = 'owenbound.dynamic-step-request.v1' as const;
export const DYNAMIC_STEP_RESPONSE_SCHEMA = 'owenbound.dynamic-step-response.v1' as const;
export const DEFAULT_DYNAMIC_WORKER_COMPATIBILITY_DATE = '2025-06-17' as const;
export const DEFAULT_DYNAMIC_WORKER_MAX_RESPONSE_BYTES = 1024 * 1024;

/** Structural subset of a Cloudflare Worker entrypoint / fetcher stub (zero @cloudflare/workers-types). */
export interface DynamicWorkerEntrypoint {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

/** Structural subset of a Cloudflare Dynamic Worker isolate stub. */
export interface DynamicWorkerStub {
  getEntrypoint(name?: string): DynamicWorkerEntrypoint;
}

/**
 * Structural worker definition passed to Cloudflare's `WorkerLoader.get(id, getCode)`.
 * `globalOutbound` is locked strictly to `null` to prevent outbound network egress.
 */
export interface DynamicWorkerCode {
  readonly compatibilityDate: string;
  readonly compatibilityFlags?: readonly string[];
  readonly mainModule: string;
  readonly modules: Readonly<Record<string, string>>;
  readonly env?: Readonly<Record<string, JsonValue>>;
  readonly globalOutbound: null;
}

/** Structural subset of a Cloudflare Dynamic Worker Loader binding (`env.LOADER`). */
export interface DynamicWorkerLoader {
  get(
    id: string,
    getCode: () => DynamicWorkerCode | Promise<DynamicWorkerCode>,
  ): DynamicWorkerStub;
}

export interface DynamicStepWireRequestV1 {
  readonly schema: typeof DYNAMIC_STEP_REQUEST_SCHEMA;
  readonly stepId: string;
  readonly moduleId: string;
  readonly revision: string;
  readonly inputs: Readonly<Record<string, JsonValue>>;
}

export type DynamicStepWireResponseV1 =
  | {
      readonly schema: typeof DYNAMIC_STEP_RESPONSE_SCHEMA;
      readonly ok: true;
      readonly outputs: Readonly<Record<string, JsonValue>>;
    }
  | {
      readonly schema: typeof DYNAMIC_STEP_RESPONSE_SCHEMA;
      readonly ok: false;
      readonly error: {
        readonly name: string;
        readonly message: string;
      };
    };

export interface DynamicWorkerExecutorOptions {
  readonly loader: DynamicWorkerLoader;
  readonly compatibilityDate?: string;
  readonly compatibilityFlags?: readonly string[];
  readonly entrypoint?: string;
  readonly env?: Readonly<Record<string, JsonValue>>;
  readonly isolateIdPrefix?: string;
  readonly maxResponseBytes?: number;
  /** Must be omitted or strictly `null`; any other value is rejected fail-closed. */
  readonly globalOutbound?: null;
}

const COMPATIBILITY_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/u;
const ISOLATE_PREFIX_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/u;
const DYNAMIC_INTERNAL_URL = 'https://owenbound.dynamic.internal/execute';
const RESPONSE_KEYS = new Set(['schema', 'ok', 'outputs', 'error']);
const ERROR_KEYS = new Set(['name', 'message']);
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

function assertCompatibilityDate(value: unknown): string {
  if (value === undefined) return DEFAULT_DYNAMIC_WORKER_COMPATIBILITY_DATE;
  if (typeof value !== 'string' || !COMPATIBILITY_DATE_PATTERN.test(value)) {
    throw new TypeError('compatibilityDate must be formatted as YYYY-MM-DD');
  }
  return value;
}

function assertCompatibilityFlags(value: unknown): readonly string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) {
    throw new TypeError('compatibilityFlags must be an array of non-empty strings');
  }
  const flags: string[] = [];
  for (let index = 0; index < value.length; index++) {
    const flag = value[index];
    if (typeof flag !== 'string' || flag.trim().length === 0) {
      throw new TypeError(`compatibilityFlags[${index}] must be a non-empty string`);
    }
    flags.push(flag);
  }
  return Object.freeze(flags);
}

function assertStaticEnv(value: unknown): Readonly<Record<string, JsonValue>> | undefined {
  if (value === undefined) return undefined;
  const frozen = snapshotJson(value, 'dynamic worker env');
  if (frozen === null || typeof frozen !== 'object' || Array.isArray(frozen)) {
    throw new TypeError('dynamic worker env must be a plain JSON object');
  }
  return frozen as Readonly<Record<string, JsonValue>>;
}

async function cancelBodySafely(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Best-effort cancellation.
  }
}

async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string> {
  const declared = response.headers.get('content-length');
  if (declared !== null) {
    const parsedLength = Number.parseInt(declared.trim(), 10);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      await cancelBodySafely(response);
      throw new DynamicModuleError(
        'OUTPUT_BUDGET_EXCEEDED',
        `Dynamic worker response exceeds maxResponseBytes (${parsedLength} > ${maxBytes})`,
      );
    }
  }

  if (response.body !== null && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value === undefined) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new DynamicModuleError(
            'OUTPUT_BUDGET_EXCEEDED',
            `Dynamic worker response exceeded maxResponseBytes (${maxBytes})`,
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    try {
      return utf8Decoder.decode(merged);
    } catch (error) {
      throw new DynamicModuleError(
        'INVALID_RESPONSE',
        `Dynamic worker response is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > maxBytes) {
    throw new DynamicModuleError(
      'OUTPUT_BUDGET_EXCEEDED',
      `Dynamic worker response exceeds maxResponseBytes (${buffer.byteLength} > ${maxBytes})`,
    );
  }
  try {
    return utf8Decoder.decode(new Uint8Array(buffer));
  } catch (error) {
    throw new DynamicModuleError(
      'INVALID_RESPONSE',
      `Dynamic worker response is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

function decodeWireResponse(parsed: unknown): DynamicStepWireResponseV1 {
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new DynamicModuleError('INVALID_RESPONSE', 'Dynamic worker response must be a JSON object');
  }
  const proto: unknown = Object.getPrototypeOf(parsed);
  if (proto !== Object.prototype && proto !== null) {
    throw new DynamicModuleError('INVALID_RESPONSE', 'Dynamic worker response must be a plain object');
  }
  const record = parsed as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!RESPONSE_KEYS.has(key)) {
      throw new DynamicModuleError('INVALID_RESPONSE', `Unexpected property "${key}" in dynamic worker response`);
    }
  }
  if (record['schema'] !== DYNAMIC_STEP_RESPONSE_SCHEMA) {
    throw new DynamicModuleError(
      'INVALID_RESPONSE',
      `Dynamic worker response schema must be ${DYNAMIC_STEP_RESPONSE_SCHEMA}`,
    );
  }
  if (record['ok'] === true) {
    const outputs = record['outputs'];
    if (outputs === null || typeof outputs !== 'object' || Array.isArray(outputs)) {
      throw new DynamicModuleError('INVALID_RESPONSE', 'Dynamic worker response outputs must be a plain object');
    }
    return {
      schema: DYNAMIC_STEP_RESPONSE_SCHEMA,
      ok: true,
      outputs: outputs as Readonly<Record<string, JsonValue>>,
    };
  }
  if (record['ok'] === false) {
    const rawError = record['error'];
    if (rawError === null || typeof rawError !== 'object' || Array.isArray(rawError)) {
      throw new DynamicModuleError('INVALID_RESPONSE', 'Dynamic worker error response must include an error object');
    }
    const errRecord = rawError as Record<string, unknown>;
    for (const key of Object.keys(errRecord)) {
      if (!ERROR_KEYS.has(key)) {
        throw new DynamicModuleError('INVALID_RESPONSE', `Unexpected property "${key}" in dynamic worker error`);
      }
    }
    const name = typeof errRecord['name'] === 'string' && errRecord['name'].length > 0 ? errRecord['name'] : 'Error';
    const message = typeof errRecord['message'] === 'string' ? errRecord['message'] : 'Dynamic worker step failed';
    return {
      schema: DYNAMIC_STEP_RESPONSE_SCHEMA,
      ok: false,
      error: { name, message },
    };
  }
  throw new DynamicModuleError('INVALID_RESPONSE', 'Dynamic worker response ok field must be boolean');
}

/**
 * Create a structural Cloudflare Dynamic Worker executor (`DynamicModuleExecutor`)
 * that:
 * 1. Accepts ONLY WeakMap-verified `VerifiedModuleBundle` handles (`readVerifiedModuleBundle`).
 * 2. Locks `globalOutbound: null` unconditionally on every spawned isolate.
 * 3. Uses zero `@cloudflare/workers-types` or ambient global `fetch`.
 */
export function createDynamicWorkerExecutor(
  options: DynamicWorkerExecutorOptions,
): DynamicModuleExecutor {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('createDynamicWorkerExecutor requires an options object');
  }
  if (options.loader === null || typeof options.loader !== 'object' || typeof options.loader.get !== 'function') {
    throw new TypeError('createDynamicWorkerExecutor requires a structural DynamicWorkerLoader with get()');
  }
  if ('globalOutbound' in options && options.globalOutbound !== null && options.globalOutbound !== undefined) {
    throw new TypeError('Dynamic worker globalOutbound is locked to null and cannot be overridden');
  }

  const loader = options.loader;
  const compatibilityDate = assertCompatibilityDate(options.compatibilityDate);
  const compatibilityFlags = assertCompatibilityFlags(options.compatibilityFlags);
  const entrypointName = options.entrypoint;
  if (entrypointName !== undefined && (typeof entrypointName !== 'string' || entrypointName.trim().length === 0)) {
    throw new TypeError('entrypoint must be a non-empty string when provided');
  }
  const staticEnv = assertStaticEnv(options.env);
  const isolateIdPrefix = options.isolateIdPrefix ?? 'owenbound-dynamic';
  if (typeof isolateIdPrefix !== 'string' || !ISOLATE_PREFIX_PATTERN.test(isolateIdPrefix)) {
    throw new TypeError('isolateIdPrefix must be a static identifier');
  }
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_DYNAMIC_WORKER_MAX_RESPONSE_BYTES;
  if (typeof maxResponseBytes !== 'number' || !Number.isInteger(maxResponseBytes) || maxResponseBytes < 1) {
    throw new TypeError('maxResponseBytes must be a positive integer');
  }

  return Object.freeze({
    async execute(request: DynamicExecutionRequest): Promise<unknown> {
      // Fail closed immediately on any unverified/forged bundle before touching loader.get().
      const verified = readVerifiedModuleBundle(request.bundle);
      const manifestHex = extractSha256Hex(verified.manifestDigest);
      const contentHex = extractSha256Hex(verified.contentDigest);
      const isolateId = `${isolateIdPrefix}:${manifestHex.slice(0, 16)}:${contentHex.slice(0, 16)}`;

      const workerCode: DynamicWorkerCode = Object.freeze({
        compatibilityDate,
        ...(compatibilityFlags !== undefined ? { compatibilityFlags } : {}),
        mainModule: verified.mainModule,
        modules: verified.modules,
        ...(staticEnv !== undefined ? { env: staticEnv } : {}),
        globalOutbound: null,
      });

      const stub = loader.get(isolateId, () => workerCode);
      if (stub === null || typeof stub !== 'object' || typeof stub.getEntrypoint !== 'function') {
        throw new DynamicModuleError('EXECUTION_FAILED', 'DynamicWorkerLoader.get() did not return a valid stub');
      }
      const entrypoint = entrypointName !== undefined ? stub.getEntrypoint(entrypointName) : stub.getEntrypoint();
      if (entrypoint === null || typeof entrypoint !== 'object' || typeof entrypoint.fetch !== 'function') {
        throw new DynamicModuleError('EXECUTION_FAILED', 'DynamicWorkerStub.getEntrypoint() did not return a fetcher');
      }

      const wireRequest: DynamicStepWireRequestV1 = {
        schema: DYNAMIC_STEP_REQUEST_SCHEMA,
        stepId: request.stepId,
        moduleId: verified.moduleId,
        revision: verified.revision,
        inputs: request.inputs,
      };

      const httpRequest = new Request(DYNAMIC_INTERNAL_URL, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-owenbound-step-id': request.stepId,
          'x-owenbound-manifest-digest': verified.manifestDigest,
          'x-owenbound-content-digest': verified.contentDigest,
        },
        body: JSON.stringify(wireRequest),
        signal: request.signal,
      });

      const response = await entrypoint.fetch(httpRequest);
      const bodyText = await readBoundedResponseText(response, maxResponseBytes);

      if (!response.ok) {
        let parsedError: DynamicStepWireResponseV1 | null = null;
        try {
          parsedError = decodeWireResponse(JSON.parse(bodyText));
        } catch {
          // Non-envelope HTTP error.
        }
        if (parsedError !== null && !parsedError.ok) {
          throw new DynamicModuleError(
            'EXECUTION_FAILED',
            `Dynamic worker step ${request.stepId} failed (${parsedError.error.name}): ${parsedError.error.message}`,
          );
        }
        throw new DynamicModuleError(
          'EXECUTION_FAILED',
          `Dynamic worker step ${request.stepId} failed with HTTP ${response.status}`,
        );
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyText);
      } catch (error) {
        throw new DynamicModuleError(
          'INVALID_RESPONSE',
          `Dynamic worker returned malformed JSON: ${error instanceof Error ? error.message : String(error)}`,
        );
      }

      const decoded = decodeWireResponse(parsed);
      if (!decoded.ok) {
        throw new DynamicModuleError(
          'EXECUTION_FAILED',
          `Dynamic worker step ${request.stepId} returned error (${decoded.error.name}): ${decoded.error.message}`,
        );
      }
      return decoded.outputs;
    },
  });
}

/**
 * Pure helper for dynamic Worker step modules to speak the `owenbound.dynamic-step-request.v1`
 * / `owenbound.dynamic-step-response.v1` wire envelope cleanly over a Worker `fetch` entrypoint.
 */
export function createDynamicStepWorkerHandler(
  run: (context: {
    readonly stepId: string;
    readonly moduleId: string;
    readonly revision: string;
    readonly inputs: Readonly<Record<string, JsonValue>>;
  }) => Readonly<Record<string, JsonValue>> | Promise<Readonly<Record<string, JsonValue>>>,
): DynamicWorkerEntrypoint {
  if (typeof run !== 'function') {
    throw new TypeError('createDynamicStepWorkerHandler requires a step handler function');
  }
  return {
    async fetch(input: Request | string): Promise<Response> {
      const request = typeof input === 'string' ? new Request(input) : input;
      if (request.method !== 'POST') {
        return Response.json(
          {
            schema: DYNAMIC_STEP_RESPONSE_SCHEMA,
            ok: false,
            error: { name: 'MethodError', message: 'Expected POST request' },
          },
          { status: 405 },
        );
      }
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json(
          {
            schema: DYNAMIC_STEP_RESPONSE_SCHEMA,
            ok: false,
            error: { name: 'SyntaxError', message: 'Malformed JSON request body' },
          },
          { status: 400 },
        );
      }
      if (
        body === null ||
        typeof body !== 'object' ||
        Array.isArray(body) ||
        (body as Record<string, unknown>)['schema'] !== DYNAMIC_STEP_REQUEST_SCHEMA
      ) {
        return Response.json(
          {
            schema: DYNAMIC_STEP_RESPONSE_SCHEMA,
            ok: false,
            error: { name: 'TypeError', message: `Expected ${DYNAMIC_STEP_REQUEST_SCHEMA}` },
          },
          { status: 400 },
        );
      }
      const reqRecord = body as DynamicStepWireRequestV1;
      try {
        const outputs = await run({
          stepId: reqRecord.stepId,
          moduleId: reqRecord.moduleId,
          revision: reqRecord.revision,
          inputs: reqRecord.inputs,
        });
        return Response.json({
          schema: DYNAMIC_STEP_RESPONSE_SCHEMA,
          ok: true,
          outputs,
        });
      } catch (error) {
        return Response.json(
          {
            schema: DYNAMIC_STEP_RESPONSE_SCHEMA,
            ok: false,
            error: {
              name: error instanceof Error && error.name ? error.name : 'Error',
              message: error instanceof Error ? error.message : String(error),
            },
          },
          { status: 500 },
        );
      }
    },
  };
}
