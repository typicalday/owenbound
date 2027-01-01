import type {
  R2ReceiptBucket,
  R2ReceiptHeadObject,
  R2ReceiptObjectBody,
} from '@typicalday/owenbound/verification';

/**
 * Minimal structural Cloudflare R2 bucket interface (zero SDK or `@cloudflare/workers-types` dependency).
 * Extends `R2ReceiptBucket` so the same binding serves both `R2ReceiptStore` and immutable manifest storage.
 */
export type R2ObjectBodyLike = R2ReceiptObjectBody;
export type R2HeadObjectLike = R2ReceiptHeadObject;

export interface R2PutOptionsLike {
  readonly onlyIf?: Headers;
  readonly httpMetadata?: {
    readonly contentType: string;
    readonly cacheControl: string;
  };
}

export interface R2BucketLike extends R2ReceiptBucket {
  get(key: string): Promise<R2ObjectBodyLike | null>;
  put(key: string, value: string, options?: R2PutOptionsLike): Promise<object | null>;
  head?(key: string): Promise<R2HeadObjectLike | null>;
}

/**
 * Minimal structural Cloudflare Durable Object SQLite cursor & storage interfaces.
 */
export interface SqlStorageCursorLike<Row extends Record<string, unknown> = Record<string, unknown>> {
  toArray(): Row[];
  one?(): Row;
  readonly rowsRead?: number;
  readonly rowsWritten?: number;
}

export interface SqlStorageLike {
  exec<Row extends Record<string, unknown> = Record<string, unknown>>(
    query: string,
    ...bindings: unknown[]
  ): SqlStorageCursorLike<Row>;
}

export interface DurableObjectStorageLike {
  readonly sql: SqlStorageLike;
  transactionSync?<T>(closure: () => T): T;
}

export interface DurableObjectStateLike {
  readonly storage: DurableObjectStorageLike;
  blockConcurrencyWhile?<T>(callback: () => Promise<T>): Promise<T>;
}

export interface DurableObjectIdLike {
  toString(): string;
}

export interface DurableObjectStubLike {
  fetch(input: Request | string | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): DurableObjectIdLike;
  get(id: DurableObjectIdLike): DurableObjectStubLike;
}

export interface ExecutionContextLike {
  waitUntil?(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

export interface RegistryWorkerEnv {
  readonly REGISTRY_BUCKET: R2BucketLike;
  readonly REGISTRY_CATALOG: DurableObjectNamespaceLike;
  /**
   * JSON map `{ "<keyId>": "<SPKI PEM or base64 DER>" }` of trusted Ed25519 verification keys.
   * Required by default (fail-closed) unless explicit dev-only unsigned opt-in is enabled.
   */
  readonly TRUSTED_PUBLIC_KEYS_JSON?: string;
  /**
   * Explicit dev-only opt-in (`"true"`) to allow unsigned verification receipts.
   * Cannot be combined with `TRUSTED_PUBLIC_KEYS_JSON` for receipt trust policy.
   */
  readonly ALLOW_UNSIGNED_RECEIPTS?: string;
  /**
   * Explicit dev-only opt-in (`"true"`) to allow unsigned module manifests.
   */
  readonly ALLOW_UNSIGNED_MANIFESTS?: string;
  /**
   * Optional Bearer token required in `Authorization: Bearer <token>` on write (`PUT`) endpoints.
   */
  readonly WRITE_AUTH_TOKEN?: string;
  /**
   * Optional clean relative key prefix inside `REGISTRY_BUCKET` (default: `""`).
   */
  readonly RECEIPT_KEY_PREFIX?: string;
  /**
   * Maximum accepted HTTP request and R2 object body size in bytes (default: 1048576).
   */
  readonly MAX_BODY_BYTES?: string;
  /**
   * Durable Object instance name for `REGISTRY_CATALOG` (default: `"default"`).
   */
  readonly CATALOG_OBJECT_NAME?: string;
}
