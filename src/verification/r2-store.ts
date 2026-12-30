import { canonicalJson } from './canonical-json.ts';
import { assertSha256Digest } from './identity.ts';
import type { Sha256Digest } from './identity.ts';
import { verifyVerificationReceipt } from './receipt.ts';
import type { ReceiptCrypto, VerificationReceiptV1 } from './receipt.ts';
import {
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptTransportError,
  normalizeReceiptKeyPrefix,
  normalizeRemoteReceiptTrustPolicy,
  receiptObjectKey,
  receiptsEquivalentForPut,
  transportErrorToLookupReason,
  trustPolicyVerifyOptions,
  verifyReceiptWithPolicyAndCaller,
} from './store.ts';
import type {
  NormalizedRemoteReceiptTrustPolicy,
  ReceiptLookupOptions,
  ReceiptLookupResult,
  ReceiptPutResult,
  ReceiptStore,
  RemoteReceiptTrustPolicy,
} from './store.ts';

export const DEFAULT_R2_RECEIPT_MAX_BYTES = 1024 * 1024;

export interface R2ReceiptObjectBody {
  readonly size?: number;
  readonly body?: ReadableStream<Uint8Array> | null;
  text?(): Promise<string>;
  arrayBuffer?(): Promise<ArrayBuffer>;
}

export interface R2ReceiptHeadObject {
  readonly size?: number;
  readonly etag?: string;
}

/**
 * Structural subset of a Cloudflare R2 bucket binding (zero SDK dependencies).
 */
export interface R2ReceiptBucket {
  get(key: string): Promise<R2ReceiptObjectBody | null>;
  put(
    key: string,
    value: string,
    options?: {
      readonly onlyIf?: Headers;
      readonly httpMetadata?: {
        readonly contentType: string;
        readonly cacheControl: string;
      };
    },
  ): Promise<object | null>;
  head?(key: string): Promise<R2ReceiptHeadObject | null>;
}

export interface R2ReceiptStoreOptions {
  readonly bucket: R2ReceiptBucket;
  readonly crypto: ReceiptCrypto;
  readonly trust: RemoteReceiptTrustPolicy;
  readonly prefix?: string;
  readonly maxBytes?: number;
}

const utf8Encoder = new TextEncoder();

async function cancelStreamSafely(stream: ReadableStream<Uint8Array> | null | undefined): Promise<void> {
  try {
    await stream?.cancel();
  } catch {
    // Best-effort cancellation.
  }
}

async function readR2ObjectTextBounded(
  object: R2ReceiptObjectBody,
  maxBytes: number,
  identityDigest: Sha256Digest,
  key: string,
): Promise<string> {
  if (typeof object.size === 'number' && object.size > maxBytes) {
    await cancelStreamSafely(object.body);
    throw new ReceiptTransportError(
      'RESPONSE_TOO_LARGE',
      `R2 receipt object exceeds maxBytes (${object.size} > ${maxBytes}) at ${key}`,
      { identityDigest },
    );
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  if (object.body !== null && object.body !== undefined && typeof object.body.getReader === 'function') {
    const reader = object.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value === undefined) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel();
          throw new ReceiptTransportError(
            'RESPONSE_TOO_LARGE',
            `R2 receipt object stream exceeded maxBytes (${maxBytes}) at ${key}`,
            { identityDigest },
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    try {
      return decoder.decode(merged);
    } catch (error) {
      throw new ReceiptIntegrityError(
        identityDigest,
        'corrupt-json',
        `R2 receipt body is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  if (typeof object.arrayBuffer === 'function') {
    const buffer = await object.arrayBuffer();
    if (buffer.byteLength > maxBytes) {
      throw new ReceiptTransportError(
        'RESPONSE_TOO_LARGE',
        `R2 receipt object exceeds maxBytes (${buffer.byteLength} > ${maxBytes}) at ${key}`,
        { identityDigest },
      );
    }
    try {
      return decoder.decode(new Uint8Array(buffer));
    } catch (error) {
      throw new ReceiptIntegrityError(
        identityDigest,
        'corrupt-json',
        `R2 receipt body is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  if (typeof object.text === 'function') {
    const text = await object.text();
    const byteLength = utf8Encoder.encode(text).byteLength;
    if (byteLength > maxBytes) {
      throw new ReceiptTransportError(
        'RESPONSE_TOO_LARGE',
        `R2 receipt object exceeds maxBytes (${byteLength} > ${maxBytes}) at ${key}`,
        { identityDigest },
      );
    }
    return text;
  }

  throw new ReceiptTransportError('STORAGE_ERROR', `R2 receipt object at ${key} has no readable body`, {
    identityDigest,
  });
}

export class R2ReceiptStore implements ReceiptStore {
  readonly #bucket: R2ReceiptBucket;
  readonly #crypto: ReceiptCrypto;
  readonly #trust: NormalizedRemoteReceiptTrustPolicy;
  readonly #prefix: string;
  readonly #maxBytes: number;

  constructor(options: R2ReceiptStoreOptions) {
    if (options === null || typeof options !== 'object') {
      throw new TypeError('R2ReceiptStore requires an options object');
    }
    if (
      options.bucket === null ||
      typeof options.bucket !== 'object' ||
      typeof options.bucket.get !== 'function' ||
      typeof options.bucket.put !== 'function'
    ) {
      throw new TypeError('R2ReceiptStore requires options.bucket with get() and put()');
    }
    if (options.crypto === null || typeof options.crypto !== 'object' || typeof options.crypto.sha256 !== 'function') {
      throw new TypeError('R2ReceiptStore requires options.crypto with sha256()');
    }

    this.#bucket = options.bucket;
    this.#crypto = options.crypto;
    this.#trust = normalizeRemoteReceiptTrustPolicy(options.trust, options.crypto);
    this.#prefix = normalizeReceiptKeyPrefix(options.prefix);

    const maxBytes = options.maxBytes ?? DEFAULT_R2_RECEIPT_MAX_BYTES;
    if (typeof maxBytes !== 'number' || !Number.isInteger(maxBytes) || maxBytes <= 0) {
      throw new TypeError('R2ReceiptStore maxBytes must be a positive integer');
    }
    this.#maxBytes = maxBytes;
  }

  keyFor(identityDigest: Sha256Digest): string {
    return receiptObjectKey(identityDigest, this.#prefix);
  }

  async #readRawJson(identityDigest: Sha256Digest): Promise<unknown | null> {
    const digest = assertSha256Digest(identityDigest, 'identityDigest');
    const key = this.keyFor(digest);
    let object: R2ReceiptObjectBody | null;
    try {
      object = await this.#bucket.get(key);
    } catch (error) {
      throw new ReceiptTransportError(
        'STORAGE_ERROR',
        `R2 receipt store GET failed for ${key}: ${error instanceof Error ? error.message : String(error)}`,
        { identityDigest: digest, cause: error },
      );
    }
    if (object === null) return null;
    const text = await readR2ObjectTextBounded(object, this.#maxBytes, digest, key);
    try {
      return JSON.parse(text) as unknown;
    } catch (error) {
      throw new ReceiptIntegrityError(
        digest,
        'corrupt-json',
        `Malformed JSON in R2 receipt store at ${key}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  async has(identityDigest: Sha256Digest): Promise<boolean> {
    const digest = assertSha256Digest(identityDigest, 'identityDigest');
    const key = this.keyFor(digest);
    try {
      if (typeof this.#bucket.head === 'function') {
        return (await this.#bucket.head(key)) !== null;
      }
      const object = await this.#bucket.get(key);
      if (object === null) return false;
      await cancelStreamSafely(object.body);
      return true;
    } catch (error) {
      throw new ReceiptTransportError(
        'STORAGE_ERROR',
        `R2 receipt store HEAD failed for ${key}: ${error instanceof Error ? error.message : String(error)}`,
        { identityDigest: digest, cause: error },
      );
    }
  }

  async get(identityDigest: Sha256Digest): Promise<VerificationReceiptV1 | null> {
    const digest = assertSha256Digest(identityDigest, 'identityDigest');
    const parsed = await this.#readRawJson(digest);
    if (parsed === null) return null;
    const verified = await verifyVerificationReceipt(parsed, {
      ...trustPolicyVerifyOptions(this.#trust),
      crypto: this.#crypto,
      expectedIdentityDigest: digest,
    });
    if (!verified.ok) {
      throw new ReceiptIntegrityError(digest, verified.code, verified.message);
    }
    return verified.receipt;
  }

  async lookup(
    identityDigest: Sha256Digest,
    options?: ReceiptLookupOptions,
  ): Promise<ReceiptLookupResult> {
    const digest = assertSha256Digest(identityDigest, 'identityDigest');
    let parsed: unknown | null;
    try {
      parsed = await this.#readRawJson(digest);
    } catch (error) {
      if (error instanceof ReceiptIntegrityError) {
        return { status: 'miss', reason: error.code, message: error.message };
      }
      if (error instanceof ReceiptTransportError) {
        return {
          status: 'miss',
          reason: transportErrorToLookupReason(error.code),
          message: error.message,
        };
      }
      return {
        status: 'miss',
        reason: 'remote-storage-error',
        message: error instanceof Error ? error.message : String(error),
      };
    }

    if (parsed === null) {
      return { status: 'miss', reason: 'not-found', message: `No receipt found for ${digest}` };
    }

    return verifyReceiptWithPolicyAndCaller(parsed, this.#crypto, digest, this.#trust, options);
  }

  async put(receipt: VerificationReceiptV1): Promise<ReceiptPutResult> {
    const verified = await verifyVerificationReceipt(receipt, {
      ...trustPolicyVerifyOptions(this.#trust),
      crypto: this.#crypto,
    });
    if (!verified.ok) {
      const digest = (typeof receipt?.identityDigest === 'string' && /^sha256:[0-9a-f]{64}$/u.test(receipt.identityDigest))
        ? receipt.identityDigest as Sha256Digest
        : ('sha256:' + '0'.repeat(64)) as Sha256Digest;
      throw new ReceiptIntegrityError(digest, verified.code, verified.message);
    }

    const clean = verified.receipt;
    const key = this.keyFor(clean.identityDigest);
    let saved: object | null;
    try {
      saved = await this.#bucket.put(key, `${canonicalJson(clean)}\n`, {
        onlyIf: new Headers({ 'If-None-Match': '*' }),
        httpMetadata: {
          contentType: 'application/json',
          cacheControl: 'private, no-store',
        },
      });
    } catch (error) {
      throw new ReceiptTransportError(
        'STORAGE_ERROR',
        `R2 receipt store PUT failed for ${key}: ${error instanceof Error ? error.message : String(error)}`,
        { identityDigest: clean.identityDigest, cause: error },
      );
    }

    if (saved !== null) {
      return {
        status: 'written',
        identityDigest: clean.identityDigest,
        receiptDigest: clean.integrity.digest,
      };
    }

    let existing: VerificationReceiptV1 | null;
    try {
      existing = await this.get(clean.identityDigest);
    } catch (error) {
      throw new ReceiptConflictError(
        clean.identityDigest,
        `Existing R2 receipt for ${clean.identityDigest} failed verification and will not be overwritten: ${error instanceof Error ? error.message : String(error)}`,
      );
    }

    if (existing === null || !receiptsEquivalentForPut(existing, clean)) {
      throw new ReceiptConflictError(
        clean.identityDigest,
        `Existing R2 receipt for ${clean.identityDigest} has a different digest or signature state and will not be overwritten`,
      );
    }

    return {
      status: 'existing',
      identityDigest: clean.identityDigest,
      receiptDigest: existing.integrity.digest,
    };
  }
}
