import { canonicalJson } from './canonical-json.ts';
import { assertSha256Digest } from './identity.ts';
import type { Sha256Digest } from './identity.ts';
import { verifyVerificationReceipt } from './receipt.ts';
import type { ReceiptCrypto, VerificationReceiptV1 } from './receipt.ts';
import {
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptTransportError,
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

export const DEFAULT_HTTP_RECEIPT_TIMEOUT_MS = 10_000;
export const DEFAULT_HTTP_RECEIPT_MAX_BYTES = 1024 * 1024;

export type ReceiptFetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface HttpReceiptStoreOptions {
  readonly baseUrl: string | URL;
  readonly crypto: ReceiptCrypto;
  readonly trust: RemoteReceiptTrustPolicy;
  readonly authorization?: string;
  readonly headers?: Readonly<Record<string, string>> | Headers;
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly fetch?: ReceiptFetch;
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const HEADER_CRLF = /[\r\n]/u;

export function validateHttpReceiptBaseUrl(input: string | URL): string {
  let parsed: URL;
  try {
    parsed = input instanceof URL ? new URL(input.href) : new URL(input);
  } catch {
    throw new TypeError('HttpReceiptStore baseUrl must be a valid URL');
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new TypeError('HttpReceiptStore baseUrl must not contain embedded credentials');
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    throw new TypeError('HttpReceiptStore baseUrl must not contain query parameters or fragments');
  }

  const protocol = parsed.protocol.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  if (protocol === 'https:') {
    // Allowed for all hosts.
  } else if (protocol === 'http:') {
    if (!LOOPBACK_HOSTS.has(hostname)) {
      throw new TypeError(
        `HttpReceiptStore refuses non-HTTPS remote URL (${parsed.origin}); use https:// or a loopback localhost URL`,
      );
    }
  } else {
    throw new TypeError(`HttpReceiptStore requires https:// or http://localhost URL (got ${protocol})`);
  }

  const cleanPath = parsed.pathname.replace(/\/+$/u, '');
  return `${parsed.origin}${cleanPath}`;
}

export function sanitizeRemoteStoreUrl(input: string | URL): string {
  return validateHttpReceiptBaseUrl(input);
}

function classifyFetchError(error: unknown, identityDigest: Sha256Digest, url: string): ReceiptTransportError {
  if (error instanceof ReceiptTransportError) return error;
  const err = error instanceof Error ? error : undefined;
  const cause = err && 'cause' in err ? err.cause : undefined;
  const causeErr = cause instanceof Error ? cause : undefined;
  const combinedMessage = `${err?.name ?? ''} ${err?.message ?? ''} ${causeErr?.name ?? ''} ${causeErr?.message ?? ''}`;

  if (
    err?.name === 'TimeoutError' ||
    err?.name === 'AbortError' ||
    causeErr?.name === 'TimeoutError' ||
    causeErr?.name === 'AbortError' ||
    /\btimeout\b|\babort/iu.test(combinedMessage)
  ) {
    return new ReceiptTransportError('TIMEOUT', `Remote receipt request timed out for ${url}`, {
      identityDigest,
      cause: error,
    });
  }

  if (/redirect/iu.test(combinedMessage)) {
    return new ReceiptTransportError('REDIRECT_REJECTED', `Remote receipt store attempted redirect for ${url}`, {
      identityDigest,
      cause: error,
    });
  }

  return new ReceiptTransportError(
    'NETWORK_ERROR',
    `Remote receipt request failed for ${url}: ${err?.message ?? 'network error'}`,
    { identityDigest, cause: error },
  );
}

async function cancelBodySafely(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Best-effort cancellation.
  }
}

async function readResponseTextBounded(
  response: Response,
  maxBytes: number,
  identityDigest: Sha256Digest,
  url: string,
): Promise<string> {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const declared = Number.parseInt(contentLengthHeader.trim(), 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await cancelBodySafely(response);
      throw new ReceiptTransportError(
        'RESPONSE_TOO_LARGE',
        `Remote receipt response exceeds maxBytes (${declared} > ${maxBytes}) at ${url}`,
        { identityDigest, status: response.status },
      );
    }
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  if (response.body !== null && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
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
            `Remote receipt response stream exceeded maxBytes (${maxBytes}) at ${url}`,
            { identityDigest, status: response.status },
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
        `Remote receipt body is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > maxBytes) {
    throw new ReceiptTransportError(
      'RESPONSE_TOO_LARGE',
      `Remote receipt response exceeds maxBytes (${buffer.byteLength} > ${maxBytes}) at ${url}`,
      { identityDigest, status: response.status },
    );
  }
  try {
    return decoder.decode(new Uint8Array(buffer));
  } catch (error) {
    throw new ReceiptIntegrityError(
      identityDigest,
      'corrupt-json',
      `Remote receipt body is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

export class HttpReceiptStore implements ReceiptStore {
  readonly #baseUrl: string;
  readonly #crypto: ReceiptCrypto;
  readonly #trust: NormalizedRemoteReceiptTrustPolicy;
  readonly #authorization?: string;
  readonly #extraHeaders: readonly (readonly [string, string])[];
  readonly #timeoutMs: number;
  readonly #maxBytes: number;
  readonly #fetchImpl: ReceiptFetch;

  constructor(options: HttpReceiptStoreOptions) {
    if (options === null || typeof options !== 'object') {
      throw new TypeError('HttpReceiptStore requires an options object');
    }
    if (options.crypto === null || typeof options.crypto !== 'object' || typeof options.crypto.sha256 !== 'function') {
      throw new TypeError('HttpReceiptStore requires options.crypto with sha256()');
    }

    this.#baseUrl = validateHttpReceiptBaseUrl(options.baseUrl);
    this.#crypto = options.crypto;
    this.#trust = normalizeRemoteReceiptTrustPolicy(options.trust, options.crypto);

    const timeoutMs = options.timeoutMs ?? DEFAULT_HTTP_RECEIPT_TIMEOUT_MS;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new TypeError('HttpReceiptStore timeoutMs must be a positive finite number');
    }
    this.#timeoutMs = timeoutMs;

    const maxBytes = options.maxBytes ?? DEFAULT_HTTP_RECEIPT_MAX_BYTES;
    if (typeof maxBytes !== 'number' || !Number.isInteger(maxBytes) || maxBytes <= 0) {
      throw new TypeError('HttpReceiptStore maxBytes must be a positive integer');
    }
    this.#maxBytes = maxBytes;

    if (options.authorization !== undefined) {
      if (typeof options.authorization !== 'string' || options.authorization.trim().length === 0 || HEADER_CRLF.test(options.authorization)) {
        throw new TypeError('HttpReceiptStore authorization must be a valid non-empty header value');
      }
      this.#authorization = options.authorization;
    }

    const extraHeaders: [string, string][] = [];
    if (options.headers !== undefined) {
      const entries = options.headers instanceof Headers
        ? [...options.headers.entries()]
        : Object.entries(options.headers);
      for (const [name, value] of entries) {
        if (name.toLowerCase() === 'authorization') {
          if (this.#authorization !== undefined) {
            throw new TypeError('Provide authorization either via options.authorization or options.headers, not both');
          }
          if (typeof value !== 'string' || value.trim().length === 0 || HEADER_CRLF.test(value)) {
            throw new TypeError('Authorization header must be a valid non-empty header value');
          }
          this.#authorization = value;
          continue;
        }
        extraHeaders.push([name, value]);
      }
    }
    this.#extraHeaders = Object.freeze(extraHeaders.map(([k, v]) => Object.freeze([k, v] as const)));

    const resolvedFetch: ReceiptFetch | undefined = options.fetch ?? (typeof fetch === 'function' ? fetch : undefined);
    if (typeof resolvedFetch !== 'function') {
      throw new TypeError('HttpReceiptStore requires fetch (global fetch or options.fetch)');
    }
    this.#fetchImpl = resolvedFetch;
  }

  get baseUrl(): string {
    return this.#baseUrl;
  }

  receiptUrl(identityDigest: Sha256Digest): string {
    return `${this.#baseUrl}/${receiptObjectKey(identityDigest)}`;
  }

  #buildHeaders(additional?: Readonly<Record<string, string>>): Headers {
    const headers = new Headers();
    for (const [name, value] of this.#extraHeaders) {
      headers.set(name, value);
    }
    if (additional !== undefined) {
      for (const [name, value] of Object.entries(additional)) {
        headers.set(name, value);
      }
    }
    if (this.#authorization !== undefined) {
      headers.set('authorization', this.#authorization);
    }
    return headers;
  }

  async #performFetch(
    url: string,
    identityDigest: Sha256Digest,
    init: Omit<RequestInit, 'redirect' | 'signal'>,
  ): Promise<Response> {
    const signal = AbortSignal.timeout(this.#timeoutMs);
    let response: Response;
    try {
      response = await this.#fetchImpl(url, {
        ...init,
        redirect: 'error',
        signal,
      });
    } catch (error) {
      throw classifyFetchError(error, identityDigest, url);
    }
    if (
      response.redirected ||
      response.type === 'opaqueredirect' ||
      (response.status >= 300 && response.status < 400)
    ) {
      await cancelBodySafely(response);
      throw new ReceiptTransportError(
        'REDIRECT_REJECTED',
        `Remote receipt store returned redirect status ${response.status} for ${url}`,
        { identityDigest, status: response.status },
      );
    }
    return response;
  }

  async #fetchRawJson(identityDigest: Sha256Digest): Promise<unknown | null> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    const url = this.receiptUrl(key);
    const response = await this.#performFetch(url, key, {
      method: 'GET',
      headers: this.#buildHeaders({ accept: 'application/json' }),
    });
    if (response.status === 404) {
      await cancelBodySafely(response);
      return null;
    }
    if (response.status !== 200) {
      await cancelBodySafely(response);
      throw new ReceiptTransportError(
        'HTTP_ERROR',
        `Remote receipt store GET failed with HTTP ${response.status} for ${url}`,
        { identityDigest: key, status: response.status },
      );
    }
    const text = await readResponseTextBounded(response, this.#maxBytes, key, url);
    try {
      return JSON.parse(text) as unknown;
    } catch (error) {
      throw new ReceiptIntegrityError(
        key,
        'corrupt-json',
        `Malformed JSON from remote receipt store: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  async has(identityDigest: Sha256Digest): Promise<boolean> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    const url = this.receiptUrl(key);
    const response = await this.#performFetch(url, key, {
      method: 'HEAD',
      headers: this.#buildHeaders(),
    });
    await cancelBodySafely(response);
    if (response.status === 200 || response.status === 204) return true;
    if (response.status === 404) return false;
    throw new ReceiptTransportError(
      'HTTP_ERROR',
      `Remote receipt store HEAD failed with HTTP ${response.status} for ${url}`,
      { identityDigest: key, status: response.status },
    );
  }

  async get(identityDigest: Sha256Digest): Promise<VerificationReceiptV1 | null> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    const parsed = await this.#fetchRawJson(key);
    if (parsed === null) return null;
    const verified = await verifyVerificationReceipt(parsed, {
      ...trustPolicyVerifyOptions(this.#trust),
      crypto: this.#crypto,
      expectedIdentityDigest: key,
    });
    if (!verified.ok) {
      throw new ReceiptIntegrityError(key, verified.code, verified.message);
    }
    return verified.receipt;
  }

  async lookup(
    identityDigest: Sha256Digest,
    options?: ReceiptLookupOptions,
  ): Promise<ReceiptLookupResult> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    let parsed: unknown | null;
    try {
      parsed = await this.#fetchRawJson(key);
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
        reason: 'remote-network-error',
        message: error instanceof Error ? error.message : String(error),
      };
    }

    if (parsed === null) {
      return { status: 'miss', reason: 'not-found', message: `No receipt found for ${key}` };
    }

    return verifyReceiptWithPolicyAndCaller(parsed, this.#crypto, key, this.#trust, options);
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
    const url = this.receiptUrl(clean.identityDigest);
    const body = `${canonicalJson(clean)}\n`;
    const response = await this.#performFetch(url, clean.identityDigest, {
      method: 'PUT',
      headers: this.#buildHeaders({
        'content-type': 'application/json',
        'if-none-match': '*',
      }),
      body,
    });
    await cancelBodySafely(response);

    if (response.status === 200 || response.status === 201 || response.status === 204) {
      return {
        status: 'written',
        identityDigest: clean.identityDigest,
        receiptDigest: clean.integrity.digest,
      };
    }

    if (response.status === 409 || response.status === 412) {
      let existing: VerificationReceiptV1 | null;
      try {
        existing = await this.get(clean.identityDigest);
      } catch (error) {
        throw new ReceiptConflictError(
          clean.identityDigest,
          `Existing remote receipt for ${clean.identityDigest} failed verification and will not be overwritten: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      if (existing === null || !receiptsEquivalentForPut(existing, clean)) {
        throw new ReceiptConflictError(
          clean.identityDigest,
          `Existing remote receipt for ${clean.identityDigest} has a different digest or signature state and will not be overwritten`,
        );
      }
      return {
        status: 'existing',
        identityDigest: clean.identityDigest,
        receiptDigest: existing.integrity.digest,
      };
    }

    throw new ReceiptTransportError(
      'HTTP_ERROR',
      `Remote receipt store PUT failed with HTTP ${response.status} for ${url}`,
      { identityDigest: clean.identityDigest, status: response.status },
    );
  }
}
