import { canonicalJson } from './canonical-json.ts';
import { assertSha256Digest, extractSha256Hex } from './identity.ts';
import type { Sha256Digest } from './identity.ts';
import { decodeVerificationReceipt, verifyVerificationReceipt } from './receipt.ts';
import type { ReceiptCrypto, VerificationReceiptV1, VerifyReceiptOptions } from './receipt.ts';

export type ReceiptPutStatus = 'written' | 'existing';

export interface ReceiptPutResult {
  readonly status: ReceiptPutStatus;
  readonly identityDigest: Sha256Digest;
  readonly receiptDigest: Sha256Digest;
}

export type ReceiptLookupOptions = Omit<VerifyReceiptOptions, 'crypto' | 'expectedIdentityDigest'>;

export type ReceiptLookupResult =
  | {
      readonly status: 'hit';
      readonly receipt: VerificationReceiptV1;
      readonly signed: boolean;
      readonly signatureVerified: boolean;
      readonly keyId?: string;
    }
  | {
      readonly status: 'miss';
      readonly reason: string;
      readonly message: string;
    };

export interface ReceiptStore {
  get(identityDigest: Sha256Digest): Promise<VerificationReceiptV1 | null>;
  put(receipt: VerificationReceiptV1): Promise<ReceiptPutResult>;
  has?(identityDigest: Sha256Digest): Promise<boolean>;
  lookup?(identityDigest: Sha256Digest, options?: ReceiptLookupOptions): Promise<ReceiptLookupResult>;
}

export type RemoteReceiptTrustPolicy =
  | {
      readonly allowUnsigned?: false;
      readonly publicKey: unknown;
      readonly expectedKeyId?: string;
      readonly publicKeys?: undefined;
    }
  | {
      readonly allowUnsigned?: false;
      readonly publicKeys: ReadonlyMap<string, unknown> | Readonly<Record<string, unknown>>;
      readonly expectedKeyId?: string;
      readonly publicKey?: undefined;
    }
  | {
      readonly allowUnsigned: true;
      readonly publicKey?: undefined;
      readonly publicKeys?: undefined;
      readonly expectedKeyId?: undefined;
    };

export interface NormalizedRemoteReceiptTrustPolicy {
  readonly allowUnsigned: boolean;
  readonly requireSignature: boolean;
  readonly publicKey?: unknown;
  readonly publicKeys?: ReadonlyMap<string, unknown> | Readonly<Record<string, unknown>>;
  readonly expectedKeyId?: string;
}

export class ReceiptConflictError extends Error {
  readonly code = 'RECEIPT_CONFLICT' as const;
  readonly identityDigest: Sha256Digest;

  constructor(identityDigest: Sha256Digest, message: string) {
    super(message);
    this.name = 'ReceiptConflictError';
    this.identityDigest = identityDigest;
  }
}

export class ReceiptIntegrityError extends Error {
  readonly code: string;
  readonly identityDigest: Sha256Digest;

  constructor(identityDigest: Sha256Digest, code: string, message: string) {
    super(message);
    this.name = 'ReceiptIntegrityError';
    this.code = code;
    this.identityDigest = identityDigest;
  }
}

export type ReceiptTransportErrorCode =
  | 'NETWORK_ERROR'
  | 'TIMEOUT'
  | 'REDIRECT_REJECTED'
  | 'RESPONSE_TOO_LARGE'
  | 'HTTP_ERROR'
  | 'STORAGE_ERROR';

export class ReceiptTransportError extends Error {
  readonly code: ReceiptTransportErrorCode;
  readonly identityDigest?: Sha256Digest;
  readonly status?: number;

  constructor(
    code: ReceiptTransportErrorCode,
    message: string,
    options?: {
      readonly identityDigest?: Sha256Digest;
      readonly status?: number;
      readonly cause?: unknown;
    },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'ReceiptTransportError';
    this.code = code;
    if (options?.identityDigest !== undefined) {
      this.identityDigest = options.identityDigest;
    }
    if (options?.status !== undefined) {
      this.status = options.status;
    }
  }
}

const TRUST_POLICY_KEYS = new Set(['allowUnsigned', 'publicKey', 'publicKeys', 'expectedKeyId']);
const CLEAN_PREFIX_SEGMENT = /^[A-Za-z0-9_.@-]+$/u;

export function normalizeRemoteReceiptTrustPolicy(
  policy: unknown,
  crypto?: ReceiptCrypto,
): NormalizedRemoteReceiptTrustPolicy {
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) {
    throw new TypeError('RemoteReceiptTrustPolicy is required (provide publicKey, publicKeys, or { allowUnsigned: true })');
  }
  const prototype: unknown = Object.getPrototypeOf(policy);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError('RemoteReceiptTrustPolicy must be a plain object');
  }
  const record = policy as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!TRUST_POLICY_KEYS.has(key)) {
      throw new TypeError(`RemoteReceiptTrustPolicy contains unexpected property ${key}`);
    }
  }

  const allowUnsigned = record['allowUnsigned'];
  if (allowUnsigned !== undefined && typeof allowUnsigned !== 'boolean') {
    throw new TypeError('RemoteReceiptTrustPolicy.allowUnsigned must be a boolean');
  }

  const publicKey = record['publicKey'];
  const publicKeys = record['publicKeys'];
  const expectedKeyId = record['expectedKeyId'];
  const hasPublicKey = publicKey !== undefined;
  const hasPublicKeys = publicKeys !== undefined;

  if (allowUnsigned === true) {
    if (hasPublicKey || hasPublicKeys || expectedKeyId !== undefined) {
      throw new TypeError('RemoteReceiptTrustPolicy cannot combine allowUnsigned: true with verification keys');
    }
    return Object.freeze({
      allowUnsigned: true,
      requireSignature: false,
    });
  }

  if (!hasPublicKey && !hasPublicKeys) {
    throw new TypeError('RemoteReceiptTrustPolicy requires publicKey, publicKeys, or explicit { allowUnsigned: true }');
  }
  if (hasPublicKey && hasPublicKeys) {
    throw new TypeError('RemoteReceiptTrustPolicy cannot specify both publicKey and publicKeys');
  }

  if (hasPublicKeys) {
    if (publicKeys instanceof Map) {
      if (publicKeys.size === 0) {
        throw new TypeError('RemoteReceiptTrustPolicy.publicKeys must contain at least one key');
      }
    } else if (publicKeys !== null && typeof publicKeys === 'object' && !Array.isArray(publicKeys)) {
      const keyEntries = Object.keys(publicKeys as Record<string, unknown>);
      if (keyEntries.length === 0) {
        throw new TypeError('RemoteReceiptTrustPolicy.publicKeys must contain at least one key');
      }
    } else {
      throw new TypeError('RemoteReceiptTrustPolicy.publicKeys must be a Map or plain object');
    }
  }

  if (expectedKeyId !== undefined) {
    if (typeof expectedKeyId !== 'string' || expectedKeyId.trim().length === 0) {
      throw new TypeError('RemoteReceiptTrustPolicy.expectedKeyId must be a non-empty string');
    }
  }

  if (crypto !== undefined && typeof crypto.verifyEd25519 !== 'function') {
    throw new TypeError('ReceiptCrypto.verifyEd25519 is required when RemoteReceiptTrustPolicy requires signatures');
  }

  return Object.freeze({
    allowUnsigned: false,
    requireSignature: true,
    ...(hasPublicKey ? { publicKey } : {}),
    ...(hasPublicKeys ? { publicKeys: publicKeys as ReadonlyMap<string, unknown> | Readonly<Record<string, unknown>> } : {}),
    ...(expectedKeyId !== undefined ? { expectedKeyId } : {}),
  });
}

export function trustPolicyVerifyOptions(
  policy: NormalizedRemoteReceiptTrustPolicy,
): ReceiptLookupOptions {
  if (policy.allowUnsigned) {
    return { requireSignature: false };
  }
  return {
    requireSignature: true,
    ...(policy.publicKey !== undefined ? { publicKey: policy.publicKey } : {}),
    ...(policy.publicKeys !== undefined ? { publicKeys: policy.publicKeys } : {}),
    ...(policy.expectedKeyId !== undefined ? { expectedKeyId: policy.expectedKeyId } : {}),
  };
}

export function normalizeReceiptKeyPrefix(prefix?: string): string {
  if (prefix === undefined || prefix === '') return '';
  if (typeof prefix !== 'string') {
    throw new TypeError('Receipt store prefix must be a string');
  }
  const trimmed = prefix.replace(/^\/+|\/+$/gu, '');
  if (trimmed === '') return '';
  const segments = trimmed.split('/');
  for (const segment of segments) {
    if (segment === '.' || segment === '..' || !CLEAN_PREFIX_SEGMENT.test(segment)) {
      throw new TypeError(`Invalid receipt store prefix segment: ${JSON.stringify(segment)}`);
    }
  }
  return segments.join('/');
}

export function receiptObjectKey(identityDigest: Sha256Digest, prefix?: string): string {
  const digest = assertSha256Digest(identityDigest, 'identityDigest');
  const hex = extractSha256Hex(digest);
  const relative = `v1/${hex.slice(0, 2)}/${hex}.json`;
  const cleanPrefix = normalizeReceiptKeyPrefix(prefix);
  return cleanPrefix ? `${cleanPrefix}/${relative}` : relative;
}

export function transportErrorToLookupReason(code: ReceiptTransportErrorCode): string {
  switch (code) {
    case 'TIMEOUT':
      return 'remote-timeout';
    case 'REDIRECT_REJECTED':
      return 'remote-redirect';
    case 'RESPONSE_TOO_LARGE':
      return 'remote-oversize';
    case 'HTTP_ERROR':
      return 'remote-http-error';
    case 'STORAGE_ERROR':
      return 'remote-storage-error';
    case 'NETWORK_ERROR':
      return 'remote-network-error';
  }
}

export function receiptsEquivalentForPut(existing: VerificationReceiptV1, incoming: VerificationReceiptV1): boolean {
  if (existing.identityDigest !== incoming.identityDigest) return false;
  if (existing.integrity.digest !== incoming.integrity.digest) return false;
  if (existing.signature === undefined && incoming.signature === undefined) return true;
  if (existing.signature === undefined || incoming.signature === undefined) return false;
  return (
    existing.signature.algorithm === incoming.signature.algorithm &&
    existing.signature.keyId === incoming.signature.keyId &&
    existing.signature.value === incoming.signature.value
  );
}

export async function verifyReceiptWithPolicyAndCaller(
  candidate: unknown,
  crypto: ReceiptCrypto,
  expectedIdentityDigest: Sha256Digest,
  policy: NormalizedRemoteReceiptTrustPolicy,
  callerOptions?: ReceiptLookupOptions,
): Promise<ReceiptLookupResult> {
  const policyResult = await verifyVerificationReceipt(candidate, {
    ...trustPolicyVerifyOptions(policy),
    crypto,
    expectedIdentityDigest,
  });
  if (!policyResult.ok) {
    return { status: 'miss', reason: policyResult.code, message: policyResult.message };
  }

  const hasCallerConstraints = callerOptions !== undefined && (
    callerOptions.publicKey !== undefined ||
    callerOptions.publicKeys !== undefined ||
    callerOptions.expectedKeyId !== undefined ||
    callerOptions.requireSignature === true
  );

  if (hasCallerConstraints) {
    const callerResult = await verifyVerificationReceipt(policyResult.receipt, {
      ...callerOptions,
      crypto,
      expectedIdentityDigest,
    });
    if (!callerResult.ok) {
      return { status: 'miss', reason: callerResult.code, message: callerResult.message };
    }
    return {
      status: 'hit',
      receipt: callerResult.receipt,
      signed: callerResult.signed,
      signatureVerified: policyResult.signatureVerified || callerResult.signatureVerified,
      ...(callerResult.keyId !== undefined
        ? { keyId: callerResult.keyId }
        : policyResult.keyId !== undefined
          ? { keyId: policyResult.keyId }
          : {}),
    };
  }

  return {
    status: 'hit',
    receipt: policyResult.receipt,
    signed: policyResult.signed,
    signatureVerified: policyResult.signatureVerified,
    ...(policyResult.keyId !== undefined ? { keyId: policyResult.keyId } : {}),
  };
}

export interface MemoryReceiptStoreOptions {
  readonly crypto: ReceiptCrypto;
}

export class MemoryReceiptStore implements ReceiptStore {
  readonly #crypto: ReceiptCrypto;
  readonly #entries = new Map<Sha256Digest, string>();

  constructor(options: MemoryReceiptStoreOptions) {
    if (options === null || typeof options !== 'object' || typeof options.crypto?.sha256 !== 'function') {
      throw new TypeError('MemoryReceiptStore requires options.crypto with sha256()');
    }
    this.#crypto = options.crypto;
  }

  async has(identityDigest: Sha256Digest): Promise<boolean> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    return this.#entries.has(key);
  }

  async get(identityDigest: Sha256Digest): Promise<VerificationReceiptV1 | null> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    const serialized = this.#entries.get(key);
    if (serialized === undefined) return null;
    const parsed: unknown = JSON.parse(serialized);
    const verified = await verifyVerificationReceipt(parsed, {
      crypto: this.#crypto,
      expectedIdentityDigest: key,
    });
    if (!verified.ok) {
      throw new ReceiptIntegrityError(key, verified.code, verified.message);
    }
    return verified.receipt;
  }

  async put(receipt: VerificationReceiptV1): Promise<ReceiptPutResult> {
    const verified = await verifyVerificationReceipt(receipt, { crypto: this.#crypto });
    if (!verified.ok) {
      const digest = (typeof receipt?.identityDigest === 'string' && /^sha256:[0-9a-f]{64}$/u.test(receipt.identityDigest))
        ? receipt.identityDigest as Sha256Digest
        : ('sha256:' + '0'.repeat(64)) as Sha256Digest;
      throw new ReceiptIntegrityError(digest, verified.code, verified.message);
    }
    const clean = verified.receipt;
    const existingRaw = this.#entries.get(clean.identityDigest);
    if (existingRaw !== undefined) {
      const existing = decodeVerificationReceipt(JSON.parse(existingRaw));
      if (!receiptsEquivalentForPut(existing, clean)) {
        throw new ReceiptConflictError(
          clean.identityDigest,
          `Existing receipt for ${clean.identityDigest} differs in digest or signature state and cannot be overwritten`,
        );
      }
      return {
        status: 'existing',
        identityDigest: clean.identityDigest,
        receiptDigest: existing.integrity.digest,
      };
    }
    this.#entries.set(clean.identityDigest, canonicalJson(clean));
    return {
      status: 'written',
      identityDigest: clean.identityDigest,
      receiptDigest: clean.integrity.digest,
    };
  }

  async lookup(
    identityDigest: Sha256Digest,
    options: ReceiptLookupOptions = {},
  ): Promise<ReceiptLookupResult> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    const serialized = this.#entries.get(key);
    if (serialized === undefined) {
      return { status: 'miss', reason: 'not-found', message: `No receipt found for ${key}` };
    }
    const parsed: unknown = JSON.parse(serialized);
    const verified = await verifyVerificationReceipt(parsed, {
      ...options,
      crypto: this.#crypto,
      expectedIdentityDigest: key,
    });
    if (!verified.ok) {
      return { status: 'miss', reason: verified.code, message: verified.message };
    }
    return {
      status: 'hit',
      receipt: verified.receipt,
      signed: verified.signed,
      signatureVerified: verified.signatureVerified,
      ...(verified.keyId !== undefined ? { keyId: verified.keyId } : {}),
    };
  }

  size(): number {
    return this.#entries.size;
  }
}

function toArrayBufferView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let index = 0; index < bytes.length; index++) {
    hex += bytes[index]!.toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Portable WebCrypto-backed `ReceiptCrypto` compatible with both Node.js and Cloudflare `workerd`.
 * Accepts WebCrypto `CryptoKey` objects for Ed25519 signing and verification.
 */
export function createWebCryptoReceiptCrypto(): ReceiptCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this runtime');
  }
  return {
    async sha256(bytes: Uint8Array): Promise<string> {
      const digest = await subtle.digest('SHA-256', toArrayBufferView(bytes));
      return bytesToHex(new Uint8Array(digest));
    },
    async signEd25519(message: Uint8Array, privateKey: unknown): Promise<Uint8Array> {
      const signature = await subtle.sign('Ed25519', privateKey as CryptoKey, toArrayBufferView(message));
      return new Uint8Array(signature);
    },
    async verifyEd25519(message: Uint8Array, signature: Uint8Array, publicKey: unknown): Promise<boolean> {
      return subtle.verify('Ed25519', publicKey as CryptoKey, toArrayBufferView(signature), toArrayBufferView(message));
    },
  };
}
