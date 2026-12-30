import { canonicalJson } from './canonical-json.ts';
import { assertSha256Digest } from './identity.ts';
import type { Sha256Digest } from './identity.ts';
import { decodeVerificationReceipt, verifyVerificationReceipt } from './receipt.ts';
import type { ReceiptCrypto, VerificationReceiptV1, VerifyReceiptOptions } from './receipt.ts';

export type ReceiptPutStatus = 'written' | 'existing';

export interface ReceiptPutResult {
  readonly status: ReceiptPutStatus;
  readonly identityDigest: Sha256Digest;
  readonly receiptDigest: Sha256Digest;
}

export interface ReceiptStore {
  get(identityDigest: Sha256Digest): Promise<VerificationReceiptV1 | null>;
  put(receipt: VerificationReceiptV1): Promise<ReceiptPutResult>;
  has?(identityDigest: Sha256Digest): Promise<boolean>;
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
    options: Omit<VerifyReceiptOptions, 'crypto' | 'expectedIdentityDigest'> = {},
  ): Promise<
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
      }
  > {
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
