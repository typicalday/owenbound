import { assertSha256Digest } from './identity.ts';
import type { Sha256Digest } from './identity.ts';
import { verifyVerificationReceipt } from './receipt.ts';
import type { ReceiptCrypto, VerificationReceiptV1 } from './receipt.ts';
import {
  ReceiptIntegrityError,
  ReceiptTransportError,
  normalizeRemoteReceiptTrustPolicy,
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

export interface CompositeReceiptStoreOptions {
  readonly local: ReceiptStore;
  readonly remote: ReceiptStore;
  readonly crypto: ReceiptCrypto;
  readonly trust: RemoteReceiptTrustPolicy;
  readonly backfillLocal?: boolean;
}

/**
 * Composes a local receipt cache with a remote receipt store:
 * - Read path (`get` / `lookup`): local-first, then trust-checked read-through from remote with
 *   local backfill only after cryptographic/integrity verification succeeds.
 * - Write path (`put`): remote-first write-through; local is updated only after remote succeeds.
 */
export class CompositeReceiptStore implements ReceiptStore {
  readonly #local: ReceiptStore;
  readonly #remote: ReceiptStore;
  readonly #crypto: ReceiptCrypto;
  readonly #trust: NormalizedRemoteReceiptTrustPolicy;
  readonly #backfillLocal: boolean;

  constructor(options: CompositeReceiptStoreOptions) {
    if (options === null || typeof options !== 'object') {
      throw new TypeError('CompositeReceiptStore requires an options object');
    }
    if (
      options.local === null ||
      typeof options.local !== 'object' ||
      typeof options.local.get !== 'function' ||
      typeof options.local.put !== 'function'
    ) {
      throw new TypeError('CompositeReceiptStore requires options.local implementing ReceiptStore');
    }
    if (
      options.remote === null ||
      typeof options.remote !== 'object' ||
      typeof options.remote.get !== 'function' ||
      typeof options.remote.put !== 'function'
    ) {
      throw new TypeError('CompositeReceiptStore requires options.remote implementing ReceiptStore');
    }
    if (options.crypto === null || typeof options.crypto !== 'object' || typeof options.crypto.sha256 !== 'function') {
      throw new TypeError('CompositeReceiptStore requires options.crypto with sha256()');
    }
    if (options.backfillLocal !== undefined && typeof options.backfillLocal !== 'boolean') {
      throw new TypeError('CompositeReceiptStore backfillLocal must be a boolean');
    }

    this.#local = options.local;
    this.#remote = options.remote;
    this.#crypto = options.crypto;
    this.#trust = normalizeRemoteReceiptTrustPolicy(options.trust, options.crypto);
    this.#backfillLocal = options.backfillLocal ?? true;
  }

  async has(identityDigest: Sha256Digest): Promise<boolean> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    const localHas = typeof this.#local.has === 'function'
      ? await this.#local.has(key)
      : (await this.#local.get(key)) !== null;
    if (localHas) return true;
    return typeof this.#remote.has === 'function'
      ? await this.#remote.has(key)
      : (await this.#remote.get(key)) !== null;
  }

  async get(identityDigest: Sha256Digest): Promise<VerificationReceiptV1 | null> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    const policyOptions = trustPolicyVerifyOptions(this.#trust);

    // Local-first read.
    const localReceipt = await this.#local.get(key);
    if (localReceipt !== null) {
      const localVerified = await verifyVerificationReceipt(localReceipt, {
        ...policyOptions,
        crypto: this.#crypto,
        expectedIdentityDigest: key,
      });
      if (!localVerified.ok) {
        throw new ReceiptIntegrityError(key, localVerified.code, localVerified.message);
      }
      return localVerified.receipt;
    }

    // Trust-checked read-through from remote.
    const remoteReceipt = await this.#remote.get(key);
    if (remoteReceipt === null) return null;

    const remoteVerified = await verifyVerificationReceipt(remoteReceipt, {
      ...policyOptions,
      crypto: this.#crypto,
      expectedIdentityDigest: key,
    });
    if (!remoteVerified.ok) {
      throw new ReceiptIntegrityError(key, remoteVerified.code, remoteVerified.message);
    }

    if (this.#backfillLocal) {
      await this.#local.put(remoteVerified.receipt);
    }
    return remoteVerified.receipt;
  }

  async lookup(
    identityDigest: Sha256Digest,
    options?: ReceiptLookupOptions,
  ): Promise<ReceiptLookupResult> {
    const key = assertSha256Digest(identityDigest, 'identityDigest');
    const policyOptions = trustPolicyVerifyOptions(this.#trust);

    // Local-first lookup.
    let localMissReason: string | null = null;
    if (typeof this.#local.lookup === 'function') {
      const localLookup = await this.#local.lookup(key, policyOptions);
      if (localLookup.status === 'hit') {
        return verifyReceiptWithPolicyAndCaller(localLookup.receipt, this.#crypto, key, this.#trust, options);
      }
      if (localLookup.reason !== 'not-found') {
        return localLookup;
      }
      localMissReason = localLookup.reason;
    } else {
      try {
        const localReceipt = await this.#local.get(key);
        if (localReceipt !== null) {
          return verifyReceiptWithPolicyAndCaller(localReceipt, this.#crypto, key, this.#trust, options);
        }
        localMissReason = 'not-found';
      } catch (error) {
        if (error instanceof ReceiptIntegrityError) {
          return { status: 'miss', reason: error.code, message: error.message };
        }
        return {
          status: 'miss',
          reason: 'local-store-error',
          message: error instanceof Error ? error.message : String(error),
        };
      }
    }

    if (localMissReason !== 'not-found') {
      return { status: 'miss', reason: localMissReason ?? 'not-found', message: `No receipt found for ${key}` };
    }

    // Trust-checked read-through from remote.
    let remoteCandidate: VerificationReceiptV1;
    if (typeof this.#remote.lookup === 'function') {
      const remoteLookup = await this.#remote.lookup(key, policyOptions);
      if (remoteLookup.status !== 'hit') {
        return remoteLookup;
      }
      remoteCandidate = remoteLookup.receipt;
    } else {
      try {
        const remoteReceipt = await this.#remote.get(key);
        if (remoteReceipt === null) {
          return { status: 'miss', reason: 'not-found', message: `No receipt found for ${key}` };
        }
        remoteCandidate = remoteReceipt;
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
    }

    // Defense-in-depth trust verification before backfilling local cache.
    const verified = await verifyReceiptWithPolicyAndCaller(remoteCandidate, this.#crypto, key, this.#trust, options);
    if (verified.status !== 'hit') {
      return verified;
    }

    if (this.#backfillLocal) {
      try {
        await this.#local.put(verified.receipt);
      } catch (error) {
        return {
          status: 'miss',
          reason: 'local-backfill-error',
          message: `Failed to backfill verified remote receipt into local store: ${error instanceof Error ? error.message : String(error)}`,
        };
      }
    }

    return verified;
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
    // Remote-first write-through: local is only written after remote accepts the receipt.
    const remoteResult = await this.#remote.put(clean);
    await this.#local.put(clean);
    return remoteResult;
  }
}
