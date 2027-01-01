import {
  assertSha256Digest,
  canonicalJson,
  normalizeSha256Hex,
} from '../verification/index.ts';
import type { ReceiptCrypto, ReceiptHasher, Sha256Digest } from '../verification/index.ts';
import {
  assertIsoUtcTimestamp,
  assertModuleId,
  assertModuleKind,
  assertModuleRevision,
  assertPlainRecord,
  createRegistrySignature,
  signaturesEqual,
  sortDependencyInputs,
  sortReceiptDigests,
  utf8Encoder,
  validateDependencyList,
  validateReceiptDigests,
  validateRegistryIntegrity,
  validateRegistrySignature,
  verifyRegistrySignature,
} from './common.ts';
import type {
  ModuleDependencyRefV1,
  ModuleKind,
  RegistryIntegrityV1,
  RegistrySignatureV1,
  RegistrySigningInput,
  RegistryVerifyKeyOptions,
} from './common.ts';
import { decodeModuleManifest } from './manifest.ts';
import type { ModuleManifestV1 } from './manifest.ts';

export const RELEASE_CATALOG_ENTRY_SCHEMA = 'owenbound.release-catalog-entry.v1' as const;
export const RELEASE_CATALOG_ENTRY_SIGNATURE_PREFIX = 'owenbound.release-catalog-entry.v1\n' as const;

export type ReleaseCatalogStatus = 'active' | 'deprecated' | 'yanked';

export interface ReleaseCatalogEntryPayloadV1 {
  readonly schema: typeof RELEASE_CATALOG_ENTRY_SCHEMA;
  readonly moduleId: string;
  readonly revision: string;
  readonly kind: ModuleKind;
  readonly manifestDigest: Sha256Digest;
  readonly contentDigest: Sha256Digest;
  readonly epoch: number;
  readonly status: ReleaseCatalogStatus;
  readonly dependencies: readonly ModuleDependencyRefV1[];
  readonly receiptDigests: readonly Sha256Digest[];
  readonly recordedAt: string;
}

export interface ReleaseCatalogEntryV1 extends ReleaseCatalogEntryPayloadV1 {
  readonly integrity: RegistryIntegrityV1;
  readonly signature?: RegistrySignatureV1;
}

export interface CreateReleaseCatalogEntryInput {
  readonly moduleId: string;
  readonly revision: string;
  readonly kind: ModuleKind;
  readonly manifestDigest: Sha256Digest;
  readonly contentDigest: Sha256Digest;
  readonly epoch: number;
  readonly status?: ReleaseCatalogStatus;
  readonly dependencies?: readonly ModuleDependencyRefV1[];
  readonly receiptDigests?: readonly Sha256Digest[];
  readonly recordedAt: string;
  readonly crypto: ReceiptCrypto;
  readonly signing?: RegistrySigningInput;
}

export interface CreateReleaseCatalogEntryFromManifestInput {
  readonly manifest: ModuleManifestV1;
  readonly epoch: number;
  readonly status?: ReleaseCatalogStatus;
  readonly recordedAt?: string;
  readonly crypto: ReceiptCrypto;
  readonly signing?: RegistrySigningInput;
}

export interface VerifyReleaseCatalogEntryOptions extends RegistryVerifyKeyOptions {
  readonly expectedDigest?: Sha256Digest;
  readonly expectedManifestDigest?: Sha256Digest;
  readonly expectedModuleId?: string;
  readonly expectedRevision?: string;
  readonly expectedEpoch?: number;
}

export type CatalogEntryVerificationFailureCode =
  | 'invalid-schema'
  | 'catalog-digest-mismatch'
  | 'expected-digest-mismatch'
  | 'expected-manifest-mismatch'
  | 'expected-module-mismatch'
  | 'expected-epoch-mismatch'
  | 'missing-signature'
  | 'unknown-key'
  | 'crypto-unavailable'
  | 'invalid-signature';

export type CatalogEntryVerificationResult =
  | {
      readonly ok: true;
      readonly entry: ReleaseCatalogEntryV1;
      readonly signed: boolean;
      readonly signatureVerified: boolean;
      readonly keyId?: string;
    }
  | {
      readonly ok: false;
      readonly code: CatalogEntryVerificationFailureCode;
      readonly message: string;
    };

const VALID_STATUSES = new Set<string>(['active', 'deprecated', 'yanked']);
const ENTRY_KEYS = new Set([
  'schema',
  'moduleId',
  'revision',
  'kind',
  'manifestDigest',
  'contentDigest',
  'epoch',
  'status',
  'dependencies',
  'receiptDigests',
  'recordedAt',
  'integrity',
  'signature',
]);

function assertEpoch(value: unknown, label = 'catalogEntry.epoch'): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${label} must be a non-negative safe integer`);
  }
  return value === 0 ? 0 : value;
}

function assertStatus(value: unknown, label = 'catalogEntry.status'): ReleaseCatalogStatus {
  if (typeof value !== 'string' || !VALID_STATUSES.has(value)) {
    throw new TypeError(`${label} must be active, deprecated, or yanked`);
  }
  return value as ReleaseCatalogStatus;
}

export function catalogEntryPayloadOf(entry: ReleaseCatalogEntryPayloadV1): ReleaseCatalogEntryPayloadV1 {
  return Object.freeze({
    schema: entry.schema,
    moduleId: entry.moduleId,
    revision: entry.revision,
    kind: entry.kind,
    manifestDigest: entry.manifestDigest,
    contentDigest: entry.contentDigest,
    epoch: entry.epoch,
    status: entry.status,
    dependencies: entry.dependencies,
    receiptDigests: entry.receiptDigests,
    recordedAt: entry.recordedAt,
  });
}

/**
 * Exact domain-separated message signed by Ed25519:
 * `'owenbound.release-catalog-entry.v1\n' + integrity.digest`
 */
export function catalogEntrySigningMessage(digest: Sha256Digest): string {
  assertSha256Digest(digest, 'integrity.digest');
  return `${RELEASE_CATALOG_ENTRY_SIGNATURE_PREFIX}${digest}`;
}

export function catalogEntrySigningBytes(digest: Sha256Digest): Uint8Array {
  return utf8Encoder.encode(catalogEntrySigningMessage(digest));
}

export async function computeCatalogEntryPayloadDigest(
  payload: ReleaseCatalogEntryPayloadV1,
  hasher: ReceiptHasher,
): Promise<Sha256Digest> {
  if (hasher === null || typeof hasher !== 'object' || typeof hasher.sha256 !== 'function') {
    throw new TypeError('ReceiptHasher with sha256() is required');
  }
  const canonical = canonicalJson(catalogEntryPayloadOf(payload));
  const hex = await hasher.sha256(utf8Encoder.encode(canonical));
  return normalizeSha256Hex(hex, 'catalog entry sha256 digest');
}

export function decodeReleaseCatalogEntry(input: unknown): ReleaseCatalogEntryV1 {
  const record = assertPlainRecord(input, 'release catalog entry', ENTRY_KEYS);
  if (record['schema'] !== RELEASE_CATALOG_ENTRY_SCHEMA) {
    throw new TypeError(`release catalog entry schema must be ${RELEASE_CATALOG_ENTRY_SCHEMA}`);
  }
  const moduleId = assertModuleId(record['moduleId'], 'catalogEntry.moduleId');
  const revision = assertModuleRevision(record['revision'], 'catalogEntry.revision');
  const kind = assertModuleKind(record['kind'], 'catalogEntry.kind');
  const manifestDigest = assertSha256Digest(record['manifestDigest'], 'catalogEntry.manifestDigest');
  const contentDigest = assertSha256Digest(record['contentDigest'], 'catalogEntry.contentDigest');
  const epoch = assertEpoch(record['epoch'], 'catalogEntry.epoch');
  const status = assertStatus(record['status'], 'catalogEntry.status');
  const dependencies = validateDependencyList(record['dependencies'], 'catalogEntry.dependencies');
  const receiptDigests = validateReceiptDigests(record['receiptDigests'], 'catalogEntry.receiptDigests');
  const recordedAt = assertIsoUtcTimestamp(record['recordedAt'], 'catalogEntry.recordedAt');
  const integrity = validateRegistryIntegrity(record['integrity'], 'catalogEntry.integrity');
  const signature = 'signature' in record
    ? validateRegistrySignature(record['signature'], 'catalogEntry.signature')
    : undefined;

  return Object.freeze({
    schema: RELEASE_CATALOG_ENTRY_SCHEMA,
    moduleId,
    revision,
    kind,
    manifestDigest,
    contentDigest,
    epoch,
    status,
    dependencies,
    receiptDigests,
    recordedAt,
    integrity,
    ...(signature !== undefined ? { signature } : {}),
  });
}

export async function createReleaseCatalogEntry(
  input: CreateReleaseCatalogEntryInput,
): Promise<ReleaseCatalogEntryV1> {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('createReleaseCatalogEntry input must be an object');
  }
  const moduleId = assertModuleId(input.moduleId, 'catalogEntry.moduleId');
  const revision = assertModuleRevision(input.revision, 'catalogEntry.revision');
  const kind = assertModuleKind(input.kind, 'catalogEntry.kind');
  const manifestDigest = assertSha256Digest(input.manifestDigest, 'catalogEntry.manifestDigest');
  const contentDigest = assertSha256Digest(input.contentDigest, 'catalogEntry.contentDigest');
  const epoch = assertEpoch(input.epoch, 'catalogEntry.epoch');
  const status = assertStatus(input.status ?? 'active', 'catalogEntry.status');
  const dependencies = validateDependencyList(sortDependencyInputs(input.dependencies), 'catalogEntry.dependencies');
  const receiptDigests = validateReceiptDigests(sortReceiptDigests(input.receiptDigests), 'catalogEntry.receiptDigests');
  const recordedAt = assertIsoUtcTimestamp(input.recordedAt, 'catalogEntry.recordedAt');

  const payload: ReleaseCatalogEntryPayloadV1 = Object.freeze({
    schema: RELEASE_CATALOG_ENTRY_SCHEMA,
    moduleId,
    revision,
    kind,
    manifestDigest,
    contentDigest,
    epoch,
    status,
    dependencies,
    receiptDigests,
    recordedAt,
  });

  const digest = await computeCatalogEntryPayloadDigest(payload, input.crypto);
  const integrity: RegistryIntegrityV1 = Object.freeze({
    canonicalization: 'rfc8785',
    algorithm: 'sha256',
    digest,
  });

  const signature = input.signing !== undefined
    ? await createRegistrySignature(catalogEntrySigningBytes(digest), input.crypto, input.signing)
    : undefined;

  return Object.freeze({
    ...payload,
    integrity,
    ...(signature !== undefined ? { signature } : {}),
  });
}

export async function createReleaseCatalogEntryFromManifest(
  input: CreateReleaseCatalogEntryFromManifestInput,
): Promise<ReleaseCatalogEntryV1> {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('createReleaseCatalogEntryFromManifest input must be an object');
  }
  const manifest = decodeModuleManifest(input.manifest);
  return createReleaseCatalogEntry({
    moduleId: manifest.moduleId,
    revision: manifest.revision,
    kind: manifest.kind,
    manifestDigest: manifest.integrity.digest,
    contentDigest: manifest.contentDigest,
    epoch: input.epoch,
    status: input.status ?? 'active',
    dependencies: manifest.dependencies,
    receiptDigests: manifest.receiptDigests,
    recordedAt: input.recordedAt ?? manifest.publishedAt,
    crypto: input.crypto,
    ...(input.signing !== undefined ? { signing: input.signing } : {}),
  });
}

export async function verifyReleaseCatalogEntry(
  candidate: unknown,
  options: VerifyReleaseCatalogEntryOptions,
): Promise<CatalogEntryVerificationResult> {
  if (options === null || typeof options !== 'object' || typeof options.crypto?.sha256 !== 'function') {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: 'ReceiptCrypto.sha256 is required to verify catalog entries',
    };
  }

  let entry: ReleaseCatalogEntryV1;
  try {
    entry = decodeReleaseCatalogEntry(candidate);
  } catch (error) {
    return {
      ok: false,
      code: 'invalid-schema',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  if (options.expectedModuleId !== undefined && entry.moduleId !== options.expectedModuleId) {
    return {
      ok: false,
      code: 'expected-module-mismatch',
      message: `Catalog entry moduleId ${entry.moduleId} does not match expected ${options.expectedModuleId}`,
    };
  }
  if (options.expectedRevision !== undefined && entry.revision !== options.expectedRevision) {
    return {
      ok: false,
      code: 'expected-module-mismatch',
      message: `Catalog entry revision ${entry.revision} does not match expected ${options.expectedRevision}`,
    };
  }
  if (options.expectedManifestDigest !== undefined && entry.manifestDigest !== options.expectedManifestDigest) {
    return {
      ok: false,
      code: 'expected-manifest-mismatch',
      message: `Catalog entry manifestDigest ${entry.manifestDigest} does not match expected ${options.expectedManifestDigest}`,
    };
  }
  if (options.expectedEpoch !== undefined && entry.epoch !== options.expectedEpoch) {
    return {
      ok: false,
      code: 'expected-epoch-mismatch',
      message: `Catalog entry epoch ${entry.epoch} does not match expected ${options.expectedEpoch}`,
    };
  }

  let actualDigest: Sha256Digest;
  try {
    actualDigest = await computeCatalogEntryPayloadDigest(entry, options.crypto);
  } catch (error) {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  if (actualDigest !== entry.integrity.digest) {
    return {
      ok: false,
      code: 'catalog-digest-mismatch',
      message: `Computed catalog entry digest ${actualDigest} does not match entry.integrity.digest ${entry.integrity.digest}`,
    };
  }

  if (options.expectedDigest !== undefined && entry.integrity.digest !== options.expectedDigest) {
    return {
      ok: false,
      code: 'expected-digest-mismatch',
      message: `Catalog entry integrity digest ${entry.integrity.digest} does not match expected ${options.expectedDigest}`,
    };
  }

  const sigCheck = await verifyRegistrySignature(
    entry.signature,
    catalogEntrySigningBytes(entry.integrity.digest),
    options,
    'Catalog entry',
  );
  if (!sigCheck.ok) {
    return { ok: false, code: sigCheck.code, message: sigCheck.message };
  }

  return {
    ok: true,
    entry,
    signed: sigCheck.signed,
    signatureVerified: sigCheck.signatureVerified,
    ...(sigCheck.keyId !== undefined ? { keyId: sigCheck.keyId } : {}),
  };
}

export function catalogEntriesEquivalentForPut(
  existing: ReleaseCatalogEntryV1,
  incoming: ReleaseCatalogEntryV1,
): boolean {
  if (existing.integrity.digest !== incoming.integrity.digest) return false;
  return signaturesEqual(existing.signature, incoming.signature);
}
