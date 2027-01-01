import {
  assertSha256Digest,
  canonicalJson,
  normalizeSha256Hex,
} from '../verification/index.ts';
import type { ReceiptCrypto, ReceiptHasher, Sha256Digest } from '../verification/index.ts';
import {
  assertGitCommitOrNull,
  assertIsoUtcTimestamp,
  assertModuleId,
  assertModuleKind,
  assertModuleRevision,
  assertNonEmptyString,
  assertPlainRecord,
  compareCodeUnits,
  createRegistrySignature,
  signaturesEqual,
  sortDependencyInputs,
  sortReceiptDigests,
  utf8Encoder,
  validateDependencyList,
  validateManifestFiles,
  validateReceiptDigests,
  validateRegistryIntegrity,
  validateRegistrySignature,
  verifyRegistrySignature,
} from './common.ts';
import type {
  ModuleDependencyRefV1,
  ModuleKind,
  ModuleManifestFileV1,
  RegistryIntegrityV1,
  RegistrySignatureV1,
  RegistrySigningInput,
  RegistryVerifyKeyOptions,
} from './common.ts';

export const MODULE_MANIFEST_SCHEMA = 'owenbound.module-manifest.v1' as const;
export const MODULE_MANIFEST_SIGNATURE_PREFIX = 'owenbound.module-manifest.v1\n' as const;

export interface ModuleManifestProvenanceV1 {
  readonly commit: string | null;
  readonly tool: string;
  readonly toolVersion: string;
  readonly repository?: string;
}

export interface ModuleManifestPayloadV1 {
  readonly schema: typeof MODULE_MANIFEST_SCHEMA;
  readonly moduleId: string;
  readonly revision: string;
  readonly kind: ModuleKind;
  readonly contentDigest: Sha256Digest;
  readonly dependencies: readonly ModuleDependencyRefV1[];
  readonly receiptDigests: readonly Sha256Digest[];
  readonly files?: readonly ModuleManifestFileV1[];
  readonly publishedAt: string;
  readonly provenance: ModuleManifestProvenanceV1;
}

export interface ModuleManifestV1 extends ModuleManifestPayloadV1 {
  readonly integrity: RegistryIntegrityV1;
  readonly signature?: RegistrySignatureV1;
}

export interface CreateModuleManifestInput {
  readonly moduleId: string;
  readonly revision: string;
  readonly kind: ModuleKind;
  readonly contentDigest: Sha256Digest;
  readonly dependencies?: readonly ModuleDependencyRefV1[];
  readonly receiptDigests?: readonly Sha256Digest[];
  readonly files?: readonly ModuleManifestFileV1[];
  readonly publishedAt: string;
  readonly provenance: ModuleManifestProvenanceV1;
  readonly crypto: ReceiptCrypto;
  readonly signing?: RegistrySigningInput;
}

export interface VerifyModuleManifestOptions extends RegistryVerifyKeyOptions {
  readonly expectedDigest?: Sha256Digest;
  readonly expectedModuleId?: string;
  readonly expectedRevision?: string;
}

export type ManifestVerificationFailureCode =
  | 'invalid-schema'
  | 'manifest-digest-mismatch'
  | 'expected-digest-mismatch'
  | 'expected-module-mismatch'
  | 'missing-signature'
  | 'unknown-key'
  | 'crypto-unavailable'
  | 'invalid-signature';

export type ManifestVerificationResult =
  | {
      readonly ok: true;
      readonly manifest: ModuleManifestV1;
      readonly signed: boolean;
      readonly signatureVerified: boolean;
      readonly keyId?: string;
    }
  | {
      readonly ok: false;
      readonly code: ManifestVerificationFailureCode;
      readonly message: string;
    };

const MANIFEST_KEYS = new Set([
  'schema',
  'moduleId',
  'revision',
  'kind',
  'contentDigest',
  'dependencies',
  'receiptDigests',
  'files',
  'publishedAt',
  'provenance',
  'integrity',
  'signature',
]);
const PROVENANCE_KEYS = new Set(['commit', 'tool', 'toolVersion', 'repository']);

function validateProvenance(input: unknown): ModuleManifestProvenanceV1 {
  const record = assertPlainRecord(input, 'manifest.provenance', PROVENANCE_KEYS);
  const commit = assertGitCommitOrNull(record['commit'], 'manifest.provenance.commit');
  const tool = assertNonEmptyString(record['tool'], 'manifest.provenance.tool');
  const toolVersion = assertNonEmptyString(record['toolVersion'], 'manifest.provenance.toolVersion');
  let repository: string | undefined;
  if ('repository' in record) {
    repository = assertNonEmptyString(record['repository'], 'manifest.provenance.repository');
  }
  return Object.freeze({
    commit,
    tool,
    toolVersion,
    ...(repository !== undefined ? { repository } : {}),
  });
}

export function manifestPayloadOf(manifest: ModuleManifestPayloadV1): ModuleManifestPayloadV1 {
  return Object.freeze({
    schema: manifest.schema,
    moduleId: manifest.moduleId,
    revision: manifest.revision,
    kind: manifest.kind,
    contentDigest: manifest.contentDigest,
    dependencies: manifest.dependencies,
    receiptDigests: manifest.receiptDigests,
    ...(manifest.files !== undefined ? { files: manifest.files } : {}),
    publishedAt: manifest.publishedAt,
    provenance: manifest.provenance,
  });
}

/**
 * Exact domain-separated message signed by Ed25519:
 * `'owenbound.module-manifest.v1\n' + integrity.digest`
 */
export function manifestSigningMessage(digest: Sha256Digest): string {
  assertSha256Digest(digest, 'integrity.digest');
  return `${MODULE_MANIFEST_SIGNATURE_PREFIX}${digest}`;
}

export function manifestSigningBytes(digest: Sha256Digest): Uint8Array {
  return utf8Encoder.encode(manifestSigningMessage(digest));
}

export async function computeManifestPayloadDigest(
  payload: ModuleManifestPayloadV1,
  hasher: ReceiptHasher,
): Promise<Sha256Digest> {
  if (hasher === null || typeof hasher !== 'object' || typeof hasher.sha256 !== 'function') {
    throw new TypeError('ReceiptHasher with sha256() is required');
  }
  const canonical = canonicalJson(manifestPayloadOf(payload));
  const hex = await hasher.sha256(utf8Encoder.encode(canonical));
  return normalizeSha256Hex(hex, 'manifest sha256 digest');
}

export function decodeModuleManifest(input: unknown): ModuleManifestV1 {
  const record = assertPlainRecord(input, 'module manifest', MANIFEST_KEYS);
  if (record['schema'] !== MODULE_MANIFEST_SCHEMA) {
    throw new TypeError(`module manifest schema must be ${MODULE_MANIFEST_SCHEMA}`);
  }
  const moduleId = assertModuleId(record['moduleId'], 'manifest.moduleId');
  const revision = assertModuleRevision(record['revision'], 'manifest.revision');
  const kind = assertModuleKind(record['kind'], 'manifest.kind');
  const contentDigest = assertSha256Digest(record['contentDigest'], 'manifest.contentDigest');
  const dependencies = validateDependencyList(record['dependencies'], 'manifest.dependencies');
  const receiptDigests = validateReceiptDigests(record['receiptDigests'], 'manifest.receiptDigests');
  const files = 'files' in record ? validateManifestFiles(record['files'], 'manifest.files') : undefined;
  const publishedAt = assertIsoUtcTimestamp(record['publishedAt'], 'manifest.publishedAt');
  const provenance = validateProvenance(record['provenance']);
  const integrity = validateRegistryIntegrity(record['integrity'], 'manifest.integrity');
  const signature = 'signature' in record
    ? validateRegistrySignature(record['signature'], 'manifest.signature')
    : undefined;

  return Object.freeze({
    schema: MODULE_MANIFEST_SCHEMA,
    moduleId,
    revision,
    kind,
    contentDigest,
    dependencies,
    receiptDigests,
    ...(files !== undefined ? { files } : {}),
    publishedAt,
    provenance,
    integrity,
    ...(signature !== undefined ? { signature } : {}),
  });
}

export async function createModuleManifest(input: CreateModuleManifestInput): Promise<ModuleManifestV1> {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('createModuleManifest input must be an object');
  }
  const moduleId = assertModuleId(input.moduleId, 'manifest.moduleId');
  const revision = assertModuleRevision(input.revision, 'manifest.revision');
  const kind = assertModuleKind(input.kind, 'manifest.kind');
  const contentDigest = assertSha256Digest(input.contentDigest, 'manifest.contentDigest');
  const dependencies = validateDependencyList(sortDependencyInputs(input.dependencies), 'manifest.dependencies');
  const receiptDigests = validateReceiptDigests(sortReceiptDigests(input.receiptDigests), 'manifest.receiptDigests');
  let files: readonly ModuleManifestFileV1[] | undefined;
  if (input.files !== undefined) {
    if (!Array.isArray(input.files)) {
      throw new TypeError('manifest.files must be an array when provided');
    }
    const sortedFiles = [...input.files].sort((left, right) =>
      compareCodeUnits(typeof left?.path === 'string' ? left.path : '', typeof right?.path === 'string' ? right.path : ''),
    );
    files = validateManifestFiles(sortedFiles, 'manifest.files');
  }
  const publishedAt = assertIsoUtcTimestamp(input.publishedAt, 'manifest.publishedAt');
  const provenance = validateProvenance(input.provenance);

  const payload: ModuleManifestPayloadV1 = Object.freeze({
    schema: MODULE_MANIFEST_SCHEMA,
    moduleId,
    revision,
    kind,
    contentDigest,
    dependencies,
    receiptDigests,
    ...(files !== undefined ? { files } : {}),
    publishedAt,
    provenance,
  });

  const digest = await computeManifestPayloadDigest(payload, input.crypto);
  const integrity: RegistryIntegrityV1 = Object.freeze({
    canonicalization: 'rfc8785',
    algorithm: 'sha256',
    digest,
  });

  const signature = input.signing !== undefined
    ? await createRegistrySignature(manifestSigningBytes(digest), input.crypto, input.signing)
    : undefined;

  return Object.freeze({
    ...payload,
    integrity,
    ...(signature !== undefined ? { signature } : {}),
  });
}

export async function verifyModuleManifest(
  candidate: unknown,
  options: VerifyModuleManifestOptions,
): Promise<ManifestVerificationResult> {
  if (options === null || typeof options !== 'object' || typeof options.crypto?.sha256 !== 'function') {
    return { ok: false, code: 'crypto-unavailable', message: 'ReceiptCrypto.sha256 is required to verify manifests' };
  }

  let manifest: ModuleManifestV1;
  try {
    manifest = decodeModuleManifest(candidate);
  } catch (error) {
    return {
      ok: false,
      code: 'invalid-schema',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  if (options.expectedModuleId !== undefined && manifest.moduleId !== options.expectedModuleId) {
    return {
      ok: false,
      code: 'expected-module-mismatch',
      message: `Manifest moduleId ${manifest.moduleId} does not match expected ${options.expectedModuleId}`,
    };
  }
  if (options.expectedRevision !== undefined && manifest.revision !== options.expectedRevision) {
    return {
      ok: false,
      code: 'expected-module-mismatch',
      message: `Manifest revision ${manifest.revision} does not match expected ${options.expectedRevision}`,
    };
  }

  let actualDigest: Sha256Digest;
  try {
    actualDigest = await computeManifestPayloadDigest(manifest, options.crypto);
  } catch (error) {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  if (actualDigest !== manifest.integrity.digest) {
    return {
      ok: false,
      code: 'manifest-digest-mismatch',
      message: `Computed manifest digest ${actualDigest} does not match manifest.integrity.digest ${manifest.integrity.digest}`,
    };
  }

  if (options.expectedDigest !== undefined && manifest.integrity.digest !== options.expectedDigest) {
    return {
      ok: false,
      code: 'expected-digest-mismatch',
      message: `Manifest integrity digest ${manifest.integrity.digest} does not match expected ${options.expectedDigest}`,
    };
  }

  const sigCheck = await verifyRegistrySignature(
    manifest.signature,
    manifestSigningBytes(manifest.integrity.digest),
    options,
    'Manifest',
  );
  if (!sigCheck.ok) {
    return { ok: false, code: sigCheck.code, message: sigCheck.message };
  }

  return {
    ok: true,
    manifest,
    signed: sigCheck.signed,
    signatureVerified: sigCheck.signatureVerified,
    ...(sigCheck.keyId !== undefined ? { keyId: sigCheck.keyId } : {}),
  };
}

export function manifestsEquivalentForPut(existing: ModuleManifestV1, incoming: ModuleManifestV1): boolean {
  if (existing.integrity.digest !== incoming.integrity.digest) return false;
  return signaturesEqual(existing.signature, incoming.signature);
}
