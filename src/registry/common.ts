import { moduleLabel } from '../core/declaration.ts';
import {
  assertSha256Digest,
  decodeBase64Url,
  encodeBase64Url,
  extractSha256Hex,
  normalizeReceiptKeyPrefix,
} from '../verification/index.ts';
import type { ReceiptCrypto, Sha256Digest } from '../verification/index.ts';

export type ModuleKind = 'step' | 'artifact' | 'workflow' | 'package';
export type ModuleDependencyKind = 'runtime' | 'contract' | 'step' | 'workflow';

export interface ModuleCoordinateV1 {
  readonly moduleId: string;
  readonly revision: string;
}

export interface ModuleDependencyRefV1 {
  readonly moduleId: string;
  readonly revision: string;
  readonly manifestDigest?: Sha256Digest;
  readonly kind?: ModuleDependencyKind;
}

export interface ModuleManifestFileV1 {
  readonly path: string;
  readonly role: string;
  readonly digest: Sha256Digest;
}

export interface RegistryIntegrityV1 {
  readonly canonicalization: 'rfc8785';
  readonly algorithm: 'sha256';
  readonly digest: Sha256Digest;
}

export interface RegistrySignatureV1 {
  readonly algorithm: 'ed25519';
  readonly keyId: string;
  readonly value: string;
}

export interface RegistrySigningInput {
  readonly keyId: string;
  readonly privateKey: unknown;
}

export interface RegistryVerifyKeyOptions {
  readonly crypto: ReceiptCrypto;
  readonly publicKey?: unknown;
  readonly expectedKeyId?: string;
  readonly publicKeys?: ReadonlyMap<string, unknown> | Readonly<Record<string, unknown>>;
  readonly requireSignature?: boolean;
}

export type SignatureCheckResult =
  | {
      readonly ok: true;
      readonly signed: boolean;
      readonly signatureVerified: boolean;
      readonly keyId?: string;
    }
  | {
      readonly ok: false;
      readonly code: 'missing-signature' | 'unknown-key' | 'crypto-unavailable' | 'invalid-signature';
      readonly message: string;
    };

export const ED25519_SIGNATURE_BYTES = 64;
export const ED25519_BASE64URL_LENGTH = 86;

const VALID_MODULE_KINDS = new Set<string>(['step', 'artifact', 'workflow', 'package']);
const VALID_DEPENDENCY_KINDS = new Set<string>(['runtime', 'contract', 'step', 'workflow']);
const DEPENDENCY_KEYS = new Set(['moduleId', 'revision', 'manifestDigest', 'kind']);
const FILE_KEYS = new Set(['path', 'role', 'digest']);
const INTEGRITY_KEYS = new Set(['canonicalization', 'algorithm', 'digest']);
const SIGNATURE_KEYS = new Set(['algorithm', 'keyId', 'value']);
const RELATIVE_POSIX_PATH_PATTERN = /^(?:[A-Za-z0-9_.@-][A-Za-z0-9_.@-]*\/)*[A-Za-z0-9_.@-][A-Za-z0-9_.@-]*$/u;
const ISO_UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u;
const GIT_COMMIT_PATTERN = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u;

export const utf8Encoder = new TextEncoder();

export function compareCodeUnits(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index++) {
    const diff = left.charCodeAt(index) - right.charCodeAt(index);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

export function compareModuleCoordinates(left: ModuleCoordinateV1, right: ModuleCoordinateV1): number {
  const idDiff = compareCodeUnits(left.moduleId, right.moduleId);
  if (idDiff !== 0) return idDiff;
  return compareCodeUnits(left.revision, right.revision);
}

export function moduleCoordinateKey(moduleId: string, revision: string): string {
  return `${moduleId.length}:${moduleId}@${revision}`;
}

export function formatModuleCoordinate(coord: ModuleCoordinateV1): string {
  return `${coord.moduleId}@${coord.revision}`;
}

export function assertPlainRecord(
  value: unknown,
  label: string,
  allowedKeys: ReadonlySet<string>,
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(`${label} must be a plain object`);
  }
  const record: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') {
      throw new TypeError(`${label} must contain only string properties`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !('value' in descriptor)) {
      throw new TypeError(`${label}.${key} must be an enumerable data property`);
    }
    if (!allowedKeys.has(key)) {
      throw new TypeError(`${label} contains unexpected property ${key}`);
    }
    record[key] = descriptor.value;
  }
  return record;
}

export function assertNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.trim().length === 0) {
    throw new TypeError(`${label} must be a non-empty string`);
  }
  return value;
}

export function assertModuleId(value: unknown, label = 'moduleId'): string {
  return moduleLabel(value, label);
}

export function assertModuleRevision(value: unknown, label = 'revision'): string {
  return moduleLabel(value, label);
}

export function assertModuleKind(value: unknown, label = 'kind'): ModuleKind {
  if (typeof value !== 'string' || !VALID_MODULE_KINDS.has(value)) {
    throw new TypeError(`${label} must be step, artifact, workflow, or package`);
  }
  return value as ModuleKind;
}

export function assertRelativePosixPath(value: unknown, label: string): string {
  if (typeof value !== 'string' || !RELATIVE_POSIX_PATH_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a clean relative POSIX path`);
  }
  if (value.split('/').some((segment) => segment === '.' || segment === '..')) {
    throw new TypeError(`${label} must not contain dot traversal segments`);
  }
  return value;
}

export function assertIsoUtcTimestamp(value: unknown, label: string): string {
  const text = assertNonEmptyString(value, label);
  if (!ISO_UTC_PATTERN.test(text) || Number.isNaN(Date.parse(text))) {
    throw new TypeError(`${label} must be a valid ISO-8601 UTC timestamp`);
  }
  return text;
}

export function assertGitCommitOrNull(value: unknown, label: string): string | null {
  if (value === null) return null;
  if (typeof value !== 'string' || !GIT_COMMIT_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a full Git commit SHA or null`);
  }
  return value;
}

export function validateDependencyList(input: unknown, label: string): readonly ModuleDependencyRefV1[] {
  if (!Array.isArray(input)) {
    throw new TypeError(`${label} must be an array`);
  }
  const deps: ModuleDependencyRefV1[] = [];
  for (let index = 0; index < input.length; index++) {
    const record = assertPlainRecord(input[index], `${label}[${index}]`, DEPENDENCY_KEYS);
    const moduleId = assertModuleId(record['moduleId'], `${label}[${index}].moduleId`);
    const revision = assertModuleRevision(record['revision'], `${label}[${index}].revision`);
    let manifestDigest: Sha256Digest | undefined;
    if ('manifestDigest' in record) {
      manifestDigest = assertSha256Digest(record['manifestDigest'], `${label}[${index}].manifestDigest`);
    }
    let kind: ModuleDependencyKind | undefined;
    if ('kind' in record) {
      const rawKind = record['kind'];
      if (typeof rawKind !== 'string' || !VALID_DEPENDENCY_KINDS.has(rawKind)) {
        throw new TypeError(`${label}[${index}].kind must be runtime, contract, step, or workflow`);
      }
      kind = rawKind as ModuleDependencyKind;
    }
    if (index > 0 && compareModuleCoordinates(deps[index - 1]!, { moduleId, revision }) >= 0) {
      throw new TypeError(`${label} must be strictly sorted by (moduleId, revision) with no duplicates`);
    }
    deps.push(
      Object.freeze({
        moduleId,
        revision,
        ...(manifestDigest !== undefined ? { manifestDigest } : {}),
        ...(kind !== undefined ? { kind } : {}),
      }),
    );
  }
  return Object.freeze(deps);
}

export function sortDependencyInputs(
  input: readonly ModuleDependencyRefV1[] | undefined,
): readonly ModuleDependencyRefV1[] {
  if (input === undefined) return [];
  if (!Array.isArray(input)) {
    throw new TypeError('dependencies must be an array');
  }
  return [...input].sort((left, right) => {
    const leftId = typeof left?.moduleId === 'string' ? left.moduleId : '';
    const rightId = typeof right?.moduleId === 'string' ? right.moduleId : '';
    const idDiff = compareCodeUnits(leftId, rightId);
    if (idDiff !== 0) return idDiff;
    const leftRev = typeof left?.revision === 'string' ? left.revision : '';
    const rightRev = typeof right?.revision === 'string' ? right.revision : '';
    return compareCodeUnits(leftRev, rightRev);
  });
}

export function validateReceiptDigests(input: unknown, label: string): readonly Sha256Digest[] {
  if (!Array.isArray(input)) {
    throw new TypeError(`${label} must be an array`);
  }
  const digests: Sha256Digest[] = [];
  for (let index = 0; index < input.length; index++) {
    const digest = assertSha256Digest(input[index], `${label}[${index}]`);
    if (index > 0 && compareCodeUnits(digests[index - 1]!, digest) >= 0) {
      throw new TypeError(`${label} must be strictly sorted and unique`);
    }
    digests.push(digest);
  }
  return Object.freeze(digests);
}

export function sortReceiptDigests(input: readonly Sha256Digest[] | undefined): readonly Sha256Digest[] {
  if (input === undefined) return [];
  if (!Array.isArray(input)) {
    throw new TypeError('receiptDigests must be an array');
  }
  return [...input].sort((left, right) => compareCodeUnits(String(left), String(right)));
}

export function validateManifestFiles(input: unknown, label: string): readonly ModuleManifestFileV1[] {
  if (!Array.isArray(input) || input.length === 0) {
    throw new TypeError(`${label} must be a non-empty array when provided`);
  }
  const files: ModuleManifestFileV1[] = [];
  for (let index = 0; index < input.length; index++) {
    const record = assertPlainRecord(input[index], `${label}[${index}]`, FILE_KEYS);
    const path = assertRelativePosixPath(record['path'], `${label}[${index}].path`);
    const role = assertNonEmptyString(record['role'], `${label}[${index}].role`);
    const digest = assertSha256Digest(record['digest'], `${label}[${index}].digest`);
    if (index > 0 && compareCodeUnits(files[index - 1]!.path, path) >= 0) {
      throw new TypeError(`${label} must be strictly sorted by path with no duplicates`);
    }
    files.push(Object.freeze({ path, role, digest }));
  }
  return Object.freeze(files);
}

export function validateRegistryIntegrity(input: unknown, label: string): RegistryIntegrityV1 {
  const record = assertPlainRecord(input, label, INTEGRITY_KEYS);
  if (record['canonicalization'] !== 'rfc8785') {
    throw new TypeError(`${label}.canonicalization must be "rfc8785"`);
  }
  if (record['algorithm'] !== 'sha256') {
    throw new TypeError(`${label}.algorithm must be "sha256"`);
  }
  const digest = assertSha256Digest(record['digest'], `${label}.digest`);
  return Object.freeze({
    canonicalization: 'rfc8785',
    algorithm: 'sha256',
    digest,
  });
}

export function validateRegistrySignature(input: unknown, label: string): RegistrySignatureV1 {
  const record = assertPlainRecord(input, label, SIGNATURE_KEYS);
  if (record['algorithm'] !== 'ed25519') {
    throw new TypeError(`${label}.algorithm must be "ed25519"`);
  }
  const keyId = assertNonEmptyString(record['keyId'], `${label}.keyId`);
  const value = assertNonEmptyString(record['value'], `${label}.value`);
  if (value.length !== ED25519_BASE64URL_LENGTH) {
    throw new TypeError(`${label}.value must be an 86-character unpadded base64url Ed25519 signature`);
  }
  const decoded = decodeBase64Url(value);
  if (decoded.length !== ED25519_SIGNATURE_BYTES) {
    throw new TypeError(`${label}.value must decode to 64 bytes`);
  }
  return Object.freeze({
    algorithm: 'ed25519',
    keyId,
    value,
  });
}

export async function createRegistrySignature(
  signingBytes: Uint8Array,
  crypto: ReceiptCrypto,
  signing: RegistrySigningInput,
): Promise<RegistrySignatureV1> {
  if (typeof crypto.signEd25519 !== 'function') {
    throw new TypeError('ReceiptCrypto.signEd25519 is required to sign registry documents');
  }
  const keyId = assertNonEmptyString(signing.keyId, 'signing.keyId');
  const rawSig = await crypto.signEd25519(signingBytes, signing.privateKey);
  if (!(rawSig instanceof Uint8Array) || rawSig.length !== ED25519_SIGNATURE_BYTES) {
    throw new TypeError('Ed25519 signer must return a 64-byte Uint8Array');
  }
  return Object.freeze({
    algorithm: 'ed25519',
    keyId,
    value: encodeBase64Url(rawSig),
  });
}

function resolvePublicKey(
  keyId: string,
  options: RegistryVerifyKeyOptions,
  subjectLabel: string,
): { readonly ok: true; readonly key: unknown } | { readonly ok: false; readonly message: string } {
  if (options.expectedKeyId !== undefined && keyId !== options.expectedKeyId) {
    return {
      ok: false,
      message: `${subjectLabel} signature keyId ${keyId} does not match expected keyId ${options.expectedKeyId}`,
    };
  }
  if (options.publicKeys !== undefined) {
    if (options.publicKeys instanceof Map) {
      if (!options.publicKeys.has(keyId)) {
        return { ok: false, message: `Unknown verification keyId ${keyId}` };
      }
      return { ok: true, key: options.publicKeys.get(keyId) };
    }
    const table = options.publicKeys as Readonly<Record<string, unknown>>;
    if (!Object.hasOwn(table, keyId)) {
      return { ok: false, message: `Unknown verification keyId ${keyId}` };
    }
    return { ok: true, key: table[keyId] };
  }
  if (options.publicKey !== undefined) {
    return { ok: true, key: options.publicKey };
  }
  return { ok: false, message: `No verification public key provided for keyId ${keyId}` };
}

export async function verifyRegistrySignature(
  signature: RegistrySignatureV1 | undefined,
  signingBytes: Uint8Array,
  options: RegistryVerifyKeyOptions,
  subjectLabel: string,
): Promise<SignatureCheckResult> {
  const hasVerificationKey = options.publicKey !== undefined || options.publicKeys !== undefined;
  const hasExpectedKeyId = options.expectedKeyId !== undefined;
  const requireSignature = options.requireSignature ?? (hasVerificationKey || hasExpectedKeyId);

  if (signature === undefined) {
    if (requireSignature || hasExpectedKeyId) {
      return {
        ok: false,
        code: 'missing-signature',
        message: `${subjectLabel} is unsigned but signature verification is required`,
      };
    }
    return { ok: true, signed: false, signatureVerified: false };
  }

  if (hasExpectedKeyId && signature.keyId !== options.expectedKeyId) {
    return {
      ok: false,
      code: 'unknown-key',
      message: `${subjectLabel} signature keyId ${signature.keyId} does not match expected keyId ${options.expectedKeyId}`,
    };
  }

  if (!requireSignature && !hasVerificationKey) {
    return {
      ok: true,
      signed: true,
      signatureVerified: false,
      keyId: signature.keyId,
    };
  }

  if (typeof options.crypto.verifyEd25519 !== 'function') {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: `ReceiptCrypto.verifyEd25519 is required to verify signed ${subjectLabel.toLowerCase()}`,
    };
  }

  const resolvedKey = resolvePublicKey(signature.keyId, options, subjectLabel);
  if (!resolvedKey.ok) {
    return { ok: false, code: 'unknown-key', message: resolvedKey.message };
  }

  let signatureBytes: Uint8Array;
  try {
    signatureBytes = decodeBase64Url(signature.value);
  } catch (error) {
    return {
      ok: false,
      code: 'invalid-signature',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  let verified = false;
  try {
    verified = (await options.crypto.verifyEd25519(signingBytes, signatureBytes, resolvedKey.key)) === true;
  } catch (error) {
    return {
      ok: false,
      code: 'invalid-signature',
      message: `Ed25519 verification error: ${error instanceof Error ? error.message : String(error)}`,
    };
  }

  if (!verified) {
    return {
      ok: false,
      code: 'invalid-signature',
      message: `Ed25519 signature verification failed for keyId ${signature.keyId}`,
    };
  }

  return {
    ok: true,
    signed: true,
    signatureVerified: true,
    keyId: signature.keyId,
  };
}

export function signaturesEqual(
  left: RegistrySignatureV1 | undefined,
  right: RegistrySignatureV1 | undefined,
): boolean {
  if (left === undefined && right === undefined) return true;
  if (left === undefined || right === undefined) return false;
  return (
    left.algorithm === right.algorithm &&
    left.keyId === right.keyId &&
    left.value === right.value
  );
}

export function manifestObjectKey(manifestDigest: Sha256Digest, prefix?: string): string {
  const digest = assertSha256Digest(manifestDigest, 'manifestDigest');
  const hex = extractSha256Hex(digest);
  const relative = `manifests/v1/${hex.slice(0, 2)}/${hex}.json`;
  const cleanPrefix = normalizeReceiptKeyPrefix(prefix);
  return cleanPrefix ? `${cleanPrefix}/${relative}` : relative;
}
