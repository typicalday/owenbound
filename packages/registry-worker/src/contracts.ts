import {
  assertSha256Digest,
  canonicalJson,
  decodeBase64Url,
  encodeBase64Url,
  extractSha256Hex,
  normalizeReceiptKeyPrefix,
  normalizeSha256Hex,
} from '@typicalday/owenbound/verification';
import type {
  ReceiptCrypto,
  ReceiptHasher,
  Sha256Digest,
} from '@typicalday/owenbound/verification';

export const MODULE_MANIFEST_SCHEMA = 'owenbound.module-manifest.v1' as const;
export const MODULE_MANIFEST_SIGNATURE_PREFIX = 'owenbound.module-manifest.v1\n' as const;
export const REVERSE_DEPS_SCHEMA = 'owenbound.reverse-deps.v1' as const;

export type ModuleManifestKind = 'workflow' | 'module';
export type ModuleDependencyRole = 'contract' | 'step' | 'module';

export interface ModuleManifestDependencyV1 {
  readonly moduleId: string;
  readonly moduleRevision: string;
  readonly role: ModuleDependencyRole;
  readonly targetId: string;
  readonly contractDigest?: Sha256Digest;
}

export interface ModuleVerificationObligationV1 {
  readonly suiteId: string;
  readonly subject: string;
}

export interface ModuleManifestIntegrityV1 {
  readonly canonicalization?: 'rfc8785';
  readonly algorithm: 'sha256';
  readonly digest: Sha256Digest;
}

export interface ModuleManifestSignatureV1 {
  readonly algorithm: 'ed25519';
  readonly keyId: string;
  readonly value: string;
}

export interface ModuleManifestPayloadV1 {
  readonly schema: typeof MODULE_MANIFEST_SCHEMA;
  readonly moduleId: string;
  readonly moduleRevision: string;
  readonly kind: ModuleManifestKind;
  readonly workflowId?: string;
  readonly dependencies: readonly ModuleManifestDependencyV1[];
  readonly verificationObligations: readonly ModuleVerificationObligationV1[];
}

export interface ModuleManifestV1 extends ModuleManifestPayloadV1 {
  readonly integrity: ModuleManifestIntegrityV1;
  readonly signature?: ModuleManifestSignatureV1;
}

export interface CreateModuleManifestInput {
  readonly moduleId: string;
  readonly moduleRevision: string;
  readonly kind: ModuleManifestKind;
  readonly workflowId?: string;
  readonly dependencies: readonly ModuleManifestDependencyV1[];
  readonly verificationObligations: readonly ModuleVerificationObligationV1[];
  readonly crypto: ReceiptCrypto;
  readonly signing?: {
    readonly keyId: string;
    readonly privateKey: unknown;
  };
}

export interface VerifyModuleManifestOptions {
  readonly crypto: ReceiptCrypto;
  readonly expectedDigest?: Sha256Digest;
  readonly publicKey?: unknown;
  readonly expectedKeyId?: string;
  readonly publicKeys?: ReadonlyMap<string, unknown> | Readonly<Record<string, unknown>>;
  readonly requireSignature?: boolean;
}

export type ModuleManifestVerificationFailureCode =
  | 'invalid-schema'
  | 'manifest-digest-mismatch'
  | 'expected-digest-mismatch'
  | 'missing-signature'
  | 'unknown-key'
  | 'crypto-unavailable'
  | 'invalid-signature';

export type ModuleManifestVerificationResult =
  | {
      readonly ok: true;
      readonly manifest: ModuleManifestV1;
      readonly signed: boolean;
      readonly signatureVerified: boolean;
      readonly keyId?: string;
    }
  | {
      readonly ok: false;
      readonly code: ModuleManifestVerificationFailureCode;
      readonly message: string;
    };

export interface ReverseDepTargetV1 {
  readonly moduleId: string;
  readonly moduleRevision?: string;
}

export interface ImpactedWorkflowV1 {
  readonly workflowId: string;
  readonly moduleId: string;
  readonly moduleRevision: string;
  readonly manifestDigest: Sha256Digest;
  readonly viaPath: readonly string[];
  readonly obligations: readonly ModuleVerificationObligationV1[];
}

export interface ReverseDepResultV1 {
  readonly schema: typeof REVERSE_DEPS_SCHEMA;
  readonly target: ReverseDepTargetV1;
  readonly catalogEpoch: number;
  readonly impactedWorkflows: readonly ImpactedWorkflowV1[];
}

export class ReverseDepCycleError extends Error {
  readonly code = 'DEPENDENCY_CYCLE' as const;
  readonly cycle: readonly string[];

  constructor(cycle: readonly string[]) {
    super(`Cyclic module dependency detected: ${cycle.join(' -> ')}`);
    this.name = 'ReverseDepCycleError';
    this.cycle = Object.freeze([...cycle]);
  }
}

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;
const CLEAN_IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$/u;
const CLEAN_REVISION_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/u;

const MANIFEST_KEYS = new Set([
  'schema',
  'moduleId',
  'moduleRevision',
  'kind',
  'workflowId',
  'dependencies',
  'verificationObligations',
  'integrity',
  'signature',
]);
const DEPENDENCY_KEYS = new Set(['moduleId', 'moduleRevision', 'role', 'targetId', 'contractDigest']);
const OBLIGATION_KEYS = new Set(['suiteId', 'subject']);
const INTEGRITY_KEYS = new Set(['canonicalization', 'algorithm', 'digest']);
const SIGNATURE_KEYS = new Set(['algorithm', 'keyId', 'value']);
const VALID_KINDS = new Set<string>(['workflow', 'module']);
const VALID_DEP_ROLES = new Set<string>(['contract', 'step', 'module']);
const ED25519_SIGNATURE_BYTES = 64;
const ED25519_BASE64URL_LENGTH = 86;
const utf8Encoder = new TextEncoder();

export function compareCodeUnits(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index++) {
    const diff = left.charCodeAt(index) - right.charCodeAt(index);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

export function isSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX_PATTERN.test(value);
}

export function validateModuleId(value: unknown, label = 'moduleId'): string {
  if (typeof value !== 'string' || !CLEAN_IDENTIFIER_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a clean non-empty identifier`);
  }
  if (value.split('/').some((segment) => segment === '.' || segment === '..' || segment === '')) {
    throw new TypeError(`${label} must not contain empty or dot traversal segments`);
  }
  return value;
}

export function validateModuleRevision(value: unknown, label = 'moduleRevision'): string {
  if (typeof value !== 'string' || !CLEAN_REVISION_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a clean non-empty revision string`);
  }
  if (value === '.' || value === '..') {
    throw new TypeError(`${label} must not be a dot segment`);
  }
  return value;
}

function assertPlainRecord(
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

function assertNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.trim().length === 0) {
    throw new TypeError(`${label} must be a non-empty string`);
  }
  return value;
}

function validateDependency(input: unknown, index: number): ModuleManifestDependencyV1 {
  const label = `manifest.dependencies[${index}]`;
  const record = assertPlainRecord(input, label, DEPENDENCY_KEYS);
  const moduleId = validateModuleId(record['moduleId'], `${label}.moduleId`);
  const moduleRevision = validateModuleRevision(record['moduleRevision'], `${label}.moduleRevision`);
  if (typeof record['role'] !== 'string' || !VALID_DEP_ROLES.has(record['role'])) {
    throw new TypeError(`${label}.role must be contract, step, or module`);
  }
  const role = record['role'] as ModuleDependencyRole;
  const targetId = assertNonEmptyString(record['targetId'], `${label}.targetId`);
  let contractDigest: Sha256Digest | undefined;
  if ('contractDigest' in record && record['contractDigest'] !== undefined) {
    contractDigest = assertSha256Digest(record['contractDigest'], `${label}.contractDigest`);
  }
  return Object.freeze({
    moduleId,
    moduleRevision,
    role,
    targetId,
    ...(contractDigest !== undefined ? { contractDigest } : {}),
  });
}

function validateObligation(input: unknown, index: number): ModuleVerificationObligationV1 {
  const label = `manifest.verificationObligations[${index}]`;
  const record = assertPlainRecord(input, label, OBLIGATION_KEYS);
  const suiteId = assertNonEmptyString(record['suiteId'], `${label}.suiteId`);
  const subject = assertNonEmptyString(record['subject'], `${label}.subject`);
  return Object.freeze({ suiteId, subject });
}

function validateIntegrity(input: unknown): ModuleManifestIntegrityV1 {
  const record = assertPlainRecord(input, 'manifest.integrity', INTEGRITY_KEYS);
  let canonicalization: 'rfc8785' | undefined;
  if ('canonicalization' in record && record['canonicalization'] !== undefined) {
    if (record['canonicalization'] !== 'rfc8785') {
      throw new TypeError('manifest.integrity.canonicalization must be "rfc8785"');
    }
    canonicalization = 'rfc8785';
  }
  if (record['algorithm'] !== 'sha256') {
    throw new TypeError('manifest.integrity.algorithm must be "sha256"');
  }
  const digest = assertSha256Digest(record['digest'], 'manifest.integrity.digest');
  return Object.freeze({
    ...(canonicalization !== undefined ? { canonicalization } : {}),
    algorithm: 'sha256',
    digest,
  });
}

function validateSignature(input: unknown): ModuleManifestSignatureV1 {
  const record = assertPlainRecord(input, 'manifest.signature', SIGNATURE_KEYS);
  if (record['algorithm'] !== 'ed25519') {
    throw new TypeError('manifest.signature.algorithm must be "ed25519"');
  }
  const keyId = assertNonEmptyString(record['keyId'], 'manifest.signature.keyId');
  const value = assertNonEmptyString(record['value'], 'manifest.signature.value');
  if (value.length !== ED25519_BASE64URL_LENGTH) {
    throw new TypeError('manifest.signature.value must be an 86-character unpadded base64url Ed25519 signature');
  }
  const decoded = decodeBase64Url(value);
  if (decoded.length !== ED25519_SIGNATURE_BYTES) {
    throw new TypeError('manifest.signature.value must decode to 64 bytes');
  }
  return Object.freeze({
    algorithm: 'ed25519',
    keyId,
    value,
  });
}

export function manifestPayloadOf(manifest: ModuleManifestPayloadV1): ModuleManifestPayloadV1 {
  return Object.freeze({
    schema: manifest.schema,
    moduleId: manifest.moduleId,
    moduleRevision: manifest.moduleRevision,
    kind: manifest.kind,
    ...(manifest.workflowId !== undefined ? { workflowId: manifest.workflowId } : {}),
    dependencies: manifest.dependencies,
    verificationObligations: manifest.verificationObligations,
  });
}

export function manifestSigningMessage(digest: Sha256Digest): string {
  assertSha256Digest(digest, 'integrity.digest');
  return `${MODULE_MANIFEST_SIGNATURE_PREFIX}${digest}`;
}

export function manifestSigningBytes(digest: Sha256Digest): Uint8Array {
  return utf8Encoder.encode(manifestSigningMessage(digest));
}

export async function computeManifestDigest(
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
  const moduleId = validateModuleId(record['moduleId'], 'manifest.moduleId');
  const moduleRevision = validateModuleRevision(record['moduleRevision'], 'manifest.moduleRevision');
  if (typeof record['kind'] !== 'string' || !VALID_KINDS.has(record['kind'])) {
    throw new TypeError('manifest.kind must be "workflow" or "module"');
  }
  const kind = record['kind'] as ModuleManifestKind;

  let workflowId: string | undefined;
  if ('workflowId' in record && record['workflowId'] !== undefined) {
    workflowId = validateModuleId(record['workflowId'], 'manifest.workflowId');
  }
  if (kind === 'workflow' && workflowId === undefined) {
    throw new TypeError('manifest.workflowId is required when kind is "workflow"');
  }
  if (kind === 'module' && workflowId !== undefined) {
    throw new TypeError('manifest.workflowId is only permitted when kind is "workflow"');
  }

  const rawDeps = record['dependencies'];
  if (!Array.isArray(rawDeps)) {
    throw new TypeError('manifest.dependencies must be an array');
  }
  const dependencies: ModuleManifestDependencyV1[] = [];
  for (let index = 0; index < rawDeps.length; index++) {
    const dep = validateDependency(rawDeps[index], index);
    if (dep.moduleId === moduleId && dep.moduleRevision === moduleRevision) {
      throw new TypeError(`manifest cannot declare a direct self-dependency on ${moduleId}@${moduleRevision}`);
    }
    dependencies.push(dep);
  }

  const rawObligations = record['verificationObligations'];
  if (!Array.isArray(rawObligations)) {
    throw new TypeError('manifest.verificationObligations must be an array');
  }
  const verificationObligations: ModuleVerificationObligationV1[] = [];
  for (let index = 0; index < rawObligations.length; index++) {
    verificationObligations.push(validateObligation(rawObligations[index], index));
  }

  const integrity = validateIntegrity(record['integrity']);
  const signature = 'signature' in record && record['signature'] !== undefined
    ? validateSignature(record['signature'])
    : undefined;

  return Object.freeze({
    schema: MODULE_MANIFEST_SCHEMA,
    moduleId,
    moduleRevision,
    kind,
    ...(workflowId !== undefined ? { workflowId } : {}),
    dependencies: Object.freeze(dependencies),
    verificationObligations: Object.freeze(verificationObligations),
    integrity,
    ...(signature !== undefined ? { signature } : {}),
  });
}

export async function createModuleManifest(input: CreateModuleManifestInput): Promise<ModuleManifestV1> {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('createModuleManifest input must be an object');
  }
  const payloadCandidate: ModuleManifestPayloadV1 = Object.freeze({
    schema: MODULE_MANIFEST_SCHEMA,
    moduleId: validateModuleId(input.moduleId, 'manifest.moduleId'),
    moduleRevision: validateModuleRevision(input.moduleRevision, 'manifest.moduleRevision'),
    kind: input.kind,
    ...(input.workflowId !== undefined ? { workflowId: validateModuleId(input.workflowId, 'manifest.workflowId') } : {}),
    dependencies: Object.freeze(input.dependencies.map((dep, index) => validateDependency(dep, index))),
    verificationObligations: Object.freeze(
      input.verificationObligations.map((obligation, index) => validateObligation(obligation, index)),
    ),
  });
  const digest = await computeManifestDigest(payloadCandidate, input.crypto);
  const integrity: ModuleManifestIntegrityV1 = Object.freeze({
    algorithm: 'sha256',
    digest,
  });

  let signature: ModuleManifestSignatureV1 | undefined;
  if (input.signing !== undefined) {
    if (typeof input.crypto.signEd25519 !== 'function') {
      throw new TypeError('ReceiptCrypto.signEd25519 is required to sign manifests');
    }
    const keyId = assertNonEmptyString(input.signing.keyId, 'signing.keyId');
    const rawSig = await input.crypto.signEd25519(manifestSigningBytes(digest), input.signing.privateKey);
    if (!(rawSig instanceof Uint8Array) || rawSig.length !== ED25519_SIGNATURE_BYTES) {
      throw new TypeError('Ed25519 signer must return a 64-byte Uint8Array');
    }
    signature = Object.freeze({
      algorithm: 'ed25519',
      keyId,
      value: encodeBase64Url(rawSig),
    });
  }

  return decodeModuleManifest({
    ...payloadCandidate,
    integrity,
    ...(signature !== undefined ? { signature } : {}),
  });
}

function resolvePublicKey(
  keyId: string,
  options: VerifyModuleManifestOptions,
): { readonly ok: true; readonly key: unknown } | { readonly ok: false; readonly message: string } {
  if (options.expectedKeyId !== undefined && keyId !== options.expectedKeyId) {
    return {
      ok: false,
      message: `Manifest signature keyId ${keyId} does not match expected keyId ${options.expectedKeyId}`,
    };
  }
  if (options.publicKeys !== undefined) {
    if (options.publicKeys instanceof Map) {
      if (!options.publicKeys.has(keyId)) {
        return { ok: false, message: `Unknown manifest verification keyId ${keyId}` };
      }
      return { ok: true, key: options.publicKeys.get(keyId) };
    }
    const table = options.publicKeys as Readonly<Record<string, unknown>>;
    if (!Object.hasOwn(table, keyId)) {
      return { ok: false, message: `Unknown manifest verification keyId ${keyId}` };
    }
    return { ok: true, key: table[keyId] };
  }
  if (options.publicKey !== undefined) {
    return { ok: true, key: options.publicKey };
  }
  return { ok: false, message: `No verification public key provided for keyId ${keyId}` };
}

export async function verifyModuleManifest(
  candidate: unknown,
  options: VerifyModuleManifestOptions,
): Promise<ModuleManifestVerificationResult> {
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

  let actualDigest: Sha256Digest;
  try {
    actualDigest = await computeManifestDigest(manifest, options.crypto);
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
      message: `Computed manifest digest ${actualDigest} does not match integrity.digest ${manifest.integrity.digest}`,
    };
  }

  if (options.expectedDigest !== undefined && manifest.integrity.digest !== options.expectedDigest) {
    return {
      ok: false,
      code: 'expected-digest-mismatch',
      message: `Manifest digest ${manifest.integrity.digest} does not match expected ${options.expectedDigest}`,
    };
  }

  const hasVerificationKey = options.publicKey !== undefined || options.publicKeys !== undefined;
  const requireSignature = options.requireSignature ?? hasVerificationKey;

  if (manifest.signature === undefined) {
    if (requireSignature) {
      return {
        ok: false,
        code: 'missing-signature',
        message: 'Manifest is unsigned but signature verification is required',
      };
    }
    return { ok: true, manifest, signed: false, signatureVerified: false };
  }

  if (!requireSignature && !hasVerificationKey) {
    return {
      ok: true,
      manifest,
      signed: true,
      signatureVerified: false,
      keyId: manifest.signature.keyId,
    };
  }

  if (typeof options.crypto.verifyEd25519 !== 'function') {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: 'ReceiptCrypto.verifyEd25519 is required to verify signed manifests',
    };
  }

  const resolvedKey = resolvePublicKey(manifest.signature.keyId, options);
  if (!resolvedKey.ok) {
    return { ok: false, code: 'unknown-key', message: resolvedKey.message };
  }

  let signatureBytes: Uint8Array;
  try {
    signatureBytes = decodeBase64Url(manifest.signature.value);
  } catch (error) {
    return {
      ok: false,
      code: 'invalid-signature',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  let verified = false;
  try {
    verified = (await options.crypto.verifyEd25519(
      manifestSigningBytes(manifest.integrity.digest),
      signatureBytes,
      resolvedKey.key,
    )) === true;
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
      message: `Ed25519 signature verification failed for keyId ${manifest.signature.keyId}`,
    };
  }

  return {
    ok: true,
    manifest,
    signed: true,
    signatureVerified: true,
    keyId: manifest.signature.keyId,
  };
}

export function manifestsEquivalentForPut(existing: ModuleManifestV1, incoming: ModuleManifestV1): boolean {
  if (existing.integrity.digest !== incoming.integrity.digest) return false;
  if (existing.moduleId !== incoming.moduleId || existing.moduleRevision !== incoming.moduleRevision) return false;
  if (existing.signature === undefined && incoming.signature === undefined) return true;
  if (existing.signature === undefined || incoming.signature === undefined) return false;
  return (
    existing.signature.algorithm === incoming.signature.algorithm &&
    existing.signature.keyId === incoming.signature.keyId &&
    existing.signature.value === incoming.signature.value
  );
}

export function manifestObjectKey(manifestDigest: Sha256Digest, prefix?: string): string {
  const digest = assertSha256Digest(manifestDigest, 'manifestDigest');
  const hex = extractSha256Hex(digest);
  const relative = `manifests/v1/${hex.slice(0, 2)}/${hex}.json`;
  const cleanPrefix = normalizeReceiptKeyPrefix(prefix);
  return cleanPrefix ? `${cleanPrefix}/${relative}` : relative;
}

export function moduleCoordinateKey(moduleId: string, moduleRevision: string): string {
  return `${moduleId}@${moduleRevision}`;
}

function comparePaths(left: readonly string[], right: readonly string[]): number {
  if (left.length !== right.length) return left.length - right.length;
  for (let index = 0; index < left.length; index++) {
    const diff = compareCodeUnits(left[index]!, right[index]!);
    if (diff !== 0) return diff;
  }
  return 0;
}

function sortAndDedupeObligations(
  obligations: readonly ModuleVerificationObligationV1[],
): readonly ModuleVerificationObligationV1[] {
  const sorted = [...obligations].sort((left, right) => {
    const suiteDiff = compareCodeUnits(left.suiteId, right.suiteId);
    if (suiteDiff !== 0) return suiteDiff;
    return compareCodeUnits(left.subject, right.subject);
  });
  const deduped: ModuleVerificationObligationV1[] = [];
  for (const item of sorted) {
    const prev = deduped[deduped.length - 1];
    if (prev && prev.suiteId === item.suiteId && prev.subject === item.subject) continue;
    deduped.push(Object.freeze({ suiteId: item.suiteId, subject: item.subject }));
  }
  return Object.freeze(deduped);
}

/**
 * Deterministic, cycle-safe, fail-closed reverse-dependency resolver over cryptographically verified manifests.
 * Throws `ReverseDepCycleError` on any reachable directed cycle while supporting diamond DAGs cleanly.
 */
export function resolveVerifiedReverseDeps(
  target: ReverseDepTargetV1,
  catalogEpoch: number,
  verifiedManifests: readonly ModuleManifestV1[],
): ReverseDepResultV1 {
  const targetModuleId = validateModuleId(target.moduleId, 'target.moduleId');
  const targetRevision = target.moduleRevision !== undefined
    ? validateModuleRevision(target.moduleRevision, 'target.moduleRevision')
    : undefined;

  // Build reverse adjacency map: dependency coord -> sorted consumer manifests.
  const consumersByDep = new Map<string, ModuleManifestV1[]>();
  const seedKeys = new Set<string>();

  if (targetRevision !== undefined) {
    seedKeys.add(moduleCoordinateKey(targetModuleId, targetRevision));
  }

  for (const manifest of verifiedManifests) {
    if (targetRevision === undefined && manifest.moduleId === targetModuleId) {
      seedKeys.add(moduleCoordinateKey(manifest.moduleId, manifest.moduleRevision));
    }
    for (const dep of manifest.dependencies) {
      const depKey = moduleCoordinateKey(dep.moduleId, dep.moduleRevision);
      if (targetRevision === undefined && dep.moduleId === targetModuleId) {
        seedKeys.add(depKey);
      }
      let list = consumersByDep.get(depKey);
      if (!list) {
        list = [];
        consumersByDep.set(depKey, list);
      }
      if (!list.some((existing) => existing.integrity.digest === manifest.integrity.digest)) {
        list.push(manifest);
      }
    }
  }

  for (const list of consumersByDep.values()) {
    list.sort((left, right) => {
      const coordDiff = compareCodeUnits(
        moduleCoordinateKey(left.moduleId, left.moduleRevision),
        moduleCoordinateKey(right.moduleId, right.moduleRevision),
      );
      if (coordDiff !== 0) return coordDiff;
      return compareCodeUnits(left.integrity.digest, right.integrity.digest);
    });
  }

  const orderedSeeds = [...seedKeys].sort(compareCodeUnits);

  // Phase 1: Explicit DFS cycle detection over the reachable reverse subgraph (allows diamonds, rejects cycles).
  const visitState = new Map<string, 1 | 2>(); // 1 = active stack, 2 = completed
  const activeStack: string[] = [];

  function detectCycles(nodeKey: string): void {
    visitState.set(nodeKey, 1);
    activeStack.push(nodeKey);
    const consumers = consumersByDep.get(nodeKey) ?? [];
    for (const consumer of consumers) {
      const nextKey = moduleCoordinateKey(consumer.moduleId, consumer.moduleRevision);
      const state = visitState.get(nextKey);
      if (state === 1) {
        const cycleStart = activeStack.indexOf(nextKey);
        throw new ReverseDepCycleError([...activeStack.slice(cycleStart), nextKey]);
      }
      if (state === undefined) {
        detectCycles(nextKey);
      }
    }
    activeStack.pop();
    visitState.set(nodeKey, 2);
  }

  for (const seed of orderedSeeds) {
    if (visitState.get(seed) === undefined) {
      detectCycles(seed);
    }
  }

  // Phase 2: Deterministic BFS for shortest, lexicographically-first viaPath from seed to every reachable workflow.
  const bestPathByNode = new Map<string, readonly string[]>();
  const bestWorkflowByDigest = new Map<Sha256Digest, { readonly manifest: ModuleManifestV1; readonly viaPath: readonly string[] }>();
  const queue: { readonly key: string; readonly path: readonly string[] }[] = [];

  for (const seed of orderedSeeds) {
    const initialPath = Object.freeze([seed]);
    bestPathByNode.set(seed, initialPath);
    queue.push({ key: seed, path: initialPath });
  }

  let head = 0;
  while (head < queue.length) {
    const current = queue[head++]!;
    const knownBest = bestPathByNode.get(current.key);
    if (knownBest !== undefined && comparePaths(knownBest, current.path) < 0) {
      continue;
    }

    const consumers = consumersByDep.get(current.key) ?? [];
    for (const consumer of consumers) {
      const nextKey = moduleCoordinateKey(consumer.moduleId, consumer.moduleRevision);
      const candidatePath = Object.freeze([...current.path, nextKey]);

      if (consumer.kind === 'workflow' && consumer.workflowId !== undefined) {
        const existingWf = bestWorkflowByDigest.get(consumer.integrity.digest);
        if (existingWf === undefined || comparePaths(candidatePath, existingWf.viaPath) < 0) {
          bestWorkflowByDigest.set(consumer.integrity.digest, {
            manifest: consumer,
            viaPath: candidatePath,
          });
        }
      }

      const prevBest = bestPathByNode.get(nextKey);
      if (prevBest === undefined || comparePaths(candidatePath, prevBest) < 0) {
        bestPathByNode.set(nextKey, candidatePath);
        queue.push({ key: nextKey, path: candidatePath });
      }
    }
  }

  const impactedWorkflows: ImpactedWorkflowV1[] = [...bestWorkflowByDigest.values()]
    .map(({ manifest, viaPath }) =>
      Object.freeze({
        workflowId: manifest.workflowId!,
        moduleId: manifest.moduleId,
        moduleRevision: manifest.moduleRevision,
        manifestDigest: manifest.integrity.digest,
        viaPath,
        obligations: sortAndDedupeObligations(manifest.verificationObligations),
      }),
    )
    .sort((left, right) => {
      const wfDiff = compareCodeUnits(left.workflowId, right.workflowId);
      if (wfDiff !== 0) return wfDiff;
      const modDiff = compareCodeUnits(left.moduleId, right.moduleId);
      if (modDiff !== 0) return modDiff;
      const revDiff = compareCodeUnits(left.moduleRevision, right.moduleRevision);
      if (revDiff !== 0) return revDiff;
      return compareCodeUnits(left.manifestDigest, right.manifestDigest);
    });

  return Object.freeze({
    schema: REVERSE_DEPS_SCHEMA,
    target: Object.freeze({
      moduleId: targetModuleId,
      ...(targetRevision !== undefined ? { moduleRevision: targetRevision } : {}),
    }),
    catalogEpoch,
    impactedWorkflows: Object.freeze(impactedWorkflows),
  });
}
