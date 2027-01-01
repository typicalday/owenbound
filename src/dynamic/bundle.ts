import {
  assertSha256Digest,
  canonicalDigest,
  createWebCryptoReceiptCrypto,
  normalizeSha256Hex,
} from '../verification/index.ts';
import type { ReceiptCrypto, ReceiptHasher, Sha256Digest } from '../verification/index.ts';
import { verifyModuleManifest } from '../registry/index.ts';
import type {
  ManifestVerificationFailureCode,
  ModuleKind,
  ModuleManifestFileV1,
  ModuleManifestV1,
  RegistryVerifyKeyOptions,
} from '../registry/index.ts';

export const DYNAMIC_BUNDLE_SCHEMA = 'owenbound.dynamic-bundle.v1' as const;
export const DEFAULT_MAX_DYNAMIC_MODULE_BYTES = 1024 * 1024;

declare const verifiedModuleBundleBrand: unique symbol;

export interface VerifiedModuleBundle {
  readonly [verifiedModuleBundleBrand]: true;
  readonly schema: typeof DYNAMIC_BUNDLE_SCHEMA;
  readonly moduleId: string;
  readonly revision: string;
  readonly kind: ModuleKind;
  readonly manifestDigest: Sha256Digest;
  readonly contentDigest: Sha256Digest;
  readonly mainModule: string;
  readonly keyId: string;
  readonly modulePaths: readonly string[];
  readonly totalBytes: number;
}

export interface VerifiedModuleBundleSnapshot {
  readonly schema: typeof DYNAMIC_BUNDLE_SCHEMA;
  readonly manifest: ModuleManifestV1;
  readonly moduleId: string;
  readonly revision: string;
  readonly kind: ModuleKind;
  readonly manifestDigest: Sha256Digest;
  readonly contentDigest: Sha256Digest;
  readonly mainModule: string;
  readonly keyId: string;
  readonly modules: Readonly<Record<string, string>>;
  readonly fileDigests: Readonly<Record<string, Sha256Digest>>;
  readonly modulePaths: readonly string[];
  readonly totalBytes: number;
}

export type DynamicModuleErrorCode =
  | 'UNVERIFIED_BUNDLE'
  | 'MODULE_NOT_ALLOWED'
  | 'KEY_NOT_ALLOWED'
  | 'INPUT_BUDGET_EXCEEDED'
  | 'OUTPUT_BUDGET_EXCEEDED'
  | 'EXECUTION_TIMEOUT'
  | 'EXECUTION_ABORTED'
  | 'EXECUTION_FAILED'
  | 'INVALID_RESPONSE';

export class DynamicModuleError extends Error {
  readonly code: DynamicModuleErrorCode;

  constructor(code: DynamicModuleErrorCode, message: string, options?: { readonly cause?: unknown }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'DynamicModuleError';
    this.code = code;
  }
}

export type DynamicModuleVerificationFailureCode =
  | ManifestVerificationFailureCode
  | 'invalid-modules'
  | 'main-module-missing'
  | 'bundle-too-large'
  | 'file-set-mismatch'
  | 'file-digest-mismatch'
  | 'content-digest-mismatch'
  | 'unsigned-manifest';

export type DynamicModuleVerificationResult =
  | {
      readonly ok: true;
      readonly bundle: VerifiedModuleBundle;
      readonly manifest: ModuleManifestV1;
      readonly manifestDigest: Sha256Digest;
      readonly contentDigest: Sha256Digest;
      readonly keyId: string;
    }
  | {
      readonly ok: false;
      readonly code: DynamicModuleVerificationFailureCode;
      readonly message: string;
    };

export interface VerifyDynamicModuleInput extends Omit<RegistryVerifyKeyOptions, 'crypto' | 'requireSignature'> {
  readonly manifest: unknown;
  readonly mainModule: string;
  readonly modules: Readonly<Record<string, string | Uint8Array>>;
  readonly crypto?: ReceiptCrypto;
  readonly expectedModuleId?: string;
  readonly expectedRevision?: string;
  readonly expectedManifestDigest?: Sha256Digest;
  readonly expectedContentDigest?: Sha256Digest;
  readonly maxModuleBytes?: number;
}

interface VerifiedBundleInternalRecord {
  readonly manifest: ModuleManifestV1;
  readonly mainModule: string;
  readonly keyId: string;
  readonly modules: ReadonlyMap<string, string>;
  readonly fileDigests: ReadonlyMap<string, Sha256Digest>;
  readonly modulePaths: readonly string[];
  readonly totalBytes: number;
}

/**
 * Unforgeable brand map: only bundles cryptographically verified by `verifyDynamicModule`
 * are ever admitted into this WeakMap.
 */
const verifiedBundles = new WeakMap<object, VerifiedBundleInternalRecord>();

const RELATIVE_POSIX_PATH_PATTERN = /^(?:[A-Za-z0-9_.@-][A-Za-z0-9_.@-]*\/)*[A-Za-z0-9_.@-][A-Za-z0-9_.@-]*$/u;
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

function compareCodeUnits(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let index = 0; index < limit; index++) {
    const diff = left.charCodeAt(index) - right.charCodeAt(index);
    if (diff !== 0) return diff;
  }
  return left.length - right.length;
}

function assertCleanModulePath(path: unknown, label: string): string {
  if (typeof path !== 'string' || !RELATIVE_POSIX_PATH_PATTERN.test(path)) {
    throw new TypeError(`${label} must be a clean relative POSIX path`);
  }
  if (path.split('/').some((segment) => segment === '.' || segment === '..')) {
    throw new TypeError(`${label} must not contain dot traversal segments`);
  }
  return path;
}

function normalizeModulesInput(
  rawModules: unknown,
  mainModuleRaw: unknown,
  maxModuleBytes: number,
): {
  readonly mainModule: string;
  readonly entries: readonly { readonly path: string; readonly source: string; readonly bytes: Uint8Array }[];
  readonly totalBytes: number;
} {
  if (rawModules === null || typeof rawModules !== 'object' || Array.isArray(rawModules)) {
    throw new TypeError('Dynamic module bundle modules must be a plain object');
  }
  const proto: unknown = Object.getPrototypeOf(rawModules);
  if (proto !== Object.prototype && proto !== null) {
    throw new TypeError('Dynamic module bundle modules must be a plain object');
  }

  const mainModule = assertCleanModulePath(mainModuleRaw, 'mainModule');
  const ownKeys = Reflect.ownKeys(rawModules);
  if (ownKeys.length === 0) {
    throw new TypeError('Dynamic module bundle must contain at least one module');
  }

  const unsorted: { readonly path: string; readonly source: string; readonly bytes: Uint8Array }[] = [];
  let totalBytes = 0;

  for (const key of ownKeys) {
    if (typeof key !== 'string') {
      throw new TypeError('Dynamic module bundle keys must be strings');
    }
    const descriptor = Object.getOwnPropertyDescriptor(rawModules, key);
    if (!descriptor?.enumerable || !('value' in descriptor)) {
      throw new TypeError(`Dynamic module ${key} must be an enumerable data property`);
    }
    const cleanPath = assertCleanModulePath(key, `module path "${key}"`);
    const rawValue = descriptor.value;
    let bytes: Uint8Array;
    let source: string;
    if (typeof rawValue === 'string') {
      source = rawValue;
      bytes = utf8Encoder.encode(rawValue);
    } else if (rawValue instanceof Uint8Array) {
      // Immediately copy bytes so caller mutations after verification cannot alter the bundle.
      bytes = new Uint8Array(rawValue.byteLength);
      bytes.set(rawValue);
      try {
        source = utf8Decoder.decode(bytes);
      } catch (error) {
        throw new TypeError(
          `Dynamic module ${cleanPath} is not valid UTF-8: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    } else {
      throw new TypeError(`Dynamic module ${cleanPath} must be a UTF-8 string or Uint8Array`);
    }

    totalBytes += bytes.byteLength;
    if (totalBytes > maxModuleBytes) {
      throw new RangeError(
        `Dynamic module bundle size (${totalBytes} bytes) exceeds maxModuleBytes (${maxModuleBytes})`,
      );
    }
    unsorted.push({ path: cleanPath, source, bytes });
  }

  unsorted.sort((left, right) => compareCodeUnits(left.path, right.path));
  const hasMain = unsorted.some((entry) => entry.path === mainModule);
  if (!hasMain) {
    throw new Error(`mainModule "${mainModule}" is not present in modules`);
  }

  return { mainModule, entries: unsorted, totalBytes };
}

async function hashBytes(bytes: Uint8Array, hasher: ReceiptHasher): Promise<Sha256Digest> {
  const hex = await hasher.sha256(bytes);
  return normalizeSha256Hex(hex, 'module file sha256 digest');
}

/**
 * Deterministically compute the canonical bundle `contentDigest` and per-file
 * `ModuleManifestFileV1` digests for a dynamic module bundle.
 */
export async function computeDynamicBundleContentDigest(
  modules: Readonly<Record<string, string | Uint8Array>>,
  mainModule: string,
  hasher?: ReceiptHasher,
  options?: { readonly maxModuleBytes?: number; readonly fileRole?: string },
): Promise<{
  readonly contentDigest: Sha256Digest;
  readonly files: readonly ModuleManifestFileV1[];
  readonly totalBytes: number;
}> {
  const effectiveHasher = hasher ?? createWebCryptoReceiptCrypto();
  if (effectiveHasher === null || typeof effectiveHasher !== 'object' || typeof effectiveHasher.sha256 !== 'function') {
    throw new TypeError('ReceiptHasher with sha256() is required');
  }
  const maxModuleBytes = options?.maxModuleBytes ?? DEFAULT_MAX_DYNAMIC_MODULE_BYTES;
  if (!Number.isInteger(maxModuleBytes) || maxModuleBytes < 1) {
    throw new TypeError('maxModuleBytes must be a positive integer');
  }
  const fileRole = options?.fileRole ?? 'module';
  if (typeof fileRole !== 'string' || fileRole.trim().length === 0) {
    throw new TypeError('fileRole must be a non-empty string');
  }

  const normalized = normalizeModulesInput(modules, mainModule, maxModuleBytes);
  const files: ModuleManifestFileV1[] = [];
  const digestList: { readonly path: string; readonly digest: Sha256Digest }[] = [];

  for (const entry of normalized.entries) {
    const digest = await hashBytes(entry.bytes, effectiveHasher);
    files.push(Object.freeze({ path: entry.path, role: fileRole, digest }));
    digestList.push({ path: entry.path, digest });
  }

  const contentDigest = await canonicalDigest(
    {
      schema: DYNAMIC_BUNDLE_SCHEMA,
      mainModule: normalized.mainModule,
      modules: digestList,
    },
    effectiveHasher,
  );

  return Object.freeze({
    contentDigest,
    files: Object.freeze(files),
    totalBytes: normalized.totalBytes,
  });
}

/**
 * Cryptographically verify a dynamic module bundle (Ed25519 manifest signature +
 * SHA-256 per-file & canonical bundle contentDigest) and mint an immutable,
 * WeakMap-branded `VerifiedModuleBundle`.
 *
 * Always fails closed: unsigned manifests, unknown keys, signature mismatches,
 * path traversal, size-budget overflows, file-set mismatches, or any 1-byte
 * tamper in module source or manifest fail verification.
 */
export async function verifyDynamicModule(
  input: VerifyDynamicModuleInput,
): Promise<DynamicModuleVerificationResult> {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'invalid-schema', message: 'verifyDynamicModule input must be an object' };
  }

  const maxModuleBytes = input.maxModuleBytes ?? DEFAULT_MAX_DYNAMIC_MODULE_BYTES;
  if (typeof maxModuleBytes !== 'number' || !Number.isInteger(maxModuleBytes) || maxModuleBytes < 1) {
    return { ok: false, code: 'invalid-modules', message: 'maxModuleBytes must be a positive integer' };
  }

  let crypto: ReceiptCrypto;
  try {
    crypto = input.crypto ?? createWebCryptoReceiptCrypto();
  } catch (error) {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  // 1. Fail-closed Ed25519 + SHA-256 manifest verification (requireSignature is ALWAYS true).
  const manifestResult = await verifyModuleManifest(input.manifest, {
    crypto,
    requireSignature: true,
    ...(input.publicKey !== undefined ? { publicKey: input.publicKey } : {}),
    ...(input.publicKeys !== undefined ? { publicKeys: input.publicKeys } : {}),
    ...(input.expectedKeyId !== undefined ? { expectedKeyId: input.expectedKeyId } : {}),
    ...(input.expectedModuleId !== undefined ? { expectedModuleId: input.expectedModuleId } : {}),
    ...(input.expectedRevision !== undefined ? { expectedRevision: input.expectedRevision } : {}),
    ...(input.expectedManifestDigest !== undefined ? { expectedDigest: input.expectedManifestDigest } : {}),
  });

  if (!manifestResult.ok) {
    return { ok: false, code: manifestResult.code, message: manifestResult.message };
  }
  if (!manifestResult.signatureVerified || manifestResult.keyId === undefined) {
    return {
      ok: false,
      code: 'unsigned-manifest',
      message: 'Dynamic module manifest must carry a verified Ed25519 signature',
    };
  }

  const manifest = manifestResult.manifest;
  if (input.expectedContentDigest !== undefined) {
    try {
      assertSha256Digest(input.expectedContentDigest, 'expectedContentDigest');
    } catch (error) {
      return {
        ok: false,
        code: 'content-digest-mismatch',
        message: error instanceof Error ? error.message : String(error),
      };
    }
    if (manifest.contentDigest !== input.expectedContentDigest) {
      return {
        ok: false,
        code: 'content-digest-mismatch',
        message: `Manifest contentDigest ${manifest.contentDigest} does not match expected ${input.expectedContentDigest}`,
      };
    }
  }

  // 2. Validate module paths, copy UTF-8 bytes, and enforce byte budget.
  let normalized: ReturnType<typeof normalizeModulesInput>;
  try {
    normalized = normalizeModulesInput(input.modules, input.mainModule, maxModuleBytes);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (error instanceof RangeError) {
      return { ok: false, code: 'bundle-too-large', message };
    }
    if (message.includes('is not present in modules')) {
      return { ok: false, code: 'main-module-missing', message };
    }
    return { ok: false, code: 'invalid-modules', message };
  }

  // 3. Hash every module file and compute canonical bundle contentDigest.
  const moduleMap = new Map<string, string>();
  const fileDigests = new Map<string, Sha256Digest>();
  const digestList: { readonly path: string; readonly digest: Sha256Digest }[] = [];

  try {
    for (const entry of normalized.entries) {
      const digest = await hashBytes(entry.bytes, crypto);
      moduleMap.set(entry.path, entry.source);
      fileDigests.set(entry.path, digest);
      digestList.push({ path: entry.path, digest });
    }
  } catch (error) {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  // 4. If manifest.files is declared, require exact 1:1 path + SHA-256 digest equality.
  if (manifest.files !== undefined) {
    if (manifest.files.length !== normalized.entries.length) {
      return {
        ok: false,
        code: 'file-set-mismatch',
        message: `Dynamic module file count (${normalized.entries.length}) does not match manifest.files (${manifest.files.length})`,
      };
    }
    for (const declared of manifest.files) {
      const actualDigest = fileDigests.get(declared.path);
      if (actualDigest === undefined) {
        return {
          ok: false,
          code: 'file-set-mismatch',
          message: `Declared manifest file "${declared.path}" is missing from dynamic module bundle`,
        };
      }
      if (actualDigest !== declared.digest) {
        return {
          ok: false,
          code: 'file-digest-mismatch',
          message: `SHA-256 digest mismatch for "${declared.path}": computed ${actualDigest}, manifest declared ${declared.digest}`,
        };
      }
    }
  }

  // 5. Verify canonical bundle contentDigest against signed manifest.contentDigest.
  let computedContentDigest: Sha256Digest;
  try {
    computedContentDigest = await canonicalDigest(
      {
        schema: DYNAMIC_BUNDLE_SCHEMA,
        mainModule: normalized.mainModule,
        modules: digestList,
      },
      crypto,
    );
  } catch (error) {
    return {
      ok: false,
      code: 'crypto-unavailable',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  if (computedContentDigest !== manifest.contentDigest) {
    return {
      ok: false,
      code: 'content-digest-mismatch',
      message: `Computed bundle contentDigest ${computedContentDigest} does not match signed manifest.contentDigest ${manifest.contentDigest}`,
    };
  }

  // 6. Mint immutable WeakMap-branded VerifiedModuleBundle.
  const modulePaths = Object.freeze(normalized.entries.map((entry) => entry.path));
  const bundle = Object.freeze({
    schema: DYNAMIC_BUNDLE_SCHEMA,
    moduleId: manifest.moduleId,
    revision: manifest.revision,
    kind: manifest.kind,
    manifestDigest: manifest.integrity.digest,
    contentDigest: computedContentDigest,
    mainModule: normalized.mainModule,
    keyId: manifestResult.keyId,
    modulePaths,
    totalBytes: normalized.totalBytes,
  }) as VerifiedModuleBundle;

  verifiedBundles.set(
    bundle,
    Object.freeze({
      manifest,
      mainModule: normalized.mainModule,
      keyId: manifestResult.keyId,
      modules: moduleMap,
      fileDigests,
      modulePaths,
      totalBytes: normalized.totalBytes,
    }),
  );

  return Object.freeze({
    ok: true,
    bundle,
    manifest,
    manifestDigest: manifest.integrity.digest,
    contentDigest: computedContentDigest,
    keyId: manifestResult.keyId,
  });
}

/**
 * Constant-time WeakMap membership check for `VerifiedModuleBundle`.
 */
export function isVerifiedModuleBundle(value: unknown): value is VerifiedModuleBundle {
  return value !== null && typeof value === 'object' && verifiedBundles.has(value);
}

/**
 * Return a fresh deep-frozen snapshot of a WeakMap-verified module bundle.
 * Rejects any forged or unverified object with `DynamicModuleError('UNVERIFIED_BUNDLE')`.
 */
export function readVerifiedModuleBundle(bundle: unknown): VerifiedModuleBundleSnapshot {
  if (bundle === null || typeof bundle !== 'object') {
    throw new DynamicModuleError(
      'UNVERIFIED_BUNDLE',
      'Expected a VerifiedModuleBundle minted by verifyDynamicModule()',
    );
  }
  const internal = verifiedBundles.get(bundle);
  if (internal === undefined) {
    throw new DynamicModuleError(
      'UNVERIFIED_BUNDLE',
      'Rejected unverified or forged module bundle (missing WeakMap verification brand)',
    );
  }

  const modulesObj: Record<string, string> = Object.create(null) as Record<string, string>;
  const digestsObj: Record<string, Sha256Digest> = Object.create(null) as Record<string, Sha256Digest>;
  for (const path of internal.modulePaths) {
    modulesObj[path] = internal.modules.get(path)!;
    digestsObj[path] = internal.fileDigests.get(path)!;
  }

  return Object.freeze({
    schema: DYNAMIC_BUNDLE_SCHEMA,
    manifest: internal.manifest,
    moduleId: internal.manifest.moduleId,
    revision: internal.manifest.revision,
    kind: internal.manifest.kind,
    manifestDigest: internal.manifest.integrity.digest,
    contentDigest: internal.manifest.contentDigest,
    mainModule: internal.mainModule,
    keyId: internal.keyId,
    modules: Object.freeze(modulesObj),
    fileDigests: Object.freeze(digestsObj),
    modulePaths: internal.modulePaths,
    totalBytes: internal.totalBytes,
  });
}
