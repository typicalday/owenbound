#!/usr/bin/env node

import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  BundleArchiveError,
  extractTgzArchiveSafely,
  packDirectoryToTgz,
} from './bundle-archive.mjs';
import {
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptStorePathError,
  ReceiptTransportError,
  assertSha256Digest,
  canonicalJson,
  createConfiguredReceiptStore,
  createFileReceiptStore,
  extractSha256Hex,
  isSha256Digest,
  loadEd25519PrivateKey,
  loadEd25519PublicKey,
  nodeReceiptCrypto,
  readRemoteAuthHeaderFromEnv,
  sanitizeRemoteStoreUrl,
  validateHttpReceiptBaseUrl,
  validateRemoteAuthEnvName,
  verifyVerificationReceipt,
} from './receipt-store.mjs';

const distRegistryUrl = new URL('../dist/src/registry/index.js', import.meta.url);
const srcRegistryUrl = new URL('../src/registry/index.ts', import.meta.url);
const registryCore = await import(
  existsSync(distRegistryUrl) ? distRegistryUrl.href : srcRegistryUrl.href
);

export const {
  DEFAULT_REVERSE_DEP_MAX_DEPTH,
  DEFAULT_REVERSE_DEP_MAX_NODES,
  IMPACT_PLAN_SCHEMA,
  MODULE_MANIFEST_SCHEMA,
  MODULE_MANIFEST_SIGNATURE_PREFIX,
  RELEASE_CATALOG_ENTRY_SCHEMA,
  RELEASE_CATALOG_ENTRY_SIGNATURE_PREFIX,
  REVERSE_DEP_RESULT_SCHEMA,
  assertModuleId,
  assertModuleKind,
  assertModuleRevision,
  catalogEntriesEquivalentForPut,
  compareModuleCoordinates,
  createModuleManifest,
  createReleaseCatalogEntry,
  createReleaseCatalogEntryFromManifest,
  decodeImpactPlan,
  decodeModuleManifest,
  decodeReleaseCatalogEntry,
  decodeReverseDepResult,
  extractReverseEdges,
  formatModuleCoordinate,
  manifestObjectKey,
  manifestsEquivalentForPut,
  moduleCoordinateKey,
  planRegistryImpact,
  resolveReverseDependencies,
  verifyModuleManifest,
  verifyReleaseCatalogEntry,
} = registryCore;

export const LOCAL_CATALOG_SCHEMA = 'owenbound.local-catalog.v1';
export const REGISTRY_REUSE_SCHEMA = 'owenbound.registry-reuse.v1';
export const LOCKFILE_SCHEMA = 'owenbound.lock.v1';
export const DEFAULT_LOCKFILE_NAME = 'owenbound.lock.json';
export const DEFAULT_INSTALL_DIR = '.owenbound/items';
export const DEFAULT_HTTP_REGISTRY_TIMEOUT_MS = 10_000;
export const DEFAULT_HTTP_REGISTRY_MAX_BYTES = 2 * 1024 * 1024;
export const DEFAULT_HTTP_BUNDLE_MAX_BYTES = 10 * 1024 * 1024;

const HEADER_CRLF_PATTERN = /[\r\n]/u;

export class RegistryConflictError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'RegistryConflictError';
    this.code = 'REGISTRY_CONFLICT';
    if (details.digest !== undefined) this.digest = details.digest;
    if (details.expectedEpoch !== undefined) this.expectedEpoch = details.expectedEpoch;
    if (details.actualEpoch !== undefined) this.actualEpoch = details.actualEpoch;
  }
}

export class RegistryIntegrityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'RegistryIntegrityError';
    this.code = code;
  }
}

export class RegistryTransportError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'RegistryTransportError';
    this.code = code;
    if (options.status !== undefined) this.status = options.status;
  }
}

function readPackageVersion() {
  try {
    const pkgUrl = new URL('../package.json', import.meta.url);
    const pkg = JSON.parse(readFileSync(pkgUrl, 'utf8'));
    if (typeof pkg.version === 'string' && pkg.version.trim().length > 0) {
      return pkg.version;
    }
  } catch {
    // Fall back to static default if package.json cannot be read.
  }
  return '0.1.0';
}

function assertDirectoryNoSymlink(dirPath, { allowMissing = false } = {}) {
  const stat = lstatSync(dirPath, { throwIfNoEntry: false });
  if (!stat) {
    if (allowMissing) return null;
    throw new ReceiptStorePathError(`Directory does not exist: ${dirPath}`);
  }
  if (stat.isSymbolicLink()) {
    throw new ReceiptStorePathError(`Refusing symbolic link in registry store: ${dirPath}`);
  }
  if (!stat.isDirectory()) {
    throw new ReceiptStorePathError(`Expected directory in registry store: ${dirPath}`);
  }
  return stat;
}

function ensurePrivateDirectory(dirPath, { recursive = false } = {}) {
  const existing = assertDirectoryNoSymlink(dirPath, { allowMissing: true });
  if (existing) return;
  try {
    mkdirSync(dirPath, { recursive, mode: 0o700 });
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error;
    assertDirectoryNoSymlink(dirPath);
    return;
  }
  assertDirectoryNoSymlink(dirPath);
  chmodSync(dirPath, 0o700);
}

function readRegularFileBytesNoFollow(filePath, label, { allowMissing = false } = {}) {
  const stat = lstatSync(filePath, { throwIfNoEntry: false });
  if (!stat) {
    if (allowMissing) return null;
    throw new Error(`${label} does not exist: ${filePath}`);
  }
  if (stat.isSymbolicLink()) {
    throw new ReceiptStorePathError(`Refusing symbolic link for ${label}: ${filePath}`);
  }
  if (!stat.isFile()) {
    throw new ReceiptStorePathError(`Expected regular file for ${label}: ${filePath}`);
  }
  let fd;
  try {
    fd = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if (allowMissing && error?.code === 'ENOENT') return null;
    if (error?.code === 'ELOOP') {
      throw new ReceiptStorePathError(`Refusing symbolic link for ${label}: ${filePath}`);
    }
    throw error;
  }
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino) {
      throw new ReceiptStorePathError(`${label} changed while reading: ${filePath}`);
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

function readRegularFileNoFollow(filePath, label, options = {}) {
  const buf = readRegularFileBytesNoFollow(filePath, label, options);
  return buf === null ? null : buf.toString('utf8');
}

function readJsonFileNoFollow(filePath, label) {
  const raw = readRegularFileNoFollow(resolve(filePath), label);
  try {
    return JSON.parse(raw);
  } catch (error) {
    throw new Error(`${label} is not valid JSON (${filePath}): ${error.message}`);
  }
}

function writeAtomicPrivateFile(targetPath, payloadBuffer, { immutable = false } = {}) {
  const dir = dirname(targetPath);
  const tmpName = `.tmp-${process.pid}-${randomBytes(8).toString('hex')}`;
  const tmpPath = join(dir, tmpName);
  const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeFileSync(fd, payloadBuffer);
    fsyncSync(fd);
  } catch (error) {
    closeSync(fd);
    try { unlinkSync(tmpPath); } catch {}
    throw error;
  }
  closeSync(fd);

  try {
    if (immutable) {
      linkSync(tmpPath, targetPath);
    } else {
      const existing = lstatSync(targetPath, { throwIfNoEntry: false });
      if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
        throw new ReceiptStorePathError(`Refusing to overwrite non-regular file: ${targetPath}`);
      }
      renameSync(tmpPath, targetPath);
    }
  } finally {
    try { unlinkSync(tmpPath); } catch {}
  }
}

export class FileRegistryStore {
  #rootDir;
  #crypto;
  #receiptStore;

  constructor(storeDir, options = {}) {
    if (typeof storeDir !== 'string' || storeDir.trim().length === 0) {
      throw new TypeError('storeDir must be a non-empty directory path');
    }
    this.#rootDir = resolve(storeDir);
    this.#crypto = options.crypto ?? nodeReceiptCrypto;
    this.#receiptStore = createFileReceiptStore(join(this.#rootDir, 'receipts'), { crypto: this.#crypto });
  }

  get rootDir() {
    return this.#rootDir;
  }

  get receiptStore() {
    return this.#receiptStore;
  }

  manifestPath(manifestDigest) {
    const digest = assertSha256Digest(manifestDigest, 'manifestDigest');
    const hex = extractSha256Hex(digest);
    const shard = hex.slice(0, 2);
    const manifestsDir = join(this.#rootDir, 'manifests');
    const versionDir = join(manifestsDir, 'v1');
    const shardDir = join(versionDir, shard);
    const filePath = join(shardDir, `${hex}.json`);
    return { digest, hex, shard, manifestsDir, versionDir, shardDir, filePath };
  }

  catalogPath() {
    const catalogDir = join(this.#rootDir, 'catalog');
    const versionDir = join(catalogDir, 'v1');
    const filePath = join(versionDir, 'catalog.json');
    return { catalogDir, versionDir, filePath };
  }

  async getManifest(manifestDigest, verifyOptions = {}) {
    const { digest, manifestsDir, versionDir, shardDir, filePath } = this.manifestPath(manifestDigest);
    if (!assertDirectoryNoSymlink(this.#rootDir, { allowMissing: true })) return null;
    if (!assertDirectoryNoSymlink(manifestsDir, { allowMissing: true })) return null;
    if (!assertDirectoryNoSymlink(versionDir, { allowMissing: true })) return null;
    if (!assertDirectoryNoSymlink(shardDir, { allowMissing: true })) return null;
    const raw = readRegularFileNoFollow(filePath, 'Manifest', { allowMissing: true });
    if (raw === null) return null;
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new RegistryIntegrityError('corrupt-json', `Malformed manifest JSON at ${filePath}: ${error.message}`);
    }
    const verified = await verifyModuleManifest(parsed, {
      ...verifyOptions,
      crypto: this.#crypto,
      expectedDigest: digest,
    });
    if (!verified.ok) {
      throw new RegistryIntegrityError(verified.code, verified.message);
    }
    return verified.manifest;
  }

  async putManifest(manifest) {
    const verified = await verifyModuleManifest(manifest, { crypto: this.#crypto });
    if (!verified.ok) {
      throw new RegistryIntegrityError(verified.code, verified.message);
    }
    const clean = verified.manifest;
    const { digest, manifestsDir, versionDir, shardDir, filePath } = this.manifestPath(clean.integrity.digest);

    ensurePrivateDirectory(this.#rootDir, { recursive: true });
    ensurePrivateDirectory(manifestsDir);
    ensurePrivateDirectory(versionDir);
    ensurePrivateDirectory(shardDir);

    const payload = Buffer.from(`${canonicalJson(clean)}\n`, 'utf8');
    try {
      writeAtomicPrivateFile(filePath, payload, { immutable: true });
      return {
        status: 'written',
        manifestDigest: digest,
        objectKey: manifestObjectKey(digest),
        path: filePath,
      };
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      const existingRaw = readRegularFileNoFollow(filePath, 'Existing manifest', { allowMissing: true });
      if (existingRaw === null) {
        throw new RegistryConflictError(`Manifest vanished during EEXIST check: ${filePath}`, { digest });
      }
      let existingParsed;
      try {
        existingParsed = JSON.parse(existingRaw);
      } catch (parseError) {
        throw new RegistryConflictError(
          `Existing manifest at ${filePath} is malformed JSON and will not be overwritten: ${parseError.message}`,
          { digest },
        );
      }
      const existingVerified = await verifyModuleManifest(existingParsed, {
        crypto: this.#crypto,
        expectedDigest: digest,
      });
      if (!existingVerified.ok) {
        throw new RegistryConflictError(
          `Existing manifest at ${filePath} failed verification (${existingVerified.code}) and will not be overwritten`,
          { digest },
        );
      }
      if (!manifestsEquivalentForPut(existingVerified.manifest, clean)) {
        throw new RegistryConflictError(
          `Existing manifest for ${digest} has a different signature or digest and will not be overwritten`,
          { digest },
        );
      }
      return {
        status: 'existing',
        manifestDigest: digest,
        objectKey: manifestObjectKey(digest),
        path: filePath,
      };
    }
  }

  async getCatalog() {
    const { catalogDir, versionDir, filePath } = this.catalogPath();
    if (!assertDirectoryNoSymlink(this.#rootDir, { allowMissing: true })) {
      return { schema: LOCAL_CATALOG_SCHEMA, epoch: 0, entries: [] };
    }
    if (!assertDirectoryNoSymlink(catalogDir, { allowMissing: true })) {
      return { schema: LOCAL_CATALOG_SCHEMA, epoch: 0, entries: [] };
    }
    if (!assertDirectoryNoSymlink(versionDir, { allowMissing: true })) {
      return { schema: LOCAL_CATALOG_SCHEMA, epoch: 0, entries: [] };
    }
    const raw = readRegularFileNoFollow(filePath, 'Catalog', { allowMissing: true });
    if (raw === null) {
      return { schema: LOCAL_CATALOG_SCHEMA, epoch: 0, entries: [] };
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new RegistryIntegrityError('corrupt-json', `Malformed catalog JSON at ${filePath}: ${error.message}`);
    }
    if (
      parsed === null ||
      typeof parsed !== 'object' ||
      parsed.schema !== LOCAL_CATALOG_SCHEMA ||
      !Number.isSafeInteger(parsed.epoch) ||
      parsed.epoch < 0 ||
      !Array.isArray(parsed.entries)
    ) {
      throw new RegistryIntegrityError('invalid-schema', `Invalid local catalog schema at ${filePath}`);
    }
    const entries = parsed.entries.map((entry) => decodeReleaseCatalogEntry(entry));
    return { schema: LOCAL_CATALOG_SCHEMA, epoch: parsed.epoch, entries };
  }

  async getRelease(moduleId, revision) {
    assertModuleId(moduleId, 'moduleId');
    assertModuleRevision(revision, 'revision');
    const catalog = await this.getCatalog();
    const match = catalog.entries.find((item) => item.moduleId === moduleId && item.revision === revision) ?? null;
    return { epoch: catalog.epoch, entry: match };
  }

  async publishRelease(manifest, options = {}) {
    const manifestResult = await this.putManifest(manifest);
    const verifiedManifest = decodeModuleManifest(manifest);
    const catalog = await this.getCatalog();

    if (options.expectedEpoch !== undefined) {
      if (!Number.isSafeInteger(options.expectedEpoch) || options.expectedEpoch < 0) {
        throw new TypeError('expectedEpoch must be a non-negative safe integer');
      }
      if (catalog.epoch !== options.expectedEpoch) {
        throw new RegistryConflictError(
          `Catalog CAS epoch conflict: expected ${options.expectedEpoch}, actual ${catalog.epoch}`,
          { expectedEpoch: options.expectedEpoch, actualEpoch: catalog.epoch },
        );
      }
    }

    const existing = catalog.entries.find(
      (item) => item.moduleId === verifiedManifest.moduleId && item.revision === verifiedManifest.revision,
    );
    if (existing !== undefined) {
      if (existing.manifestDigest !== verifiedManifest.integrity.digest) {
        throw new RegistryConflictError(
          `Release ${verifiedManifest.moduleId}@${verifiedManifest.revision} already exists with a different manifestDigest (${existing.manifestDigest})`,
          { digest: verifiedManifest.integrity.digest },
        );
      }
      return {
        status: 'existing',
        epoch: catalog.epoch,
        manifest: manifestResult,
        entry: existing,
      };
    }

    const nextEpoch = catalog.epoch + 1;
    const entry = await createReleaseCatalogEntryFromManifest({
      manifest: verifiedManifest,
      epoch: nextEpoch,
      status: options.status ?? 'active',
      recordedAt: options.recordedAt ?? verifiedManifest.publishedAt,
      crypto: this.#crypto,
      ...(options.signing !== undefined ? { signing: options.signing } : {}),
    });

    const nextEntries = [...catalog.entries, entry].sort(compareModuleCoordinates);
    const nextCatalog = {
      schema: LOCAL_CATALOG_SCHEMA,
      epoch: nextEpoch,
      entries: nextEntries,
    };

    const { catalogDir, versionDir, filePath } = this.catalogPath();
    ensurePrivateDirectory(this.#rootDir, { recursive: true });
    ensurePrivateDirectory(catalogDir);
    ensurePrivateDirectory(versionDir);
    writeAtomicPrivateFile(filePath, Buffer.from(`${canonicalJson(nextCatalog)}\n`, 'utf8'));

    return {
      status: 'published',
      epoch: nextEpoch,
      manifest: manifestResult,
      entry,
    };
  }

  async queryReverseDeps(targets, options = {}) {
    const catalog = await this.getCatalog();
    return resolveReverseDependencies({
      entries: catalog.entries,
      targets,
      catalogEpoch: catalog.epoch,
      ...options,
    });
  }

  bundlePath(bundleDigest) {
    const digest = assertSha256Digest(bundleDigest, 'bundleDigest');
    const hex = extractSha256Hex(digest);
    const shard = hex.slice(0, 2);
    const bundlesDir = join(this.#rootDir, 'bundles');
    const versionDir = join(bundlesDir, 'v1');
    const shardDir = join(versionDir, shard);
    const filePath = join(shardDir, `${hex}.bin`);
    return { digest, hex, shard, bundlesDir, versionDir, shardDir, filePath };
  }

  async putModuleBundle(bytes) {
    const buf = bytes instanceof Uint8Array ? Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength) : Buffer.from(bytes);
    const hex = createHash('sha256').update(buf).digest('hex');
    const digest = `sha256:${hex}`;
    const { bundlesDir, versionDir, shardDir, filePath } = this.bundlePath(digest);
    ensurePrivateDirectory(this.#rootDir, { recursive: true });
    ensurePrivateDirectory(bundlesDir);
    ensurePrivateDirectory(versionDir);
    ensurePrivateDirectory(shardDir);
    try {
      writeAtomicPrivateFile(filePath, buf, { immutable: true });
      return { status: 'written', bundleDigest: digest, sizeBytes: buf.byteLength, path: filePath };
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      const existing = readRegularFileBytesNoFollow(filePath, 'Existing module bundle', { allowMissing: true });
      if (existing === null) {
        throw new RegistryConflictError(`Module bundle vanished during EEXIST check: ${filePath}`, { digest });
      }
      const existingHex = createHash('sha256').update(existing).digest('hex');
      if (existingHex !== hex) {
        throw new RegistryIntegrityError('bundle-digest-mismatch', `Existing module bundle at ${filePath} failed SHA-256 verification`);
      }
      return { status: 'existing', bundleDigest: digest, sizeBytes: existing.byteLength, path: filePath };
    }
  }

  async getModuleBundle(bundleDigest) {
    const { digest, hex, bundlesDir, versionDir, shardDir, filePath } = this.bundlePath(bundleDigest);
    if (!assertDirectoryNoSymlink(this.#rootDir, { allowMissing: true })) return null;
    if (!assertDirectoryNoSymlink(bundlesDir, { allowMissing: true })) return null;
    if (!assertDirectoryNoSymlink(versionDir, { allowMissing: true })) return null;
    if (!assertDirectoryNoSymlink(shardDir, { allowMissing: true })) return null;
    const bytes = readRegularFileBytesNoFollow(filePath, 'Module bundle', { allowMissing: true });
    if (bytes === null) return null;
    const actualHex = createHash('sha256').update(bytes).digest('hex');
    if (actualHex !== hex) {
      throw new RegistryIntegrityError(
        'bundle-digest-mismatch',
        `Stored module bundle failed SHA-256 check: expected ${digest}, got sha256:${actualHex}`,
      );
    }
    return { bundleDigest: digest, bytes: new Uint8Array(bytes), contentType: 'application/octet-stream' };
  }
}

export function createFileRegistryStore(storeDir, options = {}) {
  return new FileRegistryStore(storeDir, options);
}

async function cancelResponseBody(response) {
  try {
    await response.body?.cancel();
  } catch {
    // Best-effort cancellation.
  }
}

async function readBoundedResponseBytes(response, maxBytes, url) {
  const contentLength = response.headers.get('content-length');
  if (contentLength !== null) {
    const declared = Number.parseInt(contentLength.trim(), 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await cancelResponseBody(response);
      throw new RegistryTransportError(
        'RESPONSE_TOO_LARGE',
        `Remote registry response exceeds maxBytes (${declared} > ${maxBytes}) at ${url}`,
        { status: response.status },
      );
    }
  }
  if (response.body !== null && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value === undefined) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new RegistryTransportError(
            'RESPONSE_TOO_LARGE',
            `Remote registry response exceeded maxBytes (${maxBytes}) at ${url}`,
            { status: response.status },
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }
  const buf = await response.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    throw new RegistryTransportError(
      'RESPONSE_TOO_LARGE',
      `Remote registry response exceeds maxBytes (${buf.byteLength} > ${maxBytes}) at ${url}`,
      { status: response.status },
    );
  }
  return new Uint8Array(buf);
}

async function readBoundedResponseText(response, maxBytes, url) {
  const merged = await readBoundedResponseBytes(response, maxBytes, url);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  try {
    return decoder.decode(merged);
  } catch (error) {
    throw new RegistryIntegrityError('corrupt-json', `Remote registry body is not valid UTF-8: ${error.message}`);
  }
}

export class HttpRegistryClient {
  #baseUrl;
  #crypto;
  #authorization;
  #timeoutMs;
  #maxBytes;
  #fetchImpl;

  constructor(options = {}) {
    if (options === null || typeof options !== 'object') {
      throw new TypeError('HttpRegistryClient requires an options object');
    }
    this.#baseUrl = validateHttpReceiptBaseUrl(options.baseUrl);
    this.#crypto = options.crypto ?? nodeReceiptCrypto;

    if (options.authorization !== undefined && options.authEnv !== undefined) {
      throw new TypeError('Provide either authorization or authEnv for HttpRegistryClient, not both');
    }
    const resolvedAuth = options.authEnv !== undefined
      ? readRemoteAuthHeaderFromEnv(options.authEnv, options.env ?? process.env)
      : options.authorization;
    if (resolvedAuth !== undefined) {
      if (typeof resolvedAuth !== 'string' || resolvedAuth.trim().length === 0 || HEADER_CRLF_PATTERN.test(resolvedAuth)) {
        throw new TypeError('HttpRegistryClient authorization must be a valid non-empty header value');
      }
      this.#authorization = resolvedAuth;
    }

    const timeoutMs = options.timeoutMs ?? DEFAULT_HTTP_REGISTRY_TIMEOUT_MS;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new TypeError('HttpRegistryClient timeoutMs must be a positive finite number');
    }
    this.#timeoutMs = timeoutMs;

    const maxBytes = options.maxBytes ?? DEFAULT_HTTP_REGISTRY_MAX_BYTES;
    if (typeof maxBytes !== 'number' || !Number.isInteger(maxBytes) || maxBytes <= 0) {
      throw new TypeError('HttpRegistryClient maxBytes must be a positive integer');
    }
    this.#maxBytes = maxBytes;

    const fetchImpl = options.fetch ?? (typeof fetch === 'function' ? fetch : undefined);
    if (typeof fetchImpl !== 'function') {
      throw new TypeError('HttpRegistryClient requires fetch');
    }
    this.#fetchImpl = fetchImpl;
  }

  get baseUrl() {
    return this.#baseUrl;
  }

  #headers(extra = {}) {
    const headers = new Headers();
    for (const [name, value] of Object.entries(extra)) {
      headers.set(name, value);
    }
    if (this.#authorization !== undefined) {
      headers.set('authorization', this.#authorization);
    }
    return headers;
  }

  async #request(url, init = {}) {
    const signal = AbortSignal.timeout(this.#timeoutMs);
    let response;
    try {
      response = await this.#fetchImpl(url, {
        ...init,
        redirect: 'error',
        signal,
      });
    } catch (error) {
      const name = error instanceof Error ? error.name : '';
      const message = error instanceof Error ? error.message : String(error);
      if (name === 'TimeoutError' || name === 'AbortError' || /\btimeout\b|\babort/iu.test(message)) {
        throw new RegistryTransportError('TIMEOUT', `Remote registry request timed out for ${url}`, { cause: error });
      }
      if (/redirect/iu.test(message)) {
        throw new RegistryTransportError('REDIRECT_REJECTED', `Remote registry attempted redirect for ${url}`, { cause: error });
      }
      throw new RegistryTransportError('NETWORK_ERROR', `Remote registry request failed for ${url}: ${message}`, { cause: error });
    }
    if (response.redirected || response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
      await cancelResponseBody(response);
      throw new RegistryTransportError(
        'REDIRECT_REJECTED',
        `Remote registry returned redirect status ${response.status} for ${url}`,
        { status: response.status },
      );
    }
    return response;
  }

  async #parseJson(response, url) {
    const text = await readBoundedResponseText(response, this.#maxBytes, url);
    try {
      return JSON.parse(text);
    } catch (error) {
      throw new RegistryIntegrityError('corrupt-json', `Malformed JSON from remote registry at ${url}: ${error.message}`);
    }
  }

  manifestUrl(manifestDigest) {
    const digest = assertSha256Digest(manifestDigest, 'manifestDigest');
    const hex = extractSha256Hex(digest);
    return `${this.#baseUrl}/v1/manifests/${hex}`;
  }

  moduleBundleUrl(bundleDigest) {
    const digest = assertSha256Digest(bundleDigest, 'bundleDigest');
    const hex = extractSha256Hex(digest);
    return `${this.#baseUrl}/v1/modules/${hex}`;
  }

  async getManifestWithMetadata(manifestDigest, verifyOptions = {}) {
    const digest = assertSha256Digest(manifestDigest, 'manifestDigest');
    const url = this.manifestUrl(digest);
    const response = await this.#request(url, {
      method: 'GET',
      headers: this.#headers({ accept: 'application/json' }),
    });
    if (response.status === 404) {
      await cancelResponseBody(response);
      return null;
    }
    if (response.status !== 200) {
      await cancelResponseBody(response);
      throw new RegistryTransportError('HTTP_ERROR', `GET ${url} failed with HTTP ${response.status}`, { status: response.status });
    }
    const lifecycleStatus = response.headers.get('x-owenbound-status') || null;
    const org = response.headers.get('x-owenbound-org') || null;
    const project = response.headers.get('x-owenbound-project') || null;
    const parsed = await this.#parseJson(response, url);
    const verified = await verifyModuleManifest(parsed, {
      ...verifyOptions,
      crypto: this.#crypto,
      expectedDigest: digest,
    });
    if (!verified.ok) {
      throw new RegistryIntegrityError(verified.code, verified.message);
    }
    return { manifest: verified.manifest, lifecycleStatus, org, project };
  }

  async getManifest(manifestDigest, verifyOptions = {}) {
    const res = await this.getManifestWithMetadata(manifestDigest, verifyOptions);
    return res ? res.manifest : null;
  }

  async putModuleBundle(bytes, options = {}) {
    const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const hex = createHash('sha256').update(buf).digest('hex');
    const bundleDigest = `sha256:${hex}`;
    const contentType = typeof options.contentType === 'string' && options.contentType.trim().length > 0
      ? options.contentType.trim()
      : 'application/gzip';
    if (HEADER_CRLF_PATTERN.test(contentType)) {
      throw new TypeError('Invalid bundle contentType');
    }
    // Prefer create-only POST /v1/modules (immutable semantics); fall back to content-addressed PUT if unsupported.
    const postUrl = `${this.#baseUrl}/v1/modules`;
    let response = await this.#request(postUrl, {
      method: 'POST',
      headers: this.#headers({ 'content-type': contentType }),
      body: buf,
    });
    let finalUrl = postUrl;
    if (response.status === 404 || response.status === 405) {
      await cancelResponseBody(response);
      finalUrl = this.moduleBundleUrl(bundleDigest);
      response = await this.#request(finalUrl, {
        method: 'PUT',
        headers: this.#headers({ 'content-type': contentType }),
        body: buf,
      });
    }
    await cancelResponseBody(response);
    if (response.status === 200 || response.status === 201 || response.status === 204) {
      return {
        status: response.status === 200 ? 'existing' : 'written',
        bundleDigest,
        sizeBytes: buf.byteLength,
      };
    }
    throw new RegistryTransportError('HTTP_ERROR', `Upload ${finalUrl} failed with HTTP ${response.status}`, { status: response.status });
  }

  async getModuleBundle(bundleDigest, options = {}) {
    const digest = assertSha256Digest(bundleDigest, 'bundleDigest');
    const expectedHex = extractSha256Hex(digest);
    const url = this.moduleBundleUrl(digest);
    const response = await this.#request(url, {
      method: 'GET',
      headers: this.#headers({ accept: 'application/octet-stream' }),
    });
    if (response.status === 404) {
      await cancelResponseBody(response);
      return null;
    }
    if (response.status !== 200) {
      await cancelResponseBody(response);
      throw new RegistryTransportError('HTTP_ERROR', `GET ${url} failed with HTTP ${response.status}`, { status: response.status });
    }
    const maxBytes = options.maxBytes ?? Math.max(this.#maxBytes, DEFAULT_HTTP_BUNDLE_MAX_BYTES);
    const contentType = response.headers.get('content-type') || 'application/octet-stream';
    const bytes = await readBoundedResponseBytes(response, maxBytes, url);
    const actualHex = createHash('sha256').update(bytes).digest('hex');
    if (actualHex !== expectedHex) {
      throw new RegistryIntegrityError(
        'bundle-digest-mismatch',
        `Downloaded module bundle failed SHA-256 verification: expected ${digest}, got sha256:${actualHex}`,
      );
    }
    return { bundleDigest: digest, bytes, contentType };
  }

  async putManifest(manifest, options = {}) {
    const verified = await verifyModuleManifest(manifest, { crypto: this.#crypto });
    if (!verified.ok) {
      throw new RegistryIntegrityError(verified.code, verified.message);
    }
    const clean = verified.manifest;
    const extraHeaders = {
      'content-type': 'application/json',
      'if-none-match': '*',
    };
    if (typeof options.description === 'string' && options.description.trim().length > 0) {
      extraHeaders['x-owenbound-description'] = options.description.replace(/[\r\n]+/gu, ' ').trim().slice(0, 1000);
    }
    if (options.bundleDigest !== undefined) {
      extraHeaders['x-owenbound-bundle-digest'] = assertSha256Digest(options.bundleDigest, 'bundleDigest');
    }
    const bodyText = `${canonicalJson(clean)}\n`;
    // Prefer create-only POST /v1/manifests; fall back to content-addressed PUT /v1/manifests/:hex if unsupported.
    const postUrl = `${this.#baseUrl}/v1/manifests`;
    let response = await this.#request(postUrl, {
      method: 'POST',
      headers: this.#headers(extraHeaders),
      body: bodyText,
    });
    let finalUrl = postUrl;
    if (response.status === 404 || response.status === 405) {
      await cancelResponseBody(response);
      finalUrl = this.manifestUrl(clean.integrity.digest);
      response = await this.#request(finalUrl, {
        method: 'PUT',
        headers: this.#headers(extraHeaders),
        body: bodyText,
      });
    }

    if (response.status === 200 || response.status === 201 || response.status === 204) {
      await cancelResponseBody(response);
      return {
        status: response.status === 200 ? 'existing' : 'written',
        manifestDigest: clean.integrity.digest,
        objectKey: manifestObjectKey(clean.integrity.digest),
      };
    }

    if (response.status === 409 || response.status === 412) {
      const detail = await readBoundedResponseText(response, Math.min(this.#maxBytes, 64 * 1024), finalUrl).catch(() => '');
      let existing = null;
      try {
        existing = await this.getManifest(clean.integrity.digest);
      } catch (error) {
        throw new RegistryConflictError(
          `Existing remote manifest for ${clean.integrity.digest} failed verification and will not be overwritten: ${error.message}`,
          { digest: clean.integrity.digest },
        );
      }
      if (existing === null || !manifestsEquivalentForPut(existing, clean)) {
        throw new RegistryConflictError(
          detail || `Module revision ${clean.moduleId}@${clean.revision} is immutable and conflicts with an existing release`,
          { digest: clean.integrity.digest },
        );
      }
      return {
        status: 'existing',
        manifestDigest: clean.integrity.digest,
        objectKey: manifestObjectKey(clean.integrity.digest),
      };
    }

    const errText = await readBoundedResponseText(response, Math.min(this.#maxBytes, 16 * 1024), finalUrl).catch(() => '');
    throw new RegistryTransportError(
      'HTTP_ERROR',
      `Publish ${finalUrl} failed with HTTP ${response.status}${errText ? `: ${errText}` : ''}`,
      { status: response.status },
    );
  }

  async publishRelease(manifest, options = {}) {
    const manifestResult = await this.putManifest(manifest, options);
    const clean = decodeModuleManifest(manifest);
    const url = `${this.#baseUrl}/v1/catalog/releases`;
    const body = {
      manifest: clean,
      ...(options.expectedEpoch !== undefined ? { expectedEpoch: options.expectedEpoch } : {}),
    };
    const response = await this.#request(url, {
      method: 'POST',
      headers: this.#headers({
        'content-type': 'application/json',
        accept: 'application/json',
      }),
      body: canonicalJson(body),
    });

    // Control planes that index releases atomically on PUT /v1/manifests/:hex do not expose POST /v1/catalog/releases.
    if (response.status === 404) {
      await cancelResponseBody(response);
      const entry = await createReleaseCatalogEntryFromManifest({
        manifest: clean,
        epoch: 0,
        status: 'active',
        recordedAt: clean.publishedAt,
        crypto: this.#crypto,
      });
      return {
        status: manifestResult.status === 'existing' ? 'existing' : 'published',
        epoch: 0,
        manifest: manifestResult,
        entry,
      };
    }

    if (response.status === 409 || response.status === 412) {
      const detail = await readBoundedResponseText(response, Math.min(this.#maxBytes, 64 * 1024), url).catch(() => '');
      throw new RegistryConflictError(
        `Remote catalog release conflict (HTTP ${response.status}): ${detail || 'conflict'}`,
        { digest: clean.integrity.digest, expectedEpoch: options.expectedEpoch },
      );
    }

    if (response.status !== 200 && response.status !== 201) {
      await cancelResponseBody(response);
      throw new RegistryTransportError('HTTP_ERROR', `POST ${url} failed with HTTP ${response.status}`, { status: response.status });
    }

    const parsed = await this.#parseJson(response, url);
    const entry = decodeReleaseCatalogEntry(parsed.entry ?? parsed);
    const epoch = typeof parsed.epoch === 'number' ? parsed.epoch : entry.epoch;
    return {
      status: response.status === 200 ? 'existing' : 'published',
      epoch,
      manifest: manifestResult,
      entry,
    };
  }

  async searchCatalog(query = {}) {
    const parsedBase = new URL(this.#baseUrl);
    const scopedMatch = /^\/orgs\/([^/]+)\/projects\/([^/]+)$/u.exec(parsedBase.pathname.replace(/\/+$/u, ''));
    const catalogOrigin = scopedMatch ? parsedBase.origin : this.#baseUrl;
    const params = new URLSearchParams();
    if (query.q) params.set('q', String(query.q));
    const effectiveOrg = query.org ?? (scopedMatch ? decodeURIComponent(scopedMatch[1]) : undefined);
    const effectiveProject = query.project ?? (scopedMatch ? decodeURIComponent(scopedMatch[2]) : undefined);
    if (effectiveOrg) params.set('org', String(effectiveOrg));
    if (effectiveProject) params.set('project', String(effectiveProject));
    if (query.kind) params.set('kind', String(query.kind));
    if (query.includeRevoked) params.set('includeRevoked', 'true');
    const qs = params.toString();
    const url = `${catalogOrigin}/v1/catalog${qs ? `?${qs}` : ''}`;
    const response = await this.#request(url, {
      method: 'GET',
      headers: this.#headers({ accept: 'application/json' }),
    });
    if (response.status !== 200) {
      await cancelResponseBody(response);
      throw new RegistryTransportError('HTTP_ERROR', `GET ${url} failed with HTTP ${response.status}`, { status: response.status });
    }
    const parsed = await this.#parseJson(response, url);
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.items)) {
      throw new RegistryIntegrityError('invalid-schema', `Remote catalog search at ${url} did not return an items array`);
    }
    return parsed;
  }

  async getRelease(moduleId, revision) {
    assertModuleId(moduleId, 'moduleId');
    assertModuleRevision(revision, 'revision');
    const url = `${this.#baseUrl}/v1/catalog/releases?moduleId=${encodeURIComponent(moduleId)}&revision=${encodeURIComponent(revision)}`;
    const response = await this.#request(url, {
      method: 'GET',
      headers: this.#headers({ accept: 'application/json' }),
    });
    if (response.status === 404) {
      await cancelResponseBody(response);
      return { epoch: null, entry: null };
    }
    if (response.status !== 200) {
      await cancelResponseBody(response);
      throw new RegistryTransportError('HTTP_ERROR', `GET ${url} failed with HTTP ${response.status}`, { status: response.status });
    }
    const parsed = await this.#parseJson(response, url);
    const rawEntry = parsed.entry !== undefined ? parsed.entry : parsed;
    const entry = rawEntry === null ? null : decodeReleaseCatalogEntry(rawEntry);
    const epoch = typeof parsed.epoch === 'number' ? parsed.epoch : entry?.epoch ?? null;
    return { epoch, entry };
  }

  async listReleases(moduleId) {
    const query = moduleId !== undefined ? `?moduleId=${encodeURIComponent(assertModuleId(moduleId, 'moduleId'))}` : '';
    const url = `${this.#baseUrl}/v1/catalog/releases${query}`;
    const response = await this.#request(url, {
      method: 'GET',
      headers: this.#headers({ accept: 'application/json' }),
    });
    if (response.status !== 200) {
      await cancelResponseBody(response);
      throw new RegistryTransportError('HTTP_ERROR', `GET ${url} failed with HTTP ${response.status}`, { status: response.status });
    }
    const parsed = await this.#parseJson(response, url);
    const rawEntries = Array.isArray(parsed) ? parsed : parsed.entries;
    if (!Array.isArray(rawEntries)) {
      throw new RegistryIntegrityError('invalid-schema', `Remote catalog list at ${url} did not return an entries array`);
    }
    const entries = rawEntries.map((item) => decodeReleaseCatalogEntry(item));
    const epoch = typeof parsed.epoch === 'number' ? parsed.epoch : null;
    return { epoch, entries };
  }

  async queryReverseDeps(targets, options = {}) {
    if (!Array.isArray(targets) || targets.length === 0) {
      throw new TypeError('At least one target is required');
    }
    const useGet = targets.length === 1 && !options.requireCompleteGraph && !options.includeYanked;
    let url;
    let response;
    if (useGet) {
      const target = targets[0];
      const params = new URLSearchParams();
      params.set('moduleId', assertModuleId(target.moduleId, 'moduleId'));
      if (target.revision !== undefined) {
        params.set('revision', assertModuleRevision(target.revision, 'revision'));
      }
      if (options.maxDepth !== undefined) params.set('maxDepth', String(options.maxDepth));
      if (options.maxNodes !== undefined) params.set('maxNodes', String(options.maxNodes));
      if (options.failOnCycle) params.set('failOnCycle', 'true');
      url = `${this.#baseUrl}/v1/catalog/reverse-deps?${params.toString()}`;
      response = await this.#request(url, {
        method: 'GET',
        headers: this.#headers({ accept: 'application/json' }),
      });
    } else {
      url = `${this.#baseUrl}/v1/catalog/reverse-deps`;
      response = await this.#request(url, {
        method: 'POST',
        headers: this.#headers({
          'content-type': 'application/json',
          accept: 'application/json',
        }),
        body: canonicalJson({
          targets,
          ...(options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {}),
          ...(options.maxNodes !== undefined ? { maxNodes: options.maxNodes } : {}),
          ...(options.failOnCycle !== undefined ? { failOnCycle: Boolean(options.failOnCycle) } : {}),
          ...(options.requireCompleteGraph !== undefined ? { requireCompleteGraph: Boolean(options.requireCompleteGraph) } : {}),
          ...(options.includeYanked !== undefined ? { includeYanked: Boolean(options.includeYanked) } : {}),
        }),
      });
    }

    if (response.status !== 200) {
      await cancelResponseBody(response);
      throw new RegistryTransportError('HTTP_ERROR', `Reverse-dep query ${url} failed with HTTP ${response.status}`, { status: response.status });
    }
    const parsed = await this.#parseJson(response, url);
    return decodeReverseDepResult(parsed);
  }
}

export function parseDependencyFlag(spec) {
  if (typeof spec !== 'string' || spec.trim().length === 0) {
    throw new TypeError('--dep value must be <moduleId>@<revision>[=<sha256:digest>]');
  }
  let coordPart = spec;
  let manifestDigest;
  const eqIndex = spec.indexOf('=');
  if (eqIndex !== -1) {
    coordPart = spec.slice(0, eqIndex);
    manifestDigest = assertSha256Digest(spec.slice(eqIndex + 1), '--dep manifestDigest');
  }
  const atIndex = coordPart.lastIndexOf('@');
  if (atIndex <= 0 || atIndex === coordPart.length - 1) {
    throw new TypeError(`Invalid --dep specification "${spec}"; expected <moduleId>@<revision>[=<sha256:...>]`);
  }
  const moduleId = assertModuleId(coordPart.slice(0, atIndex), '--dep moduleId');
  const revision = assertModuleRevision(coordPart.slice(atIndex + 1), '--dep revision');
  return {
    moduleId,
    revision,
    ...(manifestDigest !== undefined ? { manifestDigest } : {}),
  };
}

function parsePositiveIntFlag(value, name) {
  if (value === undefined) return undefined;
  if (!/^\d+$/u.test(value)) {
    throw new TypeError(`${name} must be a positive integer`);
  }
  const parsed = Number.parseInt(value, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new TypeError(`${name} must be a positive safe integer`);
  }
  return parsed;
}

function parseNonNegativeIntFlag(value, name) {
  if (value === undefined) return undefined;
  if (!/^\d+$/u.test(value)) {
    throw new TypeError(`${name} must be a non-negative integer`);
  }
  const parsed = Number.parseInt(value, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new TypeError(`${name} must be a non-negative safe integer`);
  }
  return parsed;
}

function resolvePath(cwd, inputPath) {
  return inputPath === undefined ? undefined : resolve(cwd, inputPath);
}

function buildReceiptStoreForCli(values, { cwd, env, fetchImpl, defaultLocalDir, defaultRemoteUrl }) {
  const receiptStore = values['receipt-store']
    ? resolvePath(cwd, values['receipt-store'])
    : defaultLocalDir;
  const remoteReceiptStore = values['remote-receipt-store'] ?? defaultRemoteUrl;
  const remoteReceiptAuthEnv = values['remote-receipt-auth-env'] ?? (remoteReceiptStore && !values['remote-receipt-store'] ? values['auth-env'] : undefined);
  if (remoteReceiptAuthEnv !== undefined) {
    validateRemoteAuthEnvName(remoteReceiptAuthEnv);
  }
  return createConfiguredReceiptStore(
    {
      receiptStore,
      remoteReceiptStore,
      remoteReceiptAuthEnv,
      verifyKey: resolvePath(cwd, values['verify-key']),
      signKey: resolvePath(cwd, values['sign-key']),
      allowUnsignedRemote: Boolean(values['allow-unsigned-remote']),
    },
    {
      crypto: nodeReceiptCrypto,
      env,
      ...(fetchImpl !== undefined ? { fetch: fetchImpl } : {}),
    },
  );
}

function buildRegistryBackend(values, { cwd, env, fetchImpl }) {
  if (values['registry-dir'] && values['registry-url']) {
    throw new Error('Provide either --registry-dir or --registry-url, not both');
  }
  if (values['registry-dir']) {
    return {
      kind: 'local',
      store: createFileRegistryStore(resolvePath(cwd, values['registry-dir'])),
    };
  }
  if (values['registry-url']) {
    return {
      kind: 'remote',
      client: new HttpRegistryClient({
        baseUrl: values['registry-url'],
        ...(values['auth-env'] ? { authEnv: values['auth-env'] } : {}),
        env,
        ...(fetchImpl !== undefined ? { fetch: fetchImpl } : {}),
      }),
    };
  }
  return null;
}

function usageText() {
  return [
    'Usage: owenbound-registry <command> [options]',
    '',
    'Commands:',
    '  publish   Create/sign/publish a workflow, step, or artifact (with --dir or --bundle-file & receipts)',
    '  grab      Download, verify (signature, receipts, SHA-256), extract locally, and pin in owenbound.lock.json',
    '  sync      Reproduce all pinned items from owenbound.lock.json with strict cryptographic verification',
    '  fetch     Download and cryptographically verify a manifest, receipts, and immutable bundle',
    '  search    Search an authenticated remote registry catalog (owenbound.catalog.v1)',
    '  verify    Verify a ModuleManifestV1, ReleaseCatalogEntryV1, and optionally referenced verification receipts',
    '  query     Query manifests, catalog releases, or deterministic reverse dependencies (--reverse-deps)',
    '  reuse     Evaluate fail-closed verification receipt reuse for a manifest or identity digest list',
    '  impact    Plan reverse-dependency verification obligations with signed receipt reuse (owenbound.impact-plan.v1)',
    '',
    'Common options:',
    '  --registry-dir <dir>             Local file-backed registry directory',
    '  --registry-url <url>             Remote HTTP registry base URL (https:// or loopback http://)',
    '  --auth-env <ENV_NAME>            Env var holding full Authorization header for remote registry',
    '  --receipt-store <dir>            Local FileReceiptStore directory',
    '  --remote-receipt-store <url>     Remote HttpReceiptStore base URL',
    '  --remote-receipt-auth-env <ENV>  Env var holding full Authorization header for remote receipt store',
    '  --allow-unsigned-remote          Explicitly allow unsigned remote receipts',
    '  --sign-key <priv.pem>            Ed25519 private key PEM for signing',
    '  --verify-key <pub.pem>           Ed25519 public key PEM for signature verification',
    '  --expected-key-id <id>           Require signature to match this keyId',
    '  --json                           Emit machine-readable JSON output',
    '  --help                           Show this help message',
  ].join('\n');
}

async function handlePublish(values, context) {
  const { cwd, env, fetchImpl } = context;
  const backend = buildRegistryBackend(values, context);
  const signKey = values['sign-key'] ? loadEd25519PrivateKey(resolvePath(cwd, values['sign-key'])) : null;
  const verifyKey = values['verify-key'] ? loadEd25519PublicKey(resolvePath(cwd, values['verify-key'])) : null;
  const verifyOpts = {
    crypto: nodeReceiptCrypto,
    ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
    ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
    ...(values['require-signature'] ? { requireSignature: true } : {}),
  };
  const toolVersion = readPackageVersion();

  // Load and validate any attached receipt files first (fail closed before writing anything).
  const attachedReceipts = [];
  for (const receiptFile of values.receipt ?? []) {
    const raw = readJsonFileNoFollow(resolvePath(cwd, receiptFile), 'Verification receipt');
    const verified = await verifyVerificationReceipt(raw, verifyOpts);
    if (!verified.ok) {
      throw new RegistryIntegrityError(verified.code, `Attached receipt ${receiptFile} failed verification: ${verified.message}`);
    }
    attachedReceipts.push(verified.receipt);
  }

  let bundleBytes = null;
  let bundleDigest = undefined;
  let packedFiles = null;
  let contentDigestFromFlags = values['content-digest'];
  if (values.dir && values['bundle-file']) {
    throw new Error('Provide either --dir or --bundle-file, not both');
  }
  if (values.dir) {
    const packed = packDirectoryToTgz(resolvePath(cwd, values.dir));
    bundleBytes = packed.bytes;
    bundleDigest = packed.sha256;
    packedFiles = packed.files;
    if (contentDigestFromFlags && contentDigestFromFlags !== bundleDigest) {
      throw new RegistryIntegrityError(
        'bundle-digest-mismatch',
        `--content-digest (${contentDigestFromFlags}) does not match SHA-256 of packed --dir (${bundleDigest})`,
      );
    }
    contentDigestFromFlags = bundleDigest;
  } else if (values['bundle-file']) {
    const bundlePath = resolvePath(cwd, values['bundle-file']);
    bundleBytes = readRegularFileBytesNoFollow(bundlePath, 'Module bundle file');
    bundleDigest = `sha256:${createHash('sha256').update(bundleBytes).digest('hex')}`;
    if (contentDigestFromFlags && contentDigestFromFlags !== bundleDigest) {
      throw new RegistryIntegrityError(
        'bundle-digest-mismatch',
        `--content-digest (${contentDigestFromFlags}) does not match SHA-256 of --bundle-file (${bundleDigest})`,
      );
    }
    contentDigestFromFlags = bundleDigest;
  } else if (!contentDigestFromFlags && values['content-file']) {
    const contentPath = resolvePath(cwd, values['content-file']);
    const rawBytes = readRegularFileBytesNoFollow(contentPath, 'Content file');
    contentDigestFromFlags = `sha256:${createHash('sha256').update(rawBytes).digest('hex')}`;
  }

  let manifest;
  if (values.manifest) {
    const raw = readJsonFileNoFollow(resolvePath(cwd, values.manifest), 'Module manifest');
    const hasMutations = Boolean(
      signKey ||
      attachedReceipts.length > 0 ||
      (values.dep && values.dep.length > 0) ||
      (values['receipt-digest'] && values['receipt-digest'].length > 0) ||
      values['module-id'] ||
      values.revision ||
      values.kind ||
      contentDigestFromFlags ||
      values['published-at'],
    );
    if (raw && typeof raw === 'object' && 'integrity' in raw && !hasMutations) {
      const verified = await verifyModuleManifest(raw, verifyOpts);
      if (!verified.ok) {
        throw new RegistryIntegrityError(verified.code, `Input manifest failed verification: ${verified.message}`);
      }
      manifest = verified.manifest;
    } else {
      const mergedReceiptDigests = [
        ...new Set([
          ...(Array.isArray(raw.receiptDigests) ? raw.receiptDigests : []),
          ...(values['receipt-digest'] ?? []),
          ...attachedReceipts.map((r) => r.identityDigest),
        ]),
      ];
      const mergedDeps = [
        ...(Array.isArray(raw.dependencies) ? raw.dependencies : []),
        ...(values.dep ?? []).map(parseDependencyFlag),
      ];
      manifest = await createModuleManifest({
        moduleId: values['module-id'] ?? raw.moduleId,
        revision: values.revision ?? raw.revision,
        kind: values.kind ?? raw.kind,
        contentDigest: contentDigestFromFlags ?? raw.contentDigest,
        dependencies: mergedDeps,
        receiptDigests: mergedReceiptDigests,
        ...(raw.files !== undefined ? { files: raw.files } : {}),
        publishedAt: values['published-at'] ?? raw.publishedAt ?? new Date().toISOString(),
        provenance: raw.provenance ?? {
          commit: values.commit ?? null,
          tool: 'owenbound-registry',
          toolVersion,
        },
        crypto: nodeReceiptCrypto,
        ...(signKey ? { signing: { keyId: signKey.keyId, privateKey: signKey.privateKey } } : {}),
      });
    }
  } else {
    const receiptDigests = [
      ...new Set([
        ...(values['receipt-digest'] ?? []),
        ...attachedReceipts.map((r) => r.identityDigest),
      ]),
    ];
    manifest = await createModuleManifest({
      moduleId: values['module-id'],
      revision: values.revision,
      kind: values.kind ?? 'step',
      contentDigest: contentDigestFromFlags,
      dependencies: (values.dep ?? []).map(parseDependencyFlag),
      receiptDigests,
      publishedAt: values['published-at'] ?? new Date().toISOString(),
      provenance: {
        commit: values.commit ?? null,
        tool: 'owenbound-registry',
        toolVersion,
      },
      crypto: nodeReceiptCrypto,
      ...(signKey ? { signing: { keyId: signKey.keyId, privateKey: signKey.privateKey } } : {}),
    });
  }

  // Enforce manifest verification flags (--verify-key, --expected-key-id, --require-signature) before any write.
  const prePublishCheck = await verifyModuleManifest(manifest, verifyOpts);
  if (!prePublishCheck.ok) {
    throw new RegistryIntegrityError(
      prePublishCheck.code,
      `Manifest failed pre-publish verification: ${prePublishCheck.message}`,
    );
  }
  manifest = prePublishCheck.manifest;

  // Upload attached receipts if any were provided.
  const uploadedReceipts = [];
  if (attachedReceipts.length > 0) {
    const defaultLocalDir = backend?.kind === 'local' ? backend.store.receiptStore.rootDir : undefined;
    const defaultRemoteUrl = backend?.kind === 'remote' ? backend.client.baseUrl : undefined;
    const configured = buildReceiptStoreForCli(values, { cwd, env, fetchImpl, defaultLocalDir, defaultRemoteUrl });
    for (const receipt of attachedReceipts) {
      const putResult = await configured.store.put(receipt);
      uploadedReceipts.push({
        status: putResult.status,
        identityDigest: putResult.identityDigest,
        receiptDigest: putResult.receiptDigest,
      });
    }
  }

  let uploadedBundle = null;
  if (bundleBytes !== null && backend !== null) {
    if (backend.kind === 'local') {
      uploadedBundle = await backend.store.putModuleBundle(bundleBytes);
    } else {
      uploadedBundle = await backend.client.putModuleBundle(bundleBytes, {
        ...(values['bundle-content-type'] ? { contentType: values['bundle-content-type'] } : {}),
      });
    }
  }

  let published = null;
  const expectedEpoch = parseNonNegativeIntFlag(values['expected-epoch'], '--expected-epoch');
  if (backend?.kind === 'local') {
    published = await backend.store.publishRelease(manifest, {
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(signKey ? { signing: { keyId: signKey.keyId, privateKey: signKey.privateKey } } : {}),
    });
  } else if (backend?.kind === 'remote') {
    published = await backend.client.publishRelease(manifest, {
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(values.description ? { description: values.description } : {}),
      ...(bundleDigest !== undefined ? { bundleDigest } : {}),
    });
  }

  if (values.out) {
    const outPath = resolvePath(cwd, values.out);
    ensurePrivateDirectory(dirname(outPath), { recursive: true });
    writeAtomicPrivateFile(outPath, Buffer.from(`${canonicalJson(manifest)}\n`, 'utf8'));
  }

  const output = {
    ok: true,
    command: 'publish',
    moduleId: manifest.moduleId,
    revision: manifest.revision,
    manifestDigest: manifest.integrity.digest,
    objectKey: manifestObjectKey(manifest.integrity.digest),
    signed: manifest.signature !== undefined,
    ...(manifest.signature ? { keyId: manifest.signature.keyId } : {}),
    ...(published !== null ? { status: published.status, epoch: published.epoch, entry: published.entry } : {}),
    ...(uploadedBundle !== null ? { bundle: { ...uploadedBundle, ...(packedFiles ? { files: packedFiles } : {}) } } : {}),
    ...(uploadedReceipts.length > 0 ? { receipts: uploadedReceipts } : {}),
    manifest,
  };

  if (values.json) {
    context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
  } else {
    const epochInfo = published !== null ? ` (status=${published.status}, epoch=${published.epoch})` : '';
    context.writeStdout(
      `Published ${manifest.moduleId}@${manifest.revision} ${manifest.integrity.digest}${epochInfo}\n`,
    );
  }
  return { exitCode: 0, result: output };
}

async function handleVerify(values, context) {
  const { cwd, env, fetchImpl } = context;
  const backend = buildRegistryBackend(values, context);
  const verifyKey = values['verify-key'] ? loadEd25519PublicKey(resolvePath(cwd, values['verify-key'])) : null;
  const verifyOpts = {
    crypto: nodeReceiptCrypto,
    ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
    ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
    ...(values['require-signature'] ? { requireSignature: true } : {}),
  };

  if (values['catalog-entry']) {
    const rawEntry = readJsonFileNoFollow(resolvePath(cwd, values['catalog-entry']), 'Release catalog entry');
    const result = await verifyReleaseCatalogEntry(rawEntry, {
      ...verifyOpts,
      ...(values['module-id'] ? { expectedModuleId: values['module-id'] } : {}),
      ...(values.revision ? { expectedRevision: values.revision } : {}),
      ...(values.digest ? { expectedManifestDigest: values.digest } : {}),
    });
    const output = {
      ok: result.ok,
      command: 'verify',
      target: 'catalog-entry',
      ...(result.ok
        ? {
            moduleId: result.entry.moduleId,
            revision: result.entry.revision,
            manifestDigest: result.entry.manifestDigest,
            entryDigest: result.entry.integrity.digest,
            epoch: result.entry.epoch,
            signed: result.signed,
            signatureVerified: result.signatureVerified,
            ...(result.keyId !== undefined ? { keyId: result.keyId } : {}),
          }
        : { code: result.code, message: result.message }),
    };
    if (values.json) {
      context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    } else if (result.ok) {
      context.writeStdout(`Verified catalog entry ${result.entry.moduleId}@${result.entry.revision} (epoch=${result.entry.epoch})\n`);
    } else {
      context.writeStderr(`Verification failed (${result.code}): ${result.message}\n`);
    }
    return { exitCode: result.ok ? 0 : 1, result: output };
  }

  let candidateManifest;
  let expectedDigest = values.digest;
  if (values.manifest) {
    candidateManifest = readJsonFileNoFollow(resolvePath(cwd, values.manifest), 'Module manifest');
  } else if (backend) {
    if (values.digest) {
      candidateManifest = backend.kind === 'local'
        ? await backend.store.getManifest(values.digest)
        : await backend.client.getManifest(values.digest);
    } else if (values['module-id'] && values.revision) {
      const release = backend.kind === 'local'
        ? await backend.store.getRelease(values['module-id'], values.revision)
        : await backend.client.getRelease(values['module-id'], values.revision);
      if (!release.entry) {
        const output = {
          ok: false,
          command: 'verify',
          code: 'not-found',
          message: `Release ${values['module-id']}@${values.revision} not found`,
        };
        if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
        else context.writeStderr(`${output.message}\n`);
        return { exitCode: 1, result: output };
      }
      expectedDigest = release.entry.manifestDigest;
      candidateManifest = backend.kind === 'local'
        ? await backend.store.getManifest(release.entry.manifestDigest)
        : await backend.client.getManifest(release.entry.manifestDigest);
    } else {
      throw new Error('verify requires --manifest <file>, --catalog-entry <file>, --digest <sha256:...>, or --module-id + --revision');
    }
  } else {
    throw new Error('verify requires --manifest <file>, --catalog-entry <file>, or a registry backend (--registry-dir / --registry-url)');
  }

  if (candidateManifest === null) {
    const output = {
      ok: false,
      command: 'verify',
      code: 'not-found',
      message: 'Manifest not found',
    };
    if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    else context.writeStderr(`${output.message}\n`);
    return { exitCode: 1, result: output };
  }

  const verified = await verifyModuleManifest(candidateManifest, {
    ...verifyOpts,
    ...(expectedDigest ? { expectedDigest } : {}),
    ...(values['module-id'] ? { expectedModuleId: values['module-id'] } : {}),
    ...(values.revision ? { expectedRevision: values.revision } : {}),
  });

  if (!verified.ok) {
    const output = {
      ok: false,
      command: 'verify',
      target: 'manifest',
      code: verified.code,
      message: verified.message,
    };
    if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    else context.writeStderr(`Verification failed (${verified.code}): ${verified.message}\n`);
    return { exitCode: 1, result: output };
  }

  let receiptChecks = null;
  if (values['verify-receipts']) {
    const defaultLocalDir = backend?.kind === 'local' ? backend.store.receiptStore.rootDir : undefined;
    const defaultRemoteUrl = backend?.kind === 'remote' ? backend.client.baseUrl : undefined;
    const configured = buildReceiptStoreForCli(values, { cwd, env, fetchImpl, defaultLocalDir, defaultRemoteUrl });
    const lookupOpts = {
      ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
      ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
      ...(values['require-signature'] ? { requireSignature: true } : {}),
    };
    const verifiedReceipts = [];
    const failedReceipts = [];
    for (const digest of verified.manifest.receiptDigests) {
      const lookup = await configured.store.lookup(digest, lookupOpts);
      if (lookup.status === 'hit') {
        verifiedReceipts.push({
          identityDigest: digest,
          receiptDigest: lookup.receipt.integrity.digest,
          signed: lookup.signed,
          signatureVerified: lookup.signatureVerified,
          ...(lookup.keyId !== undefined ? { keyId: lookup.keyId } : {}),
        });
      } else {
        failedReceipts.push({
          identityDigest: digest,
          reason: lookup.reason,
          message: lookup.message,
        });
      }
    }
    receiptChecks = {
      storeKind: configured.storeKind,
      verified: verifiedReceipts,
      failed: failedReceipts,
    };
    if (failedReceipts.length > 0) {
      const output = {
        ok: false,
        command: 'verify',
        target: 'manifest',
        code: 'receipt-verification-failed',
        message: `${failedReceipts.length} referenced verification receipt(s) failed verification`,
        moduleId: verified.manifest.moduleId,
        revision: verified.manifest.revision,
        manifestDigest: verified.manifest.integrity.digest,
        receipts: receiptChecks,
      };
      if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
      else context.writeStderr(`${output.message}\n`);
      return { exitCode: 1, result: output };
    }
  }

  const output = {
    ok: true,
    command: 'verify',
    target: 'manifest',
    moduleId: verified.manifest.moduleId,
    revision: verified.manifest.revision,
    manifestDigest: verified.manifest.integrity.digest,
    signed: verified.signed,
    signatureVerified: verified.signatureVerified,
    ...(verified.keyId !== undefined ? { keyId: verified.keyId } : {}),
    ...(receiptChecks !== null ? { receipts: receiptChecks } : {}),
  };

  if (values.json) {
    context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
  } else {
    context.writeStdout(
      `Verified manifest ${verified.manifest.moduleId}@${verified.manifest.revision} (${verified.manifest.integrity.digest})\n`,
    );
  }
  return { exitCode: 0, result: output };
}

async function handleQuery(values, context) {
  const { cwd } = context;
  const backend = buildRegistryBackend(values, context);
  const catalogFile = values.catalog ? resolvePath(cwd, values.catalog) : undefined;
  const verifyKey = values['verify-key'] ? loadEd25519PublicKey(resolvePath(cwd, values['verify-key'])) : null;

  if (!backend && !catalogFile) {
    throw new Error('query requires --registry-dir <dir>, --registry-url <url>, or --catalog <file>');
  }

  if (values['reverse-deps']) {
    const moduleIds = values['module-id'] ? [values['module-id']] : [];
    const targetSpecs = [
      ...(values.target ?? []).map((spec) => {
        const atIdx = spec.lastIndexOf('@');
        if (atIdx > 0 && atIdx < spec.length - 1) {
          return { moduleId: spec.slice(0, atIdx), revision: spec.slice(atIdx + 1) };
        }
        return { moduleId: spec };
      }),
      ...moduleIds.map((moduleId) => ({
        moduleId,
        ...(values.revision ? { revision: values.revision } : {}),
      })),
    ];
    if (targetSpecs.length === 0) {
      throw new Error('query --reverse-deps requires --module-id <id> (and optional --revision <rev>) or --target <id[@rev]>');
    }
    const resolverOptions = {
      ...(parsePositiveIntFlag(values['max-depth'], '--max-depth') !== undefined
        ? { maxDepth: parsePositiveIntFlag(values['max-depth'], '--max-depth') }
        : {}),
      ...(parsePositiveIntFlag(values['max-nodes'], '--max-nodes') !== undefined
        ? { maxNodes: parsePositiveIntFlag(values['max-nodes'], '--max-nodes') }
        : {}),
      ...(values['fail-on-cycle'] ? { failOnCycle: true } : {}),
      ...(values['require-complete-graph'] ? { requireCompleteGraph: true } : {}),
      ...(values['include-yanked'] ? { includeYanked: true } : {}),
    };

    let result;
    if (catalogFile) {
      const parsed = readJsonFileNoFollow(catalogFile, 'Catalog snapshot');
      const entries = Array.isArray(parsed) ? parsed : parsed.entries;
      const catalogEpoch = typeof parsed?.epoch === 'number' ? parsed.epoch : null;
      const catalogComplete = typeof parsed?.complete === 'boolean' ? parsed.complete : true;
      result = resolveReverseDependencies({
        entries,
        targets: targetSpecs,
        catalogEpoch,
        catalogComplete,
        ...resolverOptions,
      });
    } else if (backend.kind === 'local') {
      result = await backend.store.queryReverseDeps(targetSpecs, resolverOptions);
    } else {
      result = await backend.client.queryReverseDeps(targetSpecs, resolverOptions);
    }

    if (values.json) {
      context.writeStdout(`${JSON.stringify(result, null, 2)}\n`);
    } else if (result.ok) {
      const dependents = result.transitiveDependents.map((d) => `${d.moduleId}@${d.revision} (depth=${d.depth})`);
      context.writeStdout(
        dependents.length > 0
          ? `Reverse dependents (${dependents.length}):\n${dependents.map((line) => `  ${line}`).join('\n')}\n`
          : 'Reverse dependents: none\n',
      );
    } else {
      context.writeStderr(`Reverse-dependency resolution fell back (${result.failureCode}): ${result.fallbackReasons.join('; ')}\n`);
    }
    return { exitCode: result.ok ? 0 : 1, result };
  }

  if (values.digest) {
    if (!backend) throw new Error('query --digest requires --registry-dir or --registry-url');
    const manifest = backend.kind === 'local'
      ? await backend.store.getManifest(values.digest, verifyKey ? { publicKey: verifyKey.publicKey } : {})
      : await backend.client.getManifest(values.digest, verifyKey ? { publicKey: verifyKey.publicKey } : {});
    if (!manifest) {
      const output = { ok: false, command: 'query', code: 'not-found', message: `Manifest ${values.digest} not found` };
      if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
      else context.writeStderr(`${output.message}\n`);
      return { exitCode: 1, result: output };
    }
    const output = { ok: true, command: 'query', manifest };
    if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    else context.writeStdout(`${manifest.moduleId}@${manifest.revision} ${manifest.integrity.digest}\n`);
    return { exitCode: 0, result: output };
  }

  if (values['module-id'] && values.revision) {
    if (!backend) throw new Error('query --module-id --revision requires --registry-dir or --registry-url');
    const release = backend.kind === 'local'
      ? await backend.store.getRelease(values['module-id'], values.revision)
      : await backend.client.getRelease(values['module-id'], values.revision);
    if (!release.entry) {
      const output = {
        ok: false,
        command: 'query',
        code: 'not-found',
        message: `Release ${values['module-id']}@${values.revision} not found`,
      };
      if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
      else context.writeStderr(`${output.message}\n`);
      return { exitCode: 1, result: output };
    }
    const output = { ok: true, command: 'query', epoch: release.epoch, entry: release.entry };
    if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    else context.writeStdout(`${release.entry.moduleId}@${release.entry.revision} -> ${release.entry.manifestDigest} (epoch=${release.epoch})\n`);
    return { exitCode: 0, result: output };
  }

  let listed;
  if (catalogFile) {
    const parsed = readJsonFileNoFollow(catalogFile, 'Catalog snapshot');
    const all = (Array.isArray(parsed) ? parsed : parsed.entries).map((item) => decodeReleaseCatalogEntry(item));
    const filtered = values['module-id'] ? all.filter((item) => item.moduleId === values['module-id']) : all;
    listed = { epoch: typeof parsed?.epoch === 'number' ? parsed.epoch : null, entries: filtered };
  } else if (backend.kind === 'local') {
    const catalog = await backend.store.getCatalog();
    const filtered = values['module-id']
      ? catalog.entries.filter((item) => item.moduleId === values['module-id'])
      : catalog.entries;
    listed = { epoch: catalog.epoch, entries: filtered };
  } else {
    listed = await backend.client.listReleases(values['module-id']);
  }

  const output = { ok: true, command: 'query', epoch: listed.epoch, entries: listed.entries };
  if (values.json) {
    context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
  } else {
    for (const entry of listed.entries) {
      context.writeStdout(`${entry.moduleId}@${entry.revision} ${entry.manifestDigest} [${entry.status}]\n`);
    }
    if (listed.entries.length === 0) {
      context.writeStdout('No catalog entries found.\n');
    }
  }
  return { exitCode: 0, result: output };
}

async function handleReuse(values, context) {
  const { cwd, env, fetchImpl } = context;
  const backend = buildRegistryBackend(values, context);
  const verifyKey = values['verify-key'] ? loadEd25519PublicKey(resolvePath(cwd, values['verify-key'])) : null;

  let manifest = null;
  let requiredDigests = [];

  if (values.manifest) {
    const raw = readJsonFileNoFollow(resolvePath(cwd, values.manifest), 'Module manifest');
    const verified = await verifyModuleManifest(raw, {
      crypto: nodeReceiptCrypto,
      ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
      ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
      ...(values['require-signature'] ? { requireSignature: true } : {}),
    });
    if (!verified.ok) {
      const output = {
        schema: REGISTRY_REUSE_SCHEMA,
        eligible: false,
        code: verified.code,
        message: `Manifest verification failed: ${verified.message}`,
      };
      if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
      else context.writeStderr(`${output.message}\n`);
      return { exitCode: 1, result: output };
    }
    manifest = verified.manifest;
    requiredDigests = [...manifest.receiptDigests];
  } else if (backend && values['module-id'] && values.revision) {
    const release = backend.kind === 'local'
      ? await backend.store.getRelease(values['module-id'], values.revision)
      : await backend.client.getRelease(values['module-id'], values.revision);
    if (!release.entry) {
      const output = {
        schema: REGISTRY_REUSE_SCHEMA,
        eligible: false,
        code: 'not-found',
        message: `Release ${values['module-id']}@${values.revision} not found`,
      };
      if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
      else context.writeStderr(`${output.message}\n`);
      return { exitCode: 1, result: output };
    }
    const fetched = backend.kind === 'local'
      ? await backend.store.getManifest(release.entry.manifestDigest, {
          ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
          ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
          ...(values['require-signature'] ? { requireSignature: true } : {}),
        })
      : await backend.client.getManifest(release.entry.manifestDigest, {
          ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
          ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
          ...(values['require-signature'] ? { requireSignature: true } : {}),
        });
    if (!fetched) {
      const output = {
        schema: REGISTRY_REUSE_SCHEMA,
        eligible: false,
        code: 'not-found',
        message: `Manifest ${release.entry.manifestDigest} not found`,
      };
      if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
      else context.writeStderr(`${output.message}\n`);
      return { exitCode: 1, result: output };
    }
    manifest = fetched;
    requiredDigests = [...manifest.receiptDigests];
  } else if ((values['identity-digest'] ?? []).length > 0) {
    requiredDigests = [...new Set(values['identity-digest'].map((d) => assertSha256Digest(d, '--identity-digest')))];
  } else {
    throw new Error('reuse requires --manifest <file>, --module-id + --revision with a registry backend, or --identity-digest <sha256:...>');
  }

  const defaultLocalDir = backend?.kind === 'local' ? backend.store.receiptStore.rootDir : undefined;
  const defaultRemoteUrl = backend?.kind === 'remote' ? backend.client.baseUrl : undefined;
  const configured = buildReceiptStoreForCli(values, { cwd, env, fetchImpl, defaultLocalDir, defaultRemoteUrl });

  const lookupOpts = {
    ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
    ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
    ...(values['require-signature'] ? { requireSignature: true } : {}),
  };

  const reused = [];
  const misses = [];
  for (const digest of requiredDigests) {
    const lookup = await configured.store.lookup(digest, lookupOpts);
    if (lookup.status === 'hit') {
      reused.push({
        identityDigest: digest,
        receiptDigest: lookup.receipt.integrity.digest,
        signed: lookup.signed,
        signatureVerified: lookup.signatureVerified,
        ...(lookup.keyId !== undefined ? { keyId: lookup.keyId } : {}),
      });
    } else {
      misses.push({
        identityDigest: digest,
        reason: lookup.reason,
        message: lookup.message,
      });
    }
  }

  const allowEmpty = Boolean(values['allow-empty']);
  const eligible = misses.length === 0 && (requiredDigests.length > 0 || allowEmpty);
  const remoteUrl = values['remote-receipt-store'] ?? defaultRemoteUrl;

  const output = {
    schema: REGISTRY_REUSE_SCHEMA,
    eligible,
    storeKind: configured.storeKind,
    ...(remoteUrl ? { remote: sanitizeRemoteStoreUrl(remoteUrl) } : {}),
    ...(manifest
      ? {
          moduleId: manifest.moduleId,
          revision: manifest.revision,
          manifestDigest: manifest.integrity.digest,
        }
      : {}),
    summary: {
      required: requiredDigests.length,
      reused: reused.length,
      missing: misses.length,
    },
    reused,
    misses,
    ...(!eligible && requiredDigests.length === 0 && !allowEmpty
      ? { reason: 'no-receipts-declared' }
      : {}),
  };

  if (values.json) {
    context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
  } else if (eligible) {
    context.writeStdout(`Receipt reuse eligible (${reused.length}/${requiredDigests.length} verified via ${configured.storeKind} store)\n`);
  } else {
    context.writeStderr(`Receipt reuse ineligible (${reused.length}/${requiredDigests.length} verified, ${misses.length} missing/failed)\n`);
  }
  return { exitCode: eligible ? 0 : 1, result: output };
}

async function handleImpact(values, context) {
  const { cwd, env, fetchImpl } = context;
  const backend = buildRegistryBackend(values, context);
  const catalogFile = values.catalog ? resolvePath(cwd, values.catalog) : undefined;
  const verifyKey = values['verify-key'] ? loadEd25519PublicKey(resolvePath(cwd, values['verify-key'])) : null;

  if (!backend && !catalogFile) {
    throw new Error('impact requires --registry-dir <dir>, --registry-url <url>, or --catalog <file>');
  }

  const moduleIds = values['module-id'] ? [values['module-id']] : [];
  const targetSpecs = [
    ...(values.target ?? []).map((spec) => {
      const atIdx = spec.lastIndexOf('@');
      if (atIdx > 0 && atIdx < spec.length - 1) {
        return { moduleId: spec.slice(0, atIdx), revision: spec.slice(atIdx + 1) };
      }
      return { moduleId: spec };
    }),
    ...moduleIds.map((moduleId) => ({
      moduleId,
      ...(values.revision ? { revision: values.revision } : {}),
    })),
  ];
  if (targetSpecs.length === 0) {
    throw new Error('impact requires --module-id <id> (and optional --revision <rev>) or --target <id[@rev]>');
  }

  let entries;
  let catalogEpoch = null;
  let catalogComplete = true;

  if (catalogFile) {
    const parsed = readJsonFileNoFollow(catalogFile, 'Catalog snapshot');
    entries = Array.isArray(parsed) ? parsed : parsed.entries;
    catalogEpoch = typeof parsed?.epoch === 'number' ? parsed.epoch : null;
    catalogComplete = typeof parsed?.complete === 'boolean' ? parsed.complete : true;
  } else if (backend.kind === 'local') {
    const catalog = await backend.store.getCatalog();
    entries = catalog.entries;
    catalogEpoch = catalog.epoch;
  } else {
    const listed = await backend.client.listReleases();
    entries = listed.entries;
    catalogEpoch = listed.epoch;
  }

  const defaultLocalDir = backend?.kind === 'local' ? backend.store.receiptStore.rootDir : undefined;
  const canUseDefaultRemoteReceipts =
    backend?.kind === 'remote' && Boolean(verifyKey || values['allow-unsigned-remote']);
  const defaultRemoteUrl = canUseDefaultRemoteReceipts ? backend.client.baseUrl : undefined;
  const hasReceiptStore = Boolean(
    values['receipt-store'] || values['remote-receipt-store'] || defaultLocalDir || defaultRemoteUrl,
  );
  const configuredStore = hasReceiptStore
    ? buildReceiptStoreForCli(values, { cwd, env, fetchImpl, defaultLocalDir, defaultRemoteUrl })
    : null;

  const allowUnsigned = Boolean(values['allow-unsigned-remote'] || values['allow-unsigned-receipts']);
  const requireSignedReceipts = !allowUnsigned;
  const failOnCycle = values['allow-cycles'] ? false : true;
  const maxDepth = parsePositiveIntFlag(values['max-depth'], '--max-depth');
  const maxNodes = parsePositiveIntFlag(values['max-nodes'], '--max-nodes');

  const plan = await planRegistryImpact({
    entries,
    targets: targetSpecs,
    catalogEpoch,
    catalogComplete,
    failOnCycle,
    ...(maxDepth !== undefined ? { maxDepth } : {}),
    ...(maxNodes !== undefined ? { maxNodes } : {}),
    ...(values['require-complete-graph'] ? { requireCompleteGraph: true } : {}),
    ...(values['include-yanked'] ? { includeYanked: true } : {}),
    ...(configuredStore !== null ? { receiptStore: configuredStore.store } : {}),
    receiptVerifyOptions: {
      ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
      ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
      requireSignature: requireSignedReceipts,
    },
    crypto: nodeReceiptCrypto,
    requireSignedReceipts,
    allowEmptyReceipts: Boolean(values['allow-empty']),
    alwaysVerifyTargets: Boolean(values['always-verify-targets']),
  });

  if (values.json) {
    context.writeStdout(`${JSON.stringify(plan, null, 2)}\n`);
  } else if (plan.ok) {
    context.writeStdout(
      `Impact plan (${plan.mode}, epoch=${plan.catalogEpoch ?? 'none'}): ` +
        `${plan.summary.affectedModules} affected, ${plan.summary.toVerify} to verify, ${plan.summary.reused} reused\n`,
    );
    for (const obligation of plan.obligations) {
      context.writeStdout(
        `  [${obligation.action}] ${obligation.moduleId}@${obligation.revision} (${obligation.role}, depth=${obligation.depth}) — ${obligation.reasons.join(', ')}\n`,
      );
    }
  } else {
    context.writeStderr(
      `Impact plan fell back to full verification (${plan.failureCode ?? 'fallback'}): ${plan.fallbackReasons.join('; ')}\n`,
    );
  }

  return { exitCode: plan.ok ? 0 : 1, result: plan };
}

async function handleSearch(values, context) {
  const backend = buildRegistryBackend(values, context);
  if (!backend || backend.kind !== 'remote') {
    throw new Error('search requires --registry-url <url>');
  }
  const result = await backend.client.searchCatalog({
    ...(values.query ? { q: values.query } : {}),
    ...(values.org ? { org: values.org } : {}),
    ...(values.project ? { project: values.project } : {}),
    ...(values.kind ? { kind: values.kind } : {}),
    ...(values['include-revoked'] ? { includeRevoked: true } : {}),
  });
  const output = { ok: true, command: 'search', ...result };
  if (values.json) {
    context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
  } else if (result.items.length === 0) {
    context.writeStdout('No matching modules found.\n');
  } else {
    for (const item of result.items) {
      context.writeStdout(
        `${item.org}/${item.project} ${item.moduleId}@${item.revision} [${item.kind}, ${item.status}] ${item.manifestDigest}\n`,
      );
    }
  }
  return { exitCode: 0, result: output };
}

async function handleFetch(values, context) {
  const { cwd, env, fetchImpl } = context;
  const backend = buildRegistryBackend(values, context);
  if (!backend) {
    throw new Error('fetch requires --registry-dir <dir> or --registry-url <url>');
  }
  const verifyKey = values['verify-key'] ? loadEd25519PublicKey(resolvePath(cwd, values['verify-key'])) : null;
  const verifyOpts = {
    crypto: nodeReceiptCrypto,
    ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
    ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
    ...(values['require-signature'] ? { requireSignature: true } : {}),
  };

  let targetDigest = values.digest;
  let catalogBundleDigest = null;
  let lifecycleStatus = null;

  if (!targetDigest) {
    if (!values['module-id'] || !values.revision) {
      throw new Error('fetch requires --digest <sha256:...> or both --module-id and --revision');
    }
    if (backend.kind === 'local') {
      const release = await backend.store.getRelease(values['module-id'], values.revision);
      if (!release.entry) {
        const output = { ok: false, command: 'fetch', code: 'not-found', message: `Release ${values['module-id']}@${values.revision} not found` };
        if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
        else context.writeStderr(`${output.message}\n`);
        return { exitCode: 1, result: output };
      }
      targetDigest = release.entry.manifestDigest;
      lifecycleStatus = release.entry.status === 'yanked' ? 'revoked' : release.entry.status;
    } else {
      const catalog = await backend.client.searchCatalog({
        q: values['module-id'],
        ...(values.org ? { org: values.org } : {}),
        ...(values.project ? { project: values.project } : {}),
        includeRevoked: true,
      });
      const match = catalog.items.find(
        (i) => i.moduleId === values['module-id'] && i.revision === values.revision,
      );
      if (!match) {
        const output = { ok: false, command: 'fetch', code: 'not-found', message: `Release ${values['module-id']}@${values.revision} not found` };
        if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
        else context.writeStderr(`${output.message}\n`);
        return { exitCode: 1, result: output };
      }
      targetDigest = match.manifestDigest;
      catalogBundleDigest = match.bundleDigest || null;
      lifecycleStatus = match.status || null;
    }
  }

  let manifest;
  if (backend.kind === 'local') {
    manifest = await backend.store.getManifest(targetDigest, verifyOpts);
  } else {
    const res = await backend.client.getManifestWithMetadata(targetDigest, verifyOpts);
    if (res) {
      manifest = res.manifest;
      if (res.lifecycleStatus) lifecycleStatus = res.lifecycleStatus;
    } else {
      manifest = null;
    }
  }

  if (!manifest) {
    const output = { ok: false, command: 'fetch', code: 'not-found', message: `Manifest ${targetDigest} not found` };
    if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    else context.writeStderr(`${output.message}\n`);
    return { exitCode: 1, result: output };
  }

  if (lifecycleStatus === 'revoked' && !values['allow-revoked']) {
    const output = {
      ok: false,
      command: 'fetch',
      code: 'manifest-revoked',
      message: `Manifest ${manifest.moduleId}@${manifest.revision} (${manifest.integrity.digest}) is revoked; pass --allow-revoked to override`,
      moduleId: manifest.moduleId,
      revision: manifest.revision,
      manifestDigest: manifest.integrity.digest,
    };
    if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    else context.writeStderr(`${output.message}\n`);
    return { exitCode: 1, result: output };
  }

  let receiptChecks = null;
  if (values['verify-receipts']) {
    const defaultLocalDir = backend.kind === 'local' ? backend.store.receiptStore.rootDir : undefined;
    const defaultRemoteUrl = backend.kind === 'remote' ? backend.client.baseUrl : undefined;
    const configured = buildReceiptStoreForCli(values, { cwd, env, fetchImpl, defaultLocalDir, defaultRemoteUrl });
    const lookupOpts = {
      ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
      ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
      ...(values['require-signature'] ? { requireSignature: true } : {}),
    };
    const verifiedReceipts = [];
    const failedReceipts = [];
    for (const digest of manifest.receiptDigests) {
      const lookup = await configured.store.lookup(digest, lookupOpts);
      if (lookup.status === 'hit') {
        verifiedReceipts.push({ identityDigest: digest, receiptDigest: lookup.receipt.integrity.digest, keyId: lookup.keyId ?? null });
      } else {
        failedReceipts.push({ identityDigest: digest, reason: lookup.reason, message: lookup.message });
      }
    }
    receiptChecks = { verified: verifiedReceipts, failed: failedReceipts };
    if (failedReceipts.length > 0) {
      const output = {
        ok: false,
        command: 'fetch',
        code: 'receipt-verification-failed',
        message: `${failedReceipts.length} referenced verification receipt(s) failed verification`,
        moduleId: manifest.moduleId,
        revision: manifest.revision,
        manifestDigest: manifest.integrity.digest,
        receipts: receiptChecks,
      };
      if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
      else context.writeStderr(`${output.message}\n`);
      return { exitCode: 1, result: output };
    }
  }

  const bundleDigest = catalogBundleDigest || manifest.contentDigest;
  const fetchedBundle = backend.kind === 'local'
    ? await backend.store.getModuleBundle(bundleDigest)
    : await backend.client.getModuleBundle(bundleDigest);

  if (!fetchedBundle) {
    const output = {
      ok: false,
      command: 'fetch',
      code: 'bundle-not-found',
      message: `Hosted module bundle ${bundleDigest} not found`,
      moduleId: manifest.moduleId,
      revision: manifest.revision,
      manifestDigest: manifest.integrity.digest,
      bundleDigest,
    };
    if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    else context.writeStderr(`${output.message}\n`);
    return { exitCode: 1, result: output };
  }

  let writtenBundlePath = null;
  let writtenManifestPath = null;
  if (values['out-dir']) {
    const outDir = resolvePath(cwd, values['out-dir']);
    ensurePrivateDirectory(outDir, { recursive: true });
    const safeName = `${manifest.moduleId}-${manifest.revision}`.replace(/[^a-zA-Z0-9._-]+/gu, '_');
    writtenBundlePath = join(outDir, `${safeName}.bundle`);
    writtenManifestPath = join(outDir, `${safeName}.manifest.json`);
    writeAtomicPrivateFile(writtenBundlePath, Buffer.from(fetchedBundle.bytes));
    writeAtomicPrivateFile(writtenManifestPath, Buffer.from(`${canonicalJson(manifest)}\n`, 'utf8'));
  }
  if (values['out-bundle']) {
    writtenBundlePath = resolvePath(cwd, values['out-bundle']);
    ensurePrivateDirectory(dirname(writtenBundlePath), { recursive: true });
    writeAtomicPrivateFile(writtenBundlePath, Buffer.from(fetchedBundle.bytes));
  }
  if (values['out-manifest']) {
    writtenManifestPath = resolvePath(cwd, values['out-manifest']);
    ensurePrivateDirectory(dirname(writtenManifestPath), { recursive: true });
    writeAtomicPrivateFile(writtenManifestPath, Buffer.from(`${canonicalJson(manifest)}\n`, 'utf8'));
  }

  const output = {
    ok: true,
    command: 'fetch',
    moduleId: manifest.moduleId,
    revision: manifest.revision,
    manifestDigest: manifest.integrity.digest,
    bundleDigest: fetchedBundle.bundleDigest,
    bundleBytes: fetchedBundle.bytes.byteLength,
    lifecycleStatus: lifecycleStatus ?? 'active',
    ...(writtenBundlePath ? { outBundle: writtenBundlePath } : {}),
    ...(writtenManifestPath ? { outManifest: writtenManifestPath } : {}),
    ...(receiptChecks ? { receipts: receiptChecks } : {}),
  };
  if (values.json) {
    context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
  } else {
    context.writeStdout(
      `Fetched ${manifest.moduleId}@${manifest.revision} (${fetchedBundle.bytes.byteLength} bytes, ${fetchedBundle.bundleDigest})\n`,
    );
  }
  return { exitCode: 0, result: output };
}

function sanitizeInstallSegment(value, label) {
  const safe = String(value).replace(/[^a-zA-Z0-9._-]+/gu, '_');
  if (!safe || safe === '.' || safe === '..') {
    throw new Error(`Invalid ${label} for local install path: ${value}`);
  }
  return safe;
}

function readLockfile(lockfilePath) {
  const raw = readRegularFileNoFollow(lockfilePath, 'Owenbound lockfile', { allowMissing: true });
  if (raw === null) {
    return { schema: LOCKFILE_SCHEMA, items: {} };
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new RegistryIntegrityError('corrupt-lockfile', `Lockfile is not valid JSON (${lockfilePath}): ${error.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || parsed.schema !== LOCKFILE_SCHEMA || !parsed.items || typeof parsed.items !== 'object' || Array.isArray(parsed.items)) {
    throw new RegistryIntegrityError('invalid-lockfile', `Unsupported or invalid lockfile schema at ${lockfilePath}`);
  }
  return parsed;
}

function writeLockfile(lockfilePath, lock) {
  const sortedItems = {};
  for (const key of Object.keys(lock.items).sort()) {
    sortedItems[key] = lock.items[key];
  }
  const normalized = {
    schema: LOCKFILE_SCHEMA,
    items: sortedItems,
  };
  ensurePrivateDirectory(dirname(lockfilePath), { recursive: true });
  writeAtomicPrivateFile(lockfilePath, Buffer.from(`${JSON.stringify(normalized, null, 2)}\n`, 'utf8'));
}

async function resolveAndDownloadVerifiedBundle(values, context, commandName) {
  const { cwd, env, fetchImpl } = context;
  const backend = buildRegistryBackend(values, context);
  if (!backend) {
    throw new Error(`${commandName} requires --registry-dir <dir> or --registry-url <url>`);
  }
  const verifyKey = values['verify-key'] ? loadEd25519PublicKey(resolvePath(cwd, values['verify-key'])) : null;
  const verifyOpts = {
    crypto: nodeReceiptCrypto,
    ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
    ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
    ...(values['require-signature'] ? { requireSignature: true } : {}),
  };

  let targetDigest = values.digest;
  let catalogBundleDigest = null;
  let lifecycleStatus = null;

  if (!targetDigest) {
    if (!values['module-id'] || !values.revision) {
      throw new Error(`${commandName} requires --digest <sha256:...> or both --module-id and --revision`);
    }
    if (backend.kind === 'local') {
      const release = await backend.store.getRelease(values['module-id'], values.revision);
      if (!release.entry) {
        return { ok: false, code: 'not-found', message: `Release ${values['module-id']}@${values.revision} not found` };
      }
      targetDigest = release.entry.manifestDigest;
      lifecycleStatus = release.entry.status === 'yanked' ? 'revoked' : release.entry.status;
    } else {
      const catalog = await backend.client.searchCatalog({
        q: values['module-id'],
        ...(values.org ? { org: values.org } : {}),
        ...(values.project ? { project: values.project } : {}),
        includeRevoked: true,
      });
      const match = catalog.items.find(
        (i) => i.moduleId === values['module-id'] && i.revision === values.revision,
      );
      if (!match) {
        return { ok: false, code: 'not-found', message: `Release ${values['module-id']}@${values.revision} not found` };
      }
      targetDigest = match.manifestDigest;
      catalogBundleDigest = match.bundleDigest || null;
      lifecycleStatus = match.status || null;
    }
  }

  let manifest;
  if (backend.kind === 'local') {
    manifest = await backend.store.getManifest(targetDigest, verifyOpts);
  } else {
    const res = await backend.client.getManifestWithMetadata(targetDigest, verifyOpts);
    if (res) {
      manifest = res.manifest;
      if (res.lifecycleStatus) lifecycleStatus = res.lifecycleStatus;
    } else {
      manifest = null;
    }
  }

  if (!manifest) {
    return { ok: false, code: 'not-found', message: `Manifest ${targetDigest} not found` };
  }

  if (lifecycleStatus === 'revoked' && !values['allow-revoked']) {
    return {
      ok: false,
      code: 'manifest-revoked',
      message: `Manifest ${manifest.moduleId}@${manifest.revision} (${manifest.integrity.digest}) is revoked; pass --allow-revoked to override`,
      moduleId: manifest.moduleId,
      revision: manifest.revision,
      manifestDigest: manifest.integrity.digest,
    };
  }

  let receiptChecks = null;
  if (values['verify-receipts']) {
    const defaultLocalDir = backend.kind === 'local' ? backend.store.receiptStore.rootDir : undefined;
    const defaultRemoteUrl = backend.kind === 'remote' ? backend.client.baseUrl : undefined;
    const configured = buildReceiptStoreForCli(values, { cwd, env, fetchImpl, defaultLocalDir, defaultRemoteUrl });
    const lookupOpts = {
      ...(verifyKey ? { publicKey: verifyKey.publicKey } : {}),
      ...(values['expected-key-id'] ? { expectedKeyId: values['expected-key-id'] } : {}),
      ...(values['require-signature'] ? { requireSignature: true } : {}),
    };
    const verifiedReceipts = [];
    const failedReceipts = [];
    for (const digest of manifest.receiptDigests) {
      const lookup = await configured.store.lookup(digest, lookupOpts);
      if (lookup.status === 'hit') {
        verifiedReceipts.push({ identityDigest: digest, receiptDigest: lookup.receipt.integrity.digest, keyId: lookup.keyId ?? null });
      } else {
        failedReceipts.push({ identityDigest: digest, reason: lookup.reason, message: lookup.message });
      }
    }
    receiptChecks = { verified: verifiedReceipts, failed: failedReceipts };
    if (failedReceipts.length > 0) {
      return {
        ok: false,
        code: 'receipt-verification-failed',
        message: `${failedReceipts.length} referenced verification receipt(s) failed verification`,
        moduleId: manifest.moduleId,
        revision: manifest.revision,
        manifestDigest: manifest.integrity.digest,
        receipts: receiptChecks,
      };
    }
  }

  const bundleDigest = values['expected-bundle-digest'] || catalogBundleDigest || manifest.contentDigest;
  if (values['expected-bundle-digest'] && manifest.contentDigest !== values['expected-bundle-digest'] && catalogBundleDigest !== values['expected-bundle-digest']) {
    throw new RegistryIntegrityError(
      'bundle-digest-mismatch',
      `Pinned bundle digest ${values['expected-bundle-digest']} does not match manifest contentDigest ${manifest.contentDigest}`,
    );
  }
  const fetchedBundle = backend.kind === 'local'
    ? await backend.store.getModuleBundle(bundleDigest)
    : await backend.client.getModuleBundle(bundleDigest);

  if (!fetchedBundle) {
    return {
      ok: false,
      code: 'bundle-not-found',
      message: `Hosted immutable bundle ${bundleDigest} not found`,
      moduleId: manifest.moduleId,
      revision: manifest.revision,
      manifestDigest: manifest.integrity.digest,
      bundleDigest,
    };
  }

  return {
    ok: true,
    backend,
    manifest,
    fetchedBundle,
    lifecycleStatus: lifecycleStatus ?? 'active',
    receiptChecks,
  };
}

function materializeExtractedBundle(cwd, installBaseDir, manifest, bundleBytes) {
  const safeMod = sanitizeInstallSegment(manifest.moduleId, 'moduleId');
  const safeRev = sanitizeInstallSegment(manifest.revision, 'revision');
  const targetDir = resolve(cwd, installBaseDir, safeMod, safeRev);
  const parentDir = dirname(targetDir);
  ensurePrivateDirectory(parentDir, { recursive: true });

  const stageDir = join(parentDir, `.stage-${safeRev}-${process.pid}-${randomBytes(6).toString('hex')}`);
  try {
    const extracted = extractTgzArchiveSafely(bundleBytes, stageDir);
    writeAtomicPrivateFile(
      join(stageDir, '.owenbound-manifest.json'),
      Buffer.from(`${canonicalJson(manifest)}\n`, 'utf8'),
    );
    if (existsSync(targetDir)) {
      rmSync(targetDir, { recursive: true, force: true });
    }
    renameSync(stageDir, targetDir);
    return { targetDir, extracted };
  } catch (error) {
    rmSync(stageDir, { recursive: true, force: true });
    throw error;
  }
}

async function handleGrab(values, context) {
  const { cwd } = context;
  const resolved = await resolveAndDownloadVerifiedBundle(values, context, 'grab');
  if (!resolved.ok) {
    const output = { ...resolved, command: 'grab' };
    if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
    else context.writeStderr(`${output.message}\n`);
    return { exitCode: 1, result: output };
  }

  const { backend, manifest, fetchedBundle, lifecycleStatus, receiptChecks } = resolved;
  const installBaseDir = values['install-dir'] || DEFAULT_INSTALL_DIR;
  const { targetDir, extracted } = materializeExtractedBundle(cwd, installBaseDir, manifest, fetchedBundle.bytes);
  const relInstallPath = relative(cwd, targetDir).split('\\').join('/');

  let lockfilePath = null;
  if (!values['no-lockfile']) {
    lockfilePath = resolvePath(cwd, values.lockfile || DEFAULT_LOCKFILE_NAME);
    const lock = readLockfile(lockfilePath);
    const key = `${manifest.moduleId}@${manifest.revision}`;
    lock.items[key] = {
      moduleId: manifest.moduleId,
      revision: manifest.revision,
      kind: manifest.kind,
      ...(backend.kind === 'remote' ? { registryUrl: backend.client.baseUrl } : { registryDir: relative(cwd, backend.store.rootDir) || '.' }),
      manifestDigest: manifest.integrity.digest,
      bundleDigest: fetchedBundle.bundleDigest,
      signingKeyId: manifest.signature?.keyId ?? null,
      receiptDigests: [...manifest.receiptDigests],
      installPath: relInstallPath,
    };
    writeLockfile(lockfilePath, lock);
  }

  const output = {
    ok: true,
    command: 'grab',
    moduleId: manifest.moduleId,
    revision: manifest.revision,
    kind: manifest.kind,
    manifestDigest: manifest.integrity.digest,
    bundleDigest: fetchedBundle.bundleDigest,
    lifecycleStatus,
    installPath: relInstallPath,
    extractedFiles: extracted.files,
    ...(lockfilePath ? { lockfile: relative(cwd, lockfilePath) || DEFAULT_LOCKFILE_NAME } : {}),
    ...(receiptChecks ? { receipts: receiptChecks } : {}),
  };
  if (values.json) {
    context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
  } else {
    context.writeStdout(
      `Grabbed ${manifest.moduleId}@${manifest.revision} (${manifest.kind}, ${extracted.fileCount} files) -> ${relInstallPath}\n`,
    );
  }
  return { exitCode: 0, result: output };
}

async function handleSync(values, context) {
  const { cwd } = context;
  const lockfilePath = resolvePath(cwd, values.lockfile || DEFAULT_LOCKFILE_NAME);
  if (!existsSync(lockfilePath)) {
    throw new Error(`Lockfile not found: ${lockfilePath}`);
  }
  const lock = readLockfile(lockfilePath);
  const keys = Object.keys(lock.items).sort();
  const synced = [];
  const installBaseDir = values['install-dir'] || DEFAULT_INSTALL_DIR;

  for (const key of keys) {
    const entry = lock.items[key];
    const itemValues = {
      ...values,
      'registry-url': values['registry-url'] || entry.registryUrl,
      'registry-dir': values['registry-dir'] || (!entry.registryUrl ? entry.registryDir : undefined),
      digest: entry.manifestDigest,
      'expected-bundle-digest': entry.bundleDigest,
      'module-id': entry.moduleId,
      revision: entry.revision,
    };
    const resolved = await resolveAndDownloadVerifiedBundle(itemValues, context, 'sync');
    if (!resolved.ok) {
      const output = { ok: false, command: 'sync', failedItem: key, ...resolved, synced };
      if (values.json) context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
      else context.writeStderr(`Sync failed for ${key}: ${resolved.message}\n`);
      return { exitCode: 1, result: output };
    }
    const { manifest, fetchedBundle, receiptChecks } = resolved;
    const { targetDir, extracted } = materializeExtractedBundle(cwd, installBaseDir, manifest, fetchedBundle.bytes);
    const relInstallPath = relative(cwd, targetDir).split('\\').join('/');
    synced.push({
      moduleId: manifest.moduleId,
      revision: manifest.revision,
      kind: manifest.kind,
      manifestDigest: manifest.integrity.digest,
      bundleDigest: fetchedBundle.bundleDigest,
      installPath: relInstallPath,
      fileCount: extracted.fileCount,
      ...(receiptChecks ? { receiptsVerified: receiptChecks.verified.length } : {}),
    });
  }

  const output = {
    ok: true,
    command: 'sync',
    lockfile: relative(cwd, lockfilePath) || DEFAULT_LOCKFILE_NAME,
    count: synced.length,
    items: synced,
  };
  if (values.json) {
    context.writeStdout(`${JSON.stringify(output, null, 2)}\n`);
  } else {
    context.writeStdout(`Synced ${synced.length} pinned item(s) from ${output.lockfile}\n`);
    for (const item of synced) {
      context.writeStdout(`  ✓ ${item.moduleId}@${item.revision} (${item.kind}, ${item.fileCount} files) -> ${item.installPath}\n`);
    }
  }
  return { exitCode: 0, result: output };
}

export async function runRegistryCli(argv, options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const fetchImpl = options.fetch;
  const writeStdout = options.writeStdout ?? ((chunk) => process.stdout.write(chunk));
  const writeStderr = options.writeStderr ?? ((chunk) => process.stderr.write(chunk));

  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      'registry-dir': { type: 'string' },
      'registry-url': { type: 'string' },
      'auth-env': { type: 'string' },
      'receipt-store': { type: 'string' },
      'remote-receipt-store': { type: 'string' },
      'remote-receipt-auth-env': { type: 'string' },
      'allow-unsigned-remote': { type: 'boolean' },
      'sign-key': { type: 'string' },
      'verify-key': { type: 'string' },
      'expected-key-id': { type: 'string' },
      'require-signature': { type: 'boolean' },
      manifest: { type: 'string' },
      'catalog-entry': { type: 'string' },
      catalog: { type: 'string' },
      out: { type: 'string' },
      'module-id': { type: 'string' },
      revision: { type: 'string' },
      kind: { type: 'string' },
      'content-digest': { type: 'string' },
      'content-file': { type: 'string' },
      dir: { type: 'string' },
      'bundle-file': { type: 'string' },
      'bundle-content-type': { type: 'string' },
      description: { type: 'string' },
      'install-dir': { type: 'string' },
      lockfile: { type: 'string' },
      'no-lockfile': { type: 'boolean' },
      'out-bundle': { type: 'string' },
      'out-manifest': { type: 'string' },
      'out-dir': { type: 'string' },
      query: { type: 'string' },
      org: { type: 'string' },
      project: { type: 'string' },
      'include-revoked': { type: 'boolean' },
      'allow-revoked': { type: 'boolean' },
      'published-at': { type: 'string' },
      commit: { type: 'string' },
      digest: { type: 'string' },
      dep: { type: 'string', multiple: true },
      receipt: { type: 'string', multiple: true },
      'receipt-digest': { type: 'string', multiple: true },
      'identity-digest': { type: 'string', multiple: true },
      target: { type: 'string', multiple: true },
      'expected-epoch': { type: 'string' },
      'verify-receipts': { type: 'boolean' },
      'reverse-deps': { type: 'boolean' },
      'max-depth': { type: 'string' },
      'max-nodes': { type: 'string' },
      'fail-on-cycle': { type: 'boolean' },
      'require-complete-graph': { type: 'boolean' },
      'include-yanked': { type: 'boolean' },
      'allow-empty': { type: 'boolean' },
      'allow-cycles': { type: 'boolean' },
      'allow-unsigned-receipts': { type: 'boolean' },
      'always-verify-targets': { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  const command = positionals[0];
  if (values.help || !command) {
    writeStdout(`${usageText()}\n`);
    return { exitCode: values.help ? 0 : 1, result: null };
  }

  const context = { cwd, env, fetchImpl, writeStdout, writeStderr };
  switch (command) {
    case 'publish':
      return handlePublish(values, context);
    case 'grab':
      return handleGrab(values, context);
    case 'sync':
      return handleSync(values, context);
    case 'fetch':
      return handleFetch(values, context);
    case 'search':
      return handleSearch(values, context);
    case 'verify':
      return handleVerify(values, context);
    case 'query':
      return handleQuery(values, context);
    case 'reuse':
      return handleReuse(values, context);
    case 'impact':
      return handleImpact(values, context);
    default:
      throw new Error(`Unknown owenbound-registry command: ${command}`);
  }
}

export {
  BundleArchiveError,
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptStorePathError,
  ReceiptTransportError,
  assertSha256Digest,
  canonicalJson,
  extractSha256Hex,
  extractTgzArchiveSafely,
  isSha256Digest,
  packDirectoryToTgz,
};

function isDirectInvocation() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isDirectInvocation()) {
  try {
    const { exitCode } = await runRegistryCli(process.argv.slice(2));
    process.exitCode = exitCode;
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
