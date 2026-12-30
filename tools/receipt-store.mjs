import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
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
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { resolveAppScope } from './step-scope.mjs';

const distVerificationUrl = new URL('../dist/src/verification/index.js', import.meta.url);
const srcVerificationUrl = new URL('../src/verification/index.ts', import.meta.url);
const verificationCore = await import(
  existsSync(distVerificationUrl) ? distVerificationUrl.href : srcVerificationUrl.href
);

export const {
  CompositeReceiptStore,
  DEFAULT_HTTP_RECEIPT_MAX_BYTES,
  DEFAULT_HTTP_RECEIPT_TIMEOUT_MS,
  DEFAULT_R2_RECEIPT_MAX_BYTES,
  HttpReceiptStore,
  R2ReceiptStore,
  VERIFICATION_IDENTITY_SCHEMA,
  VERIFICATION_RECEIPT_SCHEMA,
  VERIFICATION_RECEIPT_SIGNATURE_PREFIX,
  ReceiptConflictError,
  ReceiptIntegrityError,
  ReceiptTransportError,
  assertSha256Digest,
  canonicalJson,
  canonicalizeVerificationIdentity,
  computeIdentityDigest,
  computeReceiptPayloadDigest,
  createVerificationIdentity,
  createVerificationReceipt,
  decodeVerificationReceipt,
  extractSha256Hex,
  isSha256Digest,
  normalizeReceiptKeyPrefix,
  normalizeRemoteReceiptTrustPolicy,
  receiptObjectKey,
  receiptSigningMessage,
  receiptsEquivalentForPut,
  sanitizeRemoteStoreUrl,
  validateHttpReceiptBaseUrl,
  validateVerificationIdentity,
  verifyVerificationReceipt,
} = verificationCore;

export class ReceiptStorePathError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ReceiptStorePathError';
    this.code = 'RECEIPT_STORE_UNSAFE_PATH';
  }
}

function toEd25519PrivateKey(input) {
  const key = typeof input === 'string' || Buffer.isBuffer(input)
    ? createPrivateKey(input)
    : input;
  if (!key || key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('Expected an Ed25519 private key');
  }
  return key;
}

function toEd25519PublicKey(input) {
  const key = typeof input === 'string' || Buffer.isBuffer(input)
    ? createPublicKey(input)
    : input;
  if (!key || key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('Expected an Ed25519 public key');
  }
  return key;
}

export function ed25519KeyId(key) {
  const publicKey = key?.type === 'private' ? createPublicKey(key) : toEd25519PublicKey(key);
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('Expected an Ed25519 key');
  }
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const hash = createHash('sha256').update(spkiDer).digest('hex');
  return `ed25519:${hash.slice(0, 32)}`;
}

function readRegularTextNoFollow(filePath, label) {
  const stat = lstatSync(filePath, { throwIfNoEntry: false });
  if (!stat) {
    throw new Error(`${label} does not exist: ${filePath}`);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new ReceiptStorePathError(`${label} must be a regular file (not a symlink): ${filePath}`);
  }
  const fd = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino) {
      throw new ReceiptStorePathError(`${label} changed while opening: ${filePath}`);
    }
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}

export function loadEd25519PrivateKey(filePath) {
  const pem = readRegularTextNoFollow(resolve(filePath), 'Signing key');
  const privateKey = toEd25519PrivateKey(pem);
  const publicKey = createPublicKey(privateKey);
  return {
    privateKey,
    publicKey,
    keyId: ed25519KeyId(publicKey),
  };
}

export function loadEd25519PublicKey(filePath) {
  const pem = readRegularTextNoFollow(resolve(filePath), 'Verification key');
  const publicKey = toEd25519PublicKey(pem);
  return {
    publicKey,
    keyId: ed25519KeyId(publicKey),
  };
}

export function generateEd25519KeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKey,
    publicKey,
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    keyId: ed25519KeyId(publicKey),
  };
}

export const nodeReceiptCrypto = Object.freeze({
  sha256(bytes) {
    return createHash('sha256').update(bytes).digest('hex');
  },
  signEd25519(message, privateKey) {
    const key = toEd25519PrivateKey(privateKey);
    return new Uint8Array(cryptoSign(null, Buffer.from(message), key));
  },
  verifyEd25519(message, signature, publicKey) {
    const key = toEd25519PublicKey(publicKey);
    return cryptoVerify(null, Buffer.from(message), key, Buffer.from(signature)) === true;
  },
});

function assertDirectoryNoSymlink(dirPath, { allowMissing = false } = {}) {
  const stat = lstatSync(dirPath, { throwIfNoEntry: false });
  if (!stat) {
    if (allowMissing) return null;
    throw new ReceiptStorePathError(`Directory does not exist: ${dirPath}`);
  }
  if (stat.isSymbolicLink()) {
    throw new ReceiptStorePathError(`Refusing symbolic link in receipt store: ${dirPath}`);
  }
  if (!stat.isDirectory()) {
    throw new ReceiptStorePathError(`Expected directory in receipt store: ${dirPath}`);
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

function readReceiptFileNoFollow(filePath) {
  const stat = lstatSync(filePath, { throwIfNoEntry: false });
  if (!stat) return null;
  if (stat.isSymbolicLink()) {
    throw new ReceiptStorePathError(`Refusing symbolic link at receipt path: ${filePath}`);
  }
  if (!stat.isFile()) {
    throw new ReceiptStorePathError(`Expected regular file at receipt path: ${filePath}`);
  }
  let fd;
  try {
    fd = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    if (error?.code === 'ELOOP') {
      throw new ReceiptStorePathError(`Refusing symbolic link at receipt path: ${filePath}`);
    }
    throw error;
  }
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino) {
      throw new ReceiptStorePathError(`Receipt file changed while reading: ${filePath}`);
    }
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}

export class FileReceiptStore {
  #rootDir;
  #crypto;

  constructor(storeDir, options = {}) {
    if (typeof storeDir !== 'string' || storeDir.trim().length === 0) {
      throw new TypeError('storeDir must be a non-empty directory path');
    }
    this.#rootDir = resolve(storeDir);
    this.#crypto = options.crypto ?? nodeReceiptCrypto;
  }

  get rootDir() {
    return this.#rootDir;
  }

  receiptPath(identityDigest) {
    const digest = assertSha256Digest(identityDigest, 'identityDigest');
    const identityHex = extractSha256Hex(digest);
    const shard = identityHex.slice(0, 2);
    const versionDir = join(this.#rootDir, 'v1');
    const shardDir = join(versionDir, shard);
    const filePath = join(shardDir, `${identityHex}.json`);
    return { digest, identityHex, shard, versionDir, shardDir, filePath };
  }

  async has(identityDigest) {
    const { versionDir, shardDir, filePath } = this.receiptPath(identityDigest);
    if (!assertDirectoryNoSymlink(this.#rootDir, { allowMissing: true })) return false;
    if (!assertDirectoryNoSymlink(versionDir, { allowMissing: true })) return false;
    if (!assertDirectoryNoSymlink(shardDir, { allowMissing: true })) return false;
    const stat = lstatSync(filePath, { throwIfNoEntry: false });
    if (!stat) return false;
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new ReceiptStorePathError(`Refusing non-regular receipt entry: ${filePath}`);
    }
    return true;
  }

  async get(identityDigest) {
    const { digest, versionDir, shardDir, filePath } = this.receiptPath(identityDigest);
    if (!assertDirectoryNoSymlink(this.#rootDir, { allowMissing: true })) return null;
    if (!assertDirectoryNoSymlink(versionDir, { allowMissing: true })) return null;
    if (!assertDirectoryNoSymlink(shardDir, { allowMissing: true })) return null;
    const raw = readReceiptFileNoFollow(filePath);
    if (raw === null) return null;
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new ReceiptIntegrityError(digest, 'corrupt-json', `Malformed JSON in receipt store: ${error.message}`);
    }
    const verified = await verifyVerificationReceipt(parsed, {
      crypto: this.#crypto,
      expectedIdentityDigest: digest,
    });
    if (!verified.ok) {
      throw new ReceiptIntegrityError(digest, verified.code, verified.message);
    }
    return verified.receipt;
  }

  async lookup(identityDigest, verifyOptions = {}) {
    const { digest, versionDir, shardDir, filePath } = this.receiptPath(identityDigest);
    let raw;
    try {
      if (!assertDirectoryNoSymlink(this.#rootDir, { allowMissing: true })) {
        return { status: 'miss', reason: 'not-found', message: `No receipt found for ${digest}` };
      }
      if (!assertDirectoryNoSymlink(versionDir, { allowMissing: true })) {
        return { status: 'miss', reason: 'not-found', message: `No receipt found for ${digest}` };
      }
      if (!assertDirectoryNoSymlink(shardDir, { allowMissing: true })) {
        return { status: 'miss', reason: 'not-found', message: `No receipt found for ${digest}` };
      }
      raw = readReceiptFileNoFollow(filePath);
    } catch (error) {
      return {
        status: 'miss',
        reason: 'unsafe-path',
        message: error instanceof Error ? error.message : String(error),
      };
    }

    if (raw === null) {
      return { status: 'miss', reason: 'not-found', message: `No receipt found for ${digest}` };
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      return {
        status: 'miss',
        reason: 'corrupt-json',
        message: `Malformed JSON in receipt file: ${error instanceof Error ? error.message : String(error)}`,
      };
    }

    const verified = await verifyVerificationReceipt(parsed, {
      ...verifyOptions,
      crypto: this.#crypto,
      expectedIdentityDigest: digest,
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
      path: filePath,
    };
  }

  async put(receipt) {
    const verified = await verifyVerificationReceipt(receipt, { crypto: this.#crypto });
    if (!verified.ok) {
      const digest = isSha256Digest(receipt?.identityDigest)
        ? receipt.identityDigest
        : `sha256:${'0'.repeat(64)}`;
      throw new ReceiptIntegrityError(digest, verified.code, verified.message);
    }

    const clean = verified.receipt;
    const { digest, identityHex, versionDir, shardDir, filePath } = this.receiptPath(clean.identityDigest);

    ensurePrivateDirectory(this.#rootDir, { recursive: true });
    ensurePrivateDirectory(versionDir);
    ensurePrivateDirectory(shardDir);

    const payload = Buffer.from(`${canonicalJson(clean)}\n`, 'utf8');
    const tmpName = `.tmp-${identityHex.slice(0, 12)}-${process.pid}-${randomBytes(8).toString('hex')}`;
    const tmpPath = join(shardDir, tmpName);

    const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try {
      fchmodSync(fd, 0o600);
      writeFileSync(fd, payload);
      fsyncSync(fd);
    } catch (error) {
      closeSync(fd);
      try { unlinkSync(tmpPath); } catch {}
      throw error;
    }
    closeSync(fd);

    try {
      try {
        linkSync(tmpPath, filePath);
        return {
          status: 'written',
          identityDigest: digest,
          receiptDigest: clean.integrity.digest,
          path: filePath,
        };
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;

        // Immutable EEXIST verification: never overwrite existing entry (including unsigned -> signed).
        const existingRaw = readReceiptFileNoFollow(filePath);
        if (existingRaw === null) {
          throw new ReceiptConflictError(digest, `Receipt path vanished during EEXIST verification: ${filePath}`);
        }
        let existingParsed;
        try {
          existingParsed = JSON.parse(existingRaw);
        } catch (parseError) {
          throw new ReceiptConflictError(
            digest,
            `Existing receipt at ${filePath} contains malformed JSON and will not be overwritten: ${parseError.message}`,
          );
        }
        const existingVerified = await verifyVerificationReceipt(existingParsed, {
          crypto: this.#crypto,
          expectedIdentityDigest: digest,
        });
        if (!existingVerified.ok) {
          throw new ReceiptConflictError(
            digest,
            `Existing receipt at ${filePath} failed integrity verification (${existingVerified.code}) and will not be overwritten`,
          );
        }
        if (!receiptsEquivalentForPut(existingVerified.receipt, clean)) {
          throw new ReceiptConflictError(
            digest,
            `Existing receipt at ${filePath} has a different digest or signature state and will not be overwritten`,
          );
        }
        return {
          status: 'existing',
          identityDigest: digest,
          receiptDigest: existingVerified.receipt.integrity.digest,
          path: filePath,
        };
      }
    } finally {
      try { unlinkSync(tmpPath); } catch {}
    }
  }
}

export function createFileReceiptStore(storeDir, options = {}) {
  return new FileReceiptStore(storeDir, options);
}

const ENV_VAR_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const HEADER_CRLF_PATTERN = /[\r\n]/u;

export function validateRemoteAuthEnvName(envVarName) {
  if (typeof envVarName !== 'string' || !ENV_VAR_NAME_PATTERN.test(envVarName)) {
    throw new Error('--remote-receipt-auth-env must be a valid environment variable name');
  }
  return envVarName;
}

export function readRemoteAuthHeaderFromEnv(envVarName, env = process.env) {
  const name = validateRemoteAuthEnvName(envVarName);
  const value = env?.[name];
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Environment variable ${name} referenced by --remote-receipt-auth-env is unset or empty`);
  }
  if (HEADER_CRLF_PATTERN.test(value)) {
    throw new Error(`Environment variable ${name} referenced by --remote-receipt-auth-env contains invalid header characters`);
  }
  return value;
}

export function createRemoteReceiptStore(options = {}) {
  const {
    baseUrl,
    trust,
    authorization,
    authEnv,
    env = process.env,
    headers,
    timeoutMs,
    maxBytes,
    fetch: fetchImpl,
    crypto = nodeReceiptCrypto,
  } = options;
  if (authorization !== undefined && authEnv !== undefined) {
    throw new TypeError('Provide either authorization or authEnv for remote receipt store, not both');
  }
  const resolvedAuth = authEnv !== undefined ? readRemoteAuthHeaderFromEnv(authEnv, env) : authorization;
  return new HttpReceiptStore({
    baseUrl,
    crypto,
    trust,
    ...(resolvedAuth !== undefined ? { authorization: resolvedAuth } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(maxBytes !== undefined ? { maxBytes } : {}),
    ...(fetchImpl !== undefined ? { fetch: fetchImpl } : {}),
  });
}

export function createCompositeReceiptStore(options = {}) {
  const {
    local,
    remote,
    trust,
    backfillLocal,
    crypto = nodeReceiptCrypto,
  } = options;
  return new CompositeReceiptStore({
    local,
    remote,
    crypto,
    trust,
    ...(backfillLocal !== undefined ? { backfillLocal } : {}),
  });
}

function resolveOptionalPath(baseDir, inputPath) {
  if (!inputPath) return null;
  return baseDir ? resolve(baseDir, inputPath) : resolve(inputPath);
}

export function createConfiguredReceiptStore(config, options = {}) {
  const {
    root,
    app,
    crypto = nodeReceiptCrypto,
    env = process.env,
    fetch: fetchImpl,
    timeoutMs,
    maxBytes,
  } = options;
  const scope = root !== undefined ? resolveAppScope(root, app) : null;
  const pathBase = scope ? scope.checkoutRoot : undefined;

  const verifyKeyPath = resolveOptionalPath(pathBase, config.verifyKey);
  const signKeyPath = resolveOptionalPath(pathBase, config.signKey);
  const localStorePath = resolveOptionalPath(pathBase, config.receiptStore);

  const loadedVerifyKey = verifyKeyPath ? loadEd25519PublicKey(verifyKeyPath) : null;
  const loadedSignKey = signKeyPath ? loadEd25519PrivateKey(signKeyPath) : null;

  const localStore = localStorePath ? createFileReceiptStore(localStorePath, { crypto }) : null;
  let remoteStore = null;
  let trust = null;

  if (config.remoteReceiptStore) {
    if (loadedVerifyKey) {
      trust = { publicKey: loadedVerifyKey.publicKey };
    } else if (config.allowUnsignedRemote) {
      trust = { allowUnsigned: true };
    } else if (loadedSignKey) {
      trust = { publicKey: loadedSignKey.publicKey };
    } else {
      throw new Error(
        '--remote-receipt-store requires --verify-key <pub.pem>, --sign-key <priv.pem>, or explicit --allow-unsigned-remote',
      );
    }

    remoteStore = createRemoteReceiptStore({
      baseUrl: config.remoteReceiptStore,
      trust,
      ...(config.remoteReceiptAuthEnv ? { authEnv: config.remoteReceiptAuthEnv } : {}),
      env,
      crypto,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(maxBytes !== undefined ? { maxBytes } : {}),
      ...(fetchImpl !== undefined ? { fetch: fetchImpl } : {}),
    });
  }

  let store;
  let storeKind;
  if (localStore && remoteStore) {
    store = createCompositeReceiptStore({ local: localStore, remote: remoteStore, trust, crypto });
    storeKind = 'composite';
  } else if (remoteStore) {
    store = remoteStore;
    storeKind = 'remote';
  } else if (localStore) {
    store = localStore;
    storeKind = 'local';
  } else {
    throw new Error('A receipt store (--receipt-store or --remote-receipt-store) is required');
  }

  return {
    store,
    storeKind,
    localStore,
    remoteStore,
    verifyKey: loadedVerifyKey,
    signKey: loadedSignKey,
    trust,
  };
}
